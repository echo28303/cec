#!/usr/bin/env python3
"""Exercise wallet management of one fresh S01 loopback node with fixture peers."""

import argparse
import errno
import importlib.util
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess


CHECKOUT = Path(__file__).resolve().parents[1]
MANAGED = 3
PEERS = (0, 1, 2)
ORIGINAL_PINNED_BUILD = "324eba3c3465358cad9583f2bdb0e734cf91e55a46e46e625e1744320b5074c4"
PURPOSE = "W21–W27.03 S10 lifecycle fixture"


def load(name):
    spec = importlib.util.spec_from_file_location(name, CHECKOUT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s01 = load("dpos-s01.py")
s05_build = load("dpos-s05-staking-read-build.py")
source_build = s05_build.s01
artifacts, a8 = s01.artifacts, s01.a8
need, read, save, digest = s01.need, s01.read, s01.save, s01.digest


def freeze(receipt):
    """Keep the exact enrolled Go executables and use current Rust build receipts."""
    store = artifacts.Store(create=False)
    inherited, original = store.select(ORIGINAL_PINNED_BUILD)
    provenance = original["provenance"]
    rust = read(receipt)
    need(rust["source"] == source_build.rust_inputs() and set(rust["roles"]) == set(source_build.RUST_ROLES),
         "S10_EXACT_CURRENT_RUST_BUILD")
    engine_path = CHECKOUT / "artifacts/abci-engine-lock.json"
    engine = read(engine_path)["engine"]
    guard = provenance["guard"]
    observer = provenance["observer"]
    old = original["roles"]
    need(provenance["boundary"] == "DPOS-S01" and provenance["profile"] == s01.PROFILE
         and old["engine"]["sha256"] == engine["binary_sha256"]
         and guard["upstream_commit"] == observer["engine_commit"] == engine["commit"]
         and guard["original_engine_lock_sha256"] == observer["engine_lock_sha256"] == digest(engine_path)
         and guard["status"] == "COMPONENT_TESTS_PASS" and guard["binary_sha256"] == old["guard"]["sha256"]
         and observer == read(CHECKOUT / s05_build.OBSERVER_LOCK)
         and observer["binary_sha256"] == old["helper"]["sha256"], "S10_INHERITED_NATIVE_ROLE_BINDINGS")
    source_build.verify_hashes({f"tools/engine-guard/{name}": value
                                for name, value in guard["source_sha256"].items()})
    source_build.verify_hashes(guard["test_dependency_sha256"])
    s05_build.checked_source(provenance["observer_source_commit"], observer["sources_sha256"])
    # The ordinary S01 preparer expects an archive role in the frozen set.
    # S10 does not invoke it. Keep the archive's original build identity.
    archive_build = provenance["archive"]["s01_build"]
    need(read(store.root / "builds" / f"{archive_build}.json")["roles"]["archive"] == old["archive"]
         and digest(store.root / "builds" / f"{archive_build}.json") == archive_build,
         "S10_INHERITED_UNUSED_ARCHIVE_ABI")
    roles = {role: store.object(old[role]["sha256"]) for role in ("engine", "guard", "helper", "archive")}
    for role, (target, is_test, _) in source_build.RUST_ROLES.items():
        built = rust["roles"][role]
        artifact = built["artifact"]
        need(artifact["target"]["name"] == target and artifact["profile"]["test"] is is_test
             and "pndr-local-network-candidate" in artifact["features"]
             and "local-fault-tests" not in artifact["features"], "S10_RUST_ROLE_TARGET_AND_FEATURES")
        roles[role] = store.verify(built["binary_sha256"])
    relevant = ("scripts/dpos-s01-build.py", "scripts/dpos-s01.py", "scripts/dpos-b10-a8.py",
                "scripts/dpos-b10-a7.py", "scripts/dpos-b10-a8-journey.py", "scripts/cec_artifacts.py",
                "scripts/dpos-s05-staking-read-build.py", "scripts/dpos-s08-operational-entry.py",
                "scripts/dpos-b01-native-lifecycle.py", "scripts/dpos-b07.py", "scripts/cec-lab",
                str(Path(__file__).relative_to(CHECKOUT)), s05_build.OBSERVER_LOCK)
    sources = {name: digest(CHECKOUT / name) for name in relevant}
    sources.update({key: value for key, value in rust["source"]["files"].items() if not Path(key).is_absolute()})
    build = store.publish_build(roles, {
        "boundary": "DPOS-S01", "profile": s01.PROFILE, "purpose": PURPOSE,
        "source_commit": rust["source"]["head"], "selected_source_sha256": sources,
        "rust": rust, "rust_receipt_sha256": digest(receipt), "inherited_native_build": inherited,
        "observer_source_commit": provenance["observer_source_commit"],
        "inherited_roles": {role: old[role] for role in ("engine", "guard", "helper", "archive")},
    })
    print(build)


def file_identity(path):
    info = path.lstat()
    need(not stat.S_ISLNK(info.st_mode), "S10_EXPECTED_OWNED_STATE_PATH")
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns]


def expect_endpoints_closed(endpoints):
    for endpoint in endpoints:
        with socket.socket() as check:
            check.settimeout(.3)
            need(check.connect_ex(a8.b07.address(endpoint)) == errno.ECONNREFUSED, "S10_ENDPOINT_NOT_PROVEN_CLOSED")


def endpoints_for(node):
    return [node[name] for name in ("abci", "api", "p2p", "financial")] + [node["rpc"].removeprefix("http://")]


def selected_cut(root, endpoints):
    expect_endpoints_closed(endpoints)
    home = root / f"v{MANAGED}"
    continuity = home / "writer/identity/cec-continuity.bin"
    return {"native": a8.b01.cut(root, MANAGED), "financial_bytes": continuity.stat().st_size,
            "financial_sha256": digest(continuity),
            "financial_key_sha256": digest(home / "writer/identity/cec-signing-key.bin"),
            "protected": protected_state(home)}


def checked_stop(receipt, root, endpoints, wallet):
    cut = selected_cut(root, endpoints)
    stop = receipt["last_stop"]
    need(all(stop[name] is True for name in ("financial_drained", "native_exited", "application_joined",
                                            "endpoints_closed", "locks_released"))
         and stop["final_durable_sequence"] >= stop["drain_durable_sequence"]
         and stop["private_journal_sequence"] == cut["native"]["journal_sequence"]
         and bytes(stop["private_journal_sha256"]).hex() == cut["native"]["journal_sha256"]
         and not child_pids(wallet.pid), "S10_WALLET_STOP_BARRIERS_AND_PRIVATE_CUT")
    return cut


def protected_state(home):
    files = ("engine/config/genesis.json", "engine/config/config.toml", "engine/config/priv_validator_key.json",
             "engine/config/cec-native-authority.json", "engine/data/priv_validator_state.json", "guard/journal.bin",
             "writer/db", "writer/identity/cec-continuity.bin", "writer/identity/cec-signing-key.bin",
             "s10-operator.used", "s10-disposable-cache/owner")
    return {name: file_identity(home / name) for name in files}


def child_pids(pid):
    tasks = list(Path(f"/proc/{pid}/task").iterdir())
    need(tasks, "S10_OWNED_WALLET_PROCESS_MISSING")
    return {int(pid) for task in tasks for pid in (task / "children").read_text().split()}


def managed_processes(root, wallet):
    roles = {role: file_identity(root / "bin" / role)[:2] for role in ("node", "guard")}
    processes = {}
    for pid in child_pids(wallet.pid):
        proc = Path(f"/proc/{pid}")
        executable = (proc / "exe").stat()
        identifiers = [executable.st_dev, executable.st_ino]
        if identifiers not in roles.values():
            continue
        role = next(role for role, identity in roles.items() if identity == identifiers)
        # Linux stat fields follow the closing parenthesis of the task command.
        state = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        need(role not in processes and int(state[1]) == wallet.pid and int(state[2]) == pid
             and proc.stat().st_uid == os.getuid(), "S10_EXACT_MANAGED_CHILD_PROCESS")
        processes[role] = {"pid": pid, "parent_pid": int(state[1]), "process_group": int(state[2]),
                           "uid": os.getuid(), "kernel_start_clock_ticks": int(state[19]),
                           "executable_device": executable.st_dev, "executable_inode": executable.st_ino}
    return processes if set(processes) == set(roles) else None


def observe_signed(live, height, *, present=None):
    _, response = live.rpc(0, f"/commit?height={height}")
    signed = response["signed_header"]
    commit = signed["commit"]
    _, validators = live.rpc(0, f"/validators?height={height}&per_page=100")
    powers = live.original_power_at(validators, height)
    addresses = live.original_addresses()
    votes = [addresses[row["validator_address"]] for row in commit["signatures"]
             if row["block_id_flag"] == 2 and row["signature"]]
    need(int(signed["header"]["height"]) == int(commit["height"]) == height
         and len(votes) == len(set(votes)) and s01.strict_quorum(sum(powers[i] for i in votes), sum(powers.values())),
         "S10_STRICT_SIGNED_QUORUM")
    if present is not None and (MANAGED in votes) != present:
        return None
    return {"height": height, "block_id": commit["block_id"], "signers": votes}


def capture_history(live, height, wallet):
    live.wait(lambda: live.capture(height, 0) or True, "S10_CAPTURE_SIGNED_HISTORY", 25,
              [*live.apps.values(), *live.engines.values(), wallet])


def verify_history(live, height, label, wallet):
    capture_history(live, height, wallet)
    live.owned.finite(label, [live.root / "bin/helper", "--cec-dpos-s01-candidate", "--verify-evidence",
                             "--genesis", live.root / "engine-genesis.json", "--genesis-sha256",
                             live.prepared["genesis_sha256"], "--height", str(height),
                             "--blocks", live.root / "history"], 60)
    return digest(live.output / f"{label}.stdout")


def run(args):
    need(re.fullmatch(r"s10-[a-z0-9-]{1,60}", args.name)
         and args.min_free_bytes > 0 and args.min_free_inodes > 0,
         "S10_FRESH_NAME_AND_POSITIVE_RESOURCE_FLOORS")
    root = s01.root_path(args.name)
    output = root.with_name(root.name + "-s10-wallet")
    need(not os.path.lexists(root) and not os.path.lexists(output), "S10_CREATE_NEW_FIXTURE_AND_WALLET_CUSTODY")
    need(artifacts.HEX.fullmatch(args.wallet_example_sha256), "S10_EXACT_WALLET_EXAMPLE_SHA256")
    store, _, build = s01.load_build(args.build)
    need(build["provenance"]["purpose"] == PURPOSE
         and build["provenance"]["selected_source_sha256"][str(Path(__file__).relative_to(CHECKOUT))] == digest(Path(__file__)),
         "S10_EXACT_CURRENT_FIXTURE_BUILD")
    store.import_file(args.wallet_example, args.wallet_example_sha256)
    example = store.object(args.wallet_example_sha256)
    s01.prepare(args)
    a8.b07.private_directory(output)
    with s01.controller_lock(root):
        live = s01.Live(root, output)
        select_wallet_node(live)
        wallet = None
        failure = None
        try:
            live.mark("prepared", source=live.selection["source_commit"], build_id=live.prepared["build_id"],
                      manifest_sha256=digest(root / "s10-operator.json"), wallet_sha256=args.wallet_example_sha256,
                      profile=live.public["profile"], block_interval_ms=12_000, epoch_blocks=5,
                      managed_role=MANAGED, peer_roles=PEERS)
            live.launch(PEERS)
            wallet = live.owned.spawn("s10-wallet-example", [example, root, output, digest(root / "s10-operator.json")])
            exercise(live, wallet)
        except BaseException as error:
            failure = error
            try:
                save(output / "abort.json", {})
                if wallet is not None and wallet.poll() is None:
                    wallet.wait(timeout=120)
            except (OSError, subprocess.TimeoutExpired) as shutdown_error:
                failure.add_note(f"Wallet abort did not finish: {type(shutdown_error).__name__}")
            raise
        finally:
            cleanup(live, failure)
    save(output / "result.json", {"status": "PASS", "managed_role": MANAGED,
                                  "fixture_peer_roles": PEERS, "financial_operations": 0})


def cleanup(live, failure):
    try:
        try:
            if live.apps or live.engines:
                live.stop(PEERS)
        finally:
            groups = a8.b01.cleanup(live.owned)
            save(live.output / "cleanup.json", groups)
            remaining = sorted(child_pids(os.getpid()))
            if remaining:
                save(live.output / "remaining-owned-children.json", {"pids": remaining, "status": "UNKNOWN"})
            need(not remaining and all(row["group_empty"] and not row["forced"] for row in groups),
                 "S10_ORDERED_OWNER_GROUP_CLEANUP")
    except Exception as error:
        if failure is None:
            raise
        failure.add_note(f"Fixture peer or group cleanup failed: {error}")


def select_wallet_node(live):
    root = live.root
    manifest = {"schema": "cec-s10-local-node-selection-v1", "source_commit": live.selection["source_commit"],
                "node_config_sha256_hex": digest(root / f"v{MANAGED}/node.json"),
                "authorization_sha256_hex": live.prepared["permit_sha256"],
                "roles": {name: live.selection["native_artifacts"][f"{field}_sha256_hex"] for name, field in
                          (("node", "node"), ("guard", "guard"), ("engine", "engine"), ("helper", "observer"))}}
    save(root / "s10-operator.json", manifest)
    cache = root / f"v{MANAGED}/s10-disposable-cache"
    a8.b07.private_directory(cache)
    a8.b07.put(cache / "owner", b"cec-s10-disposable-node-cache-v1\n")
    a8.b07.put(cache / "component.cache", b"S10 disposable owned component\n")


def exercise(live, wallet):
    root, output = live.root, live.output
    endpoints = endpoints_for(live.nodes[MANAGED])
    roles = (*PEERS, MANAGED)
    actors = [*live.apps.values(), *live.engines.values(), wallet]

    def marker(name, *, finishing=False):
        selected = output / name
        def published():
            if selected.is_file():
                return selected
            need(wallet.poll() is None, "S10_WALLET_EXITED_BEFORE_" + name)
            return None
        receipt = read(live.wait(published, "S10_" + name, 180, [] if finishing else actors))
        need(isinstance(receipt, dict), "S10_EXPECTED_WALLET_RECEIPT")
        return receipt

    def ready():
        reply = live.api(MANAGED, "get_health")
        data = reply.get("data") or {}
        service = data.get("operator_service") or {}
        native = service.get("native") or {}
        if (reply.get("ok") and data.get("consensus_ready") and native.get("guard")
                and native.get("state") == "VERIFIED_SYNCHRONIZED"
                and service["sync"]["state"] == "CONSISTENT"
                and service["sync"]["application_writer_height"] == native["progress"]["height"] == data["height"]
                and service["financial"]["source"] == "current-durable-writer"
                and isinstance(service["financial"]["ready"], bool)
                and service["observation_age_ms"] <= service["fresh_for_ms"]
                and data["reserve_count"] == 0):
            return {"height": data["height"], "incarnation": service["incarnation_id"], "service": service}
        return None

    marker("wallet-default.json")
    expect_endpoints_closed(endpoints)
    managed_home = root / f"v{MANAGED}"
    need(not os.path.lexists(managed_home / "s10-operator.used")
         and not any(managed_home.glob("s10-node-*")) and not any(managed_home.glob("s10-guard-*")),
         "S10_ORDINARY_OPEN_CREATED_OPERATOR_EFFECT")

    def no_children():
        need(not child_pids(wallet.pid), "S10_ORDINARY_OPEN_CHILD_PROCESS")
        return True

    live.wait(no_children, "S10_DEFAULT_WALLET_PROCESS_SAMPLE", 5, actors)
    save(output / "default-ready.json", {"selected_endpoints_closed": len(endpoints), "child_processes": 0,
                                        "start_marker_present": False, "runtime_logs_present": False})
    enabled = marker("wallet-enabled.json")
    need(enabled["phase"] == "enabled" and read(output / "preflight.json")["native_preflight_passed"],
         "S10_NATIVE_ENABLE_NOT_PROVEN")
    expect_endpoints_closed(endpoints)
    live.wait(no_children, "S10_ENABLE_NO_CHILD_PROCESS", 5, actors)
    need(not os.path.lexists(managed_home / "s10-operator.used"), "S10_ENABLE_STARTED_SERVICE")
    save(output / "start-ready.json", {"enabled_preflight_verified": True, "selected_endpoints_closed": len(endpoints)})
    marker("wallet-started.json")
    first = live.wait(ready, "S10_WALLET_SELECTED_NATIVE_READY", 75, actors)
    first_processes = live.wait(lambda: managed_processes(root, wallet), "S10_SELECTED_PROCESS_IDENTITIES", 10, actors)
    for name, height in (("first_block", 1), ("one_epoch", 5), ("two_epochs", 10)):
        live.wait(lambda: live.tip(roles) >= height, "S10_" + name, 150, actors)
        live.mark(name, **observe_signed(live, height))
    signed = verify_history(live, 10, "basic-signed-history", wallet)
    save(output / "basic-ready.json", {"verified_height": 10, "observer_sha256": signed, "ready": first,
                                      "processes": first_processes})
    stopped = checked_stop(marker("wallet-stopped.json"), root, endpoints, wallet)
    successor = max(live.tip(PEERS), stopped["native"]["highest_private_height"]) + 1
    live.wait(lambda: live.tip(PEERS) >= successor, "S10_SURVIVOR_SUCCESSOR", 75, actors)
    proof = observe_signed(live, successor, present=False)
    need(proof is not None, "S10_SELECTED_KEY_SIGNED_WHILE_STOPPED")
    history_height = live.tip(PEERS)
    capture_history(live, history_height, wallet)
    save(output / "history-ready.json", {"stopped": stopped, "survivor_commit": proof, "retained_height": history_height})
    marker("wallet-resumed.json")
    resumed = live.wait(ready, "S10_WALLET_SELECTED_REOPEN_READY", 75, actors)
    need(resumed["incarnation"] != first["incarnation"], "S10_FRESH_SERVICE_INCARNATION_REQUIRED")
    resumed_processes = live.wait(lambda: managed_processes(root, wallet), "S10_REOPENED_PROCESS_IDENTITIES", 10, actors)
    need(all(resumed_processes[role]["kernel_start_clock_ticks"] > previous["kernel_start_clock_ticks"]
             for role, previous in first_processes.items()), "S10_REOPENED_OWNED_PROCESSES")
    height = max(successor, resumed["height"]) + 1

    def resumed_signature():
        nonlocal height
        through = live.tip(roles)
        while height <= through:
            observed = observe_signed(live, height, present=True)
            if observed:
                return observed
            height += 1
        return None

    proof = live.wait(resumed_signature, "S10_POST_REOPEN_ORIGINAL_SIGNATURE", 105, actors)
    history = verify_history(live, proof["height"], "reopened-signed-history", wallet)
    save(output / "resume-ready.json", {"ready": resumed, "resumed_commit": proof, "observer_sha256": history,
                                       "processes": resumed_processes})
    final = checked_stop(marker("wallet-final-stopped.json"), root, endpoints, wallet)
    native, prior = final["native"], stopped["native"]
    home = root / f"v{MANAGED}"
    need(native["highest_private_height"] > prior["highest_private_height"]
         and native["custody_sha256"] == prior["custody_sha256"]
         and native["config_sha256"] == prior["config_sha256"]
         and final["financial_key_sha256"] == stopped["financial_key_sha256"], "S10_RESUMED_ORIGINAL_CUSTODY")
    for path, size, expected in ((home / "guard/journal.bin", prior["journal_bytes"], prior["journal_sha256"]),
                                 (home / "writer/identity/cec-continuity.bin", stopped["financial_bytes"],
                                  stopped["financial_sha256"])):
        need(s01.journey.prefix_hash(path, size) == expected, "S10_RESUMED_APPEND_ONLY_PRIVATE_HISTORY")
    component = home / "s10-disposable-cache/component.cache"
    need(component.is_file(), "S10_EXPECTED_DISPOSABLE_COMPONENT_BEFORE_REMOVE")
    custody = file_identity(output / "custody")[:4]
    live.stop(PEERS)
    peer_endpoints = [endpoint for i, peer in enumerate(live.nodes) if i != MANAGED for endpoint in endpoints_for(peer)]
    expect_endpoints_closed(peer_endpoints)
    live.mark("peer_endpoints_closed", endpoints_checked=len(peer_endpoints))
    save(output / "remove-ready.json", final)
    finished = marker("wallet-finished.json", finishing=True)
    need(wallet.wait(timeout=15) == 0, "S10_WALLET_EXAMPLE_FAILED")
    expect_endpoints_closed(endpoints)
    need(not os.path.lexists(component) and protected_state(home) == final["protected"]
         and file_identity(output / "custody")[:4] == custody and finished.get("wallet_reopen") is True,
         "S10_EXACT_REMOVE_AND_PRESERVATION")
    live.mark("remove_verified", cache_component_removed=True, stopped_native_financial_paths_unchanged=True,
              protected_wallet_reopened=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    frozen = commands.add_parser("freeze", help="freeze current Rust and pinned native S01 roles")
    frozen.add_argument("--rust-receipt", type=Path, required=True)
    live = commands.add_parser("run", help="prepare a new isolated run and manage the fixture peers")
    live.add_argument("--name", required=True)
    live.add_argument("--build", required=True)
    live.add_argument("--support-commit", required=True)
    live.add_argument("--wallet-example", type=Path, required=True)
    live.add_argument("--wallet-example-sha256", required=True)
    live.add_argument("--min-free-bytes", type=int, default=2**30)
    live.add_argument("--min-free-inodes", type=int, default=1024)
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(args.rust_receipt)
    else:
        def interrupted(_signum, _frame):
            raise InterruptedError("S10 fixture interrupted")
        signal.signal(signal.SIGTERM, interrupted)
        run(args)


if __name__ == "__main__":
    main()
