#!/usr/bin/env python3
"""One isolated same-slot successor entry and retained native restart."""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time

CHECKOUT = Path(__file__).resolve().parents[1]
PROFILE = "c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c"
DESCRIPTOR = "cec-network-dpos-s08-operational-entry-local-v1"
CAPABILITY = "cec-dpos-s08-operational-entry-v1"
INTERVAL = 12000
ROTATING, HELD = 0, 3
LIVE = (0, 1, 2)
APP_SELECTOR = "s08_operational_entry_tests::s08_operational_entry_phase"
_spec = importlib.util.spec_from_file_location("s08_native_base", CHECKOUT / "scripts/dpos-s07-p3.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
need, read, save, put, digest, encoded, rpc = (
    base.need, base.read, base.save, base.put, base.digest, base.encoded, base.rpc
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=CHECKOUT, text=True).strip()


def preflight(artifact_build):
    artifacts = base.module("s08_artifacts", CHECKOUT / "scripts/cec_artifacts.py")
    store = artifacts.Store(create=False)
    build_id, build = store.select(artifact_build)
    roles = build["roles"]
    code = {
        "driver": Path(__file__),
        "base_driver": CHECKOUT / "scripts/dpos-s07-p3.py",
        "lab_driver": CHECKOUT / "scripts/cec-lab",
        "artifact_helper": CHECKOUT / "scripts/cec_artifacts.py",
        "guard_lock": CHECKOUT / "artifacts/engine-guard-s08-operational-entry-lock.json",
        "observer_lock": CHECKOUT / "artifacts/abci-observer-s08-operational-entry-lock.json",
    }
    need(set(roles) == set(code) | {"engine", "guard", "helper", "app"}, "EXACT_P6_ROLES")
    for role, path in code.items():
        need(roles[role]["sha256"] == digest(path), "P6_SOURCE_ROLE_" + role)
    provenance = build["provenance"]
    need(provenance["source_revision"] == git("rev-parse", "HEAD")
         and not git("status", "--porcelain")
         and provenance["profile"] == PROFILE and provenance["boundary"] == "S08-P7",
         "P6_COMMITTED_PROFILE_SOURCE")
    engine = read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]
    guard, observer = read(code["guard_lock"]), read(code["observer_lock"])
    need(roles["engine"]["sha256"] == engine["binary_sha256"]
         and guard["upstream_commit"] == engine["commit"]
         and observer["engine_commit"] == engine["commit"], "P6_PINNED_ENGINE")
    need(roles["guard"]["sha256"] == guard["binary_sha256"]
         and roles["helper"]["sha256"] == observer["binary_sha256"]
         and observer["capability"] == CAPABILITY, "P6_PINNED_HELPERS")
    return store, build_id, build


def reserve_ports():
    held = []
    try:
        for _ in range(12):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            held.append(sock)
        return [s.getsockname()[1] for s in held]
    finally:
        for sock in held:
            sock.close()


def configure(lab, path, node, peers):
    changes = {
        ("", "proxy_app"): json.dumps("tcp://" + node["abci"]),
        ("", "moniker"): json.dumps("s08-p6-" + str(node["index"])),
        ("", "log_level"): '"info"',
        ("", "priv_validator_laddr"): '""',
        ("rpc", "laddr"): json.dumps(node["rpc"].replace("http://", "tcp://")),
        ("rpc", "grpc_laddr"): '""',
        ("rpc", "pprof_laddr"): '""',
        ("rpc", "unsafe"): "false",
        ("rpc", "cors_allowed_origins"): "[]",
        ("p2p", "laddr"): json.dumps("tcp://" + node["p2p"]),
        ("p2p", "external_address"): '""',
        ("p2p", "seeds"): '""',
        ("p2p", "persistent_peers"): json.dumps(peers),
        ("p2p", "pex"): "false",
        ("p2p", "addr_book_strict"): "false",
        ("p2p", "allow_duplicate_ip"): "true",
        ("p2p", "max_num_inbound_peers"): "3",
        ("p2p", "max_num_outbound_peers"): "3",
        ("consensus", "create_empty_blocks"): "true",
        ("consensus", "create_empty_blocks_interval"): f'"{INTERVAL}ms"',
        ("consensus", "timeout_commit"): f'"{INTERVAL}ms"',
        ("consensus", "skip_timeout_commit"): "false",
        ("instrumentation", "prometheus"): "false",
        ("instrumentation", "prometheus_listen_addr"): '"127.0.0.1:0"',
    }
    path.write_text(lab.configure(path.read_text(), changes))
    os.chmod(path, 0o600)


def power_table(current, next_set, old, new, survivors):
    need(len(current) == len(next_set) == 4 and old in current and new not in current
         and old not in next_set and new in next_set
         and set(current) - {old} == set(next_set) - {new}
         and all(p > 0 for p in list(current.values()) + list(next_set.values())),
         "P6_EXACT_ROTATION_SETS")
    total6, total7 = sum(current.values()), sum(next_set.values())
    live6 = current[old] + sum(current[k] for k in survivors)
    survivor7 = sum(next_set[k] for k in survivors)
    live7 = next_set[new] + survivor7
    need(3 * live6 > 2 * total6 and 3 * survivor7 <= 2 * total7
         and 3 * live7 > 2 * total7, "P6_WEIGHTED_QUORUM")
    return {"total_h6": total6, "old_plus_survivors_h6": live6, "total_e7": total7,
            "survivors_e7": survivor7, "successor_plus_survivors_e7": live7}


def validator_powers(node, height):
    raw, result = rpc(node, f"/validators?height={height}&per_page=100")
    rows = result["validators"]
    need(int(result["block_height"]) == height and int(result["total"]) == len(rows),
         "P6_VALIDATOR_RESPONSE")
    return raw, {base64.b64decode(v["pub_key"]["value"], validate=True).hex():
                 int(v["voting_power"]) for v in rows}


def control_status(directory, context):
    req = {**context, "schema": "cec-native-sync-control-v0", "command": "status",
           "request_id": os.urandom(16).hex(), "session_nonce": ""}
    raw = encoded(req)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(2)
            conn.connect(f"/proc/self/fd/{fd}/sync-control.sock")
            conn.sendall(len(raw).to_bytes(4, "big") + raw)
            with conn.makefile("rb") as stream:
                size = int.from_bytes(stream.read(4), "big")
                need(0 < size <= 4096, "P6_STATUS_FRAME")
                reply = json.loads(stream.read(size))
    finally:
        os.close(fd)
    need(reply["request_id"] == req["request_id"] and all(reply[k] == v for k, v in context.items()),
         "P6_STATUS_CONTEXT")
    return reply


def wait_until(deadline, actors, read_value, code):
    while time.monotonic() < deadline:
        need(all(p.poll() is None for p in actors), "P6_NATIVE_CHILD_EXITED")
        try:
            answer = read_value()
        except (OSError, ValueError, KeyError):
            answer = None
        if answer:
            return answer
        time.sleep(0.15)
    raise TimeoutError(code)


def heights(nodes):
    return [int(rpc(nodes[i], "/status")[1]["sync_info"]["latest_block_height"]) for i in LIVE]


def stop_native_tail(native, keep_alive):
    # Keep the required apps and peers live through the ordered wait.
    started = time.monotonic()
    deadline = started + 45
    steps = []
    outcome = "ORDERED"
    for index, (label, process) in enumerate(native):
        row = {"label": label, "term_seconds": None, "exit_code": None}
        steps.append(row)
        # This also checks the peers and apps immediately after the prior wait.
        unavailable = [name for name, child in native[index:] + keep_alive if child.poll() is not None]
        if unavailable:
            row["unavailable"] = unavailable
            outcome = "EARLY_EXIT"
            break
        if time.monotonic() >= deadline:
            outcome = "DEADLINE"
            break
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            outcome = "TERM_MISSED"
            break
        row["term_seconds"] = time.monotonic() - started
        try:
            row["exit_code"] = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            outcome = "DEADLINE"
            break
        row["wait_seconds"] = time.monotonic() - started
        if row["wait_seconds"] > 45:
            outcome = "DEADLINE"
            break
        if row["exit_code"] != 0:
            outcome = "NATIVE_EXIT"
            break
    unavailable_dependencies = [label for label, process in keep_alive if process.poll() is not None]
    if outcome == "ORDERED" and unavailable_dependencies:
        outcome = "EARLY_EXIT"
    return {"outcome": outcome, "steps": steps, "unavailable_dependencies": unavailable_dependencies,
            "elapsed_seconds": time.monotonic() - started}


def collect(node, root, last, first=1):
    history = root / "history"
    history.mkdir(mode=0o700, exist_ok=first > 1)
    for h in range(first, last + 1):
        for kind in ("block", "commit", "validators"):
            path = history / f"{kind}-{h}.json"
            if h == first and kind == "validators" and first > 1:
                # The prefix already retained the validator reference for this height.
                need(path.is_file(), "P7_PREFIX_VALIDATOR_REFERENCE")
                continue
            raw, _ = rpc(node, f"/{kind}?height={h}")
            put(path, raw)
    raw, _ = validator_powers(node, last + 1)
    put(history / f"validators-{last + 1}.json", raw)


def trace_records(root, label, event):
    log = (root / f"{label}.stdout").read_text()
    return [row for line in log.splitlines() if event in line
            if (row := json.loads(line)).get("_msg") == event]


def floor_trace(row, floor):
    return (int(row["height"]) == floor["height"] and row["block_hash"] == floor["block_hash_hex"]
            and int(row["part_set_total"]) == floor["part_set_total"]
            and row["part_set_hash"] == floor["part_set_hash_hex"]
            and row["app_hash"] == floor["app_hash_hex"]
            and row["next_validators_hash"] == floor["next_validators_hash_hex"])


def stopped_floor(node, projection):
    view = read(projection)
    height = view["height"]
    raw, signed = rpc(node, f"/commit?height={height}")
    header, commit = (signed["signed_header"][k] for k in ("header", "commit"))
    block_id = commit["block_id"]
    need(8 <= height <= 9 and int(header["height"]) == int(commit["height"]) == height
         and block_id["hash"].lower() == view["block_hash_hex"]
         and header["app_hash"].lower() == view["previous_app_hash_hex"],
         "P7_STOPPED_FLOOR_CANDIDATE")
    floor = {"height": height, "block_hash_hex": view["block_hash_hex"],
             "part_set_total": int(block_id["parts"]["total"]),
             "part_set_hash_hex": block_id["parts"]["hash"].lower(),
             "app_hash_hex": view["app_hash_hex"],
             "next_validators_hash_hex": header["next_validators_hash"].lower()}
    return floor, view, raw


def precommit_match(root, label, commit, c, successor_address, rotation_id, after_sequence):
    block_id = commit["block_id"]
    signatures = [row for row in commit["signatures"] if int(row["block_id_flag"]) == 2]
    successor = [row for row in signatures if row["validator_address"].lower() == successor_address]
    need(int(commit["height"]) == c and len(successor) == 1, "P7_COMMIT_HAS_SUCCESSOR")
    signature_hash = hashlib.sha256(base64.b64decode(successor[0]["signature"], validate=True)).hexdigest()
    matches = [row for row in trace_records(root, label, "CEC_OPERATIONAL_RESTART_PRECOMMIT")
               if int(row["height"]) == c and int(row["round"]) == int(commit["round"])
               and row["block_hash"] == block_id["hash"].lower()
               and int(row["part_set_total"]) == int(block_id["parts"]["total"])
               and row["part_set_hash"] == block_id["parts"]["hash"].lower()
               and row["rotation_id"] == rotation_id and row["signature_sha256"] == signature_hash
               and int(row["journal_sequence"]) > after_sequence]
    need(len(matches) == 1, "P7_NEW_DURABLE_PRECOMMIT_MATCH")
    return matches[0], [row["validator_address"].lower() for row in signatures]


def execute(root, store, build_id, build):
    root.mkdir(mode=0o700, parents=True)
    (root / "bin").mkdir(mode=0o700)
    binaries = {k: store.materialize(v["sha256"], root / "bin" / k, v["bytes"])
                for k, v in build["roles"].items()}
    lab = base.module("s08_lab", CHECKOUT / "scripts/cec-lab")
    env = {**os.environ, "CEC_S08_OPERATIONAL_ROOT": str(root),
           "CEC_S08_OBSERVER": str(binaries["helper"]), "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "4"}
    owned = base.Owned(root, env)
    app = [binaries["app"], "--exact", APP_SELECTOR, "--ignored", "--nocapture", "--test-threads=1"]
    started = time.monotonic()
    save(root / "preflight.json", {"build_id": build_id, "profile": PROFILE, "interval_ms": INTERVAL,
                                  "epoch_blocks": 5, "held": HELD, "rotating": ROTATING,
                                  "setup_budget_seconds": 900, "native_budget_seconds": 600,
                                  "source_revision": git("rev-parse", "HEAD")})
    try:
        ports = reserve_ports()
        run_id = os.urandom(16).hex()
        nodes = []
        for i in range(4):
            directory = root / f"v{i}"
            directory.mkdir(mode=0o700)
            home, guard = directory / "engine", directory / "guard"
            owned.finite(f"provision-{i}", [binaries["guard"], "provision", "--home", home,
                                          "--guard-dir", guard], 30)
            identity = read(root / f"provision-{i}.stdout")
            protected = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                         home / "config/node_key.json", guard / "journal.bin"]
            retained = [digest(p) for p in protected]
            owned.finite(f"engine-init-{i}", [binaries["engine"], "init", "--home", home], 30)
            need(retained == [digest(p) for p in protected], "P6_PROVISIONED_IDENTITY_RETAINED")
            template = read(home / "config/genesis.json")
            key = template["validators"][0]["pub_key"]
            need(base64.b64decode(key["value"], validate=True).hex() == identity["public_key_hex"],
                 "P6_PROVISIONED_PUBLIC_KEY")
            nodes.append({"index": i, "rpc": f"http://127.0.0.1:{ports[3*i+1]}",
                          "abci": f"127.0.0.1:{ports[3*i]}", "p2p": f"127.0.0.1:{ports[3*i+2]}",
                          "node_id": identity["node_id"], "public_key_hex": identity["public_key_hex"],
                          "pub_key": key})

        successor_home, successor_guard = root / "successor", root / "successor-guard"
        successor_args = ["--home", successor_home, "--guard-dir", successor_guard]
        owned.finite("successor-provision", [binaries["guard"], "successor-provision", *successor_args], 30)
        new = read(root / "successor-provision.stdout")["public_key_hex"]
        old = nodes[ROTATING]["public_key_hex"]
        survivors = [nodes[i]["public_key_hex"] for i in (1, 2)]
        save(root / "network.json", {"schema": "cec-s08-operational-entry-loopback-v1",
                                    "run_id": run_id, "nodes": nodes, "successor_public_key_hex": new,
                                    "rotating_index": ROTATING, "held_index": HELD})
        owned.finite("initialize-application", app, 600, {"CEC_S08_OPERATIONAL_PHASE": "init"})
        public = read(root / "public.json")
        initial = {r["consensus_hex"]: r["power"] for r in public["powers"]}
        planned = {new if k == old else k: v for k, v in initial.items()}
        projected_quorum = power_table(initial, planned, old, new, survivors)

        genesis = read(root / "v0/engine/config/genesis.json")
        genesis.update(chain_id=public["chain_id"], initial_height="1",
                       app_hash=public["app_hash_hex"].upper(), app_state=public["app_state"])
        genesis["genesis_time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        genesis["validators"] = [
            {"address": hashlib.sha256(bytes.fromhex(n["public_key_hex"])).digest()[:20].hex().upper(),
             "pub_key": n["pub_key"], "power": str(initial[n["public_key_hex"]]),
             "name": f'v{n["index"]}'} for n in nodes
        ]
        genesis["consensus_params"]["block"].update(max_bytes="2097152", max_gas="-1")
        genesis["consensus_params"]["evidence"].update(max_age_duration=str(6*86400*10**9),
                                                      max_age_num_blocks="4096", max_bytes="8192")
        genesis["consensus_params"].setdefault("version", {})["app"] = "0"
        genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        save(root / "engine-genesis.json", genesis)
        genesis_sha = digest(root / "engine-genesis.json")
        common = ["--run-id", run_id, "--cec-config-hash", public["config_hash_hex"],
                  "--genesis-sha256", genesis_sha]
        home = root / "v0/engine"
        original_guard = root / "v0/guard"
        def original(command, i):
            return [binaries["guard"], command, "--home", root / f"v{i}/engine",
                    "--guard-dir", root / f"v{i}/guard", *common]
        def custody(command):
            return [binaries["guard"], command, *successor_args, "--original-home", home,
                    "--original-guard-dir", original_guard, *common]
        for node in nodes:
            i = node["index"]
            directory = root / f"v{i}/engine/config"
            (directory / "genesis.json").write_bytes(encoded(genesis))
            peers = ",".join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p != node)
            configure(lab, directory / "config.toml", node, peers)
            owned.finite(f"genesis-pop-{i}", [binaries["guard"], "genesis-pop", "--home",
                         directory.parent, "--guard-dir", root / f"v{i}/guard",
                         "--input", root / f"genesis-pop-request-{i}.json"], 30)
            got = read(root / f"genesis-pop-{i}.stdout")
            want = read(root / f"genesis-pop-expected-{i}.json")
            need(all(got[k] == want[k] for k in ("public_key_hex", "signature_hex")),
                 "P6_ORIGINAL_GENESIS_POP")
            owned.finite(f"bind-{i}", original("bind", i), 30)
        save(root / "weighted-preflight.json", projected_quorum)
        actors = [owned.spawn(f"app-{i}", app, {"CEC_S08_OPERATIONAL_PHASE": "serve",
                   "CEC_S08_NODE": str(i)}) for i in LIVE]
        projection = home / "config/cec-native-authority.json"
        prep_deadline = started + 900
        wait_until(prep_deadline, actors, lambda: all(
            (root / f"v{i}/engine/config/cec-native-authority.json").is_file() for i in LIVE),
            "P6_INITIAL_APP_PROJECTION")
        pop_args = [*custody("rotation-pop"), "--input", root / "rotation-admin.bin"]
        owned.finite("rotation-pop", pop_args, 30)
        pop = read(root / "rotation-pop.stdout")
        rotation = bytes.fromhex(pop["request_hex"])
        need(len(rotation) == 433, "P6_ROTATE_CANONICAL_LENGTH")
        frame = len(rotation).to_bytes(4, "little") + rotation
        native_started = time.monotonic()
        deadline = native_started + 600
        engines = [owned.spawn(f"engine-{i}", original("start", i)) for i in LIVE]
        wait_until(deadline, actors + engines, lambda: min(heights(nodes)) >= 1, "P6_H1")
        need(max(heights(nodes)) < 5, "P6_PRE_H5_INGRESS_WINDOW")
        raw, response = rpc(nodes[0], "/broadcast_tx_sync?tx=0x" + frame.hex())
        put(root / "rotation-ingress.json", raw)
        need(int(response.get("code", 0)) == 0, "P6_ROTATE_CHECKTX")

        def receipt():
            view = read(projection)
            if view["height"] >= 4 and view["rotation"] is None:
                raise RuntimeError("P6_ROTATION_MISSED_LAST_PRE_H5_BLOCK")
            return view.get("rotation")
        accepted = wait_until(deadline, actors + engines, receipt, "P6_ACCEPTED_ROTATION")
        need(0 < accepted["accepted_height"] < 5, "P6_ACCEPTED_BEFORE_H5")
        save(root / "accepted-rotation.json", accepted)
        owned.finite("successor-bind", custody("successor-bind"), 30)
        owned.finite("rotation-pop-retry", pop_args, 30)
        owned.finite("successor-bind-retry", custody("successor-bind"), 30)
        for name in ("rotation-pop", "successor-bind"):
            need((root / (name + ".stdout")).read_bytes() ==
                 (root / (name + "-retry.stdout")).read_bytes(), "P6_EXACT_REOPEN_RETRY")
        need(int(read(successor_home / "data/priv_validator_state.json")["height"]) == 0,
             "P6_SUCCESSOR_PRISTINE_CONSENSUS_STATE")

        context = {"run_id": run_id, "cec_config_hash": public["config_hash_hex"],
                   "genesis_sha256": genesis_sha, "node_id": nodes[0]["node_id"]}
        def h6_applied():
            _, consensus = rpc(nodes[0], "/consensus_state")
            round_height = int(consensus["round_state"]["height/round/step"].split("/", 1)[0])
            return round_height == 7 and read(projection)["height"] == 6
        wait_until(deadline, actors + engines, h6_applied, "P6_APPLIED_H6")
        # STATUS is an explicit control epoch barrier, so poll passive RPC
        # readiness above and request the joined guard cut only once here.
        joined = control_status(original_guard, context)
        need(joined["outcome"] == "STATUS" and joined["native_height"] == "6"
             and not joined["block_sync"], "P6_JOINED_H6_FLOOR")
        need(heights(nodes)[0] == 6, "P6_NO_E7_BEFORE_HANDOFF")
        raw, h6 = rpc(nodes[0], "/commit?height=6")
        put(root / "h6-commit.json", raw)
        header, commit = (h6["signed_header"][k] for k in ("header", "commit"))
        block_id = commit["block_id"]
        need(block_id["hash"].lower() == joined["block_id_hash"], "P6_H6_COMMIT_JOIN")
        view = read(projection)
        need(view["height"] == 6 and view["app_hash_hex"] == joined["app_hash"]
             and view["rotation"]["emitted_height"] == 5 and view["rotation"]["effective_height"] is None
             and view["previous_app_hash_hex"] == header["app_hash"].lower(), "P6_H6_APPLICATION_JOIN")
        _, powers6 = validator_powers(nodes[0], 6)
        _, powers7 = validator_powers(nodes[0], 7)
        need(powers6 == {r["key_hex"]: r["power"] for r in view["current"]}
             and powers7 == {r["key_hex"]: r["power"] for r in view["next"]},
             "P6_KEYED_CUT_MATCH")
        cut_quorum = power_table(powers6, powers7, old, new, survivors)
        floor = {"height": 6, "block_hash_hex": joined["block_id_hash"],
                 "part_set_total": int(block_id["parts"]["total"]),
                 "part_set_hash_hex": block_id["parts"]["hash"].lower(),
                 "app_hash_hex": joined["app_hash"],
                 "next_validators_hash_hex": header["next_validators_hash"].lower()}
        save(root / "h6-cut.json", {"floor": floor, "quorum": cut_quorum,
                                  "h6_header_app_hash_hex": header["app_hash"].lower(),
                                  "status_epoch": joined["control_epoch"]})
        app_children = [(f"app-{i}", process) for i, process in zip(LIVE, actors)]
        peers = [("engine-1", engines[1]), ("engine-2", engines[2])]
        original_stop = stop_native_tail([("engine-0", engines[0])], peers + app_children)
        save(root / "original-stop.json", original_stop)
        need(original_stop["outcome"] == "ORDERED", "P6_ORIGINAL_CLEAN_STOP")
        old_signing_height = int(read(home / "data/priv_validator_state.json")["height"])
        need(old_signing_height == 6, "P6_ORIGINAL_LAST_SIGN_AT_H6")
        old_files = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                     home / "config/node_key.json", original_guard / "journal.bin"]
        old_bytes = [digest(p) for p in old_files]
        shared = [home / "data/blockstore.db", home / "data/state.db", home / "data/cs.wal/wal",
                  root / "v0/writer/db", root / "v0/writer/identity", original_guard / "owner.lock"]
        def inodes():
            return [(p.stat().st_dev, p.stat().st_ino) for p in shared]
        retained_slots = inodes()
        start = [*original("start", 0), "--successor-home", successor_home, "--successor-guard-dir",
                 successor_guard]
        def launch_successor(label, retained_floor):
            return owned.spawn(label, [*start, "--floor", json.dumps(retained_floor, separators=(",", ":"))])
        successor = launch_successor("engine-successor", floor)
        def h8_applied():
            return min(heights(nodes)) >= 8 and all(read(root / f"v{i}/engine/config/cec-native-authority.json")["height"] >= 8
                                                   for i in LIVE)
        wait_until(deadline, actors + engines[1:] + [successor], h8_applied, "P6_AUTHENTICATED_H8_AVAILABLE")
        need(max(heights(nodes)) <= 9, "P6_NATIVE_HEIGHT_BOUND")
        first_sign = trace_records(root, "engine-successor", "CEC_OPERATIONAL_ENTRY_FIRST_SIGN")
        startup = trace_records(root, "engine-successor", "CEC_OPERATIONAL_ENTRY_FLOOR")
        need(len(startup) == len(first_sign) == 1, "P6_ACTUAL_FIRST_SIGN_TRACE")
        trace = first_sign[0]
        need(trace["_msg"] == "CEC_OPERATIONAL_ENTRY_FIRST_SIGN"
             and int(trace["sign_height"]) == 7 and int(trace["parent_height"]) == 6
             and trace["parent_block_hash"] == floor["block_hash_hex"]
             and trace["parent_app_hash"] == header["app_hash"].lower()
             and trace["post_app_hash"] == floor["app_hash_hex"]
             and trace["parent_app_hash"] != trace["post_app_hash"]
             and trace["next_validators_hash"] == floor["next_validators_hash_hex"]
             and trace["rotation_id"] == pop["id_hex"] and trace["kind"] in {"vote", "proposal"},
             "P6_EXACT_FIRST_SIGN_AUTHORITY")
        start_record = startup[0]
        need(floor_trace(start_record, floor), "P6_EXACT_PRESTART_FLOOR")
        save(root / "first-sign.json", {"trace": trace, "prestart": start_record})
        _, e7 = rpc(nodes[0], "/commit?height=7")
        addresses = {hashlib.sha256(bytes.fromhex(key)).digest()[:20].hex(): power
                     for key, power in powers7.items()}
        signatures = [sig["validator_address"].lower()
                      for sig in e7["signed_header"]["commit"]["signatures"]
                      if int(sig["block_id_flag"]) == 2]
        successor_address = hashlib.sha256(bytes.fromhex(new)).digest()[:20].hex()
        need(len(set(signatures)) == len(signatures) and successor_address in signatures
             and 3 * sum(addresses[address] for address in signatures) > 2 * sum(powers7.values()),
             "P6_SUCCESSOR_COMMIT_CONTRIBUTION")
        need(old_bytes == [digest(p) for p in old_files] and retained_slots == inodes(),
             "P6_ORIGINAL_SLOT_RETAINED")
        financial = read(root / "financial-v0.json")
        need(financial["financial_ready"] is False and financial["sealed"] is False
             and financial["installed"] is None and financial["pending_votes"] == 0,
             "P6_INCOMPLETE_FIRST_FINANCIAL_CUT")
        collect(nodes[0], root, 8)
        cut_stop = stop_native_tail([("engine-successor", successor)], peers + app_children)
        save(root / "restart-stop.json", cut_stop)
        need(cut_stop["outcome"] == "ORDERED", "P7_RETAINED_CUT_CLEAN_STOP")

        stopped, stopped_view, signed_f = wait_until(
            deadline, actors + engines[1:], lambda: stopped_floor(nodes[1], projection),
            "P7_STOPPED_FLOOR_AVAILABLE",
        )
        f = stopped["height"]
        need(stopped_view["rotation"]["effective_height"] == 7
             and stopped_view["rotation"]["id_hex"] == pop["id_hex"], "P7_STOPPED_EFFECTIVE_RECEIPT")
        _, powers_after_f = validator_powers(nodes[1], f + 1)
        need(powers_after_f == {r["key_hex"]: r["power"] for r in stopped_view["next"]},
             "P7_STOPPED_NEXT_SET_JOIN")
        stopped_total = sum(powers_after_f.values())
        stopped_survivors = sum(powers_after_f[key] for key in survivors)
        need(3 * stopped_survivors <= 2 * stopped_total
             < 3 * (stopped_survivors + powers_after_f[new]), "P7_STOPPED_WEIGHTED_QUORUM")
        put(root / "restart-floor-commit.json", signed_f)

        pv_state = successor_home / "data/priv_validator_state.json"
        journal = successor_guard / "journal.bin"
        stopped_state = read(pv_state)
        hrs = {name: int(stopped_state[name]) for name in ("height", "round", "step")}
        l = hrs["height"]
        need(7 <= l <= f + 1, "P7_STOPPED_SIGNING_HEIGHT")
        journal_size = journal.stat().st_size
        need(32 < journal_size <= 8 * 1024 * 1024, "P7_BOUNDED_STOPPED_JOURNAL")
        journal_hash = digest(journal)
        with journal.open("rb") as stream:
            stream.seek(-32, os.SEEK_END)
            journal_tip = stream.read(32).hex()
        state_hash = digest(pv_state)
        successor_key = successor_home / "config/priv_validator_key.json"
        key_hash = digest(successor_key)
        journal_identity = (journal.stat().st_dev, journal.stat().st_ino)
        c = max(f, l) + 1
        need(9 <= c <= 11, "P7_BOUNDED_RESTART_TARGET")
        save(root / "restart-cut.json", {"floor": stopped, "hrs": hrs,
             "stopped_total": stopped_total, "stopped_survivors": stopped_survivors,
             "filepv_state_sha256": state_hash, "journal_prefix_sha256": journal_hash,
             "journal_tip_sha256": journal_tip, "journal_bytes": journal_size, "commit_height": c})
        target_temp = root / ".restart-target.tmp"
        save(target_temp, {"commit_height": c})
        target_temp.replace(root / "restart-target.json")
        restarted = launch_successor("engine-successor-restarted", stopped)

        def follow_applied():
            return min(heights(nodes)) >= c + 1 and all(
                read(root / f"v{i}/engine/config/cec-native-authority.json")["height"] >= c + 1 for i in LIVE
            )
        wait_until(deadline, actors + engines[1:] + [restarted], follow_applied, "P7_SIGNED_FOLLOW_AVAILABLE")
        need(max(heights(nodes)) <= c + 2, "P7_NATIVE_HEIGHT_BOUND")
        resumed = trace_records(root, "engine-successor-restarted", "CEC_OPERATIONAL_RESTART_FLOOR")
        need(len(resumed) == 1 and floor_trace(resumed[0], stopped)
             and resumed[0]["rotation_id"] == pop["id_hex"]
             and all(int(resumed[0][f"sign_{field}"]) == value for field, value in hrs.items())
             and resumed[0]["filepv_state_sha256"] == state_hash
             and int(resumed[0]["journal_bytes"]) == journal_size
             and resumed[0]["journal_tip_sha256"] == journal_tip
             and not trace_records(root, "engine-successor-restarted", "CEC_OPERATIONAL_ENTRY_FIRST_SIGN"),
             "P7_EXACT_PRESTART_PRIVATE_AND_PUBLIC_FLOOR")
        _, follow = rpc(nodes[0], f"/block?height={c+1}")
        commit_c = follow["block"]["last_commit"]
        fresh_precommit, c_addresses = precommit_match(
            root, "engine-successor-restarted", commit_c, c, successor_address, pop["id_hex"],
            int(resumed[0]["journal_sequence"]),
        )
        _, powers_c = validator_powers(nodes[0], c)
        c_power_by_address = {hashlib.sha256(bytes.fromhex(key)).digest()[:20].hex(): power
                              for key, power in powers_c.items()}
        c_total = sum(powers_c.values())
        c_survivor_power = sum(powers_c[key] for key in survivors)
        c_signed_power = sum(c_power_by_address[address] for address in c_addresses)
        need(len(powers_c) == 4 and len(c_addresses) == len(set(c_addresses))
             and 3 * c_survivor_power <= 2 * c_total < 3 * c_signed_power,
             "P7_RESTART_WEIGHTED_COMMIT")
        save(root / "restart-commit.json", commit_c)
        save(root / "restart-sign.json", {"prestart": resumed[0], "precommit": fresh_precommit,
             "commit_addresses": c_addresses, "survivor_power": c_survivor_power,
             "signed_power": c_signed_power, "total_power": c_total})
        native_seconds = time.monotonic() - native_started
        try:
            collect(nodes[0], root, c + 1, first=9)
            save(root / "history-endpoint.json", {"commit_height": c})
        finally:
            ordered_stop = stop_native_tail([("engine-successor-restarted", restarted)] + peers, app_children)
            save(root / "ordered-stop.json", ordered_stop)
            stopped_processes = owned.stop()
            save(root / "stopped.json", stopped_processes)
        natives = [row for row in stopped_processes
                   if row["label"].startswith("engine-") and not row["label"].startswith("engine-init-")]
        native_exits = {row["label"]: row["exit_code"] for row in natives}
        expected_natives = {"engine-0", "engine-1", "engine-2", "engine-successor", "engine-successor-restarted"}
        clean_native_stop = (ordered_stop["outcome"] == "ORDERED" and len(natives) == len(expected_natives)
                             and set(native_exits) == expected_natives and all(code == 0 for code in native_exits.values()))
        app_exits = {row["label"]: row["exit_code"] for row in stopped_processes if row["label"].startswith("app-")}
        clean_app_stop = (set(app_exits) == {label for label, _ in app_children}
                          and all(code in {0, -signal.SIGTERM} for code in app_exits.values()))
        with journal.open("rb") as stream:
            retained_prefix = hashlib.sha256(stream.read(journal_size)).hexdigest()
        need(journal.stat().st_size > journal_size and retained_prefix == journal_hash
             and journal_identity == (journal.stat().st_dev, journal.stat().st_ino)
             and digest(successor_key) == key_hash
             and old_bytes == [digest(p) for p in old_files] and retained_slots == inodes(),
             "P7_SAME_SLOT_CUSTODY_AND_JOURNAL_PREFIX")
        owned.finite("public-replay", app, 180, {"CEC_S08_OPERATIONAL_PHASE": "replay"})
        replay = read(root / "replay.json")
        need(replay["request_identity_hex"] == pop["id_hex"]
             and replay["H6_block_hash_hex"] == floor["block_hash_hex"]
             and replay["S6_hex"] == floor["app_hash_hex"]
             and replay["S7_hex"] == financial["e7_app_hash_hex"]
             and replay["original_financial_slots_hex"] == financial["original_financial_slots_hex"]
             and replay["original_financial_keys_hex"] == financial["original_financial_keys_hex"],
             "P6_PUBLIC_AND_DURABLE_FINANCIAL_JOIN")
        fresh_financial = read(root / "financial-restart-v0.json")
        retained_follow = read(root / "history" / f"block-{c+1}.json")
        need(replay["status"] == "PASS_PUBLIC_RESTART_AUTHENTICATION"
             and retained_follow["result"]["block"]["last_commit"] == commit_c
             and replay["restart_floor_height"] == f
             and replay["restart_floor_block_hash_hex"] == stopped["block_hash_hex"]
             and replay["restart_floor_app_hash_hex"] == stopped["app_hash_hex"]
             and replay["commit_height"] == fresh_financial["height"] == c
             and replay["commit_block_hash_hex"] == fresh_financial["block_hash_hex"] == fresh_precommit["block_hash"]
             and replay["commit_app_hash_hex"] == replay["follow_app_hash_hex"] == fresh_financial["app_hash_hex"]
             and replay["follow_height"] == c + 1 and fresh_financial["financial_ready"] is False
             and fresh_financial["sealed"] is False and fresh_financial["installed"] is None,
             "P7_PUBLIC_AND_FRESH_DURABLE_FINANCIAL_JOIN")
        for field in ("writer_public_key_hex", "original_financial_slots_hex", "original_financial_keys_hex",
                      "reserve_count", "pending_votes", "pending_transition", "financial"):
            need(fresh_financial[field] == financial[field], "P7_FINANCIAL_CONTINUITY_" + field)
        status = "PASS"
        if not clean_native_stop:
            status = "FAIL_NATIVE_CLEANUP"
        elif not clean_app_stop:
            status = "FAIL_APPLICATION_CLEANUP"
        result = {"status": status,
                  "native_entry": "PASS", "native_exits": native_exits, "ordered_stop": ordered_stop,
                  "app_exits": app_exits,
                  "build_id": build_id, "profile": PROFILE, "held": HELD,
                  "actual_quorum": cut_quorum, "accepted_height": accepted["accepted_height"],
                  "request_identity": pop["id_hex"], "floor": floor, "replay": replay,
                  "first_sign": first_sign[0], "e7_commit_addresses": signatures,
                  "financial": financial, "fresh_financial": fresh_financial, "retained_original_slot": True,
                  "original_last_signed_height": old_signing_height,
                  "restart_floor": stopped, "stopped_signing_hrs": hrs, "restart_commit_height": c,
                  "restart_stop": cut_stop, "original_stop": original_stop,
                  "restart_precommit": fresh_precommit, "restart_commit_total": c_total,
                  "restart_commit_signed_power": c_signed_power, "restart_commit_survivor_power": c_survivor_power,
                  "exact_binding_pop_retries": True,
                  "native_seconds": native_seconds, "elapsed_seconds": time.monotonic() - started}
        save(root / "result.json", result)
        return result
    finally:
        save(root / "cleanup.json", {"processes": owned.stop(),
                                    "elapsed_seconds": time.monotonic() - started})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "run"))
    parser.add_argument("--artifact-build", required=True)
    parser.add_argument("--run-name", required=True)
    args = parser.parse_args()
    need(re.fullmatch(r"joined-[a-z0-9-]{1,40}", args.run_name), "P6_FRESH_RUN_NAME")
    root = CHECKOUT / ".local/dpos-s08-operational-entry" / args.run_name
    need(not root.exists(), "P6_FRESH_ROOT")
    os.umask(0o077)
    def interrupted(_signal, _frame):
        raise InterruptedError("P6_OWNED_CONTROLLER_INTERRUPTED")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    store, build_id, build = preflight(args.artifact_build)
    result = execute(root, store, build_id, build) if args.command == "run" else {
        "build_id": build_id, "profile": PROFILE, "run": str(root), "held": HELD
    }
    print(json.dumps(result, indent=2))
    if args.command == "run" and result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
