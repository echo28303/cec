#!/usr/bin/env python3
"""One original-key ordinary-node creation and retained reopen; no rotation."""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time

CHECKOUT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("s11_s08", CHECKOUT / "scripts/dpos-s08-operational-entry.py")
s08 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s08)
base = s08.base
need, read, save, put, digest, encoded, rpc = (base.need, base.read, base.save, base.put,
                                            base.digest, base.encoded, base.rpc)
LIVE = (0, 1, 2)
SELECTOR = "cli::s11_local_service_tests::fixture_phase"


def preflight(selection):
    artifacts = base.module("s11_artifacts", CHECKOUT / "scripts/cec_artifacts.py")
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    code = {"driver": Path(__file__), "operational_driver": CHECKOUT / "scripts/dpos-s08-operational-entry.py",
            "base_driver": CHECKOUT / "scripts/dpos-s07-p3.py", "lab_driver": CHECKOUT / "scripts/cec-lab",
            "artifact_helper": CHECKOUT / "scripts/cec_artifacts.py"}
    need(set(build["roles"]) == set(code) | {"node", "test", "engine", "guard", "helper"}, "EXACT_P4_ROLES")
    for role, path in code.items():
        need(build["roles"][role]["sha256"] == digest(path), "SOURCE_ROLE_" + role)
    provenance = build["provenance"]
    need(provenance["boundary"] == "S11-P4" and provenance["profile"] == s08.PROFILE,
         "CLOSED_P4_PROFILE")
    need(provenance["source_revision"] == s08.git("rev-parse", "HEAD"), "SOURCE_REVISION")
    for path, expected in provenance["input_source_sha256"].items():
        need(digest(CHECKOUT / path) == expected, "EXACT_TESTED_SOURCE_" + path)
    locks = {"engine": ("abci-engine-lock.json", "engine"),
             "guard": ("engine-guard-s08-operational-entry-lock.json", None),
             "helper": ("abci-observer-s08-operational-entry-lock.json", None)}
    for role, (name, field) in locks.items():
        lock = read(CHECKOUT / "artifacts" / name)
        lock = lock[field] if field else lock
        need(build["roles"][role]["sha256"] == lock["binary_sha256"], "PINNED_" + role)
    return store, build_id, build


def journal(path):
    """Read stopped native history, checking framing, checksum and hash chain.

    This is an evidence reader, never a replacement for the guard's replay.
    Private request/response bytes remain in memory and the retained instance.
    """
    need(path.stat().st_size <= 8 * 1024 * 1024, "NATIVE_JOURNAL_BOUND")
    raw = path.read_bytes()
    rows, offset, previous = [], 0, "00" * 32
    while offset < len(raw):
        size = int.from_bytes(raw[offset:offset + 4], "big")
        need(0 < size <= 1024 * 1024 and offset + size + 36 <= len(raw), "NATIVE_FRAME")
        payload = raw[offset + 4:offset + 4 + size]
        checksum = raw[offset + 4 + size:offset + 36 + size]
        need(hashlib.sha256(payload).digest() == checksum, "NATIVE_CHECKSUM")
        row = json.loads(payload)
        need(row["sequence"] == len(rows) + 1 and row["previous"] == previous, "NATIVE_CHAIN")
        rows.append(row)
        previous = checksum.hex()
        offset += size + 36
    need(bool(rows), "NATIVE_HISTORY_REQUIRED")
    return rows, raw


def native_cut(root, index):
    home = root / f"v{index}/engine"
    rows, raw = journal(root / f"v{index}/guard/journal.bin")
    state = read(home / "data/priv_validator_state.json")
    height = int(state["height"])
    commits = [json.loads(bytes.fromhex(r["data"]["native_state_hex"])) for r in rows if r["kind"] == "COMMIT"]
    need(commits and commits[-1] == state, "NATIVE_LAST_PRIVATE_COMMIT")
    need(max(int(s["height"]) for s in commits) == height <= 3, "STOPPED_L_AT_MOST_3")
    return {"index": index, "L": height, "round": int(state["round"]), "step": int(state["step"]),
            "journal_bytes": len(raw), "journal_sha256": hashlib.sha256(raw).hexdigest(),
            "journal_sequence": rows[-1]["sequence"],
            "native_key_sha256": digest(home / "config/priv_validator_key.json"),
            "node_key_sha256": digest(home / "config/node_key.json"),
            "native_config_sha256": digest(home / "config/config.toml"),
            "state_sha256": digest(home / "data/priv_validator_state.json")}


def fresh_precommits(root, nodes, cuts, c, h):
    block = read(root / f"history/block-{h}.json")["result"]["block"]
    commit = block["last_commit"]
    need(int(commit["height"]) == c, "H_AUTHENTICATES_C")
    out = []
    for cut, node in zip(cuts, nodes):
        i = cut["index"]
        rows, raw = journal(root / f"v{i}/guard/journal.bin")
        need(hashlib.sha256(raw[:cut["journal_bytes"]]).hexdigest() == cut["journal_sha256"],
             "NATIVE_PREFIX_RETAINED")
        address = hashlib.sha256(bytes.fromhex(node["public_key_hex"])).digest()[:20].hex()
        public = [s for s in commit["signatures"] if int(s["block_id_flag"]) == 2
                  and s["validator_address"].lower() == address]
        need(len(public) == 1, "ORIGINAL_SIGNER_IN_C_CERTIFICATE")
        signature = base64.b64decode(public[0]["signature"], validate=True)
        matches = []
        for row in rows:
            if row["kind"] != "COMMIT" or row["sequence"] <= cut["journal_sequence"]:
                continue
            state = json.loads(bytes.fromhex(row["data"]["native_state_hex"]))
            intent = rows[row["data"]["intent_sequence"] - 1]
            if int(state["height"]) == c and int(state["step"]) == 3 and int(state["round"]) == int(commit["round"]):
                need(intent["kind"] == "PREPARE" and intent["data"]["kind"] == "vote"
                     and intent["sequence"] > cut["journal_sequence"], "FRESH_VOTE_INTENT")
                need(base64.b64decode(state["signature"], validate=True) == signature, "PUBLIC_PRIVATE_SIGNATURE_JOIN")
                matches.append(row["sequence"])
        need(len(matches) == 1 and c > max(2, cut["L"]), "FRESH_C_PRECOMMIT")
        out.append({"index": i, "C": c, "H": h, "journal_sequence": matches[0],
                    "signature_sha256": hashlib.sha256(signature).hexdigest(), "prefix_retained": True})
    return out


def stop_native(native, apps, deadline):
    started = time.monotonic()
    stop_deadline = min(deadline, started + 45)
    steps = []
    for index, (label, process) in enumerate(native):
        need(all(p.poll() is None for _, p in native[index:] + apps), "ORDERED_STOP_DEPENDENCIES")
        need(time.monotonic() < stop_deadline, "ORDERED_STOP_DEADLINE")
        os.killpg(process.pid, signal.SIGTERM)
        code = process.wait(timeout=max(0.01, stop_deadline - time.monotonic()))
        steps.append({"label": label, "exit_code": code, "elapsed_seconds": time.monotonic() - started})
        need(code == 0, "NATIVE_EXIT_ZERO")
    need(all(p.poll() is None for _, p in apps), "ABCI_RETAINED_THROUGH_NATIVE_STOP")
    return {"outcome": "ORDERED", "steps": steps, "elapsed_seconds": time.monotonic() - started}


def stop_apps(apps, deadline):
    rows = []
    for label, process in apps:
        need(process.poll() is None, "IDLE_ABCI_STILL_ALIVE")
        os.killpg(process.pid, signal.SIGTERM)
        code = process.wait(timeout=max(0.01, min(10, deadline - time.monotonic())))
        need(code == -signal.SIGTERM, "EXPECTED_IDLE_ABCI_SIGTERM")
        rows.append({"label": label, "exit_code": code, "classification": "idle SIGTERM; no Rust signal draining claim"})
    return rows


def wait_until(deadline, actors, observe, label):
    while time.monotonic() < deadline:
        need(all(p.poll() is None for p in actors), "CHILD_EXIT_" + label)
        try:
            result = observe()
        except OSError:
            result = None  # Only unavailable file/socket, never failed invariants.
        if result:
            return result
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise TimeoutError(label)


def bounded_rpc(node, path, deadline):
    remaining = deadline - time.monotonic()
    need(remaining > 0, "RPC_ABSOLUTE_DEADLINE")
    with base.OPENER.open(node["rpc"] + path, timeout=min(5, remaining)) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    need(0 < len(raw) <= 4 * 1024 * 1024, "BOUNDED_RPC")
    result = json.loads(raw)
    need("error" not in result and "result" in result, "RPC_RESULT")
    need(time.monotonic() < deadline, "RPC_ABSOLUTE_DEADLINE")
    return raw, result["result"]


def cleanup(owned):
    # Even on failure drain native groups with apps alive. Mandatory cleanup may
    # outlive the acceptance budget; forced kills remain visible failures.
    records = []
    native = [(label, p) for label, p in owned.children if label.startswith("engine-create-") or label.startswith("engine-reopen-")]
    rest = [(label, p) for label, p in owned.children if (label, p) not in native]
    for group in (native, rest):
        end = time.monotonic() + 45
        for label, process in group:
            forced = False
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=max(0.01, end - time.monotonic()))
                except subprocess.TimeoutExpired:
                    forced = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=10)
            records.append({"label": label, "pid": process.pid, "exit_code": process.returncode, "forced": forced})
    return records


def execute(root, store, build_id, build):
    need(root.is_absolute() and not root.exists(), "ONE_FRESH_ROOT_NO_AUTOMATIC_RETRY")
    root.mkdir(mode=0o700, parents=True)
    (root / "bin").mkdir(mode=0o700)
    binaries = {k: store.materialize(v["sha256"], root / "bin" / k, v["bytes"])
                for k, v in build["roles"].items()}
    save(root / "artifact-build.json", {"build_id": build_id, "build": build})
    lab = base.module("s11_lab", CHECKOUT / "scripts/cec-lab")
    env = {**os.environ, "CEC_S11_P4_ROOT": str(root), "CEC_S11_P4_HELPER": str(binaries["helper"]),
           "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"}
    owned = base.Owned(root, env)
    test = [binaries["test"], "--exact", SELECTOR, "--ignored", "--nocapture", "--test-threads=1"]
    started, native_started, deadline = time.monotonic(), None, None
    prep_deadline = started + 900
    save(root / "preparation-deadline.json", {"started_monotonic": started, "deadline_monotonic": prep_deadline})
    result = {"status": "FAIL", "prep_budget_seconds": 900, "native_budget_seconds": 300,
              "ordered_stop_budget_seconds": 45, "held_index": 3, "profile": s08.PROFILE}
    def finite(label, argv, extra=None):
        end = deadline if deadline is not None else prep_deadline
        remaining = end - time.monotonic()
        need(remaining > 0, "ABSOLUTE_BUDGET")
        owned.finite(label, argv, remaining, extra)
    def phase(name):
        finite(name, test, {"CEC_S11_P4_PHASE": name})
    try:
        ports, run_id, nodes = s08.reserve_ports(), os.urandom(16).hex(), []
        for i in range(4):
            directory = root / f"v{i}"
            directory.mkdir(mode=0o700)
            home, guard = directory / "engine", directory / "guard"
            finite(f"provision-{i}", [binaries["guard"], "provision", "--home", home, "--guard-dir", guard])
            identity = read(root / f"provision-{i}.stdout")
            protected = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                         home / "config/node_key.json", guard / "journal.bin"]
            retained = [digest(p) for p in protected]
            finite(f"engine-init-{i}", [binaries["engine"], "init", "--home", home])
            need(retained == [digest(p) for p in protected], "PROVISIONED_IDENTITY_RETAINED")
            key = read(home / "config/genesis.json")["validators"][0]["pub_key"]
            need(base64.b64decode(key["value"], validate=True).hex() == identity["public_key_hex"], "PROVISIONED_KEY")
            nodes.append({"index": i, "rpc": f"http://127.0.0.1:{ports[3*i+1]}",
                          "abci": f"127.0.0.1:{ports[3*i]}", "p2p": f"127.0.0.1:{ports[3*i+2]}",
                          "node_id": identity["node_id"], "public_key_hex": identity["public_key_hex"], "pub_key": key})
        save(root / "network.json", {"schema": "cec-s11-p4-loopback-v1", "run_id": run_id,
                                     "nodes": nodes, "held_index": 3})
        phase("init")
        public = read(root / "public.json")
        powers = {r["consensus_hex"]: r["power"] for r in public["powers"]}
        need(len(powers) == 4 and set(powers.values()) == {10}
             and sum(powers[nodes[i]["public_key_hex"]] for i in LIVE) == 30, "ORIGINAL_30_OF_40")
        genesis = read(root / "v0/engine/config/genesis.json")
        genesis.update(chain_id=public["chain_id"], initial_height="1", app_hash=public["app_hash_hex"].upper(),
                       app_state=public["app_state"], genesis_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        genesis["validators"] = [{"address": hashlib.sha256(bytes.fromhex(n["public_key_hex"])).digest()[:20].hex().upper(),
                                  "pub_key": n["pub_key"], "power": str(powers[n["public_key_hex"]]), "name": f'v{n["index"]}'} for n in nodes]
        genesis["consensus_params"]["block"].update(max_bytes="2097152", max_gas="-1")
        genesis["consensus_params"]["evidence"].update(max_age_duration=str(6*86400*10**9), max_age_num_blocks="4096", max_bytes="8192")
        genesis["consensus_params"].setdefault("version", {})["app"] = "0"
        genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        save(root / "engine-genesis.json", genesis)
        genesis_sha = digest(root / "engine-genesis.json")
        common = ["--run-id", run_id, "--cec-config-hash", public["config_hash_hex"], "--genesis-sha256", genesis_sha]
        def original(command, i):
            return [binaries["guard"], command, "--home", root / f"v{i}/engine", "--guard-dir", root / f"v{i}/guard", *common]
        for node in nodes:
            i = node["index"]
            directory = root / f"v{i}/engine/config"
            (directory / "genesis.json").write_bytes(encoded(genesis))
            peers = ",".join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p != node)
            s08.configure(lab, directory / "config.toml", node, peers)
            finite(f"genesis-pop-{i}", [binaries["guard"], "genesis-pop", "--home", directory.parent,
                                       "--guard-dir", root / f"v{i}/guard", "--input", root / f"genesis-pop-request-{i}.json"])
            got, want = read(root / f"genesis-pop-{i}.stdout"), read(root / f"genesis-pop-expected-{i}.json")
            need(all(got[k] == want[k] for k in ("public_key_hex", "signature_hex")), "ORIGINAL_GENESIS_POP")
            finite(f"bind-{i}", original("bind", i))
        run_prepared(root, binaries, owned, prep_deadline, result)
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        # Cleanup remains mandatory after timeout. It does not renew acceptance.
        result["cleanup"] = cleanup(owned)
        result["owned_commands"] = owned.records
        result["total_seconds"] = time.monotonic() - started
        result["native_seconds"] = (None if "native_started_monotonic" not in result else
                                    time.monotonic() - result["native_started_monotonic"])
        result["all_reaped"] = all(p.returncode is not None for _, p in owned.children)
        save(root / "result.json", result)


def run_prepared(root, binaries, owned, prep_deadline, result, phase_prefix="", preflight_phase="preflight"):
    """Consume retained setup under its original deadline; never regenerate it."""
    need(time.monotonic() < prep_deadline, "ORIGINAL_PREPARATION_DEADLINE")
    network, public = read(root / "network.json"), read(root / "public.json")
    nodes, run_id = network["nodes"], network["run_id"]
    genesis_sha = digest(root / "engine-genesis.json")
    common = ["--run-id", run_id, "--cec-config-hash", public["config_hash_hex"], "--genesis-sha256", genesis_sha]
    test = [binaries["test"], "--exact", SELECTOR, "--ignored", "--nocapture", "--test-threads=1"]
    deadline = None
    def phase(name):
        end = deadline if deadline is not None else prep_deadline
        remaining = end - time.monotonic()
        need(remaining > 0, "ABSOLUTE_BUDGET")
        owned.finite(phase_prefix + name, test, remaining, {"CEC_S11_P4_PHASE": name})
    def original(command, i):
        return [binaries["guard"], command, "--home", root / f"v{i}/engine", "--guard-dir", root / f"v{i}/guard", *common]
    def app_command(i, create):
        command = [binaries["node"], "--dpos-operational-entry", "--genesis", root / f"v{i}/engine/config/genesis.json",
                   "--genesis-sha256", genesis_sha, "--config-hash", public["config_hash_hex"],
                   "--native-helper", binaries["helper"], "--profile", root / "profile",
                   "--store", root / f"v{i}/writer/db", "--identity", root / f"v{i}/writer/identity",
                   "--listen", nodes[i]["abci"], "--engine-rpc", nodes[i]["rpc"]]
        return command + (["--create"] if create else [])
    phase(preflight_phase)
    need(all(not (root / f"v{i}/writer/db").exists() for i in LIVE), "LIVE_DATABASES_PRISTINE")
    apps = [(f"app-create-{i}", owned.spawn(f"app-create-{i}", app_command(i, True))) for i in LIVE]
    def views():
        paths = [root / f"v{i}/engine/config/cec-native-authority.json" for i in LIVE]
        if any(not p.exists() for p in paths):
            raise FileNotFoundError("projection not yet published")
        return [read(p) for p in paths]
    wait_until(prep_deadline, [p for _, p in apps], lambda: all(v["height"] == 0 for v in views()), "INITIAL_PROJECTIONS")
    result["prep_seconds"] = time.monotonic() - (prep_deadline - 900)
    native_started = time.monotonic()
    result["native_started_monotonic"] = native_started
    deadline = native_started + 300
    save(root / "native-deadline.json", {"started_monotonic": native_started, "deadline_monotonic": deadline,
                                         "budget_seconds": 300})
    engines = [(f"engine-create-{i}", owned.spawn(f"engine-create-{i}", original("start", i))) for i in LIVE]
    def heights():
        return [int(bounded_rpc(nodes[i], "/status", deadline)[1]["sync_info"]["latest_block_height"]) for i in LIVE]
    def floor_two():
        floors = [v["height"] for v in views()]
        need(max(floors) <= 2, "EXACT_F2_OVERSHOT")
        if floors != [2, 2, 2]:
            return False
        tips = heights()
        need(max(tips) <= 2, "NATIVE_F2_OVERSHOT")
        return tips == [2, 2, 2]
    wait_until(deadline, [p for _, p in apps + engines], floor_two, "EXACT_F2")
    save(root / "floor-two-live.json", {"native_heights": [2, 2, 2], "projections": views()})
    save(root / "first-native-stop.json", stop_native(engines, apps, deadline))
    need([v["height"] for v in views()] == [2, 2, 2], "STOPPED_COMMON_F2")
    cuts = [native_cut(root, i) for i in LIVE]
    l = max(row["L"] for row in cuts)
    c, h = max(2, l) + 1, max(2, l) + 2
    save(root / "selection.json", {"F": 2, "L": l, "C": c, "H": h, "cuts": cuts})
    save(root / "first-app-stop.json", stop_apps(apps, deadline))
    phase("stopped")
    apps = [(f"app-reopen-{i}", owned.spawn(f"app-reopen-{i}", app_command(i, False))) for i in LIVE]
    def listening():
        for i in LIVE:
            host, port = nodes[i]["abci"].split(":")
            with socket.create_connection((host, int(port)), timeout=min(1, max(0.01, deadline - time.monotonic()))):
                pass
        return True
    # Availability is only a wait gate; the next phase must authenticate the
    # actual reopened Query response. Reply/invariant failures never retry.
    wait_until(deadline, [p for _, p in apps], listening, "REOPENED_ABCI_LISTEN")
    phase("reopened-client")
    need([native_cut(root, i) for i in LIVE] == cuts, "NATIVE_CUSTODY_UNCHANGED_BEFORE_RESTART")
    engines = [(f"engine-reopen-{i}", owned.spawn(f"engine-reopen-{i}", original("start", i))) for i in LIVE]
    def reached():
        tips = heights()
        need(max(tips) < 7 and max(v["height"] for v in views()) < 7, "STOP_BEFORE_E7")
        return min(tips) >= h and min(v["height"] for v in views()) >= c
    wait_until(deadline, [p for _, p in apps + engines], reached, "RESUMED_C_AND_SIGNED_H")
    (root / "history").mkdir(mode=0o700)
    for height in range(1, h + 1):
        for kind in ("block", "commit", "validators"):
            raw, _ = bounded_rpc(nodes[0], f"/{kind}?height={height}", deadline)
            put(root / f"history/{kind}-{height}.json", raw)
        need(max(v["height"] for v in views()) < 7, "COLLECTION_BEFORE_E7")
    raw, _ = bounded_rpc(nodes[0], f"/validators?height={h+1}", deadline)
    put(root / f"history/validators-{h+1}.json", raw)
    save(root / "final-native-stop.json", stop_native(engines, apps, deadline))
    final_views = views()
    need(all(c <= v["height"] < 7 for v in final_views), "FINAL_STOPPED_BEFORE_E7")
    save(root / "final-projections.json", final_views)
    save(root / "final-app-stop.json", stop_apps(apps, deadline))
    save(root / "fresh-precommits.json", fresh_precommits(root, nodes, cuts, c, h))
    phase("replay")
    need(time.monotonic() <= deadline, "ABSOLUTE_NATIVE_REOPEN_BUDGET")
    result.update(status="PASS", F=2, L_i=[r["L"] for r in cuts], C=c, H=h)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-build", required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    store, build_id, build = preflight(args.artifact_build)
    execute(args.root, store, build_id, build)


if __name__ == "__main__":
    main()
