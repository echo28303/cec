#!/usr/bin/env python3
"""One B01 four-to-three case; offline preparation, bounded live run, stopped collection."""
from __future__ import annotations
import argparse
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

CHECKOUT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("b01_s11", CHECKOUT / "scripts/dpos-s11-local-service-entry.py")
s11 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s11)
s08, base = s11.s08, s11.base
need, read, save, put, digest, encoded = base.need, base.read, base.save, base.put, base.digest, base.encoded
reaper = base.module("b01_reaper", CHECKOUT / "scripts/dpos-s11-retained-reopen.py")
PROFILE = "91694d0e6b5a4fc1a0d616b36b705376fab7c1b0538ea5a33573bb4af9511a31"
SELECTOR = "b01_native_lifecycle_tests::fixture_phase"
REMOVED = 3


class Owned(base.Owned):
    """Reuse the existing group reaper, including orphaned observer helpers."""
    def __init__(self, root, env):
        need(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0, "B01_SUBREAPER_REQUIRED")
        super().__init__(root, env)

    def finite(self, label, argv, seconds=300, extra=None):
        started = time.monotonic()
        process = self.spawn(label, argv, extra)
        try:
            need(process.wait(timeout=max(.01, seconds - 15)) == 0, "FINITE_COMMAND_FAILED_" + label)
        finally:
            row = reaper.reap_owned_group(label, process, started + seconds)
            row.update(elapsed_seconds=time.monotonic() - started, budget_seconds=seconds)
            save(self.root / (label + "-finite.json"), row)
        need(row["group_empty"] and not row["forced"] and row["elapsed_seconds"] <= seconds, "FINITE_GROUP_CLEANUP")


def cleanup(owned, deadline=None):
    native = [(label, p) for label, p in owned.children if label.startswith("engine-create-")]
    rest = [(label, p) for label, p in owned.children if (label, p) not in native]
    rows = []
    for group in (native, rest):
        end = time.monotonic() + 45
        if deadline is not None:
            end = min(end, deadline)
        for label, process in group:
            row = reaper.reap_owned_group(label, process, end)
            row["signalled_during_group_cleanup"] = row.pop("signalled_during_cleanup")
            rows.append(row)
    return rows


def preflight(selection):
    artifacts = base.module("b01_artifacts", CHECKOUT / "scripts/cec_artifacts.py")
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    code = {"driver": Path(__file__), "service_driver": CHECKOUT / "scripts/dpos-s11-local-service-entry.py",
            "operational_driver": CHECKOUT / "scripts/dpos-s08-operational-entry.py",
            "base_driver": CHECKOUT / "scripts/dpos-s07-p3.py", "lab_driver": CHECKOUT / "scripts/cec-lab",
            "artifact_helper": CHECKOUT / "scripts/cec_artifacts.py",
            "reap_driver": CHECKOUT / "scripts/dpos-s11-retained-reopen.py"}
    need(set(build["roles"]) == set(code) | {"node", "test", "engine", "guard", "helper", "inspector"}, "EXACT_B01_ROLES")
    for role, path in code.items():
        need(build["roles"][role]["sha256"] == digest(path), "SOURCE_ROLE_" + role)
    p = build["provenance"]
    need(p["boundary"] == "B01" and p["profile"] == PROFILE, "EXACT_B01_CAPABILITY")
    need(p["source_revision"] == s08.git("rev-parse", "HEAD"), "SOURCE_REVISION")
    for path, expected in p["input_source_sha256"].items():
        need(digest(CHECKOUT / path) == expected, "EXACT_TESTED_SOURCE_" + path)
    for role, name, field in (("engine", "abci-engine-lock.json", "engine"),
                              ("guard", "engine-guard-b01-native-lifecycle-lock.json", None),
                              ("helper", "abci-observer-b01-native-lifecycle-lock.json", None)):
        lock = read(CHECKOUT / "artifacts" / name)
        lock = lock[field] if field else lock
        need(build["roles"][role]["sha256"] == lock["binary_sha256"], "PINNED_" + role)
    return store, build_id, build


def environment(root):
    return {**os.environ, "CEC_B01_ROOT": str(root), "CEC_B01_HELPER": str(root / "bin/helper"),
            "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"}


def phase(owned, root, name, seconds=300):
    owned.finite(name, [root / "bin/test", "--exact", SELECTOR, "--ignored", "--nocapture", "--test-threads=1"],
                 seconds, {"CEC_B01_PHASE": name})


def original(root, command, i):
    public, network = read(root / "public.json"), read(root / "network.json")
    return [root / "bin/guard", command, "--home", root / f"v{i}/engine", "--guard-dir", root / f"v{i}/guard",
            "--run-id", network["run_id"], "--cec-config-hash", public["config_hash_hex"],
            "--genesis-sha256", digest(root / "engine-genesis.json")]


def prepare(root, store, build_id, build):
    need(root.is_absolute() and not root.exists(), "ONE_FRESH_ROOT_NO_REPLACEMENT")
    root.mkdir(mode=0o700, parents=True)
    (root / "bin").mkdir(mode=0o700)
    binaries = {role: store.materialize(row["sha256"], root / "bin" / role, row["bytes"])
                for role, row in build["roles"].items()}
    save(root / "artifact-build.json", {"build_id": build_id, "build": build})
    owned = Owned(root, environment(root))
    deadline = time.monotonic() + 900
    def finite(label, args):
        need(time.monotonic() < deadline, "OFFLINE_PREPARATION_BUDGET")
        owned.finite(label, args, min(300, deadline - time.monotonic()))
    try:
        ports, nodes = s08.reserve_ports(), []
        for i in range(4):
            directory = root / f"v{i}"
            directory.mkdir(mode=0o700)
            home, guard = directory / "engine", directory / "guard"
            finite(f"provision-{i}", [binaries["guard"], "provision", "--home", home, "--guard-dir", guard])
            identity = read(root / f"provision-{i}.stdout")
            paths = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                     home / "config/node_key.json", guard / "journal.bin"]
            before = [digest(p) for p in paths]
            finite(f"engine-init-{i}", [binaries["engine"], "init", "--home", home])
            need(before == [digest(p) for p in paths], "PROVISIONED_HISTORY_PRESERVED")
            key = read(home / "config/genesis.json")["validators"][0]["pub_key"]
            need(base64.b64decode(key["value"], validate=True).hex() == identity["public_key_hex"], "ORIGINAL_KEY")
            nodes.append({"index": i, "rpc": f"http://127.0.0.1:{ports[3*i+1]}", "abci": f"127.0.0.1:{ports[3*i]}",
                          "p2p": f"127.0.0.1:{ports[3*i+2]}", "node_id": identity["node_id"],
                          "public_key_hex": identity["public_key_hex"], "pub_key": key})
        save(root / "network.json", {"schema": "cec-b01-native-lifecycle-loopback-v1", "run_id": os.urandom(16).hex(),
                                     "removed_index": REMOVED, "nodes": nodes})
        phase(owned, root, "init", min(600, deadline - time.monotonic()))
        public = read(root / "public.json")
        powers = {p["consensus_hex"]: p["power"] for p in public["powers"]}
        need(len(powers) == 4 and all(p > 0 for p in powers.values()), "GENUINE_FOUR_POWERS")
        old_total = sum(powers.values())
        survivors = sum(powers[n["public_key_hex"]] for n in nodes if n["index"] != REMOVED)
        need(3 * survivors > 2 * old_total, "SURVIVORS_OLD_QUORUM")
        genesis = read(root / "v0/engine/config/genesis.json")
        genesis.update(chain_id=public["chain_id"], initial_height="1", app_hash=public["app_hash_hex"].upper(),
                       app_state=public["app_state"], genesis_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        genesis["validators"] = [{"address": hashlib.sha256(bytes.fromhex(n["public_key_hex"])).digest()[:20].hex().upper(),
                                  "pub_key": n["pub_key"], "power": str(powers[n["public_key_hex"]]), "name": f'v{n["index"]}'} for n in nodes]
        genesis["consensus_params"]["block"].update(max_bytes="2097152", max_gas="-1")
        genesis["consensus_params"]["evidence"].update(max_age_duration=str(6 * 86400 * 10**9), max_age_num_blocks="4096", max_bytes="8192")
        genesis["consensus_params"].setdefault("version", {})["app"] = "0"
        genesis["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        save(root / "engine-genesis.json", genesis)
        lab = base.module("b01_lab", CHECKOUT / "scripts/cec-lab")
        for node in nodes:
            i = node["index"]
            directory = root / f"v{i}/engine/config"
            (directory / "genesis.json").write_bytes(encoded(genesis))
            peers = ",".join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p != node)
            s08.configure(lab, directory / "config.toml", node, peers)
            finite(f"genesis-pop-{i}", [binaries["guard"], "genesis-pop", "--home", directory.parent,
                                        "--guard-dir", root / f"v{i}/guard", "--input", root / f"genesis-pop-request-{i}.json"])
            got, want = read(root / f"genesis-pop-{i}.stdout"), read(root / f"genesis-pop-expected-{i}.json")
            need(got["schema"] == "cec-dpos-b01-native-lifecycle-genesis-pop-result-v1", "B01_POP_DOMAIN")
            need(all(got[k] == want[k] for k in ("public_key_hex", "signature_hex")), "GENUINE_GENESIS_POP")
            finite(f"bind-{i}", original(root, "bind", i))
        phase(owned, root, "preflight", min(300, deadline - time.monotonic()))
        save(root / "prepared.json", {"build_id": build_id, "profile": PROFILE, "controller_sha256": digest(Path(__file__)),
                                      "source_revision": build["provenance"]["source_revision"], "old_total": old_total,
                                      "survivor_old_power": survivors, "control_sha256": digest(root / "emergency-remove.bin")})
    finally:
        save(root / "preparation-cleanup.json", cleanup(owned))


def cut(root, index):
    home = root / f"v{index}/engine"
    rows, raw = s11.journal(root / f"v{index}/guard/journal.bin")
    state = read(home / "data/priv_validator_state.json")
    commits = [json.loads(bytes.fromhex(r["data"]["native_state_hex"])) for r in rows if r["kind"] == "COMMIT"]
    need(commits and commits[-1] == state, "LAST_PRIVATE_NATIVE_DECISION")
    floor = read(home / "config/cec-native-authority.json")
    return {"floor_height": floor["height"], "floor_sha256": digest(home / "config/cec-native-authority.json"),
            "highest_private_height": max(int(s["height"]) for s in commits), "journal_sequence": rows[-1]["sequence"],
            "journal_bytes": len(raw), "journal_sha256": hashlib.sha256(raw).hexdigest(),
            "native_state_sha256": digest(home / "data/priv_validator_state.json"),
            "custody_sha256": digest(home / "config/priv_validator_key.json"), "config_sha256": digest(home / "config/config.toml")}


def run(root, build_id, review_path):
    prepared = read(root / "prepared.json")
    review = read(review_path)
    need(all(review.get(k) == prepared[k] for k in ("build_id", "profile", "controller_sha256", "source_revision")), "EXACT_REVIEWED_BUILD")
    need(review.get("focused_checks") == review.get("independent_review") == "PASS", "OFFLINE_CHECKS_AND_REVIEW_FIRST")
    need(prepared["build_id"] == build_id and not (root / "native-deadline.json").exists(), "SINGLE_LIVE_ALLOWANCE")
    need(prepared["control_sha256"] == digest(root / "emergency-remove.bin"), "RETAIN_EXACT_REQUEST")
    nodes, public = read(root / "network.json")["nodes"], read(root / "public.json")
    owned = Owned(root, environment(root))
    result = {"status": "FAIL", "profile": PROFILE, "native_budget_seconds": 600, "work_seconds": 480, "cleanup_reserve_seconds": 120}
    started = time.monotonic()
    deadline, work_end = started + 600, started + 480
    save(root / "native-deadline.json", {"started_monotonic": started, "deadline_monotonic": deadline, "work_end_monotonic": work_end})
    def app(i):
        cmd = [root / "bin/node", "--dpos-native-lifecycle", "--genesis", root / f"v{i}/engine/config/genesis.json",
               "--genesis-sha256", digest(root / "engine-genesis.json"), "--config-hash", public["config_hash_hex"],
               "--native-helper", root / "bin/helper", "--profile", root / "profile", "--store", root / f"v{i}/writer/db",
               "--identity", root / f"v{i}/writer/identity", "--listen", nodes[i]["abci"], "--engine-rpc", nodes[i]["rpc"]]
        return cmd + ([] if i == 0 else ["--create"])
    apps, engines = [], []
    app_stop_deadline = None
    try:
        apps = [(f"app-original-{i}", owned.spawn(f"app-original-{i}", app(i))) for i in range(4)]
        def views():
            paths = [root / f"v{i}/engine/config/cec-native-authority.json" for i in range(4)]
            if any(not path.exists() for path in paths):
                raise FileNotFoundError("original projection not published yet")
            return [read(path) for path in paths]
        s11.wait_until(work_end, [p for _, p in apps], lambda: all(v["height"] == 0 for v in views()), "ALL_FOUR_INITIAL_APPS")
        engines = [(f"engine-create-{i}", owned.spawn(f"engine-create-{i}", original(root, "start", i))) for i in range(4)]
        actors = [p for _, p in apps + engines]
        def tip():
            return min(int(s11.bounded_rpc(n, "/status", work_end)[1]["sync_info"]["latest_block_height"]) for n in nodes)
        s11.wait_until(work_end, actors, lambda: tip() >= 2, "TARGET_SUBMISSION_AFTER_H2")
        # R3 is preferred. A later original readiness uses the same request and
        # clock, waiting past a routine-height admission opportunity if needed.
        s11.wait_until(work_end, actors, lambda: (tip() + 1) % 5 != 0, "NONROUTINE_ADMISSION_OPPORTUNITY")
        tx = (root / "emergency-remove.bin").read_bytes()
        raw, admission = s11.bounded_rpc(nodes[0], "/broadcast_tx_sync?tx=0x" + tx.hex(), work_end)
        put(root / "submission.json", raw)
        need(int(admission["code"]) == 0, "EXACT_CONTROL_ADMISSION")
        inclusion, scanned = None, 2
        while inclusion is None:
            current = tip()
            for height in range(scanned + 1, current + 1):
                _, block = s11.bounded_rpc(nodes[0], f"/block?height={height}", work_end)
                entries = [base64.b64decode(t, validate=True) for t in block["block"]["data"].get("txs") or []]
                need(all(t == tx for t in entries), "NO_OTHER_CLIENT_OPERATION")
                if tx in entries:
                    need(entries.count(tx) == 1, "ONE_EXACT_CONTROL")
                    inclusion = height
                    break
                scanned = height
            if inclusion is None:
                need(time.monotonic() < work_end, "EXACT_REQUEST_INCLUSION_BUDGET")
                time.sleep(.1)
        r, e = inclusion, inclusion + 2
        need(r % 5 != 0, "ACTUAL_NONROUTINE_R")
        save(root / "selection.json", {"R": r, "E": e, "signed_follow": e + 1, "canonical_operation": 0,
                                       "control_sha256": hashlib.sha256(tx).hexdigest()})
        s11.wait_until(work_end, actors, lambda: tip() >= e + 1 and min(v["height"] for v in views()) >= e, "SIGNED_E_PLUS_ONE")
        removed_key = nodes[REMOVED]["public_key_hex"]
        powers = {}
        for height in (r + 1, e):
            _, response = s11.bounded_rpc(nodes[0], f"/validators?height={height}&per_page=100", work_end)
            rows = response["validators"]
            need(int(response["total"]) == len(rows), "COMPLETE_NATIVE_SET")
            powers[height] = {base64.b64decode(p["pub_key"]["value"], validate=True).hex(): int(p["voting_power"]) for p in rows}
        need(removed_key in powers[r + 1] and removed_key not in powers[e] and len(powers[e]) == 3, "NATIVE_EXCLUSION_AT_E")
        save(root / "native-powers.json", {"R_plus_one": powers[r + 1], "E": powers[e], "target_total": sum(powers[e].values())})
        # Named E replay closure is frozen from authenticated live RPC before stop.
        (root / "history").mkdir(mode=0o700)
        for height in range(1, e + 2):
            for kind in ("block", "commit", "validators"):
                raw, _ = s11.bounded_rpc(nodes[0], f"/{kind}?height={height}&per_page=100", work_end)
                put(root / f"history/{kind}-{height}.json", raw)
        raw, _ = s11.bounded_rpc(nodes[0], f"/validators?height={e+2}&per_page=100", work_end)
        put(root / f"history/validators-{e+2}.json", raw)
        # Independently inspect signatures against real height-dependent authority.
        for height in range(1, e + 2):
            block = read(root / f"history/block-{height}.json")["result"]["block"]
            if height == 1:
                continue
            authority = read(root / f"history/validators-{height-1}.json")["result"]["validators"]
            addresses = {p["address"].lower() for p in authority}
            signed = [p["validator_address"].lower() for p in block["last_commit"]["signatures"] if int(p["block_id_flag"]) == 2]
            need(set(signed) <= addresses, "EVERY_SIGNATURE_USES_HISTORICAL_AUTHORITY")
            if height == e + 1:
                removed_address = hashlib.sha256(bytes.fromhex(removed_key)).digest()[:20].hex()
                need(removed_address not in signed, "NO_REMOVED_KEY_CONTRIBUTOR_AT_E")
        # Removed engine stops normally with all four apps and survivors alive.
        stop_begin = time.monotonic()
        removed = engines[REMOVED]
        os.killpg(removed[1].pid, signal.SIGTERM)
        need(removed[1].wait(timeout=min(45, work_end - time.monotonic())) == 0, "REMOVED_ORIGINAL_EXIT_ZERO")
        result["removed_stop"] = {"exit_code": 0, "elapsed_seconds": time.monotonic() - stop_begin}
        before = cut(root, REMOVED)
        need(before["floor_height"] >= e, "ACTUAL_EFFECTIVE_EXCLUSION_FLOOR")
        save(root / "removed-cut-before.json", before)
        rejected = owned.spawn("rejected-excluded-start", original(root, "start", REMOVED))
        code = rejected.wait(timeout=min(45, work_end - time.monotonic()))
        need(code != 0, "EXCLUDED_START_REFUSES")
        error = (root / "rejected-excluded-start.stderr").read_text()
        need("B01_INELIGIBLE_IDENTITY: authenticated effective lifecycle exclusion" in error, "EXACT_AUTHENTICATED_EXCLUSION_REFUSAL")
        after = cut(root, REMOVED)
        need(before == after, "NO_NEW_SIGNING_DECISION_OR_CUSTODY_CHANGE")
        save(root / "excluded-start.json", {"exit_code": code, "before": before, "after": after, "fresh_prepare_or_commit": False})
        # Freeze all original histories through their stopped final floors.
        # First stop survivors under one shared 45s bound, apps remain available.
        survivors = [row for i, row in enumerate(engines) if i != REMOVED]
        result["survivor_stop"] = s11.stop_native(survivors, apps, min(deadline, time.monotonic() + max(0, 45 - result["removed_stop"]["elapsed_seconds"])))
        save(root / "final-projections.json", views())
        app_stop_deadline = min(deadline, time.monotonic() + 45)
        result["application_stop"] = s11.stop_apps(apps, app_stop_deadline)
        need(time.monotonic() <= deadline, "SINGLE_600_SECOND_WINDOW")
        result.update(status="PASS_NATIVE_CASE", R=r, E=e, signed_follow=e + 1,
                      original_native_exits=[p.returncode for _, p in engines], excluded_start_exit=code)
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        result["cleanup"] = cleanup(owned, app_stop_deadline or deadline)
        result["all_reaped"] = all(row["group_empty"] for row in result["cleanup"])
        if not result["all_reaped"] or any(row["forced"] or row["signalled_during_group_cleanup"] for row in result["cleanup"]):
            result["status"] = "FAIL_CLEANUP"
        result["elapsed_seconds"] = time.monotonic() - started
        result["within_600s"] = result["elapsed_seconds"] <= 600
        if not result["within_600s"]:
            result["status"] = "FAIL_CLEANUP"
        result["commands"] = owned.records
        save(root / "result.json", result)


def collect(root):
    # Separate finite stopped collectors; never launch a node, guard, signer or proof.
    result = read(root / "result.json")
    need(result["all_reaped"], "ALL_ORIGINAL_SERVICES_REAPED")
    owned = Owned(root, environment(root))
    try:
        phase(owned, root, "replay", 300)
        nodes, public = read(root / "network.json")["nodes"], read(root / "public.json")
        destination = root / "stopped-history"
        destination.mkdir(mode=0o700)
        job = {"schema": "cec-b01-stopped-history-job-v1", "run": str(root),
               "run_id": read(root / "network.json")["run_id"], "config_hash": public["config_hash_hex"],
               "engine_genesis_sha256": digest(root / "engine-genesis.json"),
               "capture_binary_sha256": digest(root / "bin/inspector"),
               "selection_sha256": digest(root / "selection.json"), "expected_height": 0,
               "output_directory": str(destination), "slots": [
                   {"index": i, "public_key_hex": nodes[i]["public_key_hex"],
                    "provision_receipt_sha256": digest(root / f"provision-{i}.stdout"),
                    "native_config_sha256": digest(root / f"v{i}/engine/config/config.toml")} for i in range(4)]}
        save(root / "stopped-capture-job.json", job)
        owned.finite("stopped-capture", [root / "bin/inspector", "-test.v",
                     "-test.run=^TestB01StoppedHistoryCaptureFromJob$", "-test.timeout=290s"], 300,
                     {"CEC_B01_STOPPED_CAPTURE_JOB": str(root / "stopped-capture-job.json")})
        need(read(destination / "capture.json")["sources_unchanged"], "STOPPED_NATIVE_SOURCES_UNCHANGED")
        phase(owned, root, "financial", 300)
    finally:
        save(root / "collection-cleanup.json", cleanup(owned))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-build", required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--phase", choices=("prepare", "run", "collect", "verify-excluded-restart"), required=True)
    parser.add_argument("--review", type=Path)
    parser.add_argument("--readiness", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.phase == "verify-excluded-restart":
        import sys
        sys.path.insert(0, str(CHECKOUT / "scripts"))
        import dpos_b01_f1 as f1
        need(args.review is not None and args.readiness is not None and args.output is not None, "F1_EXPLICIT_INPUTS")
        store, build_id, build = f1.preflight(sys.modules[__name__], args.artifact_build)
        f1.execute(sys.modules[__name__], args.root, args.output, store, build_id, build, args.readiness, args.review)
        return
    store, build_id, build = preflight(args.artifact_build)
    if args.phase == "prepare":
        prepare(args.root, store, build_id, build)
    elif args.phase == "run":
        need(args.review is not None, "REVIEW_RECEIPT_REQUIRED")
        run(args.root, build_id, args.review)
    else:
        collect(args.root)


if __name__ == "__main__":
    main()
