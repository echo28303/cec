#!/usr/bin/env python3
"""Own one private A8 loopback selection and its ordinary validator services."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOTS = CHECKOUT / ".local/dpos-b10-p7-a8"
PROFILE = "7f16e0ef3d711c0673e38c0b6e3ac44dd1d2cb30ab11999b80aac0b14dafab10"
ORIGINALS = tuple(range(4))
ROLE_NAMES = ("v0", "v1", "v2", "v3", "v4", "v4-successor")
spec = importlib.util.spec_from_file_location("b10_a7", CHECKOUT / "scripts/dpos-b10-a7.py")
a7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a7)
b07, b01, artifacts = a7.b07, a7.b01, a7.artifacts
need, read, digest, put, save = a7.need, a7.read, a7.digest, a7.put, a7.save


def selected_root(name):
    need(artifacts.NAME.fullmatch(name) and name not in {".", ".."}, "A8_SELECTION_NAME")
    return ROOTS / name


def guard_command(root, command, index, public, selection, network, genesis_sha, permit_sha):
    home = root / ROLE_NAMES[index]
    return [root / "bin/guard", command, "--home", home / "engine", "--guard-dir", home / "guard",
            "--run-id", network["run_id"], "--cec-config-hash", public["config_hash_hex"],
            "--genesis-sha256", genesis_sha, "--a8-authorization-sha256", permit_sha,
            "--a8-source-commit", selection["source_commit"]]


def load_build(selection):
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build["roles"]) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive", "exporter"},
         "A8_BUILD_ROLE_SET")
    need(build["provenance"]["boundary"] == "B10-P7-A8" and build["provenance"]["profile"] == PROFILE,
         "A8_BUILD_PROFILE")
    need(build["roles"]["engine"]["sha256"] ==
         read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]["binary_sha256"], "A8_ENGINE_PIN")
    need(build["roles"]["helper"]["sha256"] ==
         read(CHECKOUT / "artifacts/abci-observer-b10-a8-lock.json")["binary_sha256"], "A8_OBSERVER_PIN")
    return store, build_id, build


def crossed_role_preflight(root, owned):
    crossed = read(root / "v4/node.json")
    # Leave the admitted genesis/RPC and peer sources intact so the real
    # node's configuration gate checks the crossed native custody path.
    crossed["anchor_sync"]["guard_directory"] = str(root / "v4-successor/guard")
    crossed_path = root / "crossed-guard-preflight.json"
    save(crossed_path, crossed)
    label = "node-preflight-crossed-guard"
    process = owned.spawn(label, [root / "bin/node", "--config", crossed_path, "--preflight"])
    try:
        need(process.wait(timeout=35) == 1, "A8_CROSSED_ROLE_MUST_REFUSE")
    finally:
        stopped = b01.reaper.reap_owned_group(label, process, time.monotonic() + 15)
        save(root / (label + "-finite.json"), stopped)
    code = (root / (label + ".stderr")).read_text().strip()
    need(code == "WRONG_PROFILE", "A8_CROSSED_ROLE_PRE_EFFECT_PROFILE_REFUSAL")
    need(stopped["group_empty"] and not stopped["forced"] and not (root / "v4/writer/db").exists(),
         "A8_CROSSED_ROLE_NO_WRITER")


def prepare(args):
    def execution():
        now = int(time.time())
        return {"not_before_unix": now, "expires_unix": now + args.lease_seconds,
                "max_native_height": args.height_limit, "max_fresh_work": args.fresh_work,
                "min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}

    prepare_loopback(selected_root(args.name), args.build, args.support_commit, load_build, execution)


def prepare_loopback(root, build_selection, support_commit, build_loader, execution, *,
                     selection_schema="cec-b10-a8-selection-v1", network_schema="cec-b10-a8-native-loopback-v1",
                     controller=Path(__file__)):
    root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    store, build_id, build = build_loader(build_selection)
    source = b07.s08.git("rev-parse", "HEAD")
    need(len(support_commit) == 40 and all(c in "0123456789abcdef" for c in support_commit),
         "A8_SUPPORT_REVISION")
    need(build["provenance"]["source_commit"] == source, "A8_BUILD_SOURCE")
    for path, expected in build["provenance"].get("selected_source_sha256", {}).items():
        need(digest(CHECKOUT / path) == expected, "A8_SOURCE_CHANGED_" + path)
    b07.private_directory(root)
    for name in ("bin", "history", "financial-enrollment"):
        b07.private_directory(root / name)
    for role, row in build["roles"].items():
        store.materialize(row["sha256"], root / "bin" / role, row["bytes"])
    save(root / "artifact-build.json", {"build_id": build_id, "build": build})
    put(root / "owner-password.bin", os.urandom(32))
    owned = b01.Owned(root, {**os.environ, "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"})
    started = time.monotonic()

    def guard(phase, index, request=None, target=None):
        home = root / ROLE_NAMES[index]
        label = f"{phase}-{index}"
        command = [root / "bin/guard", phase, "--home", home / "engine", "--guard-dir", home / "guard"]
        if request is not None:
            command += ["--input", request]
        owned.finite(label, command, 45)
        raw = (root / (label + ".stdout")).read_bytes()
        if target is not None:
            put(target, raw)
        return read(root / (label + ".stdout"))

    try:
        owner = a7.owner_phase(owned, root, {"phase": "owner-key"})
        execution = execution()
        fs = os.statvfs(root)
        need(fs.f_bavail * fs.f_frsize >= execution["min_free_bytes"] and
             fs.f_favail >= execution["min_free_inodes"],
             "A8_STORAGE_BEFORE_NATIVE_CUSTODY")
        selection = {"schema": selection_schema, "source_commit": source,
                     "support_commit": support_commit, "build_id": build_id, "execution": execution,
                     "network_id_hex": owner["network_id_hex"], "owner_key_hex": owner["owner_key_hex"],
                     "native_artifacts": {field + "_sha256_hex": build["roles"][role]["sha256"]
                                          for field, role in (("engine", "engine"), ("guard", "guard"),
                                                              ("observer", "helper"), ("node", "node"))}}
        save(root / "selection.json", selection)
        numbers, nodes = b07.ports(5 * len(ROLE_NAMES)), []
        for i, name in enumerate(ROLE_NAMES):
            slot = root / name
            b07.private_directory(slot)
            home = slot / "engine"
            identity = guard("provision", i)
            custody = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                       home / "config/node_key.json", slot / "guard/journal.bin"]
            before = [digest(path) for path in custody]
            owned.finite(f"engine-init-{i}", [root / "bin/engine", "init", "--home", home], 45)
            need(before == [digest(path) for path in custody], "A8_CUSTODY_PRESERVED_AT_ENGINE_INIT")
            abci, rpc, p2p, api, financial = [f"127.0.0.1:{port}" for port in numbers[i*5:i*5+5]]
            nodes.append({"index": i, "abci": abci, "rpc": "http://" + rpc, "p2p": p2p, "api": api,
                          "financial": financial, "node_id": identity["node_id"],
                          "public_key_hex": identity["public_key_hex"],
                          "pub_key": read(home / "config/genesis.json")["validators"][0]["pub_key"]})
        network = {"schema": network_schema, "run_id": os.urandom(16).hex(),
                   "nodes": nodes, "block_interval_ms": 12000, "epoch_blocks": 5}
        save(root / "network.json", network)
        a7.phase(owned, root, "init", seconds=600)
        for i in ORIGINALS:
            guard("genesis-pop", i, root / f"genesis-pop-request-{i}.json", root / f"genesis-pop-{i}.json")
        a7.phase(owned, root, "finish-genesis", seconds=600)
        controls = root / "controls"
        for i, kind in ((4, "register"), (5, "rotate")):
            guard("continuity-pop", i, controls / f"{kind}-pop-request.json", controls / f"{kind}-pop-result.json")
        public = read(root / "public.json")
        powers = {row["consensus_hex"]: row["power"] for row in public["powers"]}
        need(len(powers) == 4 and set(powers) == {n["public_key_hex"] for n in nodes[:4]},
             "A8_IMMUTABLE_ORIGINAL_FOUR")
        genesis = read(root / "v0/engine/config/genesis.json")
        genesis.update(chain_id=public["chain_id"], initial_height="1", app_hash=public["app_hash_hex"].upper(),
                       app_state=public["app_state"], genesis_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        genesis["validators"] = [
            {"address": hashlib.sha256(bytes.fromhex(n["public_key_hex"])).digest()[:20].hex().upper(),
             "pub_key": n["pub_key"], "power": str(powers[n["public_key_hex"]]), "name": f"a8-v{n['index']}"}
            for n in nodes[:4]
        ]
        consensus = genesis["consensus_params"]
        consensus["block"].update(max_bytes="2097152", max_gas="-1")
        consensus["evidence"].update(max_age_duration=str(6*86400*10**9), max_age_num_blocks="43200", max_bytes="8192")
        consensus.setdefault("version", {})["app"] = "0"
        consensus.setdefault("abci", {})["vote_extensions_enable_height"] = "0"
        save(root / "engine-genesis.json", genesis)
        genesis_bytes = (root / "engine-genesis.json").read_bytes()
        genesis_sha = hashlib.sha256(genesis_bytes).hexdigest()
        lab = a7.base.module("a8_lab", CHECKOUT / "scripts/cec-lab")
        for node in nodes:
            home = root / ROLE_NAMES[node["index"]] / "engine/config"
            (home / "genesis.json").write_bytes(genesis_bytes)
            config = home / "config.toml"
            peers = ",".join(f"{p['node_id']}@{p['p2p']}" for p in nodes if p != node)
            b07.s08.configure(lab, config, node, peers)
            config.write_text(lab.configure(config.read_text(), {
                ("p2p", "max_num_inbound_peers"): "5",
                ("p2p", "max_num_outbound_peers"): "5",
            }))
        a7.phase(owned, root, "prepare-config")
        permit_sha = digest(root / "authorization.json")
        for i in ORIGINALS:
            owned.finite(f"bind-{i}", guard_command(root, "bind", i, public, selection, network, genesis_sha, permit_sha), 45)
        a7.phase(owned, root, "init-writers", seconds=600)
        for i, role in enumerate(ROLE_NAMES):
            owned.finite(f"node-preflight-{i}", [root / "bin/node", "--config", root / role / "node.json", "--preflight"], 300)
        crossed_role_preflight(root, owned)
        save(root / "prepared.json", {"build_id": build_id, "genesis_sha256": genesis_sha,
                                      "permit_sha256": permit_sha, "controller_sha256": digest(controller),
                                      "fixture": "fixture", "seconds": time.monotonic() - started})
    finally:
        save(root / "preparation-cleanup.json", b01.cleanup(owned))
    print(root)


class Live(a7.Live):
    build_loader = staticmethod(load_build)

    def __init__(self, root, output):
        self.root, self.output = root, output
        self.network = read(root / "network.json")
        self.nodes = self.network["nodes"]
        self.tokens = [(root / role / "metrics.token").read_text().strip() for role in ROLE_NAMES]
        self.selection = read(root / "selection.json")
        self.public = read(root / "public.json")
        self.prepared = read(root / "prepared.json")
        self.owner, self.node, self.fixture = [root / "bin" / name for name in ("owner", "node", "fixture")]
        self.node_revision = None
        need(self.prepared["permit_sha256"] == digest(root / "authorization.json") and
             self.prepared["genesis_sha256"] == digest(root / "engine-genesis.json"), "A8_PREPARED_BYTES_CHANGED")
        retained = read(root / "artifact-build.json")
        need(retained["build_id"] == self.prepared["build_id"] == self.selection["build_id"], "A8_BUILD_BINDING")
        _, _, build = self.build_loader(retained["build_id"])
        need(retained["build"] == build, "A8_RETAINED_BUILD_CHANGED")
        for role, row in build["roles"].items():
            artifacts.observe(root / "bin" / role, row["sha256"], readonly=True)
        self.owned = b01.Owned(output, {**os.environ, "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"})
        self.apps, self.engines = {}, {}
        self.generations = [0] * len(ROLE_NAMES)
        self.captured = 0
        self.started = time.monotonic()
        self.work_end = self.run_deadline()
        self.events = []
        self.member_role = 4

    def run_deadline(self):
        return self.started + self.selection["execution"]["expires_unix"] - time.time() - 120

    def role_home(self, index):
        return self.root / ROLE_NAMES[index]

    def native_guard_command(self, index):
        return guard_command(self.root, "start", index, self.public, self.selection, self.network,
                             self.prepared["genesis_sha256"], self.prepared["permit_sha256"])

    def financial_role(self, slot):
        return self.member_role if slot == 4 else slot

    def financial_release_slots(self, required):
        return tuple(min(role, 4) for role in required)

    def before_financial_ack(self, index, required, slots, view):
        if index != 4 or len(slots["old_slots"]) != 4:
            return
        # The first four target installations already ran. Entrant's
        # one required ACK is still withheld in the ordinary owning state.
        states = [self.financial_status(role) for role in required]
        need(all(row and not row["financial_ready"] for row in states), "A8_MISSING_ENTRANT_ACK_READINESS_FENCE")
        self.mark("financial_readiness_closed_without_entrant_ack",
                  transition=view["transition_id_hex"], observed_roles=list(required))

    def pin_profile(self):
        return PROFILE


def run(args):
    root = selected_root(args.name)
    output = root / "ordinary-live"
    b07.private_directory(output)
    live = Live(root, output)
    success = False
    try:
        live.launch(ORIGINALS)
        for height in (1, 5, 10):
            live.observe_height(height, ORIGINALS)
        live.readiness()
        live.sample_space("after_two_epochs")
        live.mark("basic_gates_passed", epoch_blocks=5, block_interval_ms=12000)
        if not args.through_basic:
            if args.hold_after_basic:
                request = output / "continue-journey.json"
                selection = live.wait(lambda: read(request) if request.exists() else None,
                                      "A8_SELECTION_CONTINUATION", live.work_end - time.monotonic())
            else:
                selection = None
            run_journey(live, selection)
        live.stop(tuple(live.apps))
        success = True
    finally:
        if not success and (live.apps or live.engines):
            try:
                live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
            finally:
                save(output / "cleanup.json", b01.cleanup(live.owned))
        else:
            save(output / "cleanup.json", b01.cleanup(live.owned))


def run_journey(live, selection=None, retained=None, retention_phase=None):
    path = CHECKOUT / "scripts/dpos-b10-a8-journey.py"
    selected_sha = digest(path)
    need(selection is None or selection == {"controller_sha256": selected_sha}, "A8_JOURNEY_CONTROLLER_CHANGED")
    live.mark("selected_membership_controller", sha256=selected_sha)
    journey = a7.base.module("a8_journey", path)
    journey.run(live, a7, guard_command, retained=retained, retention_phase=retention_phase)


def resume_after_rotation(args):
    root = selected_root(args.name)
    for name in (args.previous, args.attempt):
        need(artifacts.NAME.fullmatch(name) and name.startswith("ordinary-live"), "A8_ATTEMPT_NAME")
    previous, output = root / args.previous, root / args.attempt
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    cleanup = read(previous / "cleanup.json")
    active = ORIGINALS + (5,)
    need(bool(events) and events[-1]["event"] == "ordered_stop"
         and set(events[-1]["indices"]) == set(active)
         and bool(cleanup) and all(row["group_empty"] and not row["forced"] for row in cleanup),
         "A8_ROTATION_PREVIOUS_CLEAN_SHUTDOWN")
    prior = read(previous / "resume-selection.json")
    reopened = [row for row in events if row["event"] == "used_successor_reopened"]
    rotation_events = events
    if reopened:
        older = prior["previous_attempt"]
        need(len(reopened) == 1 and prior["phase"] == "after-rotation"
             and older != args.previous and artifacts.NAME.fullmatch(older)
             and digest(root / older / "cleanup.json") == prior["previous_cleanup_sha256"],
             "A8_RETAINED_ROTATION_ANCESTRY")
        rotation_events = [read(path) for path in sorted((root / older).glob("event-*.json"))]
    signatures = [row for row in rotation_events if row["event"] == "necessary_native_signature" and row["role"] == 5]
    rotations = [row for row in rotation_events if row["event"] == "membership_control_committed" and row["control"] == "rotate"]
    owner = [row["result"] for row in rotation_events if row["event"] == "protected_original_completed"]
    need(len(signatures) == len(rotations) == len(owner) == 1, "A8_RETAINED_ROTATION_SINGLE_RESULTS")
    first, rotation, confirmed = signatures[0], rotations[0], owner[0]
    if reopened:
        bounds = [row["height"] for row in events if row["event"] == "failure_history_retained"]
        need(len(bounds) == 1 and bounds[0] >= reopened[0]["follow_on"] > first["follow_on"],
             "A8_REOPEN_RETAINED_FAILURE_FLOOR")
        floor = bounds[0]
    else:
        floor = first["follow_on"]
    rotation_bytes = root / "controls/rotate.candidate"
    confirmation = read(root / "owner-deposit-confirmation.json")
    need(first["height"] + 1 == first["follow_on"] and rotation["accepted_height"] < first["height"]
         and digest(rotation_bytes) == rotation["candidate_sha256"]
         and confirmation["transaction"] == confirmed["transaction"]
         and confirmation["height"] == confirmed["height"]
         and confirmation["completed"] and confirmed["duplicate_refused"], "A8_RETAINED_ROTATION_AND_OWNER")
    previous_guard = [row for row in cleanup if row["label"] == "engine-create-5-1"]
    need(len(previous_guard) == 1 and previous_guard[0]["exit_code"] == 0, "A8_PRIOR_SUCCESSOR_PROCESS")
    projections = [read(root / ROLE_NAMES[index] / "engine/config/cec-native-authority.json") for index in active]
    captured = read(root / "history" / f"block-{floor}.json")["result"]
    need(all(row["height"] == floor and row["app_hash_hex"] == projections[0]["app_hash_hex"]
             and row["block_hash_hex"] == captured["block_id"]["hash"].lower() for row in projections),
         "A8_RETAINED_SUCCESSOR_COMMON_FLOOR")
    stopped = b01.cut(root, "4-successor")
    need(stopped["floor_height"] == floor and stopped["highest_private_height"] >= first["height"],
         "A8_RETAINED_SUCCESSOR_PRIVATE_HISTORY")
    journal = root / "v4-successor/guard/journal.bin"
    financial = root / "v4/writer/identity/cec-continuity.bin"
    financial_bytes = financial.stat().st_size
    financial_hash = digest(financial)

    original = read(root / "artifact-build.json")
    store, build_id, build = load_build(args.fixture_build)
    _, _, previous_build = load_build(prior["revision_build_id"])
    need(all(build["roles"][role] == previous_build["roles"][role] for role in build["roles"] if role != "node"),
         "A8_REOPEN_SCOPED_ROLE_REVISION")
    source = build["provenance"]["selected_source_sha256"]
    for path in ("scripts/dpos-b10-a8.py", "scripts/dpos-b10-a8-journey.py", "scripts/dpos-b10-a7.py"):
        need(source[path] == digest(CHECKOUT / path), "A8_RESUME_CONTROLLER_CHANGED")
    b07.private_directory(output)
    live = Live(root, output)
    live.captured, live.member_role = floor, 5
    for role in ("node", "fixture", "owner"):
        row = build["roles"][role]
        prefix = "node-a8" if role == "node" else role
        executable = root / "bin" / (prefix + "-" + row["sha256"])
        if executable.exists():
            artifacts.observe(executable, row["sha256"], readonly=True)
        else:
            store.materialize(row["sha256"], executable, row["bytes"])
        setattr(live, role, executable)
    if build["roles"]["node"] == previous_build["roles"]["node"]:
        revision = prior.get("node_role_revision_sha256")
        if revision is None:
            revision = read(previous / "reserve-resume-evidence.json")["node_role_revision_sha256"]
    else:
        revision = select_a8_node_revision(live, original, build_id, build)
    live.owned.env["CEC_A8_NODE_REVISION_SHA256"] = revision
    save(output / "resume-selection.json", {
        "schema": "cec-b10-a8-stopped-resume-v1", "phase": "after-rotation", "previous_attempt": args.previous,
        "native_floor": floor, "revision_build_id": build_id, "original_build_id": original["build_id"],
        "same_authorization_sha256": live.prepared["permit_sha256"], "node_role_revision_sha256": revision,
        "previous_cleanup_sha256": digest(previous / "cleanup.json"), "stopped_native": stopped,
        "financial_journal_bytes": financial_bytes, "financial_journal_sha256": financial_hash,
        "owner_confirmation_sha256": digest(root / "owner-deposit-confirmation.json"),
    })
    success = False
    try:
        live.launch(active)
        if not reopened:
            height = max(floor, stopped["highest_private_height"]) + 1
            live.wait(lambda: live.tip(active) >= height + 1, "A8_REOPEN_POST_STOP_SIGNED_FOLLOW_ON", 110)
            _, block = live.rpc(1, f"/block?height={height + 1}")
            _, native = live.rpc(1, f"/validators?height={height}&per_page=100")
            powers = {row["address"].upper(): int(row["voting_power"]) for row in native["validators"]}
            address = hashlib.sha256(bytes.fromhex(live.nodes[5]["public_key_hex"])).digest()[:20].hex().upper()
            commit = block["block"]["last_commit"]
            signed = [row["validator_address"].upper() for row in commit["signatures"]
                      if row["block_id_flag"] == 2 and row["signature"]]
            total, weight = sum(powers.values()), sum(powers[key] for key in set(signed))
            need(int(commit["height"]) == height and address in signed and len(signed) == len(set(signed))
                 and 3 * weight > 2 * total and 3 * (total - powers[address]) <= 2 * total,
                 "A8_REOPEN_SUCCESSOR_NECESSARY_SIGNATURE")
            with journal.open("rb") as native_history, financial.open("rb") as financial_history:
                need(hashlib.sha256(native_history.read(stopped["journal_bytes"])).hexdigest() == stopped["journal_sha256"]
                     and hashlib.sha256(financial_history.read(financial_bytes)).hexdigest() == financial_hash
                     and live.engines[5].pid != previous_guard[0]["pid"], "A8_SAME_PRIVATE_SUBSEQUENT_CUSTODY")
            live.mark("used_successor_reopened", previous_pid=previous_guard[0]["pid"], new_pid=live.engines[5].pid,
                      stopped_height=floor, previous_private_height=stopped["highest_private_height"],
                      new_signature_height=height, follow_on=height + 1, signed_power=weight, total_power=total,
                      block_id=commit["block_id"])
            live.retained_successor_reopen_height = height
        run_journey(live, retained=previous, retention_phase="after-rotation")
        live.stop(tuple(live.apps))
        success = True
    finally:
        if not success and (live.apps or live.engines):
            try:
                live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
            finally:
                save(output / "cleanup.json", b01.cleanup(live.owned))
        else:
            save(output / "cleanup.json", b01.cleanup(live.owned))


def resume_stopped(args):
    # Reopen the original native roles and same lease after a stopped
    # controller failure. Only the test fixture or protected owner can change.
    phase = {
        "resume-before-membership": None,
        "resume-after-pause": "after-pause",
        "resume-after-bond": "after-bond",
        "resume-after-reserve-refusal": "after-reserve-refusal",
        "resume-after-reserve": "after-reserve",
        "resume-at-entry": "after-return",
    }[args.command]
    reserve_refusal = phase == "after-reserve-refusal"
    at_entry = phase == "after-return"
    reserve_held = phase == "after-reserve" or at_entry
    bonded = phase == "after-bond" or reserve_refusal or reserve_held
    root = selected_root(args.name)
    for name in (args.previous, args.attempt):
        need(artifacts.NAME.fullmatch(name) and name.startswith("ordinary-live"), "A8_ATTEMPT_NAME")
    previous = root / args.previous
    output = root / args.attempt
    milestones = [read(path) for path in sorted(previous.glob("event-*.json"))]
    cleanup = read(previous / "cleanup.json")
    need(bool(cleanup) and all(row["group_empty"] and not row["forced"] for row in cleanup),
         "A8_PREDECESSOR_PROCESSES_STOPPED")
    need(any(row["event"] == "basic_gates_passed" for row in milestones)
         or any(row["event"] in {"resumed_same_pre_membership_custody", "resumed_same_paused_pool", "resumed_same_bonded_pool",
                                      "resumed_same_deferred_reserve", "resumed_same_held_reserve",
                                      "reopened_same_entry_floor"}
                for row in milestones),
         "A8_RETAINED_BASIC_GATES")
    stopped = [row["height"] for row in milestones if row["event"] == "failure_history_retained"]
    if at_entry and not stopped:
        stopped = [row["loaded_floor"] for row in milestones if row["event"] == "reopened_same_entry_floor"]
    need(len(stopped) == 1 and milestones[-1]["event"] == "ordered_stop", "A8_STOPPED_CAPTURE_REQUIRED")
    floor = stopped[0]
    if phase:
        controls = [row for row in milestones if row["event"] == "membership_control_committed"]
        if bonded:
            prior = [row["originals"] for row in milestones if row["event"] == "retained_pre_bond_controls"]
            need(len(prior) == 1, "A8_RETAINED_CONTROL_ANCESTRY")
            controls = prior[0] + controls
        names = ["register", "enroll", "pause"] + (["bond"] if bonded else [])
        if at_entry:
            names.append("return")
        coordinates = [row["accepted_height"] for row in controls]
        need([row["control"] for row in controls] == names
             and coordinates == sorted(set(coordinates)) and 0 < coordinates[0] <= coordinates[-1] <= floor,
             "A8_RETAINED_PAUSED_CONTROLS")
        need((root / "controls/bond.candidate").is_file()
             and (root / "fixture-custody/member-bond.claim").is_file()
             and (previous / "bond-original.json").is_file() == (phase == "after-bond")
             and (root / "owner-deposit-candidate.json").exists() == (reserve_refusal or reserve_held)
             and (root / "owner-deposit-submission.json").exists() == (reserve_refusal or reserve_held),
             "A8_RETAINED_PHASE_AND_OWNER_INTENT")
        if reserve_refusal:
            reserve_attempt = retained_reserve_refusal(root, previous)
        elif at_entry:
            reserve_attempt = read(previous / "reserve-resume-evidence.json")
            candidate = read(root / "owner-deposit-candidate.json")
            reserve = read(root / "owner-deposit-reserve-recovery.json")
            original = reserve["submission"]
            epoch = read(root / "network.json")["epoch_blocks"]
            need(floor == ((coordinates[-1] - 1) // epoch + 1) * epoch + 1
                 and not (root / "v4/writer/db").exists()
                 and candidate["transaction"] == reserve_attempt["transaction"] == original["tx_id_hex"]
                 and candidate["candidate_sha256"] == reserve_attempt["candidate_sha256"]
                 and digest(root / "owner-deposit-reserve-recovery.json") == reserve_attempt["reserve_result_sha256"]
                 and original["status"] == "RESERVED_NOT_PUBLISHED", "A8_RETAINED_ENTRY_AND_RESERVATION")
        elif reserve_held:
            reserve_attempt = retained_held_reservation(root, previous)
        elif bonded:
            need((root / "owner-setup.json").is_file()
                 and "value: Permissions" in (previous / "owner-reserve.stderr").read_text(),
                 "A8_RETAINED_OWNER_ENROLLMENT_REFUSAL")
        start = read(previous / "resume-selection.json")["native_floor"] + 1
        expected = {row["accepted_height"]: [row["candidate_sha256"]] for row in controls}
        for height in range(start, floor + 1):
            transactions = read(root / "history" / f"block-{height}.json")["result"]["block"]["data"]["txs"] or []
            hashes = []
            for encoded in transactions:
                raw = a7.base64.b64decode(encoded, validate=True)
                need(len(raw) >= 8 and a7.struct.unpack_from("<I", raw)[0] == len(raw) - 4,
                     "A8_RETAINED_CONTROL_RECEIPT")
                # The native app selects its retained disk segment in a
                # dedicated block, with a different frame from money receipts.
                if raw[4:12] == b"CECRSG01":
                    need(len(raw) == 388 and len(transactions) == 1 and height % 20 == 19,
                         "A8_RETAINED_SEGMENT_FRAME")
                    continue
                size = a7.struct.unpack_from("<I", raw, 4)[0]
                need(0 < size <= len(raw) - 8, "A8_RETAINED_CONTROL_CANDIDATE")
                hashes.append(hashlib.sha256(raw[8:8 + size]).hexdigest())
            need(hashes == expected.get(height, []), "A8_RETAINED_PAUSED_CONTROL_INCLUSION")
    else:
        for height in range(1, floor + 1):
            raw = read(root / "history" / f"block-{height}.json")
            need(not raw["result"]["block"]["data"]["txs"], "A8_RESUME_HAS_COMMITTED_EFFECT")
        collections = root / "collections"
        need(all(path.name == "transition.json" for path in collections.glob("*/*")),
             "A8_RESUME_HAS_STARTED_FINANCIAL_HANDOVER")
    projections = [read(root / role / "engine/config/cec-native-authority.json")
                   for role in ROLE_NAMES[:4]]
    need(all(row["height"] == floor and row["app_hash_hex"] == projections[0]["app_hash_hex"]
             and row["block_hash_hex"] == projections[0]["block_hash_hex"] for row in projections),
         "A8_RETAINED_STOPPED_FLOOR_DIVERGENCE")
    retained = read(root / "artifact-build.json")
    store, build_id, replacement = load_build(args.fixture_build)
    original = retained["build"]["roles"]
    mutable = {"fixture", "owner"} if bonded else {"fixture"}
    required = {"owner"} if bonded else {"fixture"}
    if reserve_refusal or reserve_held:
        mutable.add("node")
        required.add("node")
    revised = {name for name, row in original.items() if replacement["roles"][name] != row}
    need(required <= revised <= mutable, "A8_SCOPED_ROLE_REVISION")
    source = replacement["provenance"]["selected_source_sha256"]
    for path in ("scripts/dpos-b10-a8.py", "scripts/dpos-b10-a8-journey.py", "scripts/dpos-b10-a7.py"):
        need(source[path] == digest(CHECKOUT / path), "A8_RESUME_CONTROLLER_CHANGED")
    b07.private_directory(output)
    live = Live(root, output)
    for role in sorted(revised):
        row = replacement["roles"][role]
        prefix = "node-a8" if role == "node" else role
        executable = root / "bin" / (prefix + "-" + row["sha256"])
        if executable.exists():
            artifacts.observe(executable, row["sha256"], readonly=True)
        else:
            store.materialize(row["sha256"], executable, row["bytes"])
        setattr(live, role, executable)
    if reserve_refusal or reserve_held:
        if reserve_held:
            prior = read(previous / "resume-selection.json")
            need(all(prior["revised_roles"][role] == replacement["roles"][role]["sha256"]
                     for role in revised if not at_entry or role != "node"), "A8_HELD_RESERVE_SAME_ROLE_IMAGES")
            if at_entry and prior["revised_roles"]["node"] != replacement["roles"]["node"]["sha256"]:
                revision_pin = select_a8_node_revision(live, retained, build_id, replacement)
            else:
                revision_pin = read(previous / "reserve-resume-evidence.json")["node_role_revision_sha256"]
        else:
            revision_pin = select_a8_node_revision(live, retained, build_id, replacement)
        live.owned.env["CEC_A8_NODE_REVISION_SHA256"] = revision_pin
        save(output / "reserve-resume-evidence.json", {
            **reserve_attempt, "stopped_height": floor,
            "stopped_state_hash": projections[0]["app_hash_hex"],
            "stopped_block_hash": projections[0]["block_hash_hex"],
            "original_private_fact_limit": 16, "selected_private_fact_limit": 19,
            "node_role_revision_sha256": revision_pin,
        })
    live.captured = floor
    save(output / "resume-selection.json", {
        "schema": "cec-b10-a8-stopped-resume-v1", "previous_attempt": args.previous,
        "phase": phase or "before-membership", "original_build_id": retained["build_id"],
        "revision_build_id": build_id,
        "revised_roles": {role: replacement["roles"][role]["sha256"] for role in sorted(revised)},
        "controller_sha256": source, "same_authorization_sha256": live.prepared["permit_sha256"],
        "native_floor": floor, "previous_cleanup_sha256": digest(previous / "cleanup.json"),
    })
    success = False
    try:
        live.launch(ORIGINALS)
        if at_entry:
            def held_floor():
                states = [live.current_effect_cut(index) for index in ORIGINALS]
                if any(state is None for state in states):
                    return None
                need(all(state["height"] == floor and state["app_hash"] == projections[0]["app_hash_hex"]
                         for state in states), "A8_HELD_ENTRY_FLOOR_CHANGED")
                statuses = [live.financial_status(index) for index in ORIGINALS]
                return all(row and not row["financial_ready"] for row in statuses)
            live.wait(held_floor, "A8_ORIGINALS_REOPENED_AT_ENTRY_FLOOR", 120)
        else:
            live.wait(lambda: live.tip(ORIGINALS) >= floor + 1, "A8_RESUMED_SIGNED_PROGRESS", 60)
            live.readiness()
        event = {
            "after-reserve-refusal": "resumed_same_deferred_reserve",
            "after-reserve": "resumed_same_held_reserve",
            "after-return": "reopened_same_entry_floor",
            "after-bond": "resumed_same_bonded_pool",
            "after-pause": "resumed_same_paused_pool",
            None: "resumed_same_pre_membership_custody",
        }[phase]
        live.mark(event, loaded_floor=floor, fresh_height=live.tip(ORIGINALS), revision_build_id=build_id)
        run_journey(live, retained=previous if phase else None, retention_phase=phase)
        live.stop(tuple(live.apps))
        success = True
    finally:
        if not success and (live.apps or live.engines):
            try:
                live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
            finally:
                save(output / "cleanup.json", b01.cleanup(live.owned))
        else:
            save(output / "cleanup.json", b01.cleanup(live.owned))


def retained_reserve_refusal(root, previous):
    candidate = read(root / "owner-deposit-candidate.json")
    pending = read(root / "owner-deposit-submission.json")
    original = read(root / "owner-deposit-intent.json")
    terms = ("plan", "transaction", "candidate_sha256")
    need(all(pending[key] == candidate[key] for key in terms)
         and original["op"] == "deposit" and original["admission"] == {"policy": "no_expiration"}
         and original["role"] == "delegation" and original["fee"] == 0
         and original["principal_atoms"] == 25
         and original["source"] == read(root / "owner-genesis-membership.json")["commitment_hex"]
         and pending["submission"] == {"status": "DEFERRED", "observation": "NATIVE_ERROR_REPLY",
                                       "api_code": "UNAVAILABLE"}
         and not (previous / "return-original.json").exists(), "A8_RETAINED_RESERVE_ORIGINAL")
    events = [a7.json.loads(line) for line in (previous / "node-0-1.events.jsonl").read_text().splitlines()]
    reserve = [row for row in events if row["tx_id_hex"] == pending["transaction"] and row["stage"] == "RESERVE"]
    need(len(reserve) == 6 and all(row["verified_votes"] == 0 for row in reserve)
         and {row["peer_index"] for row in reserve if row["code"] == "CAPACITY_EXHAUSTED"} == set(ORIGINALS)
         and reserve[-1]["outcome"] == "EXHAUSTED", "A8_EXACT_CAPACITY_ATTEMPT_DENOMINATOR")
    drained = []
    for index in ORIGINALS:
        rows = [row for row in b07.events(previous / f"node-{index}-1.stdout")
                if row.get("event") == "FINANCIAL_DRAIN_BARRIER"]
        need(len(rows) == 1 and rows[0]["reserve_count"] == 4
             and rows[0]["active_workers"] == rows[0]["active_collectors"] == 0,
             "A8_RETAINED_ORIGINAL_WRITER_BARRIER")
        drained.append(rows[0]["durable_sequence"])
    return {"transaction": pending["transaction"], "candidate_sha256": pending["candidate_sha256"],
            "observation_sha256": digest(root / "owner-deposit-submission.json"),
            "collector_refusals": 4, "verified_votes": 0, "original_writer_barriers": drained}


def retained_held_reservation(root, previous):
    candidate = read(root / "owner-deposit-candidate.json")
    completed = read(root / "owner-deposit-reserve-recovery.json")
    terms = ("plan", "transaction", "candidate_sha256")
    need(all(candidate[key] == completed[key] for key in terms)
         and completed["submission"]["status"] == "RESERVED_NOT_PUBLISHED"
         and completed["submission"]["tx_id_hex"] == candidate["transaction"]
         and not (previous / "return-original.json").exists(),
         "A8_RETAINED_HELD_RESERVE")
    reserve = a7.base64.b64decode(completed["submission"]["reserve_b64"], validate=True)
    need(bool(reserve), "A8_MISSING_RETAINED_RESERVE_CERTIFICATE")
    events = [a7.json.loads(line) for line in (previous / "node-0-1.events.jsonl").read_text().splitlines()]
    related = [row for row in events if row["tx_id_hex"] == candidate["transaction"]]
    reached = [row for row in related if row["stage"] == "RESERVE" and row["origin"] == "COLLECTOR"
               and row["outcome"] == "SUCCESS"]
    need(len(reached) == 1 and reached[0]["verified_votes"] >= reached[0]["quorum"]
         and all(row["stage"] != "PUBLISH" for row in related), "A8_RETAINED_RESERVE_ONLY_DISPATCH")
    return {"transaction": candidate["transaction"], "candidate_sha256": candidate["candidate_sha256"],
            "first_result_sha256": digest(root / "owner-deposit-submission.json"),
            "reserve_result_sha256": digest(root / "owner-deposit-reserve-recovery.json"),
            "reserve_sha256": hashlib.sha256(reserve).hexdigest(),
            "verified_votes": reached[0]["verified_votes"]}


def select_a8_node_revision(live, retained, build_id, replacement):
    provenance = replacement["provenance"]
    record = {"schema_version": "cec-dpos-b10-a8-node-role-revision-v1",
              "run_root": str(live.root),
              "original_authorization_sha256_hex": live.prepared["permit_sha256"],
              "original_node_sha256_hex": retained["build"]["roles"]["node"]["sha256"],
              "node_sha256_hex": replacement["roles"]["node"]["sha256"],
              "source_commit": provenance["source_commit"], "build_id": build_id,
              "source_delta_sha256_hex": provenance["tracked_worktree_delta_sha256"]}
    raw = b07.encoded(record).removesuffix(b"\n")
    checksum = hashlib.sha256(raw).hexdigest()
    area = live.root / "role-revisions"
    if not area.exists():
        b07.private_directory(area)
    binding = area / (checksum + ".json")
    if binding.exists():
        need(digest(binding) == checksum, "A8_SAME_NODE_REVISION_RECORD")
    else:
        put(binding, raw)
    return checksum


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ready = commands.add_parser("prepare")
    ready.add_argument("name")
    ready.add_argument("--build", required=True)
    ready.add_argument("--support-commit", required=True)
    bounds = ("lease-seconds", "height-limit", "fresh-work", "min-free-bytes", "min-free-inodes")
    for name in bounds:
        ready.add_argument("--" + name, type=int, required=True)
    start = commands.add_parser("run")
    start.add_argument("name")
    group = start.add_mutually_exclusive_group()
    group.add_argument("--through-basic", action="store_true")
    group.add_argument("--hold-after-basic", action="store_true")
    for mode in ("resume-before-membership", "resume-after-pause", "resume-after-bond",
                 "resume-after-reserve-refusal", "resume-after-reserve", "resume-at-entry", "resume-after-rotation"):
        resume = commands.add_parser(mode)
        resume.add_argument("name")
        resume.add_argument("--previous", default="ordinary-live")
        resume.add_argument("--attempt", required=True)
        resume.add_argument("--build", "--fixture-build", dest="fixture_build", required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        need(all(getattr(args, key.replace("-", "_")) > 0 for key in bounds), "A8_POSITIVE_TECHNICAL_BOUNDS")
        prepare(args)
    elif args.command == "run":
        run(args)
    elif args.command == "resume-after-rotation":
        resume_after_rotation(args)
    else:
        resume_stopped(args)


if __name__ == "__main__":
    main()
