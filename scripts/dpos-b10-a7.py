#!/usr/bin/env python3
"""A7 owns the ordinary loopback service from fresh custody through ordered stop."""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import struct
import time

CHECKOUT = Path(__file__).resolve().parents[1]
PROFILE = "8d26f3fd8679320a0e91d7235f2c262850f97962466099051e824f848fbad03d"
ABCI_FIXTURE = "b10_a7_fixture::phase"
OWNER_FIXTURE = "protected_setup::dpos_b10_a7_native::live_owner_phase"
ROOTS = CHECKOUT / ".local/dpos-b10-p7-a7"
spec = importlib.util.spec_from_file_location("a7_b07", CHECKOUT / "scripts/dpos-b07.py")
b07 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b07)
base, s11, b01 = b07.base, b07.s11, b07.b01
artifacts = b07.artifacts
need, read, digest, put, save = b07.need, b07.read, b07.digest, b07.put, b07.save


def run_root(name):
    need(artifacts.NAME.fullmatch(name) and name not in {".", ".."}, "A7_SELECTION_NAME")
    return ROOTS / name


def phase(owned, root, phase_name, extra=None, seconds=300, fixture=None):
    environment = {"CEC_B10_A7_ROOT": str(root), "CEC_B10_A7_PHASE": phase_name, **(extra or {})}
    label = "phase-" + phase_name
    if extra:
        label += "-" + Path(next(iter(extra.values()))).name
    owned.finite(label, [fixture or root / "bin/fixture", "--exact", ABCI_FIXTURE, "--ignored",
                         "--nocapture", "--test-threads=1"], seconds, environment)
    need(b"1 passed; 0 failed; 0 ignored" in (owned.root / (label + ".stdout")).read_bytes(),
         "A7_EXACT_FIXTURE_PHASE")


def owner_phase(owned, root, values, while_live=None, executable=None):
    name = values["phase"]
    path = owned.root / f"owner-{name}.request.json"
    save(path, {"root": str(root), "password_file": str(root / "owner-password.bin"),
                "timeout_seconds": 240, **values})
    command = [executable or root / "bin/owner", "--exact", OWNER_FIXTURE, "--ignored", "--nocapture", "--test-threads=1"]
    environment = {"CEC_B10_A7_OWNER_REQUEST": str(path)}
    if while_live is None:
        owned.finite("owner-" + name, command, 260, environment)
    else:
        started = time.monotonic()
        process = owned.spawn("owner-" + name, command, environment)
        try:
            while process.poll() is None and time.monotonic() < started + 245:
                while_live()
                if process.poll() is None:
                    time.sleep(.3)
            need(process.poll() == 0, "A7_PROTECTED_OWNER_SUBMIT")
        finally:
            reaped = b01.reaper.reap_owned_group("owner-" + name, process, started + 260)
            save(owned.root / f"owner-{name}-finite.json",
                 {**reaped, "elapsed_seconds": time.monotonic()-started})
    lines = (owned.root / f"owner-{name}.stdout").read_text().splitlines()
    payloads = [json.loads(line.split("A7_OWNER_RESULT ", 1)[1])
                for line in lines if "A7_OWNER_RESULT " in line]
    need(len(payloads) == 1 and any("1 passed; 0 failed; 0 ignored" in line for line in lines),
         "A7_EXACT_OWNER_PHASE")
    return payloads[0]


def guard_command(root, command, index, public, selection, network, genesis_sha, permit_sha):
    return [root / "bin/guard", command, "--home", root / f"v{index}/engine",
            "--guard-dir", root / f"v{index}/guard", "--run-id", network["run_id"],
            "--cec-config-hash", public["config_hash_hex"], "--genesis-sha256", genesis_sha,
            "--a7-authorization-sha256", permit_sha, "--a7-source-commit", selection["source_commit"]]


def load_build(selection):
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build["roles"]) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive"},
         "A7_BUILD_ROLE_SET")
    need(build["provenance"]["boundary"] == "B10-P7-A7" and build["provenance"]["profile"] == PROFILE,
         "A7_BUILD_PROFILE")
    for role, sha in {
        "engine": read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]["binary_sha256"],
        "helper": read(CHECKOUT / "artifacts/abci-observer-b10-a7-lock.json")["binary_sha256"],
    }.items():
        need(build["roles"][role]["sha256"] == sha, "A7_PIN_" + role)
    return store, build_id, build


def select_node_revision(root, selection):
    need(artifacts.HEX.fullmatch(selection), "A7_NODE_REVISION_REQUIRES_EXACT_BUILD_ID")
    store, build_id, build = load_build(selection)
    prepared = read(root / "prepared.json")
    _, _, original = load_build(prepared["build_id"])
    need(all(row == original["roles"][role] for role, row in build["roles"].items() if role != "node"),
         "A7_NODE_REVISION_CHANGED_OTHER_ROLES")
    provenance = build["provenance"]
    original_node = original["roles"]["node"]["sha256"]
    selected_node = build["roles"]["node"]
    checksum = selected_node["sha256"]
    need(original_node != checksum and provenance.get("original_build_id") == prepared["build_id"],
         "A7_NODE_REVISION_BASE")
    observations = provenance["selected_source_sha256"]
    for path, expected in observations.items():
        need(digest(CHECKOUT / path) == expected, "A7_SOURCE_CHANGED_" + path)
    record = {"schema_version": "cec-dpos-b10-a7-node-role-revision-v1", "run_root": str(root),
              "original_authorization_sha256_hex": prepared["permit_sha256"],
              "original_node_sha256_hex": original_node, "node_sha256_hex": checksum,
              "source_commit": provenance["source_commit"], "build_id": build_id,
              "source_delta_sha256_hex": provenance["tracked_worktree_delta_sha256"]}
    record_bytes = b07.encoded(record).removesuffix(b"\n")
    record_sha = hashlib.sha256(record_bytes).hexdigest()
    revision_root = root / "role-revisions"
    if not revision_root.exists():
        b07.private_directory(revision_root)
    revision_path = revision_root / f"{record_sha}.json"
    if revision_path.exists():
        need(digest(revision_path) == record_sha, "A7_NODE_REVISION_CHANGED")
    else:
        put(revision_path, record_bytes)
    executable = root / "bin" / f"node-a7-{checksum}"
    if executable.exists():
        artifacts.observe(executable, checksum, readonly=True)
    else:
        store.materialize(checksum, executable, selected_node["bytes"])
    return executable, record_sha


def select_owner_revision(root, selection):
    need(artifacts.HEX.fullmatch(selection), "A7_OWNER_REVISION_REQUIRES_EXACT_BUILD_ID")
    store, build_id, build = load_build(selection)
    original_id = read(root / "prepared.json")["build_id"]
    _, _, original = load_build(original_id)
    selected = build["roles"]["owner"]
    need(build["provenance"].get("original_build_id") == original_id and selected != original["roles"]["owner"] and
         all(row == original["roles"][role] for role, row in build["roles"].items() if role != "owner"),
         "A7_OWNER_REVISION_ROLE_SET")
    for path, expected in build["provenance"]["selected_source_sha256"].items():
        need(digest(CHECKOUT / path) == expected, "A7_SOURCE_CHANGED_" + path)
    checksum = selected["sha256"]
    executable = root / "bin" / f"owner-a7-{checksum}"
    if executable.exists():
        artifacts.observe(executable, checksum, readonly=True)
    else:
        store.materialize(checksum, executable, selected["bytes"])
    return executable, build_id


def prepare(args):
    root = run_root(args.name)
    ROOTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    store, build_id, build = load_build(args.build)
    source = b07.s08.git("rev-parse", "HEAD")
    need(len(args.support_commit) == 40 and all(c in "0123456789abcdef" for c in args.support_commit),
         "A7_SUPPORT_REVISION")
    need(build["provenance"]["source_commit"] == source, "A7_EXECUTABLE_SOURCE")
    for path, expected in build["provenance"]["selected_source_sha256"].items():
        need(digest(CHECKOUT / path) == expected, "A7_SOURCE_CHANGED_" + path)
    b07.private_directory(root)
    b07.private_directory(root / "bin")
    b07.private_directory(root / "history")
    for role, row in build["roles"].items():
        store.materialize(row["sha256"], root / "bin" / role, row["bytes"])
    save(root / "artifact-build.json", {"build_id": build_id, "build": build})
    put(root / "owner-password.bin", os.urandom(32))
    owned = b01.Owned(root, {**os.environ, "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"})
    started = time.monotonic()
    try:
        owner = owner_phase(owned, root, {"phase": "owner-key"})
        now = int(time.time())
        execution = {"not_before_unix": now, "expires_unix": now + args.lease_seconds,
                     "max_native_height": args.height_limit, "max_fresh_work": args.fresh_work,
                     "min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}
        fs = os.statvfs(root)
        need(fs.f_bavail * fs.f_frsize >= args.min_free_bytes and fs.f_favail >= args.min_free_inodes,
             "A7_SPACE_BEFORE_NATIVE_CUSTODY")
        selection = {"schema": "cec-b10-a7-selection-v1", "source_commit": source,
                     "support_commit": args.support_commit, "build_id": build_id, "execution": execution,
                     "network_id_hex": owner["network_id_hex"], "owner_key_hex": owner["owner_key_hex"],
                     "native_artifacts": {f"{field}_sha256_hex": build["roles"][role]["sha256"]
                                          for field, role in (("engine", "engine"), ("guard", "guard"),
                                                              ("observer", "helper"), ("node", "node"))}}
        save(root / "selection.json", selection)
        numbers, nodes = b07.ports(20), []
        for i in range(4):
            slot = root / f"v{i}"
            b07.private_directory(slot)
            home, guard = slot / "engine", slot / "guard"
            owned.finite(f"provision-{i}", [root / "bin/guard", "provision", "--home", home, "--guard-dir", guard], 45)
            identity = read(root / f"provision-{i}.stdout")
            custody = [home / "config/priv_validator_key.json", home / "data/priv_validator_state.json",
                       home / "config/node_key.json", guard / "journal.bin"]
            before = [digest(path) for path in custody]
            owned.finite(f"engine-init-{i}", [root / "bin/engine", "init", "--home", home], 45)
            need(before == [digest(path) for path in custody], "A7_CUSTODY_PRESERVED_AT_ENGINE_INIT")
            abci, rpc, p2p, api, financial = [f"127.0.0.1:{port}" for port in numbers[i*5:i*5+5]]
            nodes.append({"index": i, "abci": abci, "rpc": "http://" + rpc, "p2p": p2p, "api": api,
                          "financial": financial, "node_id": identity["node_id"],
                          "public_key_hex": identity["public_key_hex"],
                          "pub_key": read(home / "config/genesis.json")["validators"][0]["pub_key"]})
        network = {"schema": "cec-b10-a7-native-loopback-v1", "run_id": os.urandom(16).hex(),
                   "nodes": nodes, "block_interval_ms": 12000, "epoch_blocks": 5}
        save(root / "network.json", network)
        phase(owned, root, "init", seconds=600)
        for n in nodes:
            i = n["index"]
            owned.finite(f"genesis-possession-{i}", [root / "bin/guard", "genesis-pop",
                         "--home", root / f"v{i}/engine", "--guard-dir", root / f"v{i}/guard",
                         "--input", root / f"genesis-pop-request-{i}.json"], 45)
            put(root / f"genesis-pop-{i}.json", (root / f"genesis-possession-{i}.stdout").read_bytes())
        finish_preparation(owned, root, selection, network, build_id, root / "bin/fixture", started)
    finally:
        save(root / "preparation-cleanup.json", b01.cleanup(owned))
    print(root)


def finish_preparation(owned, root, selection, network, build_id, fixture, started):
    nodes = network["nodes"]
    phase(owned, root, "finish-genesis", seconds=600, fixture=fixture)
    public = read(root / "public.json")
    powers = {row["consensus_hex"]: row["power"] for row in public["powers"]}
    need(len(powers) == 4 and min(powers.values()) > 0, "A7_FOUR_ORIGINAL_POWERS")
    initial = read(root / "v0/engine/config/genesis.json")
    initial.update(chain_id=public["chain_id"], initial_height="1", app_hash=public["app_hash_hex"].upper(),
                   app_state=public["app_state"], genesis_time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    initial["validators"] = [
        {"address": hashlib.sha256(bytes.fromhex(n["public_key_hex"])).digest()[:20].hex().upper(),
         "pub_key": n["pub_key"], "power": str(powers[n["public_key_hex"]]), "name": f"a7-v{n['index']}"}
        for n in nodes
    ]
    initial["consensus_params"]["block"].update(max_bytes="2097152", max_gas="-1")
    initial["consensus_params"]["evidence"].update(max_age_duration=str(6*86400*10**9),
                                                   max_age_num_blocks="43200", max_bytes="8192")
    initial["consensus_params"].setdefault("version", {})["app"] = "0"
    initial["consensus_params"].setdefault("abci", {})["vote_extensions_enable_height"] = "0"
    save(root / "engine-genesis.json", initial)
    genesis_bytes = (root / "engine-genesis.json").read_bytes()
    genesis_sha = hashlib.sha256(genesis_bytes).hexdigest()
    lab = base.module("a7_lab", CHECKOUT / "scripts/cec-lab")
    for n in nodes:
        directory = root / f"v{n['index']}/engine/config"
        (directory / "genesis.json").write_bytes(genesis_bytes)
        peers = ",".join(f"{p['node_id']}@{p['p2p']}" for p in nodes if p != n)
        b07.s08.configure(lab, directory / "config.toml", n, peers)
    phase(owned, root, "prepare-config", fixture=fixture)
    permit_sha = digest(root / "authorization.json")
    for i in range(4):
        owned.finite(f"bind-{i}", guard_command(root, "bind", i, public, selection, network, genesis_sha, permit_sha), 45)
    phase(owned, root, "init-writers", seconds=600, fixture=fixture)
    for i in range(4):
        owned.finite(f"node-preflight-{i}", [root / "bin/node", "--config", root / f"v{i}/node.json", "--preflight"], 300)
    save(root / "prepared.json", {"build_id": build_id, "genesis_sha256": genesis_sha,
                                 "permit_sha256": permit_sha, "controller_sha256": digest(Path(__file__)),
                                 "fixture": fixture.name,
                                 "seconds": time.monotonic()-started})


def continue_preparation(args):
    root = run_root(args.name)
    need(not any((root / name).exists() for name in
                 ("prepared.json", "public.json", "authorization.json", "initialized-writers.json",
                  "engine-genesis.json")), "A7_REQUIRE_PRE_BIND_GENESIS_REFUSAL")
    cleanup = read(root / "preparation-cleanup.json")
    need(all(row["group_empty"] and not row["forced"] for row in cleanup), "A7_PREVIOUS_PREPARE_STOPPED")
    selection, network = read(root / "selection.json"), read(root / "network.json")
    for i in range(4):
        need((root / f"genesis-pop-{i}.json").is_file(), "A7_REQUIRE_ORIGINAL_GENESIS_POSSESSION")
    store, build_id, new = load_build(args.build)
    previous = read(root / "artifact-build.json")["build"]
    need(new["provenance"]["source_commit"] == selection["source_commit"] and
         all(new["roles"][r] == previous["roles"][r] for r in new["roles"] if r != "fixture") and
         new["roles"]["fixture"] != previous["roles"]["fixture"], "A7_FIXTURE_ONLY_BUILD_CHANGE")
    for path, expected in new["provenance"]["selected_source_sha256"].items():
        need(digest(CHECKOUT / path) == expected, "A7_SOURCE_CHANGED_" + path)
    attempt = root / ("prepare-continuation-" + build_id[:12])
    b07.private_directory(attempt)
    save(attempt / "artifact-build.json", {"build_id": build_id, "build": new})
    row = new["roles"]["fixture"]
    fixture = store.materialize(row["sha256"], root / "bin" / ("fixture-" + row["sha256"][:12]), row["bytes"])
    owned = b01.Owned(attempt, {**os.environ, "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"})
    try:
        finish_preparation(owned, root, selection, network, build_id, fixture, time.monotonic())
    finally:
        save(attempt / "cleanup.json", b01.cleanup(owned))
    print(root)


class Live:
    def __init__(self, root, output, previous=None, node_revision=None, owner_revision=None):
        self.root, self.output = root, output
        self.network = read(root / "network.json")
        self.nodes = self.network["nodes"]
        self.tokens = [(root / f"v{i}/metrics.token").read_text().strip() for i in range(4)]
        self.selection = read(root / "selection.json")
        self.public = read(root / "public.json")
        self.prepared = read(root / "prepared.json")
        controller = digest(Path(__file__))
        if previous is None:
            need(self.prepared["controller_sha256"] == controller, "A7_PREPARED_CONTROLLER_CHANGED")
        else:
            save(output / "controller-continuation.json", {
                "previous": previous.name, "prepared_controller_sha256": self.prepared["controller_sha256"],
                "controller_sha256": controller, "native_roles_unchanged": True,
                "reason": "reconcile retained requests and wait for the exact current guarded financial cut",
            })
        need(self.prepared["permit_sha256"] == digest(root / "authorization.json") and
             self.prepared["genesis_sha256"] == digest(root / "engine-genesis.json"),
             "A7_PREPARED_BYTES_CHANGED")
        _, _, build = load_build(self.prepared["build_id"])
        self.fixture = root / "bin" / self.prepared["fixture"]
        for role, row in build["roles"].items():
            role_path = self.fixture if role == "fixture" else root / "bin" / role
            artifacts.observe(role_path, row["sha256"], readonly=True)
        self.node, self.node_revision = (select_node_revision(root, node_revision)
                                         if node_revision is not None else (root / "bin/node", None))
        if self.node_revision is not None:
            save(output / "node-role-revision.json", {"record_sha256": self.node_revision, "executable": str(self.node)})
        self.owner = root / "bin/owner"
        if owner_revision is not None:
            self.owner, owner_build = select_owner_revision(root, owner_revision)
            save(output / "owner-role-revision.json", {"build_id": owner_build, "executable": str(self.owner)})
        env = {**os.environ, "GOMAXPROCS": "2", "RAYON_NUM_THREADS": "2"}
        env.pop("CEC_A7_NODE_REVISION_SHA256", None)
        self.owned = b01.Owned(output, env)
        self.apps, self.engines = {}, {}
        self.generations = [0]*4
        self.captured = 0
        self.started = time.monotonic()
        self.work_end = self.started + (self.selection["execution"]["expires_unix"] - time.time()) - 120
        self.events = []

    def sample_space(self, label):
        counted = set()
        allocated = 0
        for directory, dirs, files in os.walk(self.root):
            if Path(directory) == self.root:
                dirs[:] = [name for name in dirs if name != "bin"]
            for name in [".", *files]:
                metadata = (Path(directory) / name).lstat()
                key = (metadata.st_dev, metadata.st_ino)
                if key not in counted:
                    counted.add(key)
                    allocated += metadata.st_blocks * 512
        fs = os.statvfs(self.root)
        self.mark("resource_sample", label=label, allocated_bytes=allocated, inodes=len(counted),
                  free_bytes=fs.f_bavail*fs.f_frsize, free_inodes=fs.f_favail)

    def mark(self, event, **facts):
        record = {"event": event, "elapsed_seconds": time.monotonic()-self.started, **facts}
        self.events.append(record)
        save(self.output / f"event-{len(self.events):03}.json", record)
        print(json.dumps(record, sort_keys=True), flush=True)

    def wait(self, observe, label, seconds, actors=None):
        if actors is None:
            actors = list(self.apps.values()) + list(self.engines.values())
        return s11.wait_until(min(self.work_end, time.monotonic()+seconds), actors, observe, label)

    def api(self, index, operation, timeout=5, **fields):
        connection = http.client.HTTPConnection(*b07.address(self.nodes[index]["api"]), timeout=timeout)
        try:
            headers = {"Content-Type": "application/json"}
            if operation == "dpos_p5_control":
                headers["Authorization"] = "Bearer " + self.tokens[index]
            connection.request("POST", "/v0", b07.encoded({"operation": operation, **fields}), headers)
            reply = connection.getresponse()
            raw = reply.read(2*1024*1024+1)
            need(reply.status == 200 and len(raw) <= 2*1024*1024, "A7_BOUNDED_API_REPLY")
            return json.loads(raw)
        finally:
            connection.close()

    def rpc(self, index, path):
        # Collection uses bounded reads on selected loopback nodes. A future
        # height can briefly lack its validator page on an otherwise live peer.
        return s11.bounded_rpc(self.nodes[index], path, min(self.work_end, time.monotonic()+8))

    def tip(self, indices):
        return min(int(self.rpc(i, "/status")[1]["sync_info"]["latest_block_height"]) for i in indices)

    def observe_height(self, height, indices):
        self.wait(lambda: self.tip(indices) >= height, f"A7_HEIGHT_{height}", 45 + 30 * (height-1))
        self.mark("committed", height=height, indices=list(indices))

    def role_home(self, index):
        return self.root / f"v{index}"

    def native_guard_command(self, index):
        return guard_command(self.root, "start", index, self.public, self.selection, self.network,
                             self.prepared["genesis_sha256"], self.prepared["permit_sha256"])

    def financial_role(self, slot):
        return slot

    def financial_release_slots(self, required):
        return range(4)

    def before_financial_ack(self, index, required, slots, view):
        pass

    def pin_profile(self):
        return PROFILE

    def launch(self, indices, *, create=(), floors=None):
        for i in indices:
            self.generations[i] += 1
            env = {"CEC_BENCH_NODE_EVENTS": str(self.output / f"node-{i}-{self.generations[i]}.events.jsonl")}
            if self.node_revision is not None:
                env["CEC_A7_NODE_REVISION_SHA256"] = self.node_revision
            command = [self.node, "--config", self.role_home(i) / "node.json"]
            if i in create:
                command.append("--create")
            self.apps[i] = self.owned.spawn(f"node-{i}-{self.generations[i]}",
                command, env)
        def abci_bound():
            for i in indices:
                with socket.create_connection(b07.address(self.nodes[i]["abci"]), timeout=.3):
                    pass
            return True
        self.wait(abci_bound, "A7_ABCI_BOUND", 120, list(self.apps.values()))
        for i in indices:
            command = self.native_guard_command(i)
            if floors and i in floors:
                command += ["--floor", json.dumps(floors[i], sort_keys=True, separators=(",", ":"))]
            self.engines[i] = self.owned.spawn(f"engine-create-{i}-{self.generations[i]}", command)
        self.mark("services_started", indices=list(indices))

    def capture(self, through, index):
        for height in range(self.captured+1, through+1):
            for kind in ("block", "commit", "validators"):
                path = self.root / f"history/{kind}-{height}.json"
                if not path.exists():
                    raw, _ = self.rpc(index, f"/{kind}?height={height}&per_page=100")
                    put(path, raw)
        next_set = self.root / f"history/validators-{through+1}.json"
        if not next_set.exists():
            raw, _ = self.rpc(index, f"/validators?height={through+1}&per_page=100")
            put(next_set, raw)
        self.captured = max(through, self.captured)

    def independent_pin(self, height, index):
        _, block = self.rpc(index, f"/block?height={height}")
        permit = read(self.root / "authorization.json")
        path = self.output / f"independent-header-{height}.json"
        value = {"schema": "cec-s07-independent-header-pin-v1", "header_height": height,
                 "header_hash": block["block_id"]["hash"].lower(), "chain_id": self.public["chain_id"],
                 "engine_genesis_sha256": self.prepared["genesis_sha256"],
                 "cec_genesis_hash": permit["genesis_hash_hex"], "descriptor": permit["descriptor_id_hex"],
                 "config_hash": permit["config_hash_hex"], "local_profile": self.pin_profile()}
        if path.exists():
            need(read(path) == value, "A7_CHANGED_INDEPENDENT_HEADER")
        else:
            save(path, value)
        return path

    def stop(self, indices, *, audit=True):
        if not audit and not self.engines:
            return {}
        live_apps = [i for i in indices if i in self.apps and self.apps[i].poll() is None]
        for i in live_apps:
            os.kill(self.apps[i].pid, signal.SIGUSR1)
        def event(i, name):
            path = self.output / f"node-{i}-{self.generations[i]}.stdout"
            matches = [row for row in b07.events(path) if row.get("event") == name]
            return matches[-1] if matches else None
        def drained():
            facts = [event(i, "FINANCIAL_DRAIN_BARRIER") for i in live_apps]
            return all(r and r["active_workers"] == r["active_collectors"] == 0 for r in facts)
        # Cleanup has its own budget even if signing lease or work time ended.
        s11.wait_until(time.monotonic()+45, [self.apps[i] for i in live_apps], drained, "A7_FINANCIAL_DRAIN")
        if not audit:
            available = [i for i in indices if i in self.engines and self.engines[i].poll() is None]
            if available:
                try:
                    height = self.tip(available)
                    if height > self.captured:
                        self.capture(height, available[0])
                        self.mark("failure_history_retained", height=height)
                except (OSError, TimeoutError, ValueError, KeyError) as error:
                    self.mark("failure_history_capture_refused", error=type(error).__name__)
        native = {}
        for i in indices:
            engine = self.engines.get(i)
            if engine is None:
                continue
            if engine.poll() is None:
                os.kill(engine.pid, signal.SIGTERM)
            need(engine.wait(timeout=45) == 0 or not audit, "A7_NATIVE_CLEAN_EXIT")
            self.engines.pop(i)
            if audit:
                native[i] = b01.cut(self.root, self.role_home(i).name.removeprefix("v"))
        for i in live_apps:
            os.kill(self.apps[i].pid, signal.SIGTERM)
            need(self.apps[i].wait(timeout=45) == 0, "A7_APPLICATION_CLEAN_EXIT")
            self.apps.pop(i)
            row = event(i, "APPLICATION_STOPPED")
            need(row and row["abci_joined"] and row["application_signing_barrier"] and
                 row["active_workers"] == row["active_collectors"] == 0, "A7_APPLICATION_BARRIER")
        if audit:
            need(all(b01.cut(self.root, self.role_home(i).name.removeprefix("v")) == before for i, before in native.items()), "A7_SIGNING_AFTER_BARRIER")
        self.mark("ordered_stop", indices=list(indices), native_floors=native)
        return native

    def readiness(self):
        def checked():
            rows = [self.api(i, "get_health") for i in range(4)]
            return rows if all(r.get("ok") and r["data"].get("consensus_ready") for r in rows) else None
        rows = self.wait(checked, "A7_ORDINARY_READINESS", 120)
        self.mark("native_runtime_ready", states=[r["data"]["operator_service"] for r in rows])

    def financial_status(self, index):
        reply = self.api(index, "dpos_p5_control", action={"kind": "status"})
        return reply.get("data") if reply.get("ok") else None

    def current_effect_cut(self, index):
        reply = self.api(index, "get_health")
        if not reply.get("ok"):
            return None
        data = reply["data"]
        service = data.get("operator_service", {})
        native, sync = service.get("native", {}), service.get("sync", {})
        guard = native.get("guard") or {}
        height = sync.get("application_writer_height")
        if (not data.get("consensus_ready") or native.get("state") != "VERIFIED_SYNCHRONIZED" or
                sync.get("state") != "CONSISTENT" or guard.get("committed_height") != str(height) or
                guard.get("signer_usable") is not True or guard.get("signer_reason") != "USABLE"):
            return None
        _, status = self.rpc(index, "/status")
        _, info = self.rpc(index, "/abci_info")
        engine = status["sync_info"]
        app = info["response"]
        if engine["latest_block_height"] != str(height) or app["last_block_height"] != str(height):
            return None
        app_hash = base64.b64decode(app["last_block_app_hash"], validate=True).hex()
        # /status names the header's previous application hash. The current
        # post-state comes from ABCI and the matching guarded writer projection.
        projection = read(self.role_home(index) / "engine/config/cec-native-authority.json")
        if (projection["height"] != height or projection["app_hash_hex"] != app_hash or
                projection["block_hash_hex"] != engine["latest_block_hash"].lower()):
            return None
        return {"height": height, "app_hash": app_hash, "generation": service["generation"]}

    def handovers(self, required, expected_first=None, previous_refused=False):
        # Each iteration owns the next actual pending transition only. If an
        # effect reply is lost, its original request and any confirmed uploads
        # stay on disk for reconciliation.
        while time.monotonic() < self.work_end:
            def live_statuses():
                rows = [self.financial_status(i) for i in required]
                return rows if all(rows) else None
            statuses = self.wait(live_statuses, "A7_FINANCIAL_STATUS", 30)
            if all(row.get("financial_ready") for row in statuses):
                self.mark("financial_ready", indices=list(required))
                return
            def selected():
                reply = self.api(required[0], "dpos_p5_control", action={"kind": "transition"})
                return reply.get("data") if reply.get("ok") else None
            view = self.wait(selected, "A7_ACTUAL_FINANCIAL_TRANSITION", 60)
            if expected_first is not None:
                same = view["transition_b64"] == expected_first
                if not same:
                    need(previous_refused and not any(row["pending_transition_id_hex"] for row in statuses),
                         "A7_UNRESOLVED_ORIGINAL_HANDOVER_CROSSED")
                    self.mark("unsealed_handover_cut_advanced",
                              previous_sha256=hashlib.sha256(base64.b64decode(expected_first, validate=True)).hexdigest(),
                              selected_transition=view["transition_id_hex"])
                expected_first = None
            area = self.root / "collections"
            area.mkdir(mode=0o700, exist_ok=True)
            target = area / (view["transition_id_hex"] + "-" + self.output.name)
            b07.private_directory(target)
            save(target / "transition.json", view)
            fixture = {"CEC_B10_A7_HANDOVER": str(target)}
            phase(self.owned, self.root, "handover-view", fixture, fixture=self.fixture)
            slots = read(target / "handover-view.json")

            def original(index, name, action):
                role = self.financial_role(index)
                save(target / f"{name}-{index}-request.json", action)
                effect = name in {"report", "ack", "release"}
                cutoff = min(self.work_end, time.monotonic()+45)
                attempt = 0
                while time.monotonic() < cutoff:
                    attempt += 1
                    if effect:
                        cut = self.wait(lambda: self.current_effect_cut(role), "A7_FRESH_EFFECT_CUT", 20)
                        save(target / f"{name}-{index}-cut-{attempt}.json", cut)
                    reply = self.api(role, "dpos_p5_control", timeout=30, action=action)
                    if reply.get("ok"):
                        save(target / f"{name}-{index}.json", reply)
                        return reply["data"]
                    save(target / f"{name}-{index}-refusal-{attempt}.json", reply)
                    need(effect and reply.get("code") == "FAST_PATH_DISABLED", f"A7_HANDOVER_{name}")
                    # Reuse that exact original. The owning writer either
                    # authenticates a new cut or returns the durable result.
                raise TimeoutError(f"A7_HANDOVER_CURRENT_CUT_{name}")

            def upload(index, name):
                raw = (target / f"{name}.bin").read_bytes()
                checksum = hashlib.sha256(raw).hexdigest()
                for offset in range(0, len(raw), 65536):
                    original(index, f"{name}-upload-{offset}", {
                        "kind": "upload", "record": name, "sha256_hex": checksum,
                        "total_bytes": len(raw), "offset": offset,
                        "chunk_b64": base64.b64encode(raw[offset:offset+65536]).decode(),
                    })
                return checksum

            for index in slots["old_slots"]:
                original(index, "report", {"kind": "seal_transition", "transition_b64": view["transition_b64"]})
            phase(self.owned, self.root, "handover-manifest", fixture, fixture=self.fixture)
            for index in slots["target_slots"]:
                self.before_financial_ack(index, required, slots, view)
                original(index, "ack", {"kind": "install", "sha256_hex": upload(index, "manifest")})
            phase(self.owned, self.root, "handover-completion", fixture, fixture=self.fixture)
            for index in self.financial_release_slots(required):
                original(index, "release", {"kind": "release", "sha256_hex": upload(index, "completion")})
            self.mark("financial_handover", transition=view["transition_id_hex"],
                      old=slots["old_slots"], target=slots["target_slots"])
        raise TimeoutError("A7_FINANCIAL_HANDOVER_LEASE")

    def committed_original(self, checksum, start, index, while_pending=None):
        cursor = start
        def check():
            nonlocal cursor
            tip = self.tip([index])
            while cursor <= tip:
                _, result = self.rpc(index, f"/block?height={cursor}")
                for tx in result["block"]["data"]["txs"] or []:
                    raw = base64.b64decode(tx, validate=True)
                    if len(raw) < 8 or struct.unpack_from("<I", raw)[0] != len(raw)-4:
                        continue
                    length = struct.unpack_from("<I", raw, 4)[0]
                    candidate = raw[8:8+length]
                    if len(candidate) == length and hashlib.sha256(candidate).hexdigest() == checksum:
                        return cursor
                cursor += 1
            if while_pending is not None:
                while_pending()
            return None
        return self.wait(check, "A7_ORIGINAL_NATIVE_INCLUSION", 180)

    def retained_payment(self, tx):
        def look_up(i):
            row = {"status": self.api(i, "get_payment_status", tx_id_hex=tx)}
            for kind in ("payment", "reservation_certificate", "publish_vote", "receipt"):
                row[kind] = self.api(i, "get_artifact", tx_id_hex=tx, kind=kind)
            return row
        return {i: self.wait(lambda: look_up(i), f"A7_RETAINED_LOOKUP_V{i}", 30) for i in range(4)}

    def join_financial_cut(self, active, caller):
        status = self.financial_status(caller)
        if status and status["consensus_ready"] and not status["financial_ready"]:
            self.handovers(active)

    def common_financial_cut(self, active, caller):
        if not all((self.financial_status(i) or {}).get("financial_ready") for i in active):
            self.join_financial_cut(active, caller)
            return None
        cuts = [self.current_effect_cut(i) for i in active]
        return cuts if all(cuts) and len({(c["height"], c["app_hash"]) for c in cuts}) == 1 else None

    def admin(self, action, caller, retained=None, inspect_only=False):
        raw = (self.root / f"controls/{action}.candidate").read_bytes()
        checksum = hashlib.sha256(raw).hexdigest()
        request = {"payment_b64": base64.b64encode(raw).decode()}
        active = (0, 1, 2, 3) if action == "pause" else (1, 2, 3)
        pending = lambda: self.join_financial_cut(active, caller)
        if retained is None:
            cuts = self.wait(lambda: self.common_financial_cut(active, caller), "A7_ADMIN_COMMON_CUT", 160)
            start = self.tip([caller]) + 1
            save(self.output / f"{action}-original.json",
                 {"sha256": checksum, "start_height": start, "joined_cuts": cuts, **request})
            reply = self.api(caller, "submit_payment", timeout=35, **request)
            save(self.output / f"{action}-response.json", reply)
            need(reply.get("ok"), f"A7_{action}_SUBMISSION")
        else:
            original = read(retained / f"{action}-original.json")
            need(original["sha256"] == checksum and original["payment_b64"] == request["payment_b64"],
                 "A7_CONTINUATION_BYTES_CHANGED")
            start = original["start_height"]
            tx = read(retained / f"{action}-response.json")["data"]["tx_id_hex"]
            lookups = self.retained_payment(tx)
            save(self.output / f"{action}-retained-lookups.json", lookups)
            for row in lookups.values():
                payment = row["payment"]
                if payment.get("ok"):
                    need(payment["data"]["tx_id_hex"] == tx and base64.b64decode(
                        payment["data"]["artifact_b64"], validate=True) == raw, "A7_RETAINED_PAYMENT_BYTES_CHANGED")
            if inspect_only:
                return None
            finished = any(r["receipt"].get("ok") or
                           (r["status"].get("data") or {}).get("status") == "CHECKPOINTED" for r in lookups.values())
            if not finished:
                cuts = self.wait(lambda: self.common_financial_cut(active, caller), "A7_ORIGINAL_RETURN_COMMON_CUT", 160)
                save(self.output / f"{action}-continuation.json", {"original": original, "transaction": tx, "cuts": cuts})
                reply = self.api(caller, "submit_payment", timeout=35, **request)
                save(self.output / f"{action}-continuation-response.json", reply)
                need(reply.get("ok") and reply["data"]["tx_id_hex"] == tx, "A7_EXACT_ORIGINAL_CONTINUATION")
        h = self.committed_original(checksum, start, caller, pending)
        effective = ((h+4)//5)*5+2
        self.wait(lambda: self.tip([1, 2, 3]) >= effective, f"A7_{action}_EFFECTIVE", 190)
        key = self.nodes[0]["pub_key"]["value"]
        def members(height):
            _, response = self.rpc(1, f"/validators?height={height}&per_page=100")
            return {row["pub_key"]["value"]: int(row["voting_power"]) for row in response["validators"]}
        old, new = members(effective-1), members(effective)
        excluded = action == "pause"
        need((key in old) == excluded and (key in new) != excluded and
             len(old) == (4 if excluded else 3) and len(new) == (3 if excluded else 4), "A7_AUTHORITY_EFFECT")
        self.mark("native_authority_changed", action=action, accepted=h, effective=effective,
                  old_members=len(old), target_members=len(new),
                  old_power=sum(old.values()), target_power=sum(new.values()))
        return effective

    def deposit(self, continue_original=False):
        head = self.tip(range(4))
        self.wait(lambda: self.tip(range(4)) >= head+1, "A7_CURRENT_SIGNED_SUCCESSOR", 60)
        self.capture(head+1, 0)
        pin = self.independent_pin(head+1, 1)
        owner = self.root / "bin/archive"
        genesis = self.root / "v0/engine/config/genesis.json"
        permit = self.root / "authorization.json"
        def fact(path):
            return {"path": str(path), "sha256_hex": digest(path)}
        common = {"engine_genesis": str(genesis), "engine_genesis_sha256_hex": self.prepared["genesis_sha256"],
                  "config_hash_hex": self.public["config_hash_hex"], "profile_directory": str(self.root / "profile"),
                  "history_helper": str(self.root / "bin/helper"), "archive_worker": fact(owner),
                  "authorization": fact(permit), "api_address": self.nodes[0]["api"]}
        def join_due_financial_cut():
            self.join_financial_cut(tuple(range(4)), 0)
        self.wait(lambda: self.common_financial_cut(tuple(range(4)), 0), "A7_DEPOSIT_COMMON_CUT", 120)
        current_input = {**common, "history_pin": fact(pin), "history_height": head}

        def run_owner_action(phase_name, **action):
            return owner_phase(self.owned, self.root, {**current_input, "phase": phase_name, **action},
                               join_due_financial_cut, executable=self.owner)

        if continue_original:
            submitted = run_owner_action("continue")
        else:
            funding = read(self.root / "owner-genesis-membership.json")["commitment_hex"]
            terms = {"op": "deposit", "admission": {"policy": "no_expiration"}, "fee": 0,
                     "pool": self.public["nodes"][0]["pool_hex"], "role": "delegation",
                     "principal_atoms": 25, "source": funding}
            submitted = run_owner_action("submit", deposit=terms)
            retained = read(self.root / "owner-deposit-submission.json")
            if retained["submission"] == {"status": "DEFERRED", "observation": "NATIVE_ERROR_REPLY",
                                         "api_code": "NOT_READY"}:
                previous = submitted
                submitted = run_owner_action("continue")
                need(all(submitted[key] == previous[key] for key in ("transaction", "candidate_sha256")),
                     "A7_DEPOSIT_CONTINUATION_ORIGINAL")
        start = read(self.root / "owner-setup.json")["height"] if continue_original else head
        inclusion = self.committed_original(submitted["candidate_sha256"], start+1, 1, join_due_financial_cut)
        self.mark("deposit_native_inclusion", height=inclusion, transaction=submitted["transaction"])
        self.wait(lambda: self.tip(range(4)) > inclusion, "A7_DEPOSIT_SIGNED_SUCCESSOR", 60)
        height = self.tip(range(4))
        self.capture(height, 0)
        confirmed = owner_phase(self.owned, self.root, {
            **common, "phase": "confirm", "history_height": height-1, "history_pin": fact(self.independent_pin(height, 1)),
        }, executable=self.owner)
        need(confirmed["transaction"] == submitted["transaction"] and confirmed["height"] == inclusion and
             confirmed["claim_outputs"] == 1 and confirmed["duplicate_refused"] and confirmed["retained_lookup"],
             "A7_DURABLE_OWNED_DEPOSIT")
        self.mark("deposit_confirmed", inclusion=inclusion, result=confirmed)
        return common

    def verify_final_cut(self, signed_height, replay):
        final = signed_height - 1
        observation = replay["current"]
        following = read(self.root / f"history/block-{signed_height}.json")["result"]
        for name, height in (("anchor", signed_height), ("emitted", signed_height + 1)):
            rows = read(self.root / f"history/validators-{height}.json")["result"]["validators"]
            authority = observation["staking_authorities"][name]
            native_power = {base64.b64decode(r["pub_key"]["value"], validate=True).hex(): int(r["voting_power"])
                            for r in rows}
            checked_power = {r["consensus_key_hex"]: int(r["power"]) for r in authority["powers"]}
            need(authority["queried_height"] == str(height) and checked_power == native_power,
                 "A7_REPLAY_ENGINE_AUTHORITY_AGREEMENT")
        expected = observation["state_hash"]
        need(observation["state_height"] == final and observation["anchor_height"] == signed_height and
             observation["anchor_hash"] == following["block_id"]["hash"].lower() and
             expected == following["block"]["header"]["app_hash"].lower(),
             "A7_REPLAY_ENGINE_FINAL_AGREEMENT")
        guards = []
        for i in range(4):
            journal, _ = s11.journal(self.root / f"v{i}/guard/journal.bin")
            joins = [r["data"]["floor"] for r in journal if r["kind"] == "OPERATIONAL_AUTHORITY"
                     and r["data"]["floor"]["height"] == final]
            if joins:
                need(len(joins) == 1 and joins[0]["app_hash_hex"] == expected and
                     joins[0]["next_validators_hash_hex"] == following["block"]["header"]["validators_hash"].lower(),
                     "A7_GUARD_STATE_AUTHORITY_AGREEMENT")
                guards.append(i)
        need(len(guards) >= 3, "A7_FINAL_SIGNER_FLOOR_QUORUM")
        self.mark("final_replayed_cut", result=replay, signer_slots=guards)

    def reconcile_final_originals(self, controls):
        ids = {action: read(controls / f"{action}-response.json")["data"]["tx_id_hex"]
               for action in ("pause", "return")}
        ids["deposit"] = read(self.root / "owner-deposit-candidate.json")["transaction"]
        reconciliation = []
        for i in range(4):
            originals = {}
            for action, tx in ids.items():
                reply = self.api(i, "get_payment_status", tx_id_hex=tx)
                data = reply.get("data") or {}
                need(reply.get("ok") and data["tx_id_hex"] == tx and data["status"] == "CHECKPOINTED" and
                     isinstance(data["checkpoint_height"], int), "A7_FINAL_ORIGINAL_LOOKUP")
                originals[action] = {"transaction": tx, "height": data["checkpoint_height"]}
            financial = self.financial_status(i)
            health = self.api(i, "get_health")["data"]
            need(financial is not None, "A7_FINAL_FINANCIAL_STATUS")
            reconciliation.append({"slot": i, "originals": originals, "backlog": health["payment_backlog"],
                "financial_authority": financial["financial_authority_hex"],
                "effective_authority": financial["effective_authority_hex"],
                "pending_handover": financial["pending_transition_id_hex"],
                "completed_handovers": financial["completed_handovers"]})
        self.mark("final_original_lookup", writers=reconciliation)

    def restart(self, index):
        remaining = tuple(i for i in range(4) if i != index)
        height = self.tip(range(4))
        _, members = self.rpc(remaining[0], f"/validators?height={height+1}&per_page=100")
        total = sum(int(v["voting_power"]) for v in members["validators"])
        removed = sum(int(v["voting_power"]) for v in members["validators"]
                      if v["pub_key"]["value"] == self.nodes[index]["pub_key"]["value"])
        need(removed > 0 and 3*(total-removed) > 2*total, "A7_REMAINING_WEIGHTED_QUORUM")
        before_financial = self.root / f"v{index}/writer/identity/cec-continuity.bin"
        native = self.stop([index])[index]
        financial_length = before_financial.stat().st_size
        with before_financial.open("rb") as file:
            financial_prefix = hashlib.file_digest(file, "sha256").hexdigest()
        survivor_height = max(self.tip(remaining), native["highest_private_height"]) + 1
        self.wait(lambda: self.tip(remaining) >= survivor_height, "A7_SURVIVOR_SUCCESSOR", 65)
        _, survivor_commit = self.rpc(remaining[0], f"/commit?height={survivor_height}")
        _, survivor_set = self.rpc(remaining[0], f"/validators?height={survivor_height}&per_page=100")
        powers = {row["address"]: int(row["voting_power"]) for row in survivor_set["validators"]}
        signed = {row["validator_address"] for row in survivor_commit["signed_header"]["commit"]["signatures"]
                  if row["block_id_flag"] == 2 and row["signature"]}
        address = hashlib.sha256(bytes.fromhex(self.nodes[index]["public_key_hex"])).digest()[:20].hex().upper()
        survivor_power = sum(powers[signer] for signer in signed)
        total = sum(powers.values())
        need(address not in signed and 3*survivor_power > 2*total, "A7_SURVIVOR_SIGNED_WEIGHT")
        self.capture(self.tip(remaining), remaining[0])
        self.launch([index])
        restart_height = self.tip(remaining)
        self.wait(lambda: self.tip(range(4)) > restart_height, "A7_RESTART_SUCCESSOR", 160)
        cursor = restart_height + 1
        def new_signature():
            nonlocal cursor
            while cursor <= self.tip(range(4)):
                _, commit = self.rpc(remaining[0], f"/commit?height={cursor}")
                if any(s["validator_address"] == address and s["signature"]
                       for s in commit["signed_header"]["commit"]["signatures"]):
                    return cursor
                cursor += 1
            return None
        signed = self.wait(new_signature, "A7_ACTUAL_RESTARTED_KEY_SIGNATURE", 65)
        with (self.root / f"v{index}/guard/journal.bin").open("rb") as file:
            need(hashlib.sha256(file.read(native["journal_bytes"])).hexdigest() == native["journal_sha256"],
                 "A7_NATIVE_PRIVATE_PREFIX_RETAINED")
        with before_financial.open("rb") as file:
            need(hashlib.sha256(file.read(financial_length)).hexdigest() == financial_prefix,
                 "A7_FINANCIAL_PRIVATE_PREFIX_RETAINED")
        self.mark("same_custody_restart", index=index, survivor_height=survivor_height, survivor_power=survivor_power,
                  total_power=total, signed_successor=signed)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ready = commands.add_parser("prepare")
    ready.add_argument("name")
    ready.add_argument("--build", required=True)
    ready.add_argument("--support-commit", required=True)
    for name in ("lease-seconds", "height-limit", "fresh-work", "min-free-bytes", "min-free-inodes"):
        ready.add_argument("--" + name, type=int, required=True)
    continuation = commands.add_parser("continue-prepare")
    continuation.add_argument("name")
    continuation.add_argument("--build", required=True)
    run = commands.add_parser("run")
    run.add_argument("name")
    continuation = commands.add_parser("resume-handover")
    continuation.add_argument("name")
    continuation.add_argument("--previous", default="ordinary-live")
    continuation.add_argument("--attempt", default="ordinary-live-resume-handover")
    continuation = commands.add_parser("resume-return")
    continuation.add_argument("name")
    continuation.add_argument("--previous", required=True)
    continuation.add_argument("--attempt", required=True)
    continuation.add_argument("--stopped", help="last stopped attempt, when newer than the original dispatch")
    continuation.add_argument("--inspect-only", action="store_true")
    continuation.add_argument("--node-revision", help="exact managed build ID with only the node role revised")
    continuation.add_argument("--return-only", action="store_true", help="finish an already retained Return before owner work")
    continuation = commands.add_parser("resume-owner")
    continuation.add_argument("name")
    continuation.add_argument("--previous", default="ordinary-live")
    continuation.add_argument("--attempt", required=True)
    continuation.add_argument("--owner-revision", required=True, help="exact managed build ID with only the owner role revised")
    continuation.add_argument("--stopped", help="last stopped attempt, when newer than the authority controls")
    continuation.add_argument("--continue-deposit", action="store_true", help="continue the exact retained owner Deposit")
    args = parser.parse_args()
    if args.command == "prepare":
        need(all(getattr(args, key) > 0 for key in ("lease_seconds", "height_limit", "fresh_work",
                                                   "min_free_bytes", "min_free_inodes")), "A7_INSTALL_BOUNDS")
        prepare(args)
    elif args.command == "continue-prepare":
        continue_preparation(args)
    else:
        root = run_root(args.name)
        resume = args.command != "run"
        resume_return = args.command == "resume-return"
        resume_owner = args.command == "resume-owner"
        if resume:
            need(artifacts.NAME.fullmatch(args.previous) and artifacts.NAME.fullmatch(args.attempt)
                 and args.previous.startswith("ordinary-live") and args.attempt.startswith("ordinary-live"),
                 "A7_RESUME_ATTEMPT_NAME")
        previous = root / args.previous if resume else None
        stopped = previous
        if (resume_return or resume_owner) and args.stopped:
            need(artifacts.NAME.fullmatch(args.stopped) and args.stopped.startswith("ordinary-live"),
                 "A7_STOPPED_ATTEMPT_NAME")
            stopped = root / args.stopped
        if resume:
            need(all((row["exit_code"] == 0 or (resume_owner and row["label"] == "owner-submit")) and
                     row["group_empty"] and not row["forced"]
                     for row in read(stopped / "cleanup.json")), "A7_STOPPED_RECONCILIATION")
        if resume_owner:
            previous_events = [read(path) for path in sorted(previous.glob("event-*.json"))]
            changes = [r for r in previous_events if r["event"] == "native_authority_changed"]
            need([r["action"] for r in changes] == ["pause", "return"], "A7_OWNER_REQUIRES_RETURN")
            has_deposit = (root / "owner-deposit-intent.json").is_file()
            need(has_deposit == args.continue_deposit, "A7_OWNER_DEPOSIT_DISPATCH_SELECTION")
            if args.continue_deposit:
                need((root / "owner-deposit-candidate.json").is_file() and
                     (root / "owner-deposit-submission.json").is_file(), "A7_EXACT_OWNER_DEPOSIT_RECORDS")
            absent, returned = (event["effective"] for event in changes)
        if resume_return:
            need((previous / "return-original.json").is_file() and (previous / "return-response.json").is_file()
                 and not (root / "owner-deposit-intent.json").exists(), "A7_RETURN_BEFORE_DEPOSIT")
            outcomes = [read(path) for path in sorted(previous.glob("event-*.json"))]
            pause = [r for r in outcomes if r["event"] == "native_authority_changed" and r["action"] == "pause"]
            need(len(pause) == 1 and any(r["event"] == "financial_handover" and r["target"] == [1, 2, 3]
                                        for r in outcomes), "A7_RETURN_REQUIRES_COMMITTED_PAUSE")
            absent = pause[0]["effective"]
        if resume and not resume_return and not resume_owner:
            need(not any((previous / name).exists() for name in ("pause-original.json", "return-original.json")) and
                 not (root / "owner-deposit-intent.json").exists(), "A7_ORIGINAL_MONEY_OR_CONTROL_ALREADY_DISPATCHED")
            original = list((root / "collections").glob("*/report-0.json"))
            refused = [path for path in original
                       if read(path) == {"ok": False, "code": "FAST_PATH_DISABLED", "data": None}]
            need(len(refused) == 1 and original == refused, "A7_RETAINED_HANDOVER_REFUSAL")
            original_transition = read(refused[0].parent / "report-0-request.json")["transition_b64"]
            previous_report_calls = list((root / "collections").glob(f"*-{previous.name}/report-*-*.json"))
            need(all(path.name.endswith("-request.json") for path in previous_report_calls),
                 "A7_RESUME_NEEDS_EXACT_REPORT_RECONCILIATION")
            stops = []
            for i in range(4):
                stopped = [event for event in b07.events(previous / f"node-{i}-1.stdout")
                           if event.get("event") == "APPLICATION_STOPPED"]
                need(len(stopped) == 1 and stopped[0]["application_signing_barrier"], "A7_STOPPED_APPLICATION")
                stops.append(stopped[0]["durable_sequence"])
            unsealed = len(set(stops)) == 1
        output = root / (args.attempt if resume else "ordinary-live")
        b07.private_directory(output)
        live = Live(root, output, previous, args.node_revision if resume_return else None,
                    args.owner_revision if resume_owner else None)
        if resume_return and args.return_only:
            live.work_end = time.monotonic() + live.selection["execution"]["expires_unix"] - time.time() - 35
        indices = tuple(range(4))
        finished = False
        try:
            stopped_height = max(read(root / f"v{i}/engine/config/cec-native-authority.json")["height"]
                                 for i in indices) if resume else 0
            live.launch(indices)
            if resume:
                live.observe_height(stopped_height+2, indices)
            else:
                for height in (1, 5, 10):
                    live.observe_height(height, indices)
                live.readiness()
                live.sample_space("after_two_epochs")
                live.observe_height(11, indices)
                live.capture(11, 0)
                live.independent_pin(11, 1)
            if not resume_return and not resume_owner:
                live.handovers(indices, original_transition if resume else None, previous_refused=resume and unsealed)
                absent = live.admin("pause", 1)
                live.handovers((1, 2, 3))
            inspect_only = resume_return and args.inspect_only
            if not resume_owner:
                returned = live.admin("return", 1, previous if resume_return else None, inspect_only=inspect_only)
            if inspect_only:
                live.capture(live.tip(indices), 1)
                live.stop(indices)
                finished = True
                return
            live.handovers(indices)
            if resume_return and args.return_only:
                live.capture(live.tip(indices), 1)
                live.stop(indices)
                finished = True
                return
            owner_context = live.deposit(continue_original=resume_owner and args.continue_deposit)
            live.sample_space("after_original_deposit")
            live.restart(0)
            live.reconcile_final_originals(previous if resume_owner else output)
            height = live.tip(indices)
            live.capture(height, 0)
            pin = live.independent_pin(height, 1)
            live.mark("final_signed_cut", height=height-1, successor=height)
            live.stop(indices)
            rows, _ = s11.journal(root / "v0/guard/journal.bin")
            signed = [int(json.loads(bytes.fromhex(row["data"]["native_state_hex"]))["height"])
                      for row in rows if row["kind"] == "COMMIT"]
            need(all(not absent <= h < returned for h in signed) and any(h >= returned for h in signed),
                 "A7_ORIGINAL_KEY_EXCLUSION_AND_RETURN")
            live.mark("original_key_excluded_and_returned", excluded_from=absent, reentered_at=returned,
                      first_returned_signature=min(h for h in signed if h >= returned))
            replay = owner_phase(live.owned, root, {**owner_context, "phase": "audit",
                "history_height": height-1, "history_pin": {"path": str(pin), "sha256_hex": digest(pin)}},
                executable=live.owner)
            live.verify_final_cut(height, replay)
            finished = True
        finally:
            if not finished and (live.apps or live.engines):
                try:
                    live.stop(indices, audit=False)
                finally:
                    save(output / "cleanup.json", b01.cleanup(live.owned))
            else:
                save(output / "cleanup.json", b01.cleanup(live.owned))


if __name__ == "__main__":
    main()
