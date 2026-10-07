#!/usr/bin/env python3
"""Inactive B1 n4 M6/T15 fault orchestrator; never a wallet decision maker.

The primary initializes the precharged fresh n4 with --native-peer-proxies.
This script then starts genuine runtime actors, cuts/heals native delivery,
loses the original node driver, SIGKILLs/restarts the wallet service and observes
its autonomous recovery. Only read-only native queries and context/seal replay
oracles are allowed. No prepare/recovery/resolve/submit fixture or API call here.
An outer owner supervisor must provide the declared 7200s/150s whole-run bounds.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
import tomllib

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
NETWORK = ROOT / "crates/cec-lab/examples/recovery-convergence-n4-plan.json"
DRIVER = ROOT / "crates/cec-wallet/examples/llwr_runtime_recovery.rs"
WHOLE, CLEANUP = 7200, 150
FINAL_REPLAY, FINAL_ORACLES, FINAL_PUBLICATION = 1800, 600, 30
WORKLOAD = WHOLE - FINAL_REPLAY - FINAL_ORACLES - CLEANUP - FINAL_PUBLICATION
SCHEMA = "cec-llwr-runtime-recovery-scenario-v1"
HARNESS_SOURCES = ("scripts/cec-lab", "scripts/cec_artifacts.py", "scripts/cec-recovery-convergence.py",
    "scripts/cec-contention-recovery.py", "scripts/cec-net-exec.py", "crates/cec-lab/tests/native_sync_proxy.py")

def compiled_source_inventory():
    """Conservative complete Rust/Cargo census of the actual local dependency closure.

    Include dev dependencies because Cargo examples can link those, plus every
    source module (including newly staged runtime modules), not a fixed shortlist.
    Artifact claims outside this closure are checked independently in preflight.
    """
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    inherited = workspace.get("workspace", {}).get("dependencies", {})
    pending, visited, files = [ROOT / "crates/cec-wallet"], set(), {"Cargo.toml", "Cargo.lock"}
    while pending:
        package = pending.pop().resolve(strict=True)
        need(package.is_relative_to(ROOT) and package not in (ROOT, ROOT / "crates"), "LOCAL_DEPENDENCY_SCOPE")
        if package in visited: continue
        visited.add(package)
        manifest = package / "Cargo.toml"
        files.add(str(manifest.relative_to(ROOT)))
        if (package / "build.rs").exists(): files.add(str((package / "build.rs").relative_to(ROOT)))
        for path in (package / "src").rglob("*.rs"):
            need(path.is_file() and not path.is_symlink() and path.resolve(strict=True) == path, "CANONICAL_SOURCE_MODULE")
            files.add(str(path.relative_to(ROOT)))
        declared = tomllib.loads(manifest.read_text())
        tables = [declared] + list(declared.get("target", {}).values())
        for table in tables:
            for group in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, value in table.get(group, {}).items():
                    if not isinstance(value, dict): continue
                    origin = package
                    if value.get("workspace") is True:
                        value = inherited.get(name, {})
                        origin = ROOT
                    if isinstance(value, dict) and "path" in value:
                        pending.append(origin / value["path"])
    for path in (ROOT / ".cargo/config", ROOT / ".cargo/config.toml"):
        if path.exists(): files.add(str(path.relative_to(ROOT)))
    files.add(str(DRIVER.relative_to(ROOT)))
    files.add("crates/cec-wallet/examples/llwr_fixture_support/trust_inputs.rs")
    return {name:C.digest(ROOT / name) for name in sorted(files)}

def sources():
    return {**compiled_source_inventory(), **{name:C.digest(ROOT / name) for name in HARNESS_SOURCES}}

def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec); sys.modules[name] = module
    loader.exec_module(module); return module

C = load(ROOT / "scripts/cec-contention-recovery.py", "llwr_candidate_lifecycle")
need = C.need
need(C.ROOT == ROOT, "CEC_CANONICAL_REPOSITORY_REQUIRED")

def document(path, maximum=4 * 1024**2):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        import stat
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "FINITE_REGULAR_INPUT")
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "FINITE_INPUT_BOUND")
    def fields(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "DUPLICATE_JSON_FIELD"); result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=fields,
        parse_constant=lambda _: (_ for _ in ()).throw(C.Refused("NONFINITE_JSON")))

def atomic_new(path, value):
    """Complete private file -> exclusive atomic publication -> directory fsync."""
    path = Path(path); C.private(path.parent, True)
    raw = value if isinstance(value, bytes) else C.encoded(value)
    need(len(raw) <= 4 * 1024**2, "FINITE_OUTPUT_BOUND")
    temporary = path.parent / ("." + path.name + "." + os.urandom(16).hex() + ".publishing")
    fd = os.open(temporary, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    owned = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        libc = C.ctypes.CDLL(None, use_errno=True)
        libc.renameat2.argtypes = [C.ctypes.c_int,C.ctypes.c_char_p,C.ctypes.c_int,C.ctypes.c_char_p,C.ctypes.c_uint]
        libc.renameat2.restype = C.ctypes.c_int
        need(libc.renameat2(-100, os.fsencode(temporary), -100, os.fsencode(path), 1) == 0, "ATOMIC_EXCLUSIVE_PUBLICATION")
        parent = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try: os.fsync(parent)
        finally: os.close(parent)
    finally:
        try:
            if os.path.samestat(owned, temporary.lstat()):
                temporary.unlink()
                parent = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                try: os.fsync(parent)
                finally: os.close(parent)
        except FileNotFoundError: pass

def path_under_local(path):
    path = Path(path).absolute()
    need(path.is_relative_to(ROOT / ".local") and path != ROOT / ".local"
         and path.parent.resolve(strict=True) == path.parent, "CANONICAL_IGNORED_LOCAL_PATH")
    return path

def declaration(args):
    network = document(NETWORK)
    need(network["validator_count"] == 4 and network["recovery_contract"] == "cec-recovery-convergence-v2"
         and network["fixed_fee_atomic"] == "1" and network["local"]["checkpoint_interval_ms"] == 15000
         and network["consensus_limits"]["max_frame_bytes"] == 1048576, "MATCHED_B0_N4_SETTINGS")
    run = path_under_local(args.run_dir)
    output = run / "evidence/llwr-runtime-recovery"
    ipc = path_under_local(args.ipc_dir)
    need(len(str(ipc).encode()) <= 56 and not ipc.exists(), "NEW_SHORT_PRIVATE_IPC_REQUIRED")
    need(re.fullmatch(r"B1-N4-[0-9]{2}", args.attempt_id or ""), "B1_FRESH_ATTEMPT_ID")
    for value in (args.runtime_build, args.fault_build, args.candidate_build):
        need(C.HEX.fullmatch(value or ""), "EXACT_ARTIFACT_BUILD_REQUIRED")
    return dict(schema=SCHEMA, goal="CEC-LLWR-v1.0", phase=args.phase, arm="B1", cell="M6", status="NOT_RUN",
        attempt_id=args.attempt_id, run_directory=str(run), output_directory=str(output), ipc_directory=str(ipc),
        runtime_build=args.runtime_build, fault_build=args.fault_build, candidate_build=args.candidate_build,
        source_sha256=sources(), compiled_source_scope="Actual wallet local dependency closure including all src Rust modules, Cargo/build inputs and example dev dependencies; all candidate artifact source claims independently checked.",
        controller_sha256=C.digest(__file__), driver_source_sha256=C.digest(DRIVER),
        network_plan_file=str(NETWORK), network_plan_sha256=C.digest(NETWORK), network_plan=network,
        funded_atomic=sum(int(amount) for wallet in network["wallets"] for amount in wallet["allocations_atomic"]),
        measured=dict(ordinary_held_candidates=1, automatic_recovery_candidates=1, successor_payments=1,
                      expected_monetary_effects=2, seal_scopes=1, resolve_outcomes=1),
        policy=dict(version=1, max_candidates_per_root=1, max_fee_per_root=1, aggregate_fee_limit=1,
                    max_active_roots=1, enabled=True, scope="SelectedOriginals_actual_prepared_original"),
        faults=dict(initial_offline_nodes=[0], native_cuts=["v000", "v003"], preheal_topology=[[1,2],[3]],
            held_overlay_signers=[1,2,3], lose_native_driver_after_committed_seal=1,
            wallet_service_signal="SIGKILL", runtime_epochs=2, endpoint_indices=[1,2],
            restart_remaining_original_quorum=[0,2,3], original_keys_wallets_signing_history_retained=True),
        deadlines=dict(whole_seconds=WHOLE, cleanup_seconds=CLEANUP, runtime_epoch_seconds=1800,
                       final_signed_replay_seconds=FINAL_REPLAY, read_only_oracle_seconds=300,
                       workload_seconds=WORKLOAD, final_oracles_seconds=FINAL_ORACLES,
                       final_publication_seconds=FINAL_PUBLICATION),
        workflow="actual_production_runtime_automatic_scheduler",
        comparison="Manual B0 and automatic B1 differ; no causal percentage speedup claim.",
        initializer="Primary-precharged maintained cec-lab init --native-peer-proxies; never invoked by this script.")

def ledger_check(value, ledger, scenario_hash, driver_hash=None):
    rows = ledger.get("attempts", [])
    need(ledger.get("goal") == value["goal"] and ledger.get("current_phase") == value["phase"], "CURRENT_LLWR_PHASE_REQUIRED")
    identities = [row.get("attempt_id") for row in rows]
    need(all(type(name) is str for name in identities) and len(set(identities)) == len(identities), "UNIQUE_NATIVE_IDS")
    fresh = [row for row in rows if row.get("kind") == "fresh_initialization"]
    retained = [row for row in rows if row.get("kind") == "retained_continuation"]
    need(len(fresh) <= 12 and len(retained) <= 16 and len(fresh)+len(retained) == len(rows), "LLWR_NATIVE_BUDGET")
    need(ledger.get("budget", {}).get("max_fresh_network_initializations") == 12
         and ledger.get("budget", {}).get("max_retained_network_continuations") == 16, "LLWR_BUDGET_BINDING")
    matches = [row for row in rows if row.get("attempt_id") == value["attempt_id"]]
    need(len(matches) == 1, "PRECHARGED_B1_ATTEMPT_REQUIRED")
    row = matches[0]
    need(row.get("kind") == "fresh_initialization" and row.get("outcome") == "INITIALIZER_INVOKED"
         and row.get("end") is None and row.get("state_identity", {}).get("run_directory") == value["run_directory"]
         and row.get("prospective_plan", {}).get("plan_sha256") == scenario_hash
         and row.get("prospective_plan", {}).get("network_plan_sha256") == value["network_plan_sha256"], "B1_LEDGER_PLAN_BINDING")
    if driver_hash is not None:
        need(row.get("prospective_runtime_plan", {}).get("driver_plan_sha256") == driver_hash,
             "PROSPECTIVE_DERIVED_CONFIG_BINDING_REQUIRED")

def preflight(args, driver=False):
    value = document(args.plan)
    need(value.get("schema") == SCHEMA and value["controller_sha256"] == C.digest(__file__)
         and value["driver_source_sha256"] == C.digest(DRIVER) and value["network_plan_sha256"] == C.digest(NETWORK), "SOURCE_PLAN_CHANGED")
    need(value.get("source_sha256") == sources(), "COMPLETE_SOURCE_CENSUS_CHANGED")
    need(value.get("phase") in ("G4","G5") and value.get("arm") == "B1" and value.get("cell") == "M6"
         and value.get("network_plan") == document(NETWORK)
         and value.get("measured") == dict(ordinary_held_candidates=1, automatic_recovery_candidates=1,
             successor_payments=1, expected_monetary_effects=2, seal_scopes=1, resolve_outcomes=1)
         and value.get("policy") == dict(version=1,max_candidates_per_root=1,max_fee_per_root=1,
             aggregate_fee_limit=1,max_active_roots=1,enabled=True,scope="SelectedOriginals_actual_prepared_original")
         and value.get("deadlines") == dict(whole_seconds=WHOLE,cleanup_seconds=CLEANUP,runtime_epoch_seconds=1800,
             final_signed_replay_seconds=FINAL_REPLAY,read_only_oracle_seconds=300,
             workload_seconds=WORKLOAD,final_oracles_seconds=FINAL_ORACLES,
             final_publication_seconds=FINAL_PUBLICATION), "EXACT_B1_SCENARIO_REQUIRED")
    ledger_check(value, document(args.attempt_ledger), C.digest(args.plan), C.digest(args.driver_plan) if driver else None)
    artifacts = load(ROOT / "scripts/cec_artifacts.py", "llwr_candidate_artifacts")
    store = artifacts.Store(C.STORE)
    runtime, fault, candidate = [store.select(value[key])[1] for key in ("runtime_build", "fault_build", "candidate_build")]
    role = candidate.get("roles", {}).get("llwr_runtime_recovery")
    need(role is not None, "REAL_RUNTIME_RECOVERY_ROLE_REQUIRED")
    pins = candidate.get("provenance", {}).get("source_manifest", candidate.get("provenance", {}).get("source_files_sha256", {}))
    required = compiled_source_inventory()
    need(type(pins) is dict and all(pins.get(name) == expected for name,expected in required.items()),
         "CANDIDATE_COMPLETE_COMPILED_SOURCE_BINDING")
    # Every claimed compiled source pin is part of this candidate's identity;
    # never accept stale supporting modules merely because not in a shortlist.
    need(len(pins) <= 16384, "FINITE_CANDIDATE_SOURCE_MANIFEST")
    for name, expected in pins.items():
        need(type(name) is str and type(expected) is str and C.HEX.fullmatch(expected or ""), "CANDIDATE_SOURCE_MANIFEST_SHAPE")
        path = ROOT / name
        need(not Path(name).is_absolute() and ".." not in Path(name).parts
             and path.is_file() and path.resolve(strict=True) == path and C.digest(path) == expected,
             "CANDIDATE_CLAIMED_COMPILED_SOURCE_CHANGED")
    for bundle in (runtime, fault, candidate):
        for pin in bundle["roles"].values(): store.verify(pin["sha256"], pin["bytes"])
    controller = load(ROOT / "scripts/cec-recovery-convergence.py", "llwr_candidate_faults")
    controller.checked_sources(fault["provenance"])
    need({"recovery_convergence_fixture", "recovery_convergence_delivery", "recovery_convergence_proxy"} <= set(fault["roles"]), "FROZEN_FAULT_ROLES_REQUIRED")
    lab = C.module(ROOT / "scripts/cec-lab", "llwr_candidate_lab")
    run = lab.Run(Path(value["run_directory"]))
    need(run.processes() == [] and not (run.path / "LLWR-RUNTIME-RECOVERY-PHASE.json").exists(), "NEVER_STARTED_B1_PHASE_REQUIRED")
    for name in ("input-plan.json", "normalized-plan.json"):
        need(document(run.path / name) == value["network_plan"], "INITIALIZED_N4_SETTINGS_CHANGED")
    for role_name, pin in runtime["roles"].items():
        need(run.manifest["binaries"].get(role_name, {}).get("sha256") == pin["sha256"], "NATIVE_RUNTIME_ROLE_CHANGED")
    C.host_preflight()
    return value, store, runtime, fault, candidate, controller, lab, run

def prepare(args):
    value, *_prefix, run = preflight(args)
    output = Path(value["output_directory"]); C.private(output.parent, True)
    need(not output.exists(), "NEW_B1_EVIDENCE_REQUIRED"); output.mkdir(mode=0o700)
    ipc = Path(value["ipc_directory"]); ipc.mkdir(mode=0o700)
    epochs = []
    for epoch, index in enumerate((1,2)):
        configs = {}
        for role, alias in (("sender", "heal"), ("recipient", "heal-recipient")):
            config = document(run.path / f"wallet-configs/{alias}.json")
            config["api_address"] = run.manifest["validators"][index]["api_address"]
            path = output / f"{role}-epoch-{epoch}.json"; atomic_new(path, config)
            configs[role] = str(path); configs[role+"_sha256"] = C.digest(path)
        epochs.append(dict(**configs, api_index=index))
    driver = dict(schema="cec-llwr-runtime-recovery-plan-v1", run_directory=str(run.path),
        run_id=run.manifest["run_id"], run_manifest_sha256=run.manifest_hash, prospective_plan_sha256=C.digest(args.plan),
        output_directory=str(output), ipc_directory=str(ipc),
        original_sender_config=str(run.path / "wallet-configs/heal.json"),
        original_recipient_config=str(run.path / "wallet-configs/heal-recipient.json"), epochs=epochs,
        original_command_id=os.urandom(16).hex(), receive_command_id=os.urandom(16).hex(), successor_command_id=os.urandom(16).hex(),
        original_amount=100, successor_amount=99, phase_deadline_seconds=1800, policy_version=1,
        **{key:value["policy"][key] for key in ("max_candidates_per_root", "max_fee_per_root", "aggregate_fee_limit", "max_active_roots")})
    atomic_new(output / "driver-plan.json", driver)
    return dict(status="NOT_RUN", driver_plan_sha256=C.digest(output / "driver-plan.json"),
                derived_config_sha256=[{key:row[key] for key in ("sender_sha256", "recipient_sha256")} for row in epochs],
                wallet_state_opened=False, native_started=False)

def payment_id(raw):
    domain = b"CEC\0" + (5).to_bytes(2,"little") + b"TX-ID" + (1).to_bytes(2,"little")
    return hashlib.sha256(domain+len(raw).to_bytes(8,"little")+raw).hexdigest()

def signed_census(run, verified, wallet, sid, context, selection, funded):
    need(verified.get("status") == "PASS" and verified.get("validators") == 4, "FOUR_INDEPENDENT_SIGNED_REPLAYS_REQUIRED")
    child, successor, original = [wallet[key] for key in ("child_tx_id_hex", "successor_tx_id_hex", "original_tx_id_hex")]
    need(all(C.HEX.fullmatch(tx or "") for tx in (child, successor, original)) and len({child,successor,original}) == 3,
         "DISTINCT_EXACT_ACTUAL_PAYMENT_IDS")
    need(context["committed_payments"] == 2 and int(context["committed_fees_atomic"]) == 2
         and selection["resolve_applied"] is True and selection["disposition"] == "RecoverySelected"
         and selection["selected"] == [child] and selection["recovery_tx_id_hex"] == child,
         "COMMON_LEDGER_RECOVERY_LINEAGE_AND_FEES")
    raw_hashes, controls, ordinary, seen = [], [], [], set()
    prefix = b"CEC-RCV2-ENTRY-v1\0"
    for height in range(1, verified["height"]+1):
        path = run.path / verified["evidence"] / "v000" / f"block-{height}.json"
        block = document(path, 48 * 1024**2); block = block.get("result", block)
        need(int(block["block"]["header"]["height"]) == height, "SIGNED_BLOCK_SEQUENCE")
        for encoded in block["block"]["data"].get("txs") or []:
            raw = base64.b64decode(encoded, validate=True)
            need(4 <= len(raw) <= 16777216 and int.from_bytes(raw[:4], "little") == len(raw)-4, "SIGNED_ENTRY_FRAMING")
            entry_hash = hashlib.sha256(raw).hexdigest(); need(entry_hash not in seen, "DUPLICATE_NATIVE_ENTRY")
            seen.add(entry_hash); raw_hashes.append(entry_hash)
            body = raw[4:]
            if body.startswith(prefix):
                kind = body[len(prefix)]; need(kind in (1,2), "SIGNED_V2_CONTROL_KIND")
                identity = hashlib.sha256((b"CEC-RCV2-SEAL-v1\0" if kind == 1 else b"CEC-RCV2-RESOLVE-v1\0")+body).hexdigest()
                if kind == 1: need(identity == sid, "EXACT_COMMITTED_SEAL_ID")
                controls.append(kind)
            else:
                need(len(body) >= 4, "SIGNED_ORDINARY_FRAMING")
                length = int.from_bytes(body[:4], "little")
                need(115 <= length <= 10000 and 4+length <= len(body) and body[4+114] == 1, "SIGNED_ORDINARY_PAYMENT_SCOPE")
                ordinary.append(payment_id(body[4:4+length]))
    need(controls.count(1) == controls.count(2) == 1 and ordinary == [successor], "EXACT_SIGNED_CONTROL_AND_SUCCESSOR_POPULATION")
    generated = document(run.path / "generated-public.json"); state = verified["verified"]
    slots = generated["tree_size"] + 4
    need(int(state["issued_atomic"]) == int(generated["issued_atomic"]) == funded
         and int(state["burned_atomic"]) == 2 and int(state["tree_size"]) == slots and state["spent_count"] == slots,
         "SIGNED_NATIVE_FEE_CONSERVATION")
    return dict(status="PASS", actual_unique_monetary_effects=2, ordinary_held_not_committed=1,
        automatic_recovery_effects=1, successor_effects=1, seal_controls=1, resolve_controls=1,
        fees_atomic="2", issued_atomic=str(funded), conserved_unburned_atomic=str(funded-2),
        spent_count=slots, tree_size=slots, four_signed_replays=True,
        raw_entry_hashes_sha256=hashlib.sha256(C.encoded(raw_hashes)).hexdigest())

def execute(args):
    value, store, runtime, fault, candidate, controller, lab, run = preflight(args, driver=True)
    need(re.fullmatch(r"[0-9]+:[0-9]+",args.parent_netns or ""), "PARENT_NAMESPACE_ID_REQUIRED")
    current=os.stat("/proc/self/ns/net")
    need(args.parent_netns != f"{current.st_dev}:{current.st_ino}", "DISTINCT_NATIVE_NAMESPACE_REQUIRED")
    # Root may already have raised lo/dropped capabilities for initialization.
    # Raising an already-up interface again is not needed in that case.
    capabilities=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if int(capabilities["CapEff"].strip(),16):
        C.namespace_setup(args.parent_netns)
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            flags=C.struct.unpack("16sH14s",C.fcntl.ioctl(sock,0x8913,C.struct.pack("16sH14s",b"lo",0,b"")))[1]
            need(flags & 1 == 1,"NATIVE_LOOPBACK_MUST_ALREADY_BE_UP")
        need(all(int(capabilities[key].strip(),16)==0 for key in ("CapInh","CapPrm","CapEff","CapAmb")), "NAMESPACE_CAPABILITIES_MUST_BE_CLEARED")
    need({name for _,name in socket.if_nameindex()} == {"lo"}, "ISOLATED_LOOPBACK_REQUIRED")
    need(C.ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) == 0, "CHILD_SUBREAPER_REQUIRED")
    output = Path(value["output_directory"]); driver = document(args.driver_plan)
    need(driver["prospective_plan_sha256"] == C.digest(args.plan) and driver["run_manifest_sha256"] == run.manifest_hash
         and driver["epochs"] and [row["api_index"] for row in driver["epochs"]] == [1,2], "PRIVATE_DRIVER_PLAN_BINDING")
    for row in driver["epochs"]:
        for role in ("sender","recipient"): need(C.digest(row[role]) == row[role+"_sha256"], "DERIVED_CONFIG_CHANGED")
    atomic_new(run.path / "LLWR-RUNTIME-RECOVERY-PHASE.json", dict(schema="cec-llwr-runtime-recovery-once-v1",
        attempt_id=value["attempt_id"], plan_sha256=C.digest(args.plan), driver_plan_sha256=C.digest(args.driver_plan)))
    result = dict(schema="cec-llwr-b1-runtime-recovery-result-v1", status="RUNNING", arm="B1", cell="M6",
        attempt_id=value["attempt_id"], planned=value["measured"], workflow=value["workflow"], comparison=value["comparison"],
        source_sha256=value["source_sha256"], plan_sha256=C.digest(args.plan), driver_plan_sha256=C.digest(args.driver_plan),
        manifest_sha256=run.manifest_hash, runtime_build=value["runtime_build"], fault_build=value["fault_build"],
        candidate_build=value["candidate_build"], host=C.host_preflight(), resources=value["network_plan"]["local"],
        clocks="Controller CLOCK_MONOTONIC absolute spans; each Rust epoch/report retains its separate explicit Instant origin. No cross-origin subtraction.",
        commands=[], stage_clocks=[], cleanup="PENDING")
    services, experiment = [], None
    began = time.monotonic()
    workload_end = began + WORKLOAD
    final_end = began + WHOLE - CLEANUP - FINAL_PUBLICATION
    role = candidate["roles"]["llwr_runtime_recovery"]; image = output / "llwr_runtime_recovery"
    result["runtime_driver_sha256"]=role["sha256"]
    result["fault_role_sha256"]={name:pin["sha256"] for name,pin in fault["roles"].items()}
    store.materialize(role["sha256"], image, role["bytes"])
    def interrupted(_number,_frame): raise C.Refused("B1_RUNTIME_RECOVERY_SUPERVISOR_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted); signal.signal(signal.SIGINT,interrupted)
    signal.signal(signal.SIGALRM,interrupted); signal.alarm(WHOLE)
    class FaultOnly(controller.Experiment):
        def fixture(self, action, **fields):
            need(action in ("context","seal"), "CONTROLLER_WALLET_AUTHORITY_FORBIDDEN")
            return super().fixture(action, **fields)
        def resolve_drivers(self, *args, **kwargs): raise C.Refused("CONTROLLER_RESOLVE_FORBIDDEN")
        def request(self, index, operation, **fields):
            need(operation.startswith("get_"), "CONTROLLER_SUBMISSION_FORBIDDEN")
            return super().request(index, operation, **fields)
        def restart_pair(self):
            with self.run.lock():
                records = self.run.processes(); peers = {}
                for index in (2,3):
                    row = self.run.manifest["validators"][index]
                    node = self.run.latest(records,row["operator_id"],"node")
                    need(node is not None and self.run.check_process(node), "ORIGINAL_SURVIVING_NODE_REQUIRED")
                    self.run.native_preflight(row); engine = self.run.spawn(row,"engine",records); peers[index]=(node,engine)
                self.run.save_processes(records)
                for index,(node,engine) in peers.items(): self.wait_rejoin_api(index,node,engine)
    def mark(name, action): atomic_new(output/name, dict(schema="cec-llwr-runtime-recovery-barrier-v1", prospective_plan_sha256=C.digest(args.plan), action=action))
    def measured(stage, function, *arguments):
        started=time.monotonic_ns()
        try: return function(*arguments)
        finally: result["stage_clocks"].append(dict(stage=stage,start_monotonic_ns=started,end_monotonic_ns=time.monotonic_ns(),
            scope="inclusive fault/controller observation span; no wallet validity authority"))
    def start(epoch):
        stdout,stderr,timing = [output/f"runtime-epoch-{epoch}{suffix}" for suffix in (".stdout",".stderr",".resources")]
        env={key:val for key,val in os.environ.items() if key in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
        env.update(RAYON_NUM_THREADS="2",GOMAXPROCS="1",CEC_ARTIFACT_STORE=str(C.STORE))
        with stdout.open("xb") as out,stderr.open("xb") as err:
            child=subprocess.Popen(["/usr/bin/time","-v","-o",str(timing),str(image),"--plan",str(args.driver_plan),"--epoch",str(epoch)],
                cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
        services.append((epoch,child,stdout,stderr,timing)); return child
    def wait_file(name, child, seconds=600):
        deadline=min(workload_end,time.monotonic()+seconds)
        while time.monotonic()<deadline:
            path=output/name
            if path.exists():
                observed = document(path)
                if time.monotonic() >= deadline:
                    result.setdefault("post_cutoff_data",[]).append(dict(marker=name,sha256=C.digest(path),timely=False))
                    raise C.Refused("RUNTIME_OBSERVATION_POST_CUTOFF_UNKNOWN_LATE")
                return observed
            need(child.poll() is None,"RUNTIME_SERVICE_EXITED_BEFORE_OBSERVATION")
            time.sleep(.2)
        raise C.Refused("RUNTIME_OBSERVATION_DEADLINE_UNKNOWN")
    try:
        experiment=FaultOnly(run,lab,fault,store,4)
        experiment.deadline=workload_end
        need(measured("initial_native_start",run.start)["ready"],"INITIAL_NATIVE_N4_READY")
        first=start(0); wait_file("runtime-ready-0.json",first)
        measured("native_nonquorate_fault_applied",experiment.hold_checkpoint); mark("arm.json","nonquorate_fault_applied")
        original=wait_file("original-held.json",first)
        child=wait_file("automatic-child.json",first)
        need(child["original_tx_id_hex"] == original["original_tx_id_hex"],"ACTUAL_INDEXED_CHILD_LINEAGE")
        child_id=child["child_tx_id_hex"]
        before=experiment.request(1,"get_payment_status",tx_id_hex=child_id)
        need(before.get("status") != "CHECKPOINTED","RECOVERY_COMMITTED_DURING_NONQUORATE_STALL")
        measured("native_communication_healed",experiment.heal_checkpoint)
        deadline=min(workload_end,time.monotonic()+240); sid=None
        while time.monotonic()<deadline:
            work=experiment.request(1,"get_recovery_work",after_seal_id_hex=None,limit=8)
            for row in work["work"]:
                raw=base64.b64decode(row["payment_b64"],validate=True)
                if payment_id(raw)==child_id: sid=row["seal_id_hex"]; break
            if sid is not None:
                if time.monotonic() >= deadline:
                    result.setdefault("post_cutoff_data",[]).append(dict(stage="committed_seal",seal_id_hex=sid,timely=False))
                    raise C.Refused("COMMITTED_SEAL_POST_CUTOFF_UNKNOWN_LATE")
                break
            time.sleep(.2)
        need(sid is not None,"ACTUAL_COMMITTED_SEAL_OBSERVATION_DEADLINE")
        measured("native_recovery_finality_temporarily_held_2",experiment.stop_engine,2)
        measured("native_recovery_finality_temporarily_held_3",experiment.stop_engine,3)
        measured("original_native0_rejoined",experiment.restart_index,0)
        prior=experiment.request(1,"get_payment_status",tx_id_hex=child_id)
        need(prior.get("status") != "CHECKPOINTED","DRIVER_LOSS_TOO_LATE")
        service_pids=[]
        for value_pid in Path(f"/proc/{first.pid}/task/{first.pid}/children").read_text().split():
            pid=int(value_pid)
            if Path(f"/proc/{pid}/exe").resolve(strict=True)==image:
                fields=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
                service_pids.append(dict(pid=pid,start_ticks=fields[19],executable_sha256=role["sha256"]))
        need(len(service_pids)==1,"EXACT_RUST_RUNTIME_SERVICE_IDENTITY")
        killed=time.monotonic_ns(); os.killpg(first.pid,signal.SIGKILL); first.wait(timeout=10)
        result["runtime_process_death"]=dict(signal="SIGKILL",epoch=0,process_group=first.pid,exit_code=first.returncode,
            actual_rust_service=service_pids[0],signal_monotonic_ns=killed,original_state_retained=True)
        measured("original_native_driver1_lost",experiment.stop_indices,[1])
        second=start(1); wait_file("runtime-ready-1.json",second)
        measured("retained_native_quorum023_restarted",experiment.restart_pair)
        mark("successor.json","native_driver_loss_and_runtime_restart_observed")
        wallet=wait_file("wallet-complete.json",second,1800)
        need(time.monotonic()<workload_end,"B1_WORKLOAD_DEADLINE_UNKNOWN")
        second.wait(timeout=min(150,workload_end-time.monotonic()))
        need(second.returncode==0,"RUNTIME_WALLET_OBSERVATION_FAILED")
        experiment.deadline=final_end
        need(measured("all_four_original_validators_rejoined",run.start)["ready"],"FOUR_ORIGINAL_VALIDATORS_REJOIN_REQUIRED")
        logs=C.directory(output/"signed-replay")
        seconds=min(FINAL_REPLAY,final_end-time.monotonic())
        need(seconds>0,"B1_FINAL_REPLAY_RESERVE_EXHAUSTED")
        verified=C.command([sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"verify","--run-dir",str(run.path)],logs,"four-signed-replays",seconds,result["commands"])
        result["signed_replay"]=verified
        history=dict(history=str(run.path/verified["evidence"]/"v000"),height=verified["height"])
        context,context_path=experiment.fixture("context",**history)
        selection,selection_path=experiment.fixture("seal",seal_id_hex=sid,**history)
        def evidence_pin(path):
            return dict(path=str(path),sha256=C.digest(path))
        result["finalization_handoff"]=dict(wallet=evidence_pin(output/"wallet-complete.json"),
            seal_id_hex=sid,context=evidence_pin(context_path),selection=evidence_pin(selection_path))
        result["monetary_census"]=signed_census(run,verified,wallet,sid,context,selection,value["funded_atomic"])
        result.update(status="CANDIDATE_RUNTIME_RECOVERY_OBSERVED",signed_replay=verified,
            original_driver_loss=True,automatic_scheduler=True,controller_wallet_decisions=0)
    except BaseException as error:
        result["status"]="FAIL"
        result["failure_code"]=str(error) if isinstance(error,C.Refused) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}",str(error)) else "B1_RECOVERY_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
        # Preserve the original workload failure, but still close the available
        # signed state inside the declared finalization reserve. An incomplete
        # wallet outcome remains unknown; replay alone cannot settle it.
        try:
            for _,service,*_ in services:
                C.stop_group(service,10)
            need(experiment is not None,"B1_NO_NATIVE_FINALIZATION_CONTEXT")
            experiment.deadline=final_end
            # The partition may still be active at the original failure. Restore
            # only the declared native transport cuts, idempotently; the one-use
            # successful-workload heal receipt must not be emitted a second time.
            need(experiment.proxies is not None,"B1_NO_NATIVE_FINALIZATION_PROXY")
            for operator in ("v000","v003"):
                need(experiment.proxies.set_isolated(operator,False)["edges"]==6,
                     "B1_FAILURE_FINAL_NATIVE_EDGE_RESTORE")
            need(run.start()["ready"],"B1_FAILURE_FINAL_REJOIN_NOT_READY")
            failure_logs=C.directory(output/"failure-signed-replay")
            seconds=min(FINAL_REPLAY,final_end-time.monotonic())
            need(seconds>0,"B1_FAILURE_FINAL_REPLAY_RESERVE_EXHAUSTED")
            result["signed_replay"]=C.command([sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"verify","--run-dir",str(run.path)],failure_logs,"four-signed-replays",seconds,result["commands"])
            result["monetary_outcome"]=None
            result["monetary_outcome_reason"]="WORKLOAD_FAILED_WALLET_CENSUS_NOT_ESTABLISHED"
        except BaseException:
            result["finalization_failure_code"]="B1_FAILURE_FINAL_SIGNED_REPLAY_UNAVAILABLE"
    finally:
        signal.alarm(CLEANUP)
        cleanup_failures=[]
        def cleanup_step(stage, function, *arguments):
            try: return function(*arguments)
            except BaseException:
                cleanup_failures.append(stage)
                return None
        try:
            for epoch,child,stdout,stderr,timing in services:
                cleanup_step(f"runtime_epoch_{epoch}_stop_reap",C.stop_group,child,10)
                def receipt():
                    return dict(label=f"runtime-epoch-{epoch}",exit_code=child.returncode,
                        stdout_sha256=C.digest(stdout),stderr_sha256=C.digest(stderr),resource_time_sha256=C.digest(timing),
                        resource_scope="time(1) inclusive CPU and maximum child RSS; not aggregate peak")
                observed=cleanup_step(f"runtime_epoch_{epoch}_receipt",receipt)
                if observed is not None: result["commands"].append(observed)
            cleanup_step("native_stop",run.stop)
            if "native_stop" in cleanup_failures:
                # The maintained stop may fail on one identity/receipt. Keep
                # authenticating each remaining owned record independently;
                # never let that first exception strand all other validators.
                records=cleanup_step("native_fallback_records",run.processes)
                if records is not None:
                    for index,record in enumerate(records):
                        cleanup_step(f"native_fallback_record_{index}",run.terminate,record)
                    cleanup_step("native_fallback_record_save",run.save_processes,records)
                    cleanup_step("native_guarded_stop_retry",run.stop)
            cleanup_step("native_reap",C.reap_daemons,run)
            def no_native_left():
                need(not any(run.check_process(row) for row in run.processes()),"OWNED_NATIVE_PROCESS_REMAINS")
            cleanup_step("native_empty_check",no_native_left)
        finally:
            # Evidence/hash errors and earlier process cleanup errors cannot
            # skip proxy closure. Snapshot and close are independent stages.
            if experiment is not None and experiment.proxies is not None:
                counters=cleanup_step("native_proxy_snapshot",experiment.proxies.snapshot)
                if counters is not None: result["native_proxy_counters"]=counters
                cleanup_step("native_proxy_close",experiment.proxies.close)
            signal.alarm(0)
        if cleanup_failures:
            result.update(status="FAIL",cleanup="FAILED",cleanup_failure_stages=cleanup_failures)
        else: result["cleanup"]="STOPPED_REAPED"
        if experiment is not None: result["commands"].extend(experiment.commands)
        atomic_new(output/"result.json",result)
    return {key:result[key] for key in ("status","arm","cell","attempt_id","cleanup")}

def main():
    parser=argparse.ArgumentParser(description=__doc__); commands=parser.add_subparsers(dest="command",required=True)
    item=commands.add_parser("plan")
    for name in ("run-dir","ipc-dir","plan-out"): item.add_argument("--"+name,required=True,type=Path)
    for name in ("runtime-build","fault-build","candidate-build","attempt-id"): item.add_argument("--"+name,required=True)
    item.add_argument("--phase",choices=("G4","G5"),default="G5")
    for name in ("prepare","execute","preflight"):
        item=commands.add_parser(name)
        item.add_argument("--plan",type=Path,required=True); item.add_argument("--attempt-ledger",type=Path,required=True)
        if name in ("execute","preflight"): item.add_argument("--driver-plan",type=Path,required=True)
        if name=="execute": item.add_argument("--parent-netns",required=True)
    args=parser.parse_args(); os.umask(0o077)
    if args.command=="plan":
        value=declaration(args); atomic_new(path_under_local(args.plan_out),value)
        result=dict(status="NOT_RUN",plan_sha256=C.digest(args.plan_out),native_started=False)
    elif args.command=="prepare": result=prepare(args)
    elif args.command=="preflight":
        preflight(args,driver=True); result=dict(status="NOT_RUN",preflight="PASS",native_started=False)
    else: result=execute(args)
    print(json.dumps(result,sort_keys=True,allow_nan=False)); return int(result.get("status")=="FAIL")

if __name__=="__main__":
    try: raise SystemExit(main())
    except (C.Refused,OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(dict(status="BLOCKED",failure_code="B1_RECOVERY_PREFLIGHT_REFUSED")),file=sys.stderr)
        raise SystemExit(1)
