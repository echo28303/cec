#!/usr/bin/env python3
"""B1 healthy n9: explicit preparation, one bounded run, retained evidence.

Never initialize a network. The primary prospectively charges and initializes
one exact plan. Preparation allocates every address before any runtime writer.
Execution uses the actual persistent Rust producer, including genuine held M4
proofs. Native replay is the monetary oracle; late effects never promote timing.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import ctypes
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import statistics
import subprocess
import sys
import time
import tomllib

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
SCHEMA = "cec-llwr-runtime-healthy-plan-v1"
ROLE = "llwr_runtime_benchmark"
DRIVER = "crates/cec-wallet/examples/llwr_runtime_benchmark.rs"
DESCRIPTOR = "crates/cec-lab/examples/llwr_descriptor_preflight.rs"
# Prospective whole-run allowance includes cold preparation and signed census.
# Per-action, preparation, offer and drain windows remain independently fixed.
WHOLE, CLEANUP = 14400, 150
FINAL_VERIFY, FINAL_CENSUS, FINAL_PUBLICATION = 1800, 1200, 30
WORKLOAD_SECONDS = WHOLE - FINAL_VERIFY - FINAL_CENSUS - CLEANUP - FINAL_PUBLICATION
FROZEN = {
    "scripts/cec-llwr-benchmark.py": "b2e2923a9a014a4da1975697337270c317aaf8f0c15a99b5532d890faaf44256",
    "scripts/cec-llwr-baseline-continuation.py": "b41ae8b5b53ee0134262b12ba024b3aac06c94502a98824212b1793d6b4d242c",
}
HELPERS = ("scripts/cec-lab", "scripts/cec_artifacts.py", "scripts/cec-nsr.py",
           "scripts/cec-p1-native.py", "scripts/cec-contention-recovery.py", "scripts/cec-net-exec.py",
           "scripts/cec-scenarios.py", "tools/engine-observer/main.go",
           "artifacts/crypto-profile.json", "artifacts/crypto-lock.json", "artifacts/verification-key.bin",
           "artifacts/abci-observer-lock.json", "artifacts/abci-engine-lock.json")
TERMINALS = ("PASS", "LATE", "FAIL", "NOT_DISPATCHED", "UNKNOWN", "NOT_RUN")
HEX = re.compile(r"[0-9a-f]{64}")
SAFE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(relative, name):
    if relative in FROZEN and digest(ROOT / relative) != FROZEN[relative]:
        raise RuntimeError("FROZEN_HELPER_CHANGED")
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


b = load("scripts/cec-llwr-benchmark.py", "llwr_candidate_baseline")
k = load("scripts/cec-llwr-baseline-continuation.py", "llwr_candidate_continuation")
need, Refused, encoded = b.need, b.Refused, b.encoded


def read(path, maximum=4 * 1024**2):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "BOUNDED_REGULAR_INPUT")
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "INPUT_BYTE_BOUND")
    return json.loads(raw, object_pairs_hook=b.pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))


def private(path, directory=False):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "CANONICAL_PRIVATE_PATH")
    info = path.lstat()
    need((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, "OWNER_PRIVATE_PATH")
    return path


def planned_path(path):
    path = Path(path).absolute()
    need(path != ROOT / ".local" and path.is_relative_to(ROOT / ".local")
         and path.parent.resolve(strict=True) == path.parent, "CANONICAL_IGNORED_PATH")
    return path


def atomic(path, value, replace=False):
    """Publish complete fsynced JSON; never expose partially written markers."""
    path = Path(path)
    temporary = path.parent / ("." + path.name + f".{os.getpid()}.new")
    b.write_new(temporary, value)
    try:
        if replace:
            need(not path.is_symlink(), "REPLACEMENT_SYMLINK")
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temporary.exists():
            temporary.unlink()


def cells():
    return [b.pilot_cell()] + b.healthy_cells()


def compiled_inventory():
    """Actual local Cargo closure, including new/untracked source modules."""
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    inherited = workspace.get("workspace", {}).get("dependencies", {})
    pending = [ROOT / "crates" / name for name in
               ("cec-wallet", "cec-lab", "cec-core", "cec-crypto", "cec-ledger", "cec-abci", "cec-network", "cec-node")]
    visited, names = set(), {"Cargo.toml", "Cargo.lock", DRIVER, DESCRIPTOR,
                             "crates/cec-wallet/examples/llwr_fixture_support/trust_inputs.rs"}
    while pending:
        package = pending.pop().resolve(strict=True)
        need(package.is_relative_to(ROOT) and package not in (ROOT, ROOT / "crates"), "LOCAL_COMPILED_SCOPE")
        if package in visited:
            continue
        visited.add(package)
        manifest = package / "Cargo.toml"
        names.add(str(manifest.relative_to(ROOT)))
        if (package / "build.rs").exists():
            names.add(str((package / "build.rs").relative_to(ROOT)))
        for path in (package / "src").rglob("*.rs"):
            need(path.is_file() and path.resolve(strict=True) == path and not path.is_symlink(), "SOURCE_SYMLINK")
            names.add(str(path.relative_to(ROOT)))
        declared = tomllib.loads(manifest.read_text())
        for table in [declared] + list(declared.get("target", {}).values()):
            for group in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, dependency in table.get(group, {}).items():
                    origin = package
                    if not isinstance(dependency, dict):
                        continue
                    if dependency.get("workspace") is True:
                        dependency, origin = inherited.get(name, {}), ROOT
                    if isinstance(dependency, dict) and "path" in dependency:
                        pending.append(origin / dependency["path"])
    for name in (".cargo/config", ".cargo/config.toml"):
        if (ROOT / name).exists():
            names.add(name)
    # Follow literal include_bytes!/include_str! inputs, including protected
    # profile/known-answer bytes and the generator's embedded maintained driver.
    # This is conservative for cfg(test) modules too; no Git-tracked-only gap.
    pending = [ROOT / name for name in names if name.endswith(".rs")]
    inspected = set()
    literal = re.compile(r'include_(?:bytes|str)!\s*\(\s*"([^"\\]+)"\s*\)',re.MULTILINE)
    while pending:
        source = pending.pop()
        if source in inspected: continue
        inspected.add(source)
        text = source.read_text()
        matches = list(literal.finditer(text))
        need(len(matches) == len(re.findall(r'include_(?:bytes|str)!\s*\(',text)),"UNRESOLVED_EMBEDDED_INPUT")
        for match in matches:
            input_path = (source.parent / match[1]).resolve(strict=True)
            need(input_path.is_relative_to(ROOT) and input_path.is_file(),"EMBEDDED_INPUT_SCOPE")
            name = str(input_path.relative_to(ROOT));names.add(name)
            if name.endswith(".rs"): pending.append(input_path)
    return {name: digest(ROOT / name) for name in sorted(names)}


def source_binding():
    return dict(compiled_source_sha256=compiled_inventory(),
                helper_sha256={name: digest(ROOT / name) for name in HELPERS},
                frozen_helpers_sha256=dict(FROZEN), controller_sha256=digest(__file__),
                pack_plan_sha256=digest(b.PACK / "benchmark-plan.json"),
                source_head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=30).decode().strip(),
                scope="Complete conservative local Rust/Cargo closure including untracked modules; exact candidate source claims checked independently")


def shape():
    network = b.network_plan()
    need(sum(int(x) for w in network["wallets"] for x in w["allocations_atomic"]) == 112514,
         "FUNDING_POPULATION_CHANGED")
    return dict(healthy_cells=b.healthy_cells(), pilot=b.pilot_cell(), network_plan=network,
                funded_atomic=112514, measured=1122, warmups=5, pilot_payments=2, expected_full_effects=1129,
                workers=dict(issuer=2, preparation=4, proof_threads_per_wallet=2),
                deadlines=dict(whole_seconds=WHOLE, cleanup_seconds=CLEANUP, preparation_seconds=7200,
                               workload_seconds=WORKLOAD_SECONDS, final_publication_seconds=FINAL_PUBLICATION,
                               action_seconds=300, drain_seconds=600, command_seconds=120,
                               final_verification_seconds=1800, native_census_seconds=1200),
                evidence_budgets=dict(event_file_bytes=1024**3,event_lines=2000000,event_line_bytes=256*1024,
                                      trace_bytes=128*1024**2,raw_files=20000,raw_bytes=4*1024**3,
                                      signed_files=73760,signed_total_bytes=9*1024**3,signed_height=4096),
                driver_schemas=dict(reference="cec-wallet-end-to-end-plan-v4", concurrent="cec-concurrent-load-plan-v5"))


def declaration(args):
    b.validate_spec(read(b.PACK / "benchmark-plan.json"))
    run, output, ipc = planned_path(args.run_dir), Path(args.output_dir).absolute(), planned_path(args.socket_root)
    need(output == run / "evidence/llwr-runtime-healthy" and not output.exists(), "FRESH_RUN_EVIDENCE_PATH")
    need(not ipc.exists() and len(str(ipc).encode()) <= 66, "FRESH_SHORT_SOCKET_ROOT")
    need(re.fullmatch(r"B1-N9-[0-9]{2}", args.attempt_id or ""), "FRESH_B1_N9_ID")
    for build in (args.runtime_build, args.auxiliary_build):
        need(HEX.fullmatch(build or ""), "EXACT_BUILD_REQUIRED")
    value = dict(schema=SCHEMA, goal="CEC-LLWR-v1.0", phase="G5", arm="B1", status="NOT_RUN",
                 attempt_id=args.attempt_id, run_directory=str(run), output_directory=str(output),
                 socket_root=str(ipc), runtime_build=args.runtime_build, auxiliary_build=args.auxiliary_build,
                 source_binding=source_binding(), **shape())
    value["network_plan_sha256"] = hashlib.sha256(encoded(value["network_plan"])).hexdigest()
    value["descriptor_preflight"] = dict(schema="cec-llwr-descriptor-preflight-v1",
        fixture_source_sha256=digest(ROOT / "crates/cec-lab/examples/llwr_descriptor_preflight.rs"),
        network_plan_sha256=value["network_plan_sha256"],
        required_scope="OFFLINE_COMPONENT_DESCRIPTOR_ADMISSION_NOT_NATIVE_INITIALIZATION")
    value["limitations"] = [f"Whole {WHOLE}-second cap includes cold preparation and signed census; original action/offer/drain windows and denominators remain fixed.",
        "Observed unsigned tips are data; only actual native verification/private witnesses establish completion.",
        "Local Accepted is separate from observed validator admission. Stage clock intervals remain bounds.",
        "B1 actor observation architecture differs from the baseline. Shared crypto intervals overlap and are not summed."]
    return value


def ledger_check(value, ledger, plan_sha, charged=False):
    need(ledger.get("goal") == "CEC-LLWR-v1.0" and ledger.get("current_phase") == value["phase"], "LEDGER_CURRENT_GOAL_PHASE")
    rows = ledger.get("attempts")
    need(type(rows) is list and len(rows) <= 28, "FINITE_NATIVE_BUDGET")
    identities = [r.get("attempt_id") for r in rows]
    need(all(type(x) is str and x for x in identities) and len(set(identities)) == len(identities), "UNIQUE_ATTEMPTS")
    kinds = Counter(r.get("kind") for r in rows)
    need(set(kinds) <= {"fresh_initialization", "retained_continuation"}
         and kinds["fresh_initialization"] <= 12 and kinds["retained_continuation"] <= 16, "SEPARATE_NATIVE_BUDGETS")
    need(ledger.get("budget", {}).get("max_fresh_network_initializations") == 12
         and ledger.get("budget", {}).get("max_retained_network_continuations") == 16, "BUDGET_LIMITS")
    matches = [r for r in rows if r["attempt_id"] == value["attempt_id"]]
    if matches or charged:
        need(len(matches) == 1, "PROSPECTIVE_ATTEMPT_REQUIRED")
        row = matches[0]
        need(row["kind"] == "fresh_initialization" and row.get("end") is None
             and row.get("state_identity", {}).get("run_directory") == value["run_directory"]
             and row.get("prospective_plan", {}).get("plan_sha256") == plan_sha
             and row.get("prospective_plan", {}).get("network_plan_sha256") == value["network_plan_sha256"], "EXACT_PROSPECTIVE_ROW")
        need(row.get("outcome") == "INITIALIZER_INVOKED" if charged else
             row.get("outcome") in ("NOT_RUN", "INITIALIZER_INVOKED"), "CHARGED_FRESH_INITIALIZATION_REQUIRED")
        if charged:
            need(row.get("budget_consumed") is True and row.get("start") is not None, "INITIALIZER_PRECHARGE_REQUIRED")
    return dict(fresh_initializations=kinds["fresh_initialization"], retained_continuations=kinds["retained_continuation"],
                planned_row_present=bool(matches), execution_authorized=False)


def provenance(bundle, required):
    pins = bundle.get("provenance", {}).get("source_manifest", bundle.get("provenance", {}).get("source_files_sha256"))
    need(type(pins) is dict and len(pins) <= 16384
         and all(pins.get(name) == pin for name, pin in required.items()), "COMPLETE_COMPILED_PROVENANCE_REQUIRED")
    for name, pin in pins.items():
        need(type(name) is str and not Path(name).is_absolute() and ".." not in Path(name).parts
             and type(pin) is str and HEX.fullmatch(pin), "SOURCE_MANIFEST_SHAPE")
        path = ROOT / name
        need(path.is_file() and path.resolve(strict=True) == path and digest(path) == pin, "CLAIMED_SOURCE_CHANGED")


def descriptor_role_binding(receipt, auxiliary):
    role = auxiliary.get("roles",{}).get("llwr_descriptor_preflight")
    need(role is not None and receipt.get("executable_sha256") == role["sha256"],
         "DESCRIPTOR_RECEIPT_EXACT_QUALIFIED_ROLE")


def preflight(args, initialized=False, prepared=False, inner=False):
    private(args.plan)
    value = read(args.plan)
    need(value.get("schema") == SCHEMA and value.get("arm") == "B1" and value.get("phase") == "G5"
         and value.get("goal") == "CEC-LLWR-v1.0" and value.get("status") == "NOT_RUN"
         and re.fullmatch(r"B1-N9-[0-9]{2}",value.get("attempt_id", "")), "CANDIDATE_PLAN_REQUIRED")
    for key, expected in shape().items():
        need(value.get(key) == expected, "CANONICAL_WORKLOAD_CHANGED")
    need(value["source_binding"] == source_binding(), "SOURCE_CLOSURE_CHANGED")
    need(value["network_plan_sha256"] == hashlib.sha256(encoded(value["network_plan"])).hexdigest(), "NETWORK_PLAN_HASH")
    descriptor_receipt = read(private(args.descriptor_preflight))
    b.check_descriptor_preflight(value, descriptor_receipt)
    ledger = ledger_check(value, read(private(args.attempt_ledger)), digest(args.plan), charged=initialized) if args.attempt_ledger.exists() else None
    need(not initialized or ledger is not None, "INITIALIZER_LEDGER_REQUIRED")
    artifacts = load("scripts/cec_artifacts.py", "llwr_healthy_artifacts")
    store = artifacts.Store(ROOT / ".local/artifact-store")
    bundles = [store.select(value[name])[1] for name in ("runtime_build", "auxiliary_build")]
    runtime, auxiliary = bundles
    descriptor_role_binding(descriptor_receipt,auxiliary)
    need({"wallet", "driver", "artifact_helper", "node", "engine", "helper", "generator", "engine_guard", "scenario"} <= set(runtime["roles"]), "PRODUCTION_RUNTIME_ROLES")
    need(ROLE in auxiliary["roles"], "REAL_RUNTIME_PRODUCER_ROLE")
    required = value["source_binding"]["compiled_source_sha256"]
    provenance(runtime, {n:p for n,p in required.items() if n not in (DRIVER,DESCRIPTOR)})
    provenance(auxiliary, required)
    for role, source in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(runtime["roles"][role]["sha256"] == digest(ROOT / source), "MAINTAINED_HELPER_ROLE")
    run_path = Path(value["run_directory"])
    need(run_path.absolute() == run_path and run_path.parent.resolve(strict=True) == run_path.parent
         and run_path.is_relative_to(ROOT / ".local"), "CANONICAL_RUN")
    run = None
    if run_path.exists():
        private(run_path, True)
        for name in ("input-plan.json", "normalized-plan.json"):
            need(read(run_path / name) == value["network_plan"], "INITIALIZED_INVENTORY_ENVELOPE_CHANGED")
        lab = load("scripts/cec-lab", "llwr_healthy_lab")
        run = lab.Run(run_path)
        need(run.processes() == [], "NEVER_STARTED_RUN_REQUIRED")
        manifest = run.manifest
        need(manifest["schema"] == "cec-lab-manifest-v0" and manifest["mode"] == "cec"
             and len(manifest["validators"]) == 9 and manifest["resources"] == b.RESOURCES, "ACTUAL_N9_MANIFEST")
        for role, pin in runtime["roles"].items():
            need(manifest["binaries"].get(role, {}).get("sha256") == pin["sha256"], "INITIALIZED_RUNTIME_ROLE_CHANGED")
        configs = set()
        for wallet in value["network_plan"]["wallets"]:
            path = run_path / "wallet-configs" / (wallet["name"] + ".json")
            private(path)
            config = read(path)
            need(manifest["immutable_files_sha256"].get(str(path.relative_to(run_path))) == digest(path)
                 and config.get("proof_threads", 2) == 2, "CONFIG_SOURCE_PIN")
            pair = tuple(config[name] for name in ("wallet_dir", "keyring_dir"))
            need(pair not in configs, "INDEPENDENT_WALLET_POPULATIONS")
            configs.add(pair)
            for name in ("wallet_dir", "keyring_dir"):
                need(Path(config[name]).is_relative_to(run_path), "ORIGINAL_PRIVATE_STATE_REQUIRED")
                private(config[name], True)  # Metadata only, never inspect contents.
            for name in ("engine_genesis_file", "native_observer", "crypto_profile", "crypto_lock", "verification_key", "cargo_lock"):
                trust = Path(config[name])
                need(trust.is_relative_to(run_path) and trust.resolve(strict=True) == trust, "CONFIG_TRUST_CONTEXT_PIN")
                if name == "native_observer":
                    helper = manifest["binaries"]["helper"]
                    helper_file = Path(helper["file"])
                    need(not helper_file.is_absolute() and all(p not in ("", ".", "..") for p in helper["file"].split("/"))
                         and str(run_path / helper_file) == str(trust)
                         and HEX.fullmatch(helper["sha256"]) and helper["sha256"] == digest(trust), "CONFIG_TRUST_CONTEXT_PIN")
                else:
                    need(manifest["immutable_files_sha256"].get(str(trust.relative_to(run_path))) == digest(trust), "CONFIG_TRUST_CONTEXT_PIN")
        marker = run_path / "LLWR-B1-HEALTHY-PHASE.json"
        need(not marker.exists(), "HEALTHY_PHASE_ALREADY_STARTED")
    need(not initialized or run is not None, "EXPLICIT_INITIALIZED_RUN_REQUIRED")
    output, ipc = Path(value["output_directory"]), Path(value["socket_root"])
    need(output == run_path / "evidence/llwr-runtime-healthy" and ipc.is_relative_to(ROOT / ".local")
         and len(str(ipc).encode()) <= 66, "EVIDENCE_SOCKET_SCOPE")
    if prepared:
        validate_prepared(value, args.plan, run)
        private(ipc, True)
        need(all(not (ipc / c["id"]).exists() for c in cells()), "RUNTIME_SOCKET_EPOCH_ALREADY_USED")
    elif initialized:
        need(not output.exists() and not ipc.exists(), "PREPARATION_ALREADY_ATTEMPTED")
    if not inner:
        common = load("scripts/cec-contention-recovery.py","llwr_candidate_host")
        common.host_preflight()
        nsr = load("scripts/cec-nsr.py","llwr_candidate_quiet")
        nsr.require_formal_quiet(store,bundles)
    return value, store, runtime, auxiliary, run


def prepare_all(value, run, output, provider):
    """No runtime driver is callable here; global cache covers all populations."""
    cache, pins = {}, {}
    def address(config):
        key = str(config)
        if key not in cache:
            cache[key] = provider(config)
        return cache[key]
    for cell in cells():
        directory = output / cell["id"]
        directory.mkdir(mode=0o700)
        plans = directory / "plans"
        plans.mkdir(mode=0o700)
        reference = b.reference_plan(cell, run.path, run.manifest["run_id"], run.manifest_hash, plans, address)
        reference_path = plans / "reference-plan.json"
        atomic(reference_path, reference)
        paths = [reference_path] + sorted((plans / "requests").glob("*.json"))
        if cell["cell"] in ("M3", "M4"):
            concurrent_path = plans / "concurrent-plan.json"
            atomic(concurrent_path, b.concurrent_plan(cell, reference_path))
            paths.append(concurrent_path)
        pins.update({str(path.relative_to(output)):digest(path) for path in paths})
    return pins


def validate_prepared(value, plan_path, run):
    output = private(value["output_directory"], True)
    marker = read(private(output / "preparation-once.json"))
    need(marker["plan_sha256"] == digest(plan_path) and marker["manifest_sha256"] == run.manifest_hash, "PREPARATION_ONCE_BINDING")
    receipt = read(private(output / "prepared.json"))
    need(receipt.get("schema") == "cec-llwr-b1-prepared-v1" and receipt.get("status") == "PREPARED"
         and receipt["plan_sha256"] == digest(plan_path) and receipt["manifest_sha256"] == run.manifest_hash,
         "COMPLETE_PREPARATION_REQUIRED_NO_RETRY")
    pins = receipt["files_sha256"]
    expected_names, addresses = set(), {}
    for cell in cells():
        plans = output / cell["id"] / "plans"
        reference = read(plans / "reference-plan.json")
        need(reference["schema"] == value["driver_schemas"]["reference"]
             and reference["run_directory"] == str(run.path) and reference["run_id"] == run.manifest["run_id"]
             and reference["run_manifest_sha256"] == run.manifest_hash
             and reference["output_directory"] == str(plans / "trace") and not (plans / "trace").exists(), "FRESH_EXACT_REFERENCE_PLAN")
        need(len(reference["actions"]) == len(cell["actions"]), "PREPARED_ACTION_POPULATION")
        # Reconstruct using retained request addresses without opening any wallet.
        def retained(config):
            row = next(a for a in reference["actions"] if a["recipient_config"] == str(config))
            return read(row["request_file"])["address"]
        requests = []
        for index, (action, expected) in enumerate(zip(reference["actions"], cell["actions"])):
            request = plans / "requests" / f"{index:04}.json"
            need(action == dict(sample=expected["sample"], sender_config=str(run.path / f"wallet-configs/{expected['sender']}.json"),
                 recipient_config=str(run.path / f"wallet-configs/{expected['recipient']}.json"), request_file=str(request),
                 deadline_seconds=300, depends_on=expected["depends_on"]), "PREPARED_ACTION_BINDING")
            data = read(request)
            need(set(data) == {"address", "amount"} and type(data["amount"]) is int
                 and data["amount"] == expected["amount"] and type(data["address"]) is str and 1 <= len(data["address"]) <= 4096
                 and data["address"] == retained(Path(action["recipient_config"])), "PRIVATE_REQUEST_BINDING")
            recipient = action["recipient_config"]
            need(recipient not in addresses or addresses[recipient] == data["address"],"GLOBAL_RECIPIENT_ADDRESS_ASSIGNMENT")
            addresses[recipient] = data["address"]
            requests.append(request)
        canonical = dict(schema="cec-wallet-end-to-end-plan-v4",run_directory=str(run.path),run_id=run.manifest["run_id"],
            run_manifest_sha256=run.manifest_hash,output_directory=str(plans / "trace"),poll_interval_ms=1000,
            max_polls_per_action=300,artifact_timeout_ms=2000,max_exact_retries=2,drain_seconds=600,actions=reference["actions"])
        if "serial_completion_seconds" in cell:
            canonical["serial_completion_seconds"] = cell["serial_completion_seconds"]
        need(reference == canonical, "REFERENCE_RESOURCE_BUDGET_CHANGED")
        paths = [plans / "reference-plan.json"] + requests
        if cell["cell"] in ("M3", "M4"):
            path = plans / "concurrent-plan.json"
            need(read(path) == b.concurrent_plan(cell, plans / "reference-plan.json"), "EXACT_V5_WORKLOAD")
            paths.append(path)
        for path in paths:
            relative = str(path.relative_to(output)); expected_names.add(relative)
            private(path)
            need(pins.get(relative) == digest(path), "PREPARED_INPUT_CHANGED")
    need(set(pins) == expected_names, "COMPLETE_PREPARED_INPUT_CENSUS")
    return receipt


def prepare(args):
    value, _, runtime, _, run = preflight(args, initialized=True)
    output = b.private_directory(Path(value["output_directory"]), create=True)
    atomic(output / "preparation-once.json", dict(schema="cec-llwr-b1-preparation-once-v1", status="ATTEMPTED_NO_AUTORETRY",
        plan_sha256=digest(args.plan), manifest_sha256=run.manifest_hash))
    b.private_directory(Path(value["socket_root"]), create=True)
    common = load("scripts/cec-contention-recovery.py", "llwr_healthy_address_lifecycle")
    logs = output / "address-logs"; logs.mkdir(mode=0o700)
    records = []
    wallet = run.path / run.manifest["binaries"]["wallet"]["file"]
    need(digest(wallet) == runtime["roles"]["wallet"]["sha256"], "EXACT_ADDRESS_CLI")
    with (run.path / "wallet-benchmark.lock").open("a+b") as lease:
        fcntl.flock(lease.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        def provider(config):
            data = b.supervised_command(common, [str(wallet), "address", "--config", str(config)], logs,
                "address-" + str(len(records)), 120, records, parse_json=True)
            need(type(data) is dict and type(data.get("address")) is str, "ACTUAL_ADDRESS_SETUP_FAILED")
            return data["address"]
        try:
            pins = prepare_all(value, run, output, provider)
            atomic(output / "prepared.json", dict(schema="cec-llwr-b1-prepared-v1",status="PREPARED",
                plan_sha256=digest(args.plan),manifest_sha256=run.manifest_hash,files_sha256=pins,
                address_commands_sha256=hashlib.sha256(encoded(records)).hexdigest(),all_prepared_before_runtime_open=True))
        finally:
            atomic(output / "address-commands.json", records)
    return dict(status="NOT_RUN",preparation="PREPARED",measured=1122,native_started=False)


def timely(row):
    return (row.get("status") == "PASS" and row.get("timely") is True
            and row.get("observed_in_late_census") is not True
            and row.get("checkpointed") is True and row.get("spendable") is True
            and type(row.get("finished_ns")) is int and type(row.get("deadline_ns")) is int
            and row["finished_ns"] <= row["deadline_ns"])


def validate_trace(cell, trace, reference_sha, concurrent_sha, manifest_sha, executable_sha):
    need(trace.get("schema") == "cec-llwr-runtime-healthy-trace-v1" and trace.get("arm") == "B1"
         and trace.get("cell") == cell["cell"] and trace.get("status") in ("PASS", "FAIL"), "PRODUCER_TRACE_SCHEMA")
    bind = trace["binding"]
    need(bind["schema"] == "cec-llwr-runtime-benchmark-binding-v1" and bind["arm"] == "B1" and bind["cell"] == cell["cell"]
         and bind["reference_plan_sha256"] == reference_sha and bind["concurrent_plan_sha256"] == concurrent_sha
         and bind["manifest_sha256"] == manifest_sha and bind["adapter_sha256"] == executable_sha
         and bind["late_census_never_promotes_timely_status"] is True
         and bind["action_seconds"] == 300 and bind["drain_seconds"] == 600
         and bind["runtime_retained"] == (cell["cell"] == "M2"), "ACTUAL_PRODUCER_BINDING")
    need(bind["per_admitted_wallet_proof_threads"] == 2
         and bind["status_poll_interval_ms"] == 1000 and bind["recipient_poll_interval_ms"] == 1000
         and bind["max_polls_per_action_per_role"] == 300 and bind["reference_artifact_timeout_ms"] == 2000
         and bind["late_census_polls_per_original_per_role_max"] == 600
         and bind["serial_completion_seconds"] == cell.get("serial_completion_seconds")
         and bind["active_actor_limit"] == (6 if cell["cell"] == "M2" else 3 if cell["cell"] in ("M3","M4") else 2),
         "ACTUAL_DRIVER_TIMEOUT_OBSERVATION_BINDING")
    if cell["cell"] in ("M3", "M4"):
        need(bind["active_sender_limit"] == 2 and bind["actual_sender_proof_jobs_bound"] == 2
             and bind["m4_preparation_workers"] == 4 and bind["arrival_interval_ms"] == 250
             and bind["offered_interval_ms"] == cell["offered_interval_ms"], "ACTUAL_BULK_RESOURCE_BINDING")
        if cell["cell"] == "M4":
            need(bind["m4_preparation_shared_rayon_pool_width"] == 4, "ACTUAL_M4_SHARED_POOL")
    rows = trace["observations"]
    need(type(rows) is list and len(rows) == len(cell["actions"]), "TRACE_COMPLETE_DENOMINATOR")
    expected = sum(a["sample"] == "measured" for a in cell["actions"])
    need(trace["measured_denominator"] == expected, "MEASURED_DENOMINATOR")
    for index, (row, action) in enumerate(zip(rows,cell["actions"])):
        need(row["index"] == index and row["sample"] == action["sample"] and row["status"] in TERMINALS[:-1], "TRACE_ACTION_PARTITION")
        for key in ("dispatched", "admitted"):
            need(row.get(key) is None or type(row[key]) is bool, "OBSERVATION_TRISTATE")
        need(row.get("tx_id_hex") is None or HEX.fullmatch(row["tx_id_hex"]), "PRIVATE_TRANSACTION_ID_SHAPE")
        need(row["status"] != "PASS" or timely(row), "FALSE_TIMELY_COMPLETION")
        need(row.get("error_code") is None or type(row["error_code"]) is str,"FIXED_SAFE_ERROR_FIELD")
        for interval in row.get("offset_intervals_ns", {}).values():
            need(interval is None or (type(interval) is list and len(interval) == 2
                 and all(type(x) is int and x >= 0 for x in interval) and interval[0] <= interval[1]), "ACTUAL_STAGE_INTERVAL_BOUNDS")
    need(trace["measured_timely_spendable"] == sum(timely(r) for r in rows if r["sample"] == "measured"), "TRACE_TIMELY_COUNT")
    return rows


def event_population(path):
    allowed = {"late_verified_checkpoint","late_owned_recipient_witness","post_cutoff_recipient_data",
               "post_cutoff_original_status","post_cutoff_receipt_unobserved","fixed_drain_ended_before_cleanup",
               "serial_actions_ended_late_drain_started","serial_late_drain_ended_before_cleanup",
               "fixed_offer_window_started","fixed_offer_window_ended","actual_dispatch_observed","validator_admission_observed"}
    counts, total, lines = Counter(),0,0
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
        need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),"REGULAR_EVENT_EVIDENCE")
        while raw := stream.readline(256*1024+1):
            total += len(raw);lines += 1
            need(len(raw) <= 256*1024 and total <= 1024**3 and lines <= 2000000
                 and raw.endswith(b"\n"),"COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL")
            row = json.loads(raw,object_pairs_hook=b.pairs)
            need(row.get("schema") == "cec-llwr-runtime-event-v1","FINAL_EVENT_SCHEMA")
            if row.get("stage") in allowed: counts[row["stage"]] += 1
    return {stage:counts[stage] for stage in sorted(allowed)}


def population(rows, sample, planned):
    selected = [r for r in rows if r["sample"] == sample]
    need(len(selected) == planned, "POPULATION_DENOMINATOR")
    terminal = {name:sum(r["status"] == name for r in selected) for name in TERMINALS}
    need(sum(terminal.values()) == planned, "DISJOINT_TERMINAL_PARTITION")
    lifecycles = {key:dict(observed_true=sum(r.get(key) is True for r in selected),
        observed_false=sum(r.get(key) is False for r in selected),unknown=sum(r.get(key) is None for r in selected))
        for key in ("constructed", "offered", "local_admitted", "dispatched", "admitted", "authenticated_final", "checkpointed", "spendable")}
    elapsed = [r["finished_ns"]-r["started_ns"] for r in selected if timely(r) and type(r.get("started_ns")) is int]
    intervals = {}
    for stage in ("first_dispatch", "admission", "constructed_durable", "authenticated_final"):
        spans = [r.get("offset_intervals_ns", {}).get(stage) for r in selected]
        spans = [span for span in spans if span is not None]
        intervals[stage] = dict(observed=len(spans),driver_origin_bounds_ns=spans,
            explanation="Bounds retain backend clock origin uncertainty; no midpoint or summed shared work")
    return dict(planned=planned,terminal_partition=terminal,lifecycle_counts_overlap=True,lifecycle=lifecycles,
        timely_spendable=sum(timely(r) for r in selected),late_spendable=sum(r["status"] == "LATE" and r.get("spendable") is True for r in selected),
        timely_elapsed_ns=dict(samples=elapsed,median=None if not elapsed else statistics.median(elapsed)),stage_intervals=intervals,
        unavailable_work_counters=None,unavailable_work_reason="No comparable exclusive production work-counter instrumentation")


def blank_rows(cell):
    return [dict(index=i,sample=a["sample"],status="NOT_RUN",tx_id_hex=None) for i,a in enumerate(cell["actions"])]


def partial_rows(cell, directory):
    """Interrupted journal projections are DATA, never timely completion.

    A final trace is preferred. A private event tail can retain exact IDs when
    its producer supplies them. If the bytes cannot establish every association,
    final native census refuses unaccounted effects rather than inventing IDs.
    """
    initial = directory / "plans/trace/initial-trace.json"
    rows = read(initial,128*1024**2)["observations"] if initial.exists() else blank_rows(cell)
    need(len(rows) == len(cell["actions"]),"PARTIAL_TRACE_DENOMINATOR")
    for row in rows:
        row.update(status="UNKNOWN",timely=None)
    journal = directory / "plans/trace/events.jsonl"
    if not journal.exists():
        return rows
    total, count = 0, 0
    with os.fdopen(os.open(journal,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode),"REGULAR_JOURNAL_REQUIRED")
        while raw := stream.readline(256*1024+1):
            total += len(raw);count += 1
            need(len(raw) <= 256*1024 and total <= 1024**3 and count <= 2000000,"BOUNDED_EVENT_JOURNAL")
            if not raw.endswith(b"\n"):
                break  # Interrupted incomplete frame remains unobserved.
            event = json.loads(raw,object_pairs_hook=b.pairs)
            need(event.get("schema") == "cec-llwr-runtime-event-v1","PRIVATE_EVENT_SCHEMA")
            index = event.get("index")
            need(type(index) is int and index >= 0,"PRIVATE_EVENT_INDEX")
            if index >= len(rows):
                continue  # Producer's usize::MAX denotes whole-cell events.
            row, stage, detail = rows[index],event["stage"],event["detail"]
            if isinstance(detail,dict):
                tx = detail.get("transaction_id_hex")
                if tx is not None:
                    need(type(tx) is str and HEX.fullmatch(tx)
                         and row.get("tx_id_hex") in (None,tx),"PARTIAL_ID_ASSOCIATION")
                    row["tx_id_hex"] = tx
            if stage == "user_action":
                row.update(started_ns=event["offset_ns"],offered=True)
            if stage == "actual_dispatch_observed": row["dispatched"] = True
            if stage == "validator_admission_observed": row["admitted"] = True
            if stage == "locally_admitted": row["local_admitted"] = True
            if stage in ("constructed_durable_observed","proof_held","released"): row["constructed"] = True
    return rows


def retain_unfinished(result, output):
    for cell in cells():
        if any(row["id"] == cell["id"] for row in result["cells"]):
            continue
        directory = output / cell["id"]
        started = (directory / "logs/driver.stdout").exists()
        rows = partial_rows(cell,directory) if started else blank_rows(cell)
        path = directory / "private-observations.json"
        if not path.exists(): atomic(path,rows)
        result["cells"].append(dict(id=cell["id"],status="UNKNOWN" if started else "NOT_RUN",
            included_in_healthy=cell["cell"] != "PILOT",
            measured=population(rows,"measured",sum(a["sample"] == "measured" for a in cell["actions"])),
            warmup=population(rows,"warmup",sum(a["sample"] == "warmup" for a in cell["actions"]))))


def monetary_census(value, observed, verified, native_ids, generated):
    """Pure accounting over independently authenticated Ledger results and IDs."""
    need(verified.get("status") == "PASS" and verified.get("validators") == 9, "NINE_INDEPENDENT_SIGNED_REPLAYS")
    known, partitions, unknown, actions = {}, Counter(), 0, []
    planned_partitions = Counter()
    for cell, rows in observed:
        need(len(rows) == len(cell["actions"]), "CENSUS_ALL_PLANNED_ACTIONS")
        for row in rows:
            sample = "pilot" if cell["cell"] == "PILOT" else row["sample"]
            planned_partitions[sample] += 1
            tx = row.get("tx_id_hex")
            included = tx is not None and tx in native_ids
            if tx is not None:
                need(type(tx) is str and HEX.fullmatch(tx) and tx not in known, "UNIQUE_PRODUCER_ID_ASSOCIATION")
                known[tx] = sample
            need(not timely(row) or included, "TIMELY_EFFECT_MISSING_FROM_SIGNED_LEDGER")
            need(not row.get("checkpointed") or included, "CHECKPOINTED_EFFECT_MISSING_FROM_SIGNED_LEDGER")
            if included:
                partitions[sample] += 1
            elif row.get("dispatched") is not False and row["status"] not in ("NOT_RUN", "NOT_DISPATCHED"):
                unknown += 1
            actions.append(dict(cell=cell["id"],sample=sample,tx_id_hex=tx,terminal=row["status"],timely=timely(row),native_height=native_ids.get(tx)))
    need(planned_partitions == dict(measured=1122,warmup=5,pilot=2), "CENSUS_DECLARED_FULL_DENOMINATORS")
    need(set(native_ids) <= set(known), "UNACCOUNTED_NATIVE_EFFECT")
    effects = len(native_ids)
    state = verified["verified"]
    slots = int(generated["tree_size"]) + 2*effects
    need(value["funded_atomic"] == int(generated["issued_atomic"]) == int(state["issued_atomic"]) == 112514
         and int(state["burned_atomic"]) == effects and int(state["spent_count"]) == slots
         and int(state["tree_size"]) == slots, "ACTUAL_LEDGER_FEE_SUPPLY_CONSERVATION")
    return dict(status="PASS",scope="ALL_ACTUAL_EFFECTS_AT_CAPTURED_NINE_SIGNED_HEADS",
        expected_full_effects=1129,unique_effects=effects,partitions={key:partitions[key] for key in ("measured","warmup","pilot")},
        planned_partitions=dict(planned_partitions),known_producer_ids=len(known),unknown_monetary_outcomes=unknown,
        issued_atomic="112514",burned_atomic=str(effects),conserved_unburned_atomic=str(112514-effects),
        spent_count=slots,tree_size=slots,genesis_slot_count=int(generated["tree_size"]),ordinary_added_slots=2*effects,
        timely_results_unchanged=True), actions


def signed_corpus_paths(run, manifest, verified):
    height = verified["height"]
    need(type(height) is int and 1 <= height <= 4096,"FINITE_CLOSED_SIGNED_HEIGHT")
    root = run / verified["evidence"]
    need(root.resolve(strict=True) == root and root.is_relative_to(run / "evidence"),"CLOSED_SIGNED_CORPUS_SCOPE")
    operators = [row["operator_id"] for row in manifest["validators"]]
    need(len(operators) == len(set(operators)) == 9
         and all(re.fullmatch(r"v[0-9]{3}",name) for name in operators),"NINE_INDEPENDENT_OPERATOR_INPUTS")
    paths = [root / "result.json"]
    for operator in operators:
        paths.append(root / (operator + "-observer.log"))
        for number in range(1,height+1):
            paths.extend(root / operator / f"{kind}-{number}.json" for kind in ("block","commit"))
    return root,operators,paths


def hash_corpus(run, paths, maximum_file_bytes=64*1024**2):
    pins,total = {},0
    need(len(paths) <= 73760,"CLOSED_CORPUS_FILE_BOUND")
    for path in paths:
        private(path)
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno());total += info.st_size
            need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum_file_bytes and total <= 9*1024**3,
                 "CLOSED_SIGNED_CORPUS_BYTE_BOUND")
            pins[str(path.relative_to(run))] = hashlib.file_digest(stream,"sha256").hexdigest()
    return pins


def runtime_for_replay(value):
    need(HEX.fullmatch(value.get("runtime_build", "")),"EXACT_REPLAY_ARTIFACT_BUILD")
    artifacts = load("scripts/cec_artifacts.py","llwr_closed_artifact_selection")
    return artifacts.Store(ROOT / ".local/artifact-store").select(value["runtime_build"])[1]


def replay_images(run,manifest,runtime):
    pins = {}
    for role in ("generator","helper"):
        expected = runtime["roles"][role]
        actual = manifest["binaries"][role]
        need(actual["sha256"] == expected["sha256"] and type(expected["bytes"]) is int
             and 1 <= expected["bytes"] <= 8*1024**3,"EXACT_REPLAY_ROLE_AND_LENGTH")
        path = run / actual["file"]
        private(path)
        need(path.is_relative_to(run / "bin"),"ORACLE_ROLE_PATH_SCOPE")
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_size == expected["bytes"]
                 and info.st_mode & 0o222 == 0,"READONLY_EXACT_ORACLE_IMAGE")
            actual_hash = hashlib.file_digest(stream,"sha256").hexdigest()
        need(actual_hash == expected["sha256"],"ORACLE_IMAGE_CHANGED")
        pins[role] = dict(sha256=actual_hash,bytes=expected["bytes"])
    return pins


def close_signed_corpus(value, verified, run, manifest, output):
    """Actual9 replay over the hashed closed files, bounded before publication."""
    root,operators,paths = signed_corpus_paths(run,manifest,verified)
    prepared = read(output / "prepared.json")
    need(prepared.get("status") == "PREPARED" and prepared.get("plan_sha256") == value["_scenario_plan_sha256"]
         and prepared.get("manifest_sha256") == digest(run / "manifest.json"),"PREPARED_SELECTED_MANIFEST_CHANGED")
    sentinel = read(run / "RUN-SENTINEL.json")
    need(manifest.get("run_id") == sentinel.get("run_id") and sentinel.get("canonical_path") == str(run)
         and manifest.get("sentinel_sha256") == digest(run / "RUN-SENTINEL.json"),"SELECTED_RUN_SENTINEL_BINDING")
    paths += [run / name for name in ("manifest.json","RUN-SENTINEL.json","engine-genesis.json",
        "generated-public.json","network-descriptor.json","app-state.json","profile/crypto-profile.json",
        "profile/crypto-lock.json","profile/verification-key.bin","profile/Cargo.lock")]
    paths += [output / "prepared.json",output / "signed-replay.json"]
    runtime = runtime_for_replay(value)
    before_images = replay_images(run,manifest,runtime)
    before = hash_corpus(run,paths)
    need(read(root / "result.json") == verified,"VERIFIER_RESULT_FILE_BINDING")
    image_pin = manifest["binaries"]["generator"]
    executable = run / image_pin["file"]
    need(executable.resolve(strict=True) == executable and executable.is_relative_to(run / "bin")
         and digest(executable) == image_pin["sha256"],"EXACT_PRODUCTION_FULL_LEDGER_ORACLE")
    logs = output / "closed-signed-oracle";logs.mkdir(mode=0o700)
    common = load("scripts/cec-contention-recovery.py","llwr_healthy_closed_oracle")
    calls,start = [],time.monotonic()
    def interrupted(_number,_frame): raise Refused("CLOSED_ORACLE_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    for operator in operators:
        seconds = min(300,int(1200-(time.monotonic()-start)))
        need(seconds > 0,"WHOLE_CLOSED_SIGNED_ORACLE_DEADLINE")
        summary = b.supervised_command(common,[str(executable),"__replay",str(run),str(root / operator),str(verified["height"])],
            logs,operator,seconds,calls,parse_json=True)
        need(summary == verified["verified"],"INDEPENDENT_CLOSED_LEDGER_REPLAY_DISAGREEMENT")
    after = hash_corpus(run,paths)
    need(before == after,"SIGNED_INPUT_CHANGED_DURING_ACTUAL_REPLAY")
    need(runtime_for_replay(value) == runtime and replay_images(run,manifest,runtime) == before_images,
         "ARTIFACT_OR_REPLAY_IMAGE_CHANGED_DURING_READ")
    receipt = dict(schema="cec-llwr-nine-closed-signed-inputs-v1",status="PASS",validators=9,
        height=verified["height"],network_plan_sha256=value["network_plan_sha256"],
        scenario_plan_sha256=value["_scenario_plan_sha256"],
        manifest_sha256=digest(run / "manifest.json"),generator_sha256=image_pin["sha256"],
        selected_runtime_build=value["runtime_build"],readonly_replay_images=before_images,
        verified_state_sha256=hashlib.sha256(encoded(verified["verified"])).hexdigest(),
        input_files_sha256=before,before_after_equal=True,actual_replay_commands=calls)
    atomic(output / "signed-input-closure.json",receipt)
    return paths,before


def census_files(value, verified):
    run = Path(value["run_directory"]); output = Path(value["output_directory"])
    height = verified["height"]
    need(type(height) is int and 1 <= height <= 4096, "FULL_REPLAY_HEIGHT_BOUND")
    evidence = run / verified["evidence"]
    need(evidence.resolve(strict=True) == evidence and evidence.is_relative_to(run / "evidence"), "ACTUAL_REPLAY_EVIDENCE")
    manifest = read(run / "manifest.json")
    inputs = [run / name for name in ("manifest.json","engine-genesis.json","generated-public.json",
                                      "network-descriptor.json","app-state.json")]
    inputs += [output / "prepared.json",output / "signed-replay.json"]
    for cell in cells():
        directory = output / cell["id"]
        inputs.append(directory / "private-observations.json")
        for name in ("trace.json","initial-trace.json","binding.json","events.jsonl"):
            path = directory / "plans/trace" / name
            if path.exists(): inputs.append(path)
    before_inputs = hash_corpus(run,inputs,1024**3)
    need(read(output / "signed-replay.json") == verified,"CAPTURED_VERIFIED_SUMMARY_CHANGED")
    closed_paths,closed_pins = close_signed_corpus(value,verified,run,manifest,output)
    blocks = evidence / manifest["validators"][0]["operator_id"]
    native_ids, hashes, total, times = {}, [], 0, []
    native = load("scripts/cec-p1-native.py","llwr_healthy_native_header")
    for number in range(1,height+1):
        path = blocks / f"block-{number}.json"
        total += path.stat().st_size
        need(total <= 1024**3, "SIGNED_HISTORY_BYTE_BOUND")
        envelope = read(path,48*1024**2)
        need(envelope.get("error") is None, "SIGNED_BLOCK_RPC_ERROR")
        block = envelope.get("result",envelope)
        need(int(block["block"]["header"]["height"]) == number, "SIGNED_BLOCK_HEIGHT_SEQUENCE")
        now = native.header_ns(block["block"]["header"]["time"])
        need(not times or now >= times[-1],"ACTUAL_SIGNED_HEADER_TIME_REWIND")
        times.append(now)
        entries = block["block"]["data"].get("txs") or []
        need(len(entries) <= 1024, "SIGNED_BLOCK_ENTRY_COUNT")
        for text in entries:
            need(type(text) is str and len(text) <= 2*b.LIMITS["max_checkpoint_bytes"], "SIGNED_ENTRY_BYTES")
            raw = base64.b64decode(text,validate=True)
            tx = k.native_entry_id(raw)
            need(tx not in native_ids, "DUPLICATE_NATIVE_EFFECT")
            native_ids[tx] = number
            hashes.append(hashlib.sha256(raw).hexdigest())
    need(block["block_id"]["hash"].lower() == verified["verified"]["native_tip_hex"].lower(), "ACTUAL_NATIVE_HEAD_PIN")
    observed = []
    for cell in cells():
        summary_path = output / cell["id"] / "private-observations.json"
        rows = read(summary_path,128*1024**2) if summary_path.exists() else blank_rows(cell)
        observed.append((cell,rows))
    result, actions = monetary_census(value,observed,verified,native_ids,read(run / "generated-public.json"))
    atomic(output / "monetary-actions.json",actions)
    atomic(output / "native-entry-hashes.json",hashes)
    result.update(actions_sha256=digest(output / "monetary-actions.json"),native_entry_hashes_sha256=digest(output / "native-entry-hashes.json"))
    intervals = [after-before for before,after in zip(times,times[1:])]
    result["signed_header_interval_ns"] = dict(observed=len(intervals),minimum=min(intervals) if intervals else None,
        maximum=max(intervals) if intervals else None,median=statistics.median(intervals) if intervals else None)
    need(hash_corpus(run,closed_paths) == closed_pins,"SIGNED_CORPUS_CHANGED_DURING_CENSUS_READ")
    need(hash_corpus(run,inputs,1024**3) == before_inputs,"OBSERVATION_OR_GENESIS_INPUT_CHANGED_DURING_CENSUS")
    atomic(output / "census-inputs-sha256.json",dict(schema="cec-llwr-census-input-closure-v1",status="PASS",
        input_files_sha256=before_inputs,before_after_equal=True,scenario_plan_sha256=value["_scenario_plan_sha256"],
        signed_input_closure_sha256=digest(output / "signed-input-closure.json")))
    result["signed_input_closure_sha256"] = digest(output / "signed-input-closure.json")
    result["census_inputs_sha256"] = digest(output / "census-inputs-sha256.json")
    return result


def stop_owned(run, common, deadline=None):
    """Independent cleanup paths; receipt/hash failure cannot skip termination."""
    errors = []
    try:
        run.stop()
    except BaseException:
        errors.append("RUN_STOP_FAILED")
    records = []
    try:
        records = run.processes()
    except BaseException:
        errors.append("PROCESS_RECORD_READ_FAILED")
    for record in records:
        try:
            if run.check_process(record):
                if deadline is None or time.monotonic()+16 < deadline:
                    run.terminate(record)
                else:
                    # Last bounded lane: authenticated pidfd SIGKILL, then the
                    # outer subreaper owns reaping. Do not start another15s wait
                    # after the cleanup alarm has already expired.
                    fd = os.pidfd_open(record["pid"])
                    try:
                        if run.check_process(record):
                            signal.pidfd_send_signal(fd,signal.SIGKILL)
                    finally:
                        os.close(fd)
        except BaseException:
            errors.append("AUTHENTICATED_TERMINATE_FAILED")
    if records and hasattr(run,"save_processes"):
        try:
            run.save_processes(records)
        except BaseException:
            errors.append("PROCESS_RECORD_SAVE_FAILED")
    try:
        common.reap_daemons(run)
    except BaseException:
        errors.append("RUN_REAP_FAILED")
    need(not any(run.check_process(r) for r in run.processes()), "OWNED_PROCESS_REMAINS")
    return errors


def inner(args):
    value, store, _, auxiliary, run = preflight(args,initialized=True,prepared=True,inner=True)
    b.require_isolated_namespace(tuple(int(x) for x in args.parent_netns.split(":")))
    need(subprocess.run(["ip","link","set","lo","up"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
         stderr=subprocess.DEVNULL,timeout=10).returncode == 0,"LOOPBACK_SETUP_FAILED")
    libc = ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(36,1,0,0,0) == 0,"SUBREAPER_REQUIRED")
    load("scripts/cec-net-exec.py","llwr_candidate_net").drop_namespace_capabilities(libc)
    common = load("scripts/cec-contention-recovery.py","llwr_candidate_common")
    nsr = load("scripts/cec-nsr.py","llwr_candidate_nsr")
    output = Path(value["output_directory"])
    atomic(run.path / "LLWR-B1-HEALTHY-PHASE.json",dict(attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),phase="MEASUREMENT_STARTED"))
    images = output / "bin"; images.mkdir(mode=0o700)
    pin = auxiliary["roles"][ROLE]
    executable = images / ROLE; store.materialize(pin["sha256"],executable,pin["bytes"])
    result = dict(schema="cec-llwr-runtime-healthy-result-v1",arm="B1",status="RUNNING",planned=1122,
        warmups=5,pilot_payments=2,attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),
        manifest_sha256=run.manifest_hash,cells=[],cleanup="PENDING",commands=[])
    nsr.write(output / "result.json",result)
    start = time.monotonic()
    def interrupted(_number,_frame):
        raise Refused("WHOLE_RUN_INTERRUPTED_OR_DEADLINE")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    signal.signal(signal.SIGALRM,interrupted);signal.alarm(WHOLE)
    def remaining(limit, *, finalizing=False):
        cap = WHOLE - CLEANUP - FINAL_PUBLICATION if finalizing else WORKLOAD_SECONDS
        seconds = min(limit,int(cap-(time.monotonic()-start)))
        need(seconds > 0,"WHOLE_EXECUTION_DEADLINE")
        return seconds
    population_failed = False
    try:
        result["timer_readbacks"] = nsr.check_timers(run,b.RESOURCES)
        run.start()
        for cell in cells():
            status = run.status();need(status["ready"],"NATIVE_NETWORK_NOT_READY")
            directory = output / cell["id"]; plans = directory / "plans"
            reference = plans / "reference-plan.json"
            concurrent = plans / "concurrent-plan.json" if cell["cell"] in ("M3","M4") else None
            socket_root = Path(value["socket_root"]) / cell["id"];socket_root.mkdir(mode=0o700)
            logs = directory / "logs";logs.mkdir(mode=0o700)
            argv = [str(executable),"--cell",cell["cell"],"--plan",str(reference),"--socket-root",str(socket_root)]
            if concurrent: argv += ["--concurrent-plan",str(concurrent)]
            seconds = (7200+300+cell.get("offered_interval_ms",0)//1000+600+120 if concurrent else
                       cell.get("serial_completion_seconds",len(cell["actions"])*300)+600+120)
            start_heights = [n["health"]["height"] for n in status["nodes"]]
            code = b.supervised_command(common,argv,logs,"driver",remaining(seconds),result["commands"],allow_failure=True)
            trace_path = plans / "trace/trace.json"
            trace = read(trace_path,128*1024**2)
            rows = validate_trace(cell,trace,digest(reference),digest(concurrent) if concurrent else None,run.manifest_hash,digest(executable))
            atomic(directory / "private-observations.json",rows)
            measured = sum(a["sample"] == "measured" for a in cell["actions"])
            warmups = len(cell["actions"])-measured
            summary = dict(id=cell["id"],status="PASS" if code == 0 and trace["status"] == "PASS" else "FAIL",
                measured=population(rows,"measured",measured),warmup=population(rows,"warmup",warmups),
                included_in_healthy=cell["cell"] != "PILOT",driver_exit_code=code,trace_sha256=digest(trace_path),
                fixed_offer_ms=cell.get("offered_interval_ms"),fixed_drain_limit_seconds=600,
                starting_heights=start_heights,ending_heights=[n["health"]["height"] for n in run.status()["nodes"]])
            summary["late_and_offer_events"] = event_population(trace_path.parent / "events.jsonl")
            atomic(directory / "summary.json",summary);result["cells"].append(summary)
            nsr.write(output / "result.json",result,replace=True)
            population_failed |= summary["status"] != "PASS"
            if cell["cell"] == "PILOT" and summary["status"] != "PASS":
                break  # Pilot is a prerequisite; unstarted denominators retained below.
            need(trace.get("run_error") is None,"PRODUCER_INFRASTRUCTURE_FAILURE")
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    try:
        # Still census actual effects after a failed population or a reaped
        # producer failure, while infrastructure/time permits. No payment retry.
        retain_unfinished(result,output)
        logs = output / "final-verification";logs.mkdir(mode=0o700)
        verified = b.supervised_command(common,[sys.executable,"-B",str(ROOT / "scripts/cec-lab"),"verify","--run-dir",str(run.path)],
            logs,"signed-verify",remaining(FINAL_VERIFY, finalizing=True),result["commands"],parse_json=True)
        atomic(output / "signed-replay.json",verified)
        result["monetary_census"] = b.supervised_command(common,[sys.executable,"-B",str(Path(__file__).resolve()),"_census",
            "--plan",str(args.plan),"--verified",str(output / "signed-replay.json")],logs,"native-census",remaining(FINAL_CENSUS, finalizing=True),result["commands"],parse_json=True)
        result["signed_replay"] = {key:verified[key] for key in ("status","validators","height")}
        result["status"] = "PASS" if "failure_code" not in result and not population_failed and all(r["status"] == "PASS" for r in result["cells"]) and result["monetary_census"]["unique_effects"] == 1129 else "FAIL"
    except BaseException as error:
        result["status"] = "FAIL"
        result["census_status"] = "NOT_COMPLETED"
        result["census_failure_code"] = str(error) if isinstance(error,Refused) and SAFE.fullmatch(str(error)) else "SIGNED_CENSUS_INFRASTRUCTURE_OR_EVIDENCE_FAILURE"
    finally:
        signal.alarm(CLEANUP-15)
        try:
            result["cleanup_details"] = stop_owned(run,common,time.monotonic()+CLEANUP-15)
            result["cleanup"] = "FAILED" if result["cleanup_details"] else "STOPPED_REAPED"
            if result["cleanup_details"]:
                result["status"] = "FAIL"
        except BaseException:
            result["cleanup"] = "FAILED";result["status"] = "FAIL"
        finally:
            signal.alarm(0)
        try:
            retain_unfinished(result,output)
        except BaseException:
            result["status"] = "FAIL";result["failure_code"] = "PARTIAL_POPULATION_EVIDENCE_REFUSED"
        nsr.write(output / "result.json",result,replace=True)
        try:
            atomic(output / "raw-evidence-sha256.json",k.raw_evidence_hashes(output))
            result["raw_evidence_index_sha256"] = digest(output / "raw-evidence-sha256.json")
        except BaseException:
            result["status"] = "FAIL";result["failure_code"] = "RAW_EVIDENCE_HASH_FAILED"
        nsr.write(output / "result.json",result,replace=True)
        atomic(output / "aggregate.json",export_result(result))
    return dict(status=result["status"],planned=1122,cleanup=result["cleanup"],attempt_id=value["attempt_id"])


def export_result(result):
    """Construct the public allowlist; never recursively copy private trace data."""
    safe_cells = []
    for row in result["cells"]:
        safe = {key:row[key] for key in ("id","status","included_in_healthy")}
        if "late_and_offer_events" in row: safe["late_and_offer_events"] = row["late_and_offer_events"]
        for sample in ("measured","warmup"):
            p = row[sample]
            safe[sample] = {key:p[key] for key in ("planned","terminal_partition","lifecycle_counts_overlap","lifecycle",
                "timely_spendable","late_spendable","timely_elapsed_ns","stage_intervals","unavailable_work_counters","unavailable_work_reason")}
        safe_cells.append(safe)
    output = dict(schema="cec-llwr-runtime-healthy-aggregate-v1",arm="B1",status=result["status"],planned=1122,
        warmups=5,pilot_payments=2,cleanup=result["cleanup"],cells=safe_cells,
        timing_policy="Late/native census never promotes timely completion; source stage clocks retained as bounds")
    if "monetary_census" in result:
        output["monetary_census"] = {key:result["monetary_census"][key] for key in
            ("status","scope","expected_full_effects","unique_effects","partitions","planned_partitions","known_producer_ids",
             "unknown_monetary_outcomes","issued_atomic","burned_atomic","conserved_unburned_atomic","spent_count","tree_size",
             "genesis_slot_count","ordinary_added_slots","timely_results_unchanged")}
        if "signed_header_interval_ns" in result["monetary_census"]:
            output["monetary_census"]["signed_header_interval_ns"] = result["monetary_census"]["signed_header_interval_ns"]
    if "signed_replay" in result: output["signed_replay"] = result["signed_replay"]
    if "failure_code" in result: output["failure_code"] = result["failure_code"] if SAFE.fullmatch(result["failure_code"]) else "SAFE_UNCLASSIFIED_FAILURE"
    return output


def execute(args):
    value, _, _, _, run = preflight(args,initialized=True,prepared=True)
    common = load("scripts/cec-contention-recovery.py","llwr_healthy_outer")
    need(ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) == 0,"OUTER_SUBREAPER_REQUIRED")
    need(not k.owned_descendants(),"OUTER_NO_PREEXISTING_CHILDREN")
    evidence = run.path / "evidence"
    paths = {name:evidence / (value["attempt_id"] + "-healthy-supervisor." + suffix) for name,suffix in
             (("stdout","stdout"),("stderr","stderr"),("time","resources"),("receipt","json"))}
    need(all(not p.exists() for p in paths.values()),"SUPERVISOR_ONCE_REQUIRED")
    # Charge occurred BEFORE initialization; this marker is measurement, not a
    # second initializer/continuation charge. Parent terminalizes the same row.
    atomic(evidence / (value["attempt_id"] + "-healthy-invoked.json"),dict(schema="cec-llwr-b1-measurement-invoked-v1",
        attempt_id=value["attempt_id"],plan_sha256=digest(args.plan),started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
        fresh_budget_precharged=True,additional_initializer_count=0))
    parent = Path("/proc/self/ns/net").stat()
    argv = ["/usr/bin/time","-v","-o",str(paths["time"]),"/usr/bin/unshare","--user","--map-current-user","--keep-caps","--net",
        sys.executable,"-B",str(Path(__file__).resolve()),"_inner","--plan",str(args.plan.absolute()),
        "--attempt-ledger",str(args.attempt_ledger.absolute()),"--descriptor-preflight",str(args.descriptor_preflight.absolute()),
        "--parent-netns",f"{parent.st_dev}:{parent.st_ino}"]
    env = {key:val for key,val in os.environ.items() if key in {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
    env.update(CEC_LAB_REPOSITORY=str(ROOT),CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"),RAYON_NUM_THREADS="2",GOMAXPROCS="1")
    receipt = dict(schema="cec-llwr-b1-healthy-supervisor-v1",attempt_id=value["attempt_id"],status="RUNNING",cleanup="PENDING",
        plan_sha256=digest(args.plan),whole_deadline_seconds=WHOLE,cleanup_grace_seconds=CLEANUP)
    child = None
    def interrupted(_n,_f): raise Refused("OUTER_INTERRUPTED")
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        with paths["stdout"].open("xb") as out,paths["stderr"].open("xb") as err:
            child = subprocess.Popen(argv,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
            child.wait(timeout=WHOLE)
            receipt.update(exit_code=child.returncode,status="PASS" if child.returncode == 0 else "FAIL")
    except BaseException:
        receipt["status"] = "FAIL";receipt["failure_code"] = "OUTER_EXECUTION_OR_DEADLINE_FAILED"
    finally:
        signal.signal(signal.SIGTERM,signal.SIG_IGN);signal.signal(signal.SIGINT,signal.SIG_IGN)
        signal.signal(signal.SIGALRM,interrupted);signal.alarm(CLEANUP-15)
        failures = []
        cleanup_deadline = time.monotonic()+CLEANUP-15
        try:
            if child is not None: common.stop_group(child,100)
        except BaseException: failures.append("DRIVER_GROUP_STOP_FAILED")
        try:
            failures += stop_owned(run,common,cleanup_deadline)
        except BaseException: failures.append("NATIVE_STOP_FAILED")
        try:
            receipt["adopted_descendants_reaped"] = k.kill_owned_descendants()
        except BaseException: failures.append("OWNED_DESCENDANTS_REMAIN")
        finally: signal.alarm(0)
        receipt["cleanup"] = "VERIFIED_STOPPED_REAPED" if not failures else "FAILED"
        receipt["cleanup_failure_codes"] = failures
        if failures: receipt["status"] = "FAIL"
        for name in ("stdout","stderr","time"):
            receipt[name + "_sha256"] = digest(paths[name]) if paths[name].exists() else None
        result_path = Path(value["output_directory"]) / "result.json"
        receipt["result_sha256"] = digest(result_path) if result_path.exists() else None
        receipt["resource_scope"] = "time(1) inclusive CPU and maximum child RSS; not aggregate memory peak"
        atomic(paths["receipt"],receipt)
    return {key:receipt[key] for key in ("status","cleanup","attempt_id")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command",required=True)
    item = sub.add_parser("plan")
    for name in ("run-dir","output-dir","socket-root","output-plan"):
        item.add_argument("--"+name,type=Path,required=True)
    for name in ("runtime-build","auxiliary-build","attempt-id"):
        item.add_argument("--"+name,required=True)
    for command in ("preflight","prepare","execute","_inner"):
        item = sub.add_parser(command)
        for name in ("plan","attempt-ledger","descriptor-preflight"):
            item.add_argument("--"+name,type=Path,required=True)
        if command == "preflight": item.add_argument("--prepared",action="store_true")
        if command == "_inner": item.add_argument("--parent-netns",required=True)
    item = sub.add_parser("_census")
    item.add_argument("--plan",type=Path,required=True);item.add_argument("--verified",type=Path,required=True)
    args = parser.parse_args();os.umask(0o077)
    if args.command == "plan":
        value = declaration(args);private(args.output_plan.parent,True);atomic(args.output_plan,value)
        result = dict(status="NOT_RUN",plan_sha256=digest(args.output_plan),network_plan_sha256=value["network_plan_sha256"],measured=1122,native_started=False)
    elif args.command == "preflight":
        preflight(args,prepared=args.prepared,initialized=args.prepared)
        result = dict(status="NOT_RUN",preflight="PASS",execution_authorized=False,native_started=False)
    elif args.command == "prepare": result = prepare(args)
    elif args.command == "execute": result = execute(args)
    elif args.command == "_inner":
        need(re.fullmatch(r"[0-9]+:[0-9]+",args.parent_netns),"PARENT_NETNS_REQUIRED");result = inner(args)
    else:
        value = read(args.plan);need(value["source_binding"] == source_binding(),"CENSUS_SOURCE_CHANGED")
        value["_scenario_plan_sha256"] = digest(args.plan)
        result = census_files(value,read(args.verified))
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 1 if result.get("status") == "FAIL" or result.get("cleanup") == "FAILED" else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Refused,OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps(dict(status="BLOCKED",failure_code="CANDIDATE_PREFLIGHT_OR_EVIDENCE_REFUSED")),file=sys.stderr)
        raise SystemExit(1)
