#!/usr/bin/env python3
"""Plan LLWR's healthy n9 arm and bind cells to production-wallet drivers.

This helper never initializes a native network. Plan/preflight are read-only;
execute-healthy supervises one previously initialized n9 and stops its owned
processes. The primary records the LLWR ledger row before using cec-lab.
Preparation of a cell runs the retained wallet's address command and changes its
durable counters; it is an explicit operation, never part of read-only preflight.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT.parent / "CEC-Long-Lived-Wallet-Runtime-v1.0"
SUPPORT = ROOT.parent / "cec-support"
HEX = re.compile(r"[0-9a-f]{64}")
SOURCE_FILES = (
    "scripts/cec-lab", "scripts/cec-nsr.py", "scripts/cec-recovery-convergence.py",
    "crates/cec-wallet/examples/end_to_end.rs",
    "crates/cec-wallet/examples/concurrent_load.rs",
    "crates/cec-wallet/examples/concurrent_driver/mod.rs",
    "crates/cec-wallet/examples/concurrent_driver/workers.rs",
    "crates/cec-wallet/examples/concurrent_driver/records.rs",
    "crates/cec-wallet/examples/concurrent_driver/barrier.rs",
    "crates/cec-wallet/examples/concurrent_driver/release.rs",
    "crates/cec-wallet/examples/concurrent_driver/w08.rs",
    "crates/cec-wallet/examples/load_driver/mod.rs",
    "crates/cec-wallet/examples/note_shapes/mod.rs",
    "crates/cec-wallet/examples/llwr_baseline.rs",
    "crates/cec-wallet/src/cli.rs", "crates/cec-wallet/src/lib.rs",
    "crates/cec-wallet/src/timings.rs", "Cargo.lock",
    "scripts/cec-nsr-accounting.py", "scripts/cec-contention-recovery.py",
    "scripts/cec_artifacts.py",
    "scripts/cec-p1-native.py",
)
LIMITS = dict(max_transaction_bytes=10000, max_frame_bytes=65536,
              max_checkpoint_bytes=16777216, max_checkpoint_transactions=1024)
RESOURCES = dict(checkpoint_interval_ms=15000, proof_workers=2,
                 initializer_proof_threads=8, verification_workers=4,
                 node_proof_threads=1, collector_workers=2, max_pending=1024,
                 max_per_peer=32, request_timeout_ms=30000, engine_workers=1,
                 native_block_max_bytes=33554432, aggregate_worker_budget=128)
DEADLINES = dict(initialization_seconds=18000, preparation_seconds=7200,
                 action_seconds=300, drain_seconds=600, command_seconds=120,
                 cleanup_seconds=120, final_verification_seconds=1800,
                 native_census_seconds=1200)


class Refused(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pairs(items):
    value = {}
    for key, item in items:
        need(key not in value, "DUPLICATE_JSON_FIELD")
        value[key] = item
    return value


def read(path, maximum=4 * 1024**2):
    path = Path(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "BOUNDED_REGULAR_INPUT")
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "BOUNDED_REGULAR_INPUT")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Refused("NONFINITE_JSON")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def write_new(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600), "wb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def private_directory(path, create=False):
    path = Path(path).absolute()
    local = ROOT / ".local"
    need(path != local and path.is_relative_to(local), "IGNORED_LOCAL_OUTPUT_REQUIRED")
    need(path.parent.resolve(strict=True) == path.parent, "CANONICAL_PARENT_REQUIRED")
    if create:
        path.mkdir(mode=0o700)
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
         and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
         "PRIVATE_DIRECTORY_REQUIRED")
    return path


def action(sender, recipient, amount=100, depends_on=None, sample="measured"):
    return dict(sender=sender, recipient=recipient, amount=amount,
                depends_on=depends_on, sample=sample)


def healthy_cells():
    """Cell names are prospective aliases, never private wallet discoveries."""
    cells = []
    for index in range(3):
        cells.append(dict(id=f"M1-{index + 1}", cell="M1", role="nsr_sequential",
                          actions=[action(f"m1-s{index}", f"m1-r{index}")],
                          mode="cold_application", runtime_retained=False))
    cells.append(dict(id="M2", cell="M2", role="llwr_warm_reference",
                      actions=[action(f"m2-s{i}", f"m2-r{i}", sample="warmup") for i in range(3)]
                      + [action(f"m2-s{i}", f"m2-r{i}") for i in range(3)],
                      mode="retained_production_wallet", runtime_retained=True))
    for cell, count, kind in (("M3", 100, "real_wallet"),
                              ("M4", 1000, "consensus_only")):
        prefix = cell.lower()
        cells.append(dict(id=cell, cell=cell, role="nsr_concurrent", kind=kind,
                          actions=[action(prefix + "-warm-s", prefix + "-warm-r", sample="warmup")]
                          + [action(f"{prefix}-s{i:04}", prefix + "-r") for i in range(count)],
                          arrival_interval_ms=250, offered_interval_ms=count * 250,
                          mode="online_proofs" if cell == "M3" else "genuine_prepared_before_offer",
                          runtime_retained=False))
    actions = []
    for chain in range(2):
        for hop in range(8):
            index = len(actions)
            actions.append(action(f"m5-c{chain}-w{hop}", f"m5-c{chain}-w{hop + 1}",
                                  amount=100 - hop, depends_on=index - 1 if hop else None))
    cells.append(dict(id="M5", cell="M5", role="nsr_sequential", actions=actions,
                      serial_completion_seconds=16 * DEADLINES["action_seconds"],
                      mode="serial_per_chain", runtime_retained=False))
    return cells


def network_plan(cells=None):
    cells = healthy_cells() if cells is None else cells
    wallets = {}
    for cell in cells:
        for row in cell["actions"]:
            wallets.setdefault(row["sender"], [])
            wallets.setdefault(row["recipient"], [])
            if row["depends_on"] is None:
                need(not wallets[row["sender"]] or cell["cell"] == "M2", "DUPLICATE_FUNDED_SENDER")
                wallets[row["sender"]].append(str(row["amount"] + 1))
    # Complete tiny proof -> finality -> successor-spend pilot, excluded from 1122.
    wallets.update({"pilot-w0": ["101"], "pilot-w1": [], "pilot-w2": []})
    need(len(wallets) <= 2048 and sum(len(v) for v in wallets.values()) <= 2048,
         "MAINTAINED_LAB_POPULATION_BOUND")
    return dict(schema="cec-lab-plan-v0", mode="cec", validator_count=9,
                wallets=[dict(name=name, allocations_atomic=values) for name, values in wallets.items()],
                fixed_fee_atomic="1", consensus_limits=dict(LIMITS), local=dict(RESOURCES))


def pilot_cell():
    return dict(id="pilot", cell="PILOT", role="nsr_sequential", mode="excluded_pipeline_pilot",
                actions=[action("pilot-w0", "pilot-w1"),
                         action("pilot-w1", "pilot-w2", amount=99, depends_on=0)],
                serial_completion_seconds=600)


def validate_spec(spec):
    need(spec.get("schema") == "cec-llwr-benchmark-plan-v1"
         and spec.get("healthy_unique_payments_per_arm") == 1122
         and spec.get("healthy_unique_payments_both_arms") == 2244, "LLWR_SPEC_POPULATION")
    rows = spec.get("cells")
    need(type(rows) is list and [r.get("id") for r in rows] == [f"M{i}" for i in range(1, 7)],
         "LLWR_SPEC_CELLS")
    need([r.get("unique_payments_per_arm") for r in rows] == [3, 3, 100, 1000, 16, None]
         and rows[3].get("offers_per_second") == 4 and rows[3].get("offer_seconds") == 250
         and rows[3].get("drain_limit_seconds") == 600
         and rows[4].get("chains") == 2 and rows[4].get("transfers_per_chain") == 8,
         "LLWR_SPEC_WORKLOAD")


def source_binding():
    def git(*args):
        return subprocess.check_output(["git", "-C", str(ROOT), *args], timeout=30).decode().strip()
    production_roots = ["crates/" + crate + "/src" for crate in
        ("cec-wallet", "cec-core", "cec-crypto", "cec-ledger", "cec-abci", "cec-network", "cec-node")]
    production_files = sorted(name for name in git("ls-files", "--", *production_roots).splitlines()
                              if name.endswith(".rs"))
    return dict(source_head=git("rev-parse", "HEAD"),
                source_dirty_sha256=hashlib.sha256(git("status", "--porcelain=v1").encode()).hexdigest(),
                measured_source_sha256={name: digest(ROOT / name) for name in SOURCE_FILES},
                production_source_sha256={name: digest(ROOT / name) for name in production_files},
                production_source_scope="All tracked Rust source in seven production crates; unintegrated parallel draft files excluded.",
                harness_sha256=digest(__file__), pack_plan_sha256=digest(PACK / "benchmark-plan.json"))


def declaration(arm):
    need(arm in ("B0", "B1"), "ARM_REQUIRED")
    spec = read(PACK / "benchmark-plan.json")
    validate_spec(spec)
    cells = healthy_cells()
    measured = sum(row["sample"] == "measured" for cell in cells for row in cell["actions"])
    need(measured == 1122, "HEALTHY_POPULATION")
    network = network_plan(cells)
    funding = sum(int(value) for wallet in network["wallets"] for value in wallet["allocations_atomic"])
    return dict(schema="cec-llwr-harness-plan-v1", arm=arm, status="NOT_RUN",
                support_path=str(SUPPORT), source_binding=source_binding(),
                network_id=arm + "-N9", planned_initializations_in_this_plan=1,
                task_budget=dict(planned_fresh_networks=4, max_fresh_network_initializations=12,
                                 max_retained_network_continuations=16),
                healthy_unique_payments=measured, warmup_payments=5, pilot_payments=2,
                expected_healthy_fees_atomic=1122, expected_extra_fees_atomic=7,
                funded_atomic=funding, healthy_cells=cells, pilot=pilot_cell(),
                network_plan=network, deadlines=dict(DEADLINES),
                descriptor_preflight=dict(schema="cec-llwr-descriptor-preflight-v1",
                    fixture_source_sha256=digest(ROOT / "crates/cec-lab/examples/llwr_descriptor_preflight.rs"),
                    network_plan_sha256=hashlib.sha256(encoded(network)).hexdigest(),
                    required_scope="OFFLINE_COMPONENT_DESCRIPTOR_ADMISSION_NOT_NATIVE_INITIALIZATION"),
                workers=dict(issuer=2, preparation=4, proof_threads_per_wallet=2,
                             planned_runtime_thread_opportunity=82),
                cleanup="Primary-owned namespace/process-group supervisor; stop/reap cec-lab Run in finally; retain all state and failures.",
                prerequisites=["LLWR ledger row BEFORE cec-lab init; no legacy campaign ledger",
                               "Exact immutable runtime and auxiliary roles/hashes; source applicability",
                               "Actual n9 descriptor quorum=7 and 15000ms timer readbacks",
                               "No competing heavy jobs, canonical disk headroom and available ports",
                               "Tiny genuine pilot including signed recipient scan and successor spending",
                               "Per-cell starting/ending history heights and actual population/replay census"],
                limitations=["M2 uses a new instrumentation adapter retaining production Wallet objects; B0 has no automatic scheduler.",
                             "M3 existing bulk driver calls production CLI library; B1 requires demonstrable new-runtime routing.",
                             "M4 genuine preparation uses production Wallet, but prepared dispatch bypasses runtime. Native-path context only until adapted.",
                             "Stage work counters absent in current source stay null with reasons; no fabricated zero.",
                             "M6 uses a separate n4 manual-driver reference. Existing recovery controller runs multiple scenarios and its separate legacy ledger; declare exact LLWR populations before invocation."])


def reference_plan(cell, run, run_id, manifest_sha256, output, address_provider):
    """Bind reviewed aliases through the real wallet; no proof or trust replacement."""
    need(re.fullmatch(r"[0-9a-f]{32}", run_id or "") and HEX.fullmatch(manifest_sha256 or ""),
         "RUN_BINDING_REQUIRED")
    addresses = {}
    actions = []
    requests = output / "requests"
    requests.mkdir(mode=0o700)
    for index, row in enumerate(cell["actions"]):
        recipient = row["recipient"]
        if recipient not in addresses:
            addresses[recipient] = address_provider(run / f"wallet-configs/{recipient}.json")
            need(type(addresses[recipient]) is str and 1 <= len(addresses[recipient]) <= 4096,
                 "PRODUCTION_ADDRESS_REQUIRED")
        request = requests / f"{index:04}.json"
        write_new(request, dict(address=addresses[recipient], amount=row["amount"]))
        actions.append(dict(sample=row["sample"], sender_config=str(run / f"wallet-configs/{row['sender']}.json"),
                            recipient_config=str(run / f"wallet-configs/{recipient}.json"),
                            request_file=str(request), deadline_seconds=DEADLINES["action_seconds"],
                            depends_on=row["depends_on"]))
    reference = dict(schema="cec-wallet-end-to-end-plan-v4", run_directory=str(run), run_id=run_id,
                     run_manifest_sha256=manifest_sha256, output_directory=str(output / "trace"),
                     poll_interval_ms=1000, max_polls_per_action=DEADLINES["action_seconds"],
                     artifact_timeout_ms=2000, max_exact_retries=2,
                     drain_seconds=DEADLINES["drain_seconds"], actions=actions)
    if "serial_completion_seconds" in cell:
        reference["serial_completion_seconds"] = cell["serial_completion_seconds"]
    return reference


def concurrent_plan(cell, reference_path):
    need(cell["cell"] in ("M3", "M4"), "BULK_CELL_REQUIRED")
    return dict(schema="cec-concurrent-load-plan-v5", reference_plan_file=str(reference_path),
                kind=cell["kind"], measured_actions=len(cell["actions"]) - 1,
                arrival_interval_ms=cell["arrival_interval_ms"], offered_interval_ms=cell["offered_interval_ms"],
                drain_seconds=600, artifact_poll_interval_ms=1000, history_poll_interval_ms=1000,
                observer_roles=2, retry_rounds=2, action_deadline_seconds=300,
                preparation_deadline_seconds=7200, preparation_workers=4, issuer_workers=2)


def warm_plan(reference):
    rows = reference["actions"]
    need(len(rows) == 6 and [r["sample"] for r in rows] == ["warmup"] * 3 + ["measured"] * 3,
         "WARM_REFERENCE_POPULATION")
    pairs_value = []
    for index in range(3):
        warm, measured = rows[index], rows[index + 3]
        need(all(warm[key] == measured[key] for key in ("sender_config", "recipient_config")),
             "WARM_REFERENCE_PAIRS")
        pairs_value.append(dict(sender_config=measured["sender_config"],
                                recipient_config=measured["recipient_config"],
                                warmup_request_file=warm["request_file"], request_file=measured["request_file"]))
    return dict(schema="cec-llwr-baseline-warm-v1",
                **{key: reference[key] for key in ("run_directory", "run_id", "run_manifest_sha256",
                   "output_directory", "poll_interval_ms", "max_polls_per_action", "artifact_timeout_ms")},
                deadline_seconds=300, pairs=pairs_value)


def prepare_cell(args):
    run = private_directory(args.run_dir)
    need(digest(run / "manifest.json") == args.manifest_sha256, "MANIFEST_CHANGED")
    manifest = read(run / "manifest.json")
    need(manifest.get("run_id") == args.run_id and len(manifest.get("validators", [])) == 9
         and manifest.get("resources") == RESOURCES, "RUN_N9_SETTINGS")
    declaration_value = read(args.plan)
    need(declaration_value.get("schema") == "cec-llwr-harness-plan-v1"
         and declaration_value.get("arm") == "B0", "BASELINE_PLAN_REQUIRED")
    need(declaration_value.get("source_binding", {}).get("harness_sha256") == digest(__file__),
         "HARNESS_CHANGED")
    # A recorded dirty baseline is permitted, but production bytes must remain exact.
    for name, expected in declaration_value["source_binding"]["measured_source_sha256"].items():
        need(name in SOURCE_FILES and digest(ROOT / name) == expected, "MEASURED_SOURCE_CHANGED")
    need(set(declaration_value["source_binding"]["measured_source_sha256"]) == set(SOURCE_FILES),
         "SOURCE_BINDING_INCOMPLETE")
    canonical = declaration("B0")
    for key in ("healthy_cells", "network_plan", "deadlines", "workers", "pilot", "descriptor_preflight"):
        need(declaration_value.get(key) == canonical[key], "PROSPECTIVE_PLAN_CHANGED")
    choices = canonical["healthy_cells"] + [canonical["pilot"]]
    cell = next((row for row in choices if row["id"] == args.cell), None)
    need(cell is not None, "CELL_REQUIRED")
    wallet = run / manifest["binaries"]["wallet"]["file"]
    need(not wallet.is_symlink() and wallet.is_relative_to(run / "bin")
         and digest(wallet) == manifest["binaries"]["wallet"]["sha256"], "PINNED_WALLET_REQUIRED")
    output = private_directory(args.output_dir, create=True)
    need(output.is_relative_to(run / "evidence"), "RUN_LOCAL_EVIDENCE_REQUIRED")
    common = load_module("scripts/cec-contention-recovery.py", "llwr_address_lifecycle")
    address_logs = output / "address-logs"
    address_logs.mkdir(mode=0o700)
    address_records = []
    def address_provider(config):
        # Capture privately; address responses and command failures never reach stdout.
        value = supervised_command(common, [str(wallet), "address", "--config", str(config)],
            address_logs, "address-" + str(len(address_records)), DEADLINES["command_seconds"], address_records,
            parse_json=True)
        need(type(value) is dict, "WALLET_ADDRESS_FAILED")
        return value.get("address")
    reference = reference_plan(cell, run, args.run_id, args.manifest_sha256, output, address_provider)
    reference_path = output / "reference-plan.json"
    write_new(reference_path, reference)
    selected = reference_path
    if cell["role"] == "nsr_concurrent":
        selected = output / "concurrent-plan.json"
        write_new(selected, concurrent_plan(cell, reference_path))
    elif cell["role"] == "llwr_warm_reference":
        selected = output / "warm-plan.json"
        write_new(selected, warm_plan(reference))
    binding = dict(schema="cec-llwr-cell-binding-v1", status="NOT_RUN", cell=cell["id"],
                   run_manifest_sha256=args.manifest_sha256, plan_sha256=digest(args.plan),
                   driver_role=cell["role"], selected_plan_sha256=digest(selected),
                   measured_actions=sum(a["sample"] == "measured" for a in cell["actions"]),
                   driver_argv_suffix=["--plan", str(selected)],
                   runtime_retained=cell.get("runtime_retained", False),
                   observation="Record actual history heights before measuring; bind immutable driver hash and supervise before launch.")
    write_new(output / "binding.json", binding)
    write_new(output / "address-commands.json", address_records)
    return dict(status="NOT_RUN", cell=cell["id"], driver_role=cell["role"],
                selected_plan_sha256=binding["selected_plan_sha256"])


def load_module(relative, name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / relative))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def supervised_command(common, argv, logs, label, seconds, records, allow_failure=False, parse_json=False):
    """Reuse maintained owned-group cleanup with LLWR's prospective deadlines."""
    need(type(seconds) is int and 0 < seconds <= 18000, "LLWR_COMMAND_BOUND")
    environment = {key: value for key, value in os.environ.items() if key in
                   {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "LD_LIBRARY_PATH"}}
    environment.update(CEC_LAB_REPOSITORY=str(ROOT), RAYON_NUM_THREADS="2", GOMAXPROCS="1",
                       CEC_ARTIFACT_STORE=str(ROOT / ".local/artifact-store"))
    stdout, stderr, timing = (logs / (label + suffix) for suffix in (".stdout", ".stderr", ".time"))
    record = dict(label=label, deadline_seconds=seconds, exit_code=None, timed_out=False, cleanup="PENDING")
    records.append(record)
    start = time.monotonic_ns()
    with stdout.open("xb") as out, stderr.open("xb") as err:
        child = subprocess.Popen(["/usr/bin/time", "-v", "-o", str(timing), *argv], cwd=ROOT,
                                 env=environment, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                 start_new_session=True)
        record.update(pid=child.pid, process_group=child.pid)
        try:
            try:
                child.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                record["timed_out"] = True
                raise Refused("LLWR_COMMAND_DEADLINE") from None
        finally:
            common.stop_group(child, 10)
            record.update(exit_code=child.returncode, cleanup="REAPED_OWNED_GROUP",
                          elapsed_ns=time.monotonic_ns() - start)
    record.update(stdout_sha256=digest(stdout), stderr_sha256=digest(stderr),
                  resource_time_sha256=digest(timing),
                  resource_scope="time(1) inclusive CPU and maximum child RSS; maximum child RSS is not aggregate peak memory")
    need(stdout.stat().st_size <= 64 * 1024**2 and stderr.stat().st_size <= 64 * 1024**2,
         "COMMAND_OUTPUT_BOUND")
    need(allow_failure or child.returncode == 0, "COMMAND_FAILED")
    if parse_json:
        return read(stdout, 64 * 1024**2) if child.returncode == 0 else None
    return child.returncode


def validate_ledger(ledger, attempt_id=None, run_path=None, plan_sha256=None, executing=False):
    need(ledger.get("goal") == "CEC-LLWR-v1.0" and type(ledger.get("attempts")) is list,
         "LLWR_LEDGER_REQUIRED")
    need(ledger.get("current_phase") == "G0", "LLWR_CURRENT_PHASE")
    rows = ledger["attempts"]
    identities = [row.get("attempt_id") for row in rows]
    need(all(type(value) is str and value for value in identities)
         and len(set(identities)) == len(identities), "UNIQUE_ATTEMPT_IDS")
    fresh = [row for row in rows if row.get("kind") == "fresh_initialization"]
    continuation = [row for row in rows if row.get("kind") == "retained_continuation"]
    need(len(fresh) + len(continuation) == len(rows) and len(fresh) <= 12 and len(continuation) <= 16,
         "LLWR_NATIVE_BUDGET")
    need(ledger.get("budget", {}).get("max_fresh_network_initializations") == 12
         and ledger.get("budget", {}).get("max_retained_network_continuations") == 16, "LLWR_BUDGET_BINDING")
    matches = [row for row in rows if row.get("attempt_id") == attempt_id]
    if executing or matches:
        need(len(matches) == 1 and matches[0].get("kind") == "fresh_initialization",
             "PROSPECTIVE_LLWR_ATTEMPT_REQUIRED")
        row = matches[0]
        need(row.get("state_identity", {}).get("run_directory") == str(run_path)
             and row.get("prospective_plan", {}).get("plan_sha256") == plan_sha256,
             "LLWR_ATTEMPT_PLAN_BINDING")
        need(row.get("outcome") in ("NOT_RUN", "INITIALIZER_INVOKED")
             and row.get("end") is None, "ATTEMPT_ALREADY_TERMINAL")
    return dict(fresh_initializations=len(fresh), retained_continuations=len(continuation),
                execution_authorized=executing, planned_row_present=bool(matches))


def check_production_binding(declared):
    current = source_binding()["production_source_sha256"]
    need(declared.get("source_binding", {}).get("production_source_sha256") == current,
         "PRODUCTION_SOURCE_CHANGED")


def require_isolated_namespace(parent):
    current = Path("/proc/self/ns/net").stat()
    # An inherited sysfs mount can retain the host namespace's interface view.
    # Query the live namespace through the socket API instead.
    interfaces = socket.if_nameindex()
    need((current.st_dev, current.st_ino) != parent
         and {name for _, name in interfaces} == {"lo"}, "ISOLATED_LOOPBACK_NAMESPACE_REQUIRED")


def final_census(declared, traces, verified, blocks, genesis_tree_size):
    need(verified.get("status") == "PASS" and verified.get("validators") == 9,
         "ALL_NINE_SIGNED_REPLAYS_REQUIRED")
    ids, partitions = set(), dict(measured=0, warmup=0, pilot=0)
    for cell, trace in traces:
        if cell["cell"] == "M2":
            rows = trace.get("observations", [])
            need(trace.get("schema") == "cec-llwr-baseline-warm-trace-v1" and len(rows) == 6,
                 "WARM_TRACE_POPULATION")
            for row in rows:
                need(row.get("status") == "PASS" and all(row.get(key) is True for key in
                     ("dispatched", "authenticated_final", "checkpointed", "spendable")),
                     "WARM_STRICT_FINALITY_REQUIRED")
                tx = row.get("tx_id_hex")
                need(type(tx) is str and HEX.fullmatch(tx) and tx not in ids, "CENSUS_UNIQUE_IDS")
                ids.add(tx); partitions[row["sample"]] += 1
        else:
            accounting = load_module("scripts/cec-nsr-accounting.py", "llwr_final_accounting")
            expected = sum(row["sample"] == "measured" for row in cell["actions"])
            population = accounting.action_population(trace, expected)
            rows = population["actions"] + population["excluded_warmup"]
            for index, row in enumerate(rows):
                need(row["timely_complete"] is True and row["checkpoint_height"] is not None,
                     "CENSUS_STRICT_FINALITY_REQUIRED")
                tx = row["tx_id_hex"]
                need(type(tx) is str and HEX.fullmatch(tx) and tx not in ids, "CENSUS_UNIQUE_IDS")
                ids.add(tx)
                key = "pilot" if cell["cell"] == "PILOT" else "measured" if index < expected else "warmup"
                partitions[key] += 1
            if cell["role"] == "nsr_concurrent":
                warm = trace.get("llwr_setup_warmup", {})
                marks = warm.get("offsets_ns", {})
                need(warm.get("sample") == "warmup" and warm.get("outcome") == "PASS"
                     and all(type(marks.get(key)) is int for key in
                         ("final_verified", "checkpoint_inclusion_verified", "target_notes_spendable"))
                     and type(warm.get("checkpoint", {}).get("height")) is int,
                     "BULK_WARMUP_STRICT_FINALITY_REQUIRED")
                tx = warm.get("tx_id_hex")
                need(type(tx) is str and HEX.fullmatch(tx) and tx not in ids, "CENSUS_UNIQUE_IDS")
                ids.add(tx); partitions["warmup"] += 1
    need(partitions == dict(measured=1122, warmup=5, pilot=2) and len(ids) == 1129,
         "CENSUS_POPULATION_PARTITIONS")
    state = verified["verified"]
    funded = sum(int(value) for wallet in declared["network_plan"]["wallets"] for value in wallet["allocations_atomic"])
    entries = sum(row["transactions"] for row in blocks)
    # The pinned two-action profile inserts both genesis nullifiers/commitments
    # and both ordinary slots, including dummy slots, into common ledger state.
    need(type(genesis_tree_size) is int and genesis_tree_size > 0, "GENESIS_CENSUS_REQUIRED")
    expected_slot_count = genesis_tree_size + 2 * len(ids)
    need(funded == declared["funded_atomic"] == 112514 and entries == len(ids)
         and int(state["issued_atomic"]) == funded and int(state["burned_atomic"]) == 1129
         and state["spent_count"] == expected_slot_count and int(state["tree_size"]) == expected_slot_count,
         "CENSUS_REPLAY_FEE_CONSERVATION")
    return dict(status="PASS", unique_effects=1129, partitions=partitions, native_entries=entries,
                issued_atomic=str(funded), burned_atomic="1129", conserved_unburned_atomic=str(funded - 1129),
                spent_count=state["spent_count"], tree_size=state["tree_size"],
                genesis_slot_count=genesis_tree_size, ordinary_added_slots=2258,
                unique_id_set_sha256=hashlib.sha256(encoded(sorted(ids))).hexdigest())


def execution_preflight(args):
    declaration_value = read(args.plan)
    need(declaration_value.get("schema") == "cec-llwr-harness-plan-v1"
         and declaration_value.get("arm") == "B0", "BASELINE_PLAN_REQUIRED")
    need(declaration_value.get("source_binding", {}).get("harness_sha256") == digest(__file__),
         "HARNESS_CHANGED")
    canonical = declaration("B0")
    for key in ("healthy_cells", "network_plan", "deadlines", "workers", "pilot", "descriptor_preflight"):
        need(declaration_value.get(key) == canonical[key], "PROSPECTIVE_PLAN_CHANGED")
    check_descriptor_preflight(declaration_value, read(args.descriptor_preflight))
    pins = declaration_value["source_binding"]["measured_source_sha256"]
    need(set(pins) == set(SOURCE_FILES), "SOURCE_BINDING_INCOMPLETE")
    for name, expected in pins.items():
        need(digest(ROOT / name) == expected, "MEASURED_SOURCE_CHANGED")
    check_production_binding(declaration_value)
    artifacts = load_module("scripts/cec_artifacts.py", "llwr_artifacts")
    store = artifacts.Store(ROOT / ".local/artifact-store")
    need(HEX.fullmatch(args.runtime_build or "") and HEX.fullmatch(args.auxiliary_build or ""),
         "EXACT_ARTIFACT_BUILDS")
    _, runtime = store.select(args.runtime_build)
    _, auxiliary = store.select(args.auxiliary_build)
    runtime_sources = runtime["provenance"].get("source_files_sha256")
    production_pins = declaration_value["source_binding"]["production_source_sha256"]
    need(type(runtime_sources) is dict and all(runtime_sources.get(name) == pin
         for name, pin in production_pins.items()), "RUNTIME_PRODUCTION_SOURCE_BINDING")
    need({"nsr_sequential", "nsr_concurrent", "llwr_warm_reference"} <= set(auxiliary["roles"]), "DRIVER_ROLES_REQUIRED")
    for role, source in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(runtime["roles"][role]["sha256"] == pins[source], "RUNTIME_HELPER_PIN")
    # Code provenance must identify the exact measured driver source, including modules.
    source_manifest = auxiliary["provenance"].get("source_manifest")
    driver_sources = [name for name in SOURCE_FILES if name.startswith("crates/cec-wallet/examples/")]
    need(type(source_manifest) is dict and all(source_manifest.get(name) == pins[name] for name in driver_sources),
         "AUXILIARY_MEASURED_SOURCE_BINDING")
    warm_source = "crates/cec-wallet/examples/llwr_baseline.rs"
    need(source_manifest.get(warm_source) == digest(ROOT / warm_source), "WARM_SOURCE_BINDING")
    nsr = load_module("scripts/cec-nsr.py", "llwr_nsr_support")
    host = nsr.host()
    disk = os.statvfs(ROOT)
    host["available_disk_bytes"] = disk.f_bavail * disk.f_frsize
    need(host["memory_bytes"]["MemAvailable"] >= 24 * 1024**3
         and host["available_disk_bytes"] >= 16 * 1024**3, "HOST_HEADROOM")
    nsr.require_formal_quiet(store, (runtime, auxiliary))
    return declaration_value, store, runtime, auxiliary, nsr, host


def check_descriptor_preflight(declared, receipt):
    binding = declared.get("descriptor_preflight", {})
    need(binding.get("network_plan_sha256") == hashlib.sha256(encoded(declared["network_plan"])).hexdigest()
         and binding.get("fixture_source_sha256") == digest(ROOT / "crates/cec-lab/examples/llwr_descriptor_preflight.rs")
         and receipt.get("schema") == binding.get("schema")
         and receipt.get("fixture_source_sha256") == binding.get("fixture_source_sha256")
         and receipt.get("plan_sha256") == binding.get("network_plan_sha256")
         and receipt.get("scope") == binding.get("required_scope"), "DESCRIPTOR_PREFLIGHT_BINDING")
    need(receipt.get("status") == "PASS" and receipt.get("validators") == 9 and receipt.get("quorum") == 7
         and type(receipt.get("executable_sha256")) is str and HEX.fullmatch(receipt["executable_sha256"])
         and receipt.get("healthy_v0_descriptor") == "PASS"
         and receipt.get("previous_v2_64k_descriptor") == "REJECTED_INVALID_DESCRIPTOR"
         and receipt.get("normalized_recovery_contract_absent") is True
         and receipt.get("native_initialized") is False and receipt.get("keys_persisted") is False,
         "ACTUAL_DESCRIPTOR_PREFLIGHT_REQUIRED")


def execute_healthy(args):
    """One previously initialized n9, non-overlapping cells, durable original state."""
    declared, store, runtime, auxiliary, nsr, host = execution_preflight(args)
    if args.attempt_ledger.exists():
        validate_ledger(read(args.attempt_ledger), args.attempt_id, args.run_dir.absolute(), digest(args.plan))
    if args.run_dir.exists():
        need(not (args.run_dir / "LLWR-HEALTHY-PHASE.json").exists()
             and read(args.run_dir / "processes.json").get("processes") == [], "HEALTHY_PHASE_ALREADY_STARTED")
        for name in ("input-plan.json", "normalized-plan.json"):
            need(read(args.run_dir / name) == declared["network_plan"], "INITIALIZED_PLAN_CHANGED")
    if args.preflight_only:
        return dict(status="NOT_RUN", healthy_unique_payments=1122, host=host,
                    runtime_build=args.runtime_build, auxiliary_build=args.auxiliary_build)
    run_path = private_directory(args.run_dir)
    ledger = read(args.attempt_ledger)
    validate_ledger(ledger, args.attempt_id, run_path, digest(args.plan), executing=True)
    need(type(args.parent_netns) is str and re.fullmatch(r"[0-9]+:[0-9]+", args.parent_netns),
         "PARENT_NAMESPACE_ID_REQUIRED")
    parent = tuple(int(value) for value in args.parent_netns.split(":"))
    require_isolated_namespace(parent)
    lab = load_module("scripts/cec-lab", "llwr_lab")
    common = load_module("scripts/cec-contention-recovery.py", "llwr_lifecycle")
    need(common.ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0,
         "CHILD_SUBREAPER_REQUIRED")
    run = lab.Run(run_path)
    need(not run.processes(), "NEVER_STARTED_HEALTHY_RUN_REQUIRED")
    for name in ("input-plan.json", "normalized-plan.json"):
        need(read(run_path / name) == declared["network_plan"], "INITIALIZED_PLAN_CHANGED")
    write_new(run_path / "LLWR-HEALTHY-PHASE.json", dict(schema="cec-llwr-phase-once-v1",
              attempt_id=args.attempt_id, plan_sha256=digest(args.plan), phase="MEASUREMENT_STARTED"))
    need(run.manifest["mode"] == "cec" and run.manifest["resources"] == RESOURCES,
         "HEALTHY_RUN_SETTINGS")
    for role, pin in runtime["roles"].items():
        need(run.manifest["binaries"].get(role, {}).get("sha256") == pin["sha256"], "RUN_RUNTIME_ROLE_PIN")
    output = private_directory(args.output_dir, create=True)
    images = {}
    image_directory = output / "bin"
    image_directory.mkdir(mode=0o700)
    for role in ("nsr_sequential", "nsr_concurrent", "llwr_warm_reference"):
        pin = auxiliary["roles"][role]
        images[role] = image_directory / role
        store.materialize(pin["sha256"], images[role], pin["bytes"])
    result = dict(schema="cec-llwr-healthy-result-v1", status="RUNNING", arm="B0",
                  attempt_id=args.attempt_id, planned=1122, cells=[], host=host,
                  plan_sha256=digest(args.plan), manifest_sha256=run.manifest_hash,
                  runtime_build=args.runtime_build, auxiliary_build=args.auxiliary_build,
                  cleanup="PENDING", source_binding=declared["source_binding"])
    common.new(output / "result.json", result)
    commands, final_traces = [], []
    def interrupted(number, _frame):
        raise Refused("SUPERVISOR_INTERRUPTED")
    import signal
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        result["timer_readbacks"] = nsr.check_timers(run)
        run.start()
        accounting = load_module("scripts/cec-nsr-accounting.py", "llwr_accounting")
        for cell in [declared["pilot"]] + declared["healthy_cells"]:
            directory = output / cell["id"]
            directory.mkdir(mode=0o700)
            status = run.status()
            need(status["ready"], "NETWORK_NOT_READY")
            start_heights = [node["health"]["height"] for node in status["nodes"]]
            preparation = argparse.Namespace(run_dir=run_path, manifest_sha256=run.manifest_hash,
                run_id=run.manifest["run_id"], plan=args.plan, cell=cell["id"], output_dir=directory / "plans")
            prepared = prepare_cell(preparation)
            selected = preparation.output_dir / ({"nsr_concurrent": "concurrent-plan.json",
                "llwr_warm_reference": "warm-plan.json"}.get(cell["role"], "reference-plan.json"))
            logs = directory / "logs"
            logs.mkdir(mode=0o700)
            whole = (DEADLINES["preparation_seconds"] + DEADLINES["action_seconds"]
                     + cell.get("offered_interval_ms", 0) // 1000 + DEADLINES["drain_seconds"] + 120
                     if cell["role"] == "nsr_concurrent" else
                     cell.get("serial_completion_seconds", len(cell["actions"]) * 300) + 600 + 120)
            code = supervised_command(common, [str(images[cell["role"]]), "--plan", str(selected)],
                                  logs, "driver", whole, commands, allow_failure=True)
            trace_path = preparation.output_dir / "trace/trace.json"
            trace = read(trace_path, 1024**3)
            expected = sum(row["sample"] == "measured" for row in cell["actions"])
            drain_path = trace_path.parent / "drain.json"
            if cell["role"] == "llwr_warm_reference":
                population = read(trace_path.parent / "metrics.json")
                need(population.get("schema") == "cec-llwr-baseline-warm-metrics-v1"
                     and population.get("planned_measured") == 3 and population.get("planned_warmups") == 3
                     and population.get("runtime_retained") is True and population.get("wallet_open_count") == 6,
                     "WARM_METRICS_REQUIRED")
                need(population.get("status") == "PASS" and population.get("completed_measured") == 3
                     and population.get("completed_warmups") == 3, "WARM_PAYMENTS_INCOMPLETE")
                population = dict(completed_unique=population.get("completed_measured"),
                                  terminal_populations=population, excluded_warmups=3)
            else:
                population = accounting.action_population(trace, expected,
                    drain=read(drain_path, 128 * 1024**2) if drain_path.exists() else None,
                    trace_sha256=digest(trace_path))
            common.new(directory / "population.json", population)
            cell_result = dict(id=cell["id"], planned=expected,
                included_in_healthy_counts=cell["cell"] != "PILOT",
                excluded_warmup_actions=sum(a["sample"] == "warmup" for a in cell["actions"]),
                status="PASS" if code == 0 and population["completed_unique"] == expected else "FAIL",
                required_measurement_status="OBSERVED",
                runtime_retained=cell.get("runtime_retained", False), trace_sha256=digest(trace_path),
                completed_unique=population["completed_unique"], terminal_populations=population["terminal_populations"],
                population_sha256=digest(directory / "population.json"), start_heights=start_heights,
                end_heights=[node["health"]["height"] for node in run.status()["nodes"]],
                fixed_offer_seconds=cell.get("offered_interval_ms", 0) / 1000,
                fixed_drain_seconds=600, driver_sha256=digest(images[cell["role"]]),
                source_applicability="Production Wallet/CLI reference; M2 retains actual production Wallet instances.",
                absent_work_counters=None, absent_work_counters_reason="CURRENT_SOURCE_NOT_INSTRUMENTED")
            result["cells"].append(cell_result)
            common.new(directory / "summary.json", cell_result)
            nsr.write(output / "result.json", result, replace=True)
            need(cell_result["status"] == "PASS", "CELL_PAYMENTS_INCOMPLETE")
            if cell["role"] == "nsr_concurrent":
                trace["llwr_setup_warmup"] = read(trace_path.parent / "setup/trace.json")["actions"][0]
            final_traces.append((cell, trace))
        verify_logs = output / "final-verification"
        verify_logs.mkdir(mode=0o700)
        result["signed_replay"] = supervised_command(common,
            [sys.executable, "-B", str(ROOT / "scripts/cec-lab"), "verify", "--run-dir", str(run_path)],
            verify_logs, "signed-verify", DEADLINES["final_verification_seconds"], commands, parse_json=True)
        blocks = supervised_command(common, [sys.executable, "-B", str(Path(__file__).resolve()),
            "census-native", "--run-dir", str(run_path), "--height", str(result["signed_replay"]["height"])],
            verify_logs, "native-census", DEADLINES["native_census_seconds"], commands, parse_json=True)
        generated = read(run_path / "generated-public.json")
        need(int(generated["issued_atomic"]) == declared["funded_atomic"], "GENESIS_FUNDING_CENSUS")
        result["monetary_census"] = final_census(declared, final_traces, result["signed_replay"], blocks,
                                                generated["tree_size"])
        result["status"] = "BASELINE_HEALTHY_OBSERVED"
    except BaseException as error:
        result["status"] = "FAIL"
        result["failure_code"] = str(error) if isinstance(error, (Refused, common.Refused, nsr.Refused)) else type(error).__name__
    finally:
        try:
            run.stop()
            common.reap_daemons(run)
            need(not any(run.check_process(record) for record in run.processes()), "OWNED_PROCESS_REMAINS")
            result["cleanup"] = "STOPPED_REAPED"
        except BaseException:
            result["cleanup"] = "FAILED"
            result["status"] = "FAIL"
        result["commands"] = commands
        nsr.write(output / "result.json", result, replace=True)
    return {key: result[key] for key in ("status", "planned", "attempt_id", "cleanup")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="Read-only stdout, or explicit private plan files; never initialize")
    plan.add_argument("--arm", choices=("B0", "B1"), required=True)
    plan.add_argument("--output-dir", type=Path)
    prepare = commands.add_parser("prepare-cell", help="Explicit address allocation on an existing B0 n9; never launch")
    for name in ("plan", "run-dir", "output-dir"):
        prepare.add_argument("--" + name, type=Path, required=True)
    for name in ("run-id", "manifest-sha256", "cell"):
        prepare.add_argument("--" + name, required=True)
    execute = commands.add_parser("execute-healthy", help="Supervise one already initialized B0 n9; never initialize")
    for name in ("plan", "run-dir", "output-dir", "attempt-ledger", "descriptor-preflight"):
        execute.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-build", "auxiliary-build", "attempt-id"):
        execute.add_argument("--" + name, required=True)
    execute.add_argument("--parent-netns", help="Original namespace device:inode captured before unshare; required for execution")
    execute.add_argument("--preflight-only", action="store_true")
    census = commands.add_parser("census-native", help=argparse.SUPPRESS)
    census.add_argument("--run-dir", type=Path, required=True)
    census.add_argument("--height", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "plan":
        value = declaration(args.arm)
        if args.output_dir:
            output = private_directory(args.output_dir, create=True)
            write_new(output / "plan.json", value)
            write_new(output / "network-plan.json", value["network_plan"])
            value = dict(status="NOT_RUN", healthy_unique_payments=1122,
                         network_plan_sha256=digest(output / "network-plan.json"),
                         plan_sha256=digest(output / "plan.json"))
    elif args.command == "prepare-cell":
        value = prepare_cell(args)
    elif args.command == "execute-healthy":
        value = execute_healthy(args)
    else:
        lab = load_module("scripts/cec-lab", "llwr_census_lab")
        nsr = load_module("scripts/cec-nsr.py", "llwr_census_nsr")
        helper = load_module("scripts/cec-p1-native.py", "llwr_census_native")
        value = nsr.collect_native_blocks(lab.Run(private_directory(args.run_dir)), helper, args.height)
    print(json.dumps(value, sort_keys=True, allow_nan=False))
    return 1 if isinstance(value, dict) and value.get("status") in ("FAIL", "BLOCKED") else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Refused, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        code = str(error) if isinstance(error, Refused) else type(error).__name__
        print(json.dumps(dict(status="BLOCKED", failure_code=code)), file=sys.stderr)
        raise SystemExit(1)
