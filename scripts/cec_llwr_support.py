"""Current LLWR workload shape, strict evidence IO and owned supervision helpers.

The actor controller and two-payment pilot use these functions. This module has
no B0 execution, old-wallet reader, experiment continuation or native initializer.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import time
ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", str(Path(__file__).resolve().parents[1]))).resolve(strict=True)
PACK = ROOT.parent / "CEC-Long-Lived-Wallet-Runtime-v1.0"
HEX = re.compile(r"[0-9a-f]{64}")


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

def require_isolated_namespace(parent):
    current = Path("/proc/self/ns/net").stat()
    # An inherited sysfs mount can retain the host namespace's interface view.
    # Query the live namespace through the socket API instead.
    interfaces = socket.if_nameindex()
    need((current.st_dev, current.st_ino) != parent
         and {name for _, name in interfaces} == {"lo"}, "ISOLATED_LOOPBACK_NAMESPACE_REQUIRED")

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

def raw_evidence_hashes(output, maximum_files=65536):
    """Hash this new evidence tree only; content remains in private storage."""
    # All maintained future callers share this finite allowance. Explicit lower
    # limits remain possible; the byte and regular-file guards are unchanged.
    need(type(maximum_files) is int and 1 <= maximum_files <= 65536,
         "RAW_EVIDENCE_FILE_LIMIT")
    hashes, total = {}, 0
    for directory, dirs, files in os.walk(output, followlinks=False):
        for name in dirs:
            need(not (Path(directory) / name).is_symlink(), "EVIDENCE_SYMLINK_REFUSED")
        for name in files:
            path = Path(directory) / name
            relative = str(path.relative_to(output))
            if relative in ("result.json", "raw-evidence-sha256.json") or relative.startswith("bin/"):
                continue
            info = path.lstat(); total += info.st_size
            need(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                 and len(hashes) < maximum_files and total <= 4 * 1024**3, "RAW_EVIDENCE_BOUND")
            hashes[relative] = digest(path)
    return hashes

def owned_descendants():
    """This outer subreaper started with no children; never enumerate host jobs."""
    records, pending, seen = [], [os.getpid()], set()
    while pending:
        parent = pending.pop()
        try:
            raw = Path(f"/proc/{parent}/task/{parent}/children").read_text()
        except FileNotFoundError:
            continue
        need(len(raw) <= 16384, "OWNED_CHILD_LIST_BOUND")
        for value in raw.split():
            pid = int(value)
            if pid in seen:
                continue
            seen.add(pid); need(len(seen) <= 1024, "OWNED_DESCENDANT_BOUND")
            try:
                path = Path(f"/proc/{pid}")
                fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
                need(path.stat().st_uid == os.getuid() and int(fields[1]) == parent,
                     "OWNED_DESCENDANT_IDENTITY_CHANGED")
                records.append((pid, fields[19])); pending.append(pid)
            except FileNotFoundError:
                continue
    return records

def kill_owned_descendants():
    records = owned_descendants()
    for pid, ticks in reversed(records):
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            need(fields[19] == ticks, "OWNED_PID_REUSED")
            if fields[0] != "Z":
                os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except FileNotFoundError:
            pass
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            waited, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if not waited:
            time.sleep(0.01)
    need(not owned_descendants(), "OWNED_DESCENDANT_REMAINS")
    return len(records)

def framed(raw, offset, maximum):
    need(offset + 4 <= len(raw), "NATIVE_RECEIPT_FRAMING")
    count = int.from_bytes(raw[offset:offset + 4], "little")
    offset += 4
    need(count <= maximum and offset + count <= len(raw), "NATIVE_RECEIPT_BOUND")
    return raw[offset:offset + count], offset + count

def native_entry_id(raw):
    # Projection of genuine v0 Ledger::entry_id only AFTER full signed replay.
    receipt, end = framed(raw, 0, LIMITS["max_checkpoint_bytes"])
    need(end == len(raw), "NATIVE_ENTRY_TRAILING_BYTES")
    payment, end = framed(receipt, 0, LIMITS["max_transaction_bytes"])
    need(len(payment) >= 115 and payment[114] == 1, "ONLY_ORDINARY_V0_PAYMENT_EFFECTS")
    for _ in range(2):
        _, end = framed(receipt, end, 65536)
    need(end == len(receipt), "NATIVE_RECEIPT_TRAILING_BYTES")
    domain = b"CEC\0" + (5).to_bytes(2, "little") + b"TX-ID" + (1).to_bytes(2, "little")
    return hashlib.sha256(domain + len(payment).to_bytes(8, "little") + payment).hexdigest()
