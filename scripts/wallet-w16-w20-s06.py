#!/usr/bin/env python3
"""Run the exact S06 managed fee composition on a fresh guarded DposS06Local lab."""

import argparse
from datetime import datetime
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parents[1]
ROOT: Path
NATIVE: Path
HISTORY: Path
RECORD: Path
PRIOR_REPLAY: Path | None
ROOTS = tuple(SOURCE / ".local/w16-w20/s06" / attempt for attempt in ("r1", "r2", "r3", "r4", "r5"))
BINDING_SCHEMA = "cec-wallet-w16-w20-s06-binding-v1"
EPOCH_BLOCKS = 5
BLOCK_INTERVAL_MS = 12_000
LOCAL_PROFILE = "7a2ae76220e95f0ca91ad3cd6234b697ed0b53a5502e4dc3704ba5e6bdabffde"
SERVICE_CAPACITY = "355016fdfc09e9f46c95edfc167ff0375e28a48204e1982f4724cc691a62c807"
SERVICE_SCOPE = b"CEC-W16-W20-S06-SERVICES-v1"
FUNDED_SECONDS = 1800
R1_REPAIR_SCHEMA = "cec-wallet-w16-w20-s06-r1-unfunded-guard-repair-v11"
R3_ORIGINAL_RESERVE_SCHEMA = "cec-wallet-w16-w20-s06-r3-retained-reserve-v2"
R3_RETAINED_READBACK_SCHEMA = "cec-wallet-w16-w20-s06-r3-retained-reserve-readback-v3"
R3_COVERED_RESERVE_SCHEMA = "cec-wallet-w16-w20-s06-r3-retained-reserve-covered-v4"


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def read(path):
    return json.loads(path.read_bytes())


def pin(lab, row):
    path = Path(row["path"])
    metadata = path.lstat()
    lab.require(path.resolve(strict=True) == path and stat.S_ISREG(metadata.st_mode)
                and metadata.st_uid == os.getuid() and metadata.st_mode & 0o7222 == 0
                and metadata.st_mode & 0o100 and lab.digest(path) == row["sha256_hex"],
                "S06_SELECTED_EXECUTABLE_PIN")
    return path


def save(lab, path, data):
    lab.write_new(path, lab.encoded(data))


def invoke(lab, argv, label, timeout, *, worker_threads="4"):
    path = RECORD / (label + ".log")
    with path.open("xb") as output:
        result = subprocess.run([str(argument) for argument in argv], cwd=SOURCE,
                                env={**os.environ, "RAYON_NUM_THREADS": worker_threads},
                                stdout=output, stderr=subprocess.STDOUT, timeout=timeout)
    lab.require(result.returncode == 0, "S06_" + label.upper() + "_FAILED")
    return path


def make_plan(lab, selected, build=None, artifacts=None, retained_r1=False, *,
              wallet=None, binding_schema=BINDING_SCHEMA, runtime_roles=None, request_signer=None):
    identities = ROOT / "identities.json"
    if not retained_r1:
        if wallet is None:
            wallet_role = build["roles"]["wallet"]
            wallet = artifacts.verify(wallet_role["sha256"], wallet_role["bytes"])
        invoke(lab, [wallet, "dpos-genesis", "identity", ROOT / "identity-input.json", identities],
               "genesis-identities", 120)
    keys = read(identities)
    owners = [dict(owner=owner, owner_key_hex=keys["owners"][owner],
                   owner_root=str(ROOT / "custody" / role / "account"),
                   endpoint_root=str(ROOT / role))
              for owner, role in zip(("alice", "bob", "carol"), ("p", "q", "r"))]
    workers = {}
    for role, abi in {
        "archive": "pndr-s17-archive-request-file-v1",
        "provider": "pndr-s17-provider-request-file-v1",
        "envelope": "pndr-nd1-open-stdio-v1",
        "seal": "pndr-nd1-seal-stdio-v1",
        "contact": "pndr-contact-history-stdio-v1",
        "verifier": "pndr-native-archive-private-root-stdio-v1",
        "current_discovery": "pndr-current-discovery-request-file-v1",
    }.items():
        workers[role] = dict(selected["workers"]["provider" if role == "current_discovery" else role],
                             abi=abi)
    if retained_r1:
        plan = read(ROOT / "plan.json")
        binding = plan["dpos_s06_binding"]
        protected = read(ROOT / "protected-owner-keys.json")
        lab.require(binding["schema_version"] == BINDING_SCHEMA
                    and binding["owners"] == owners
                    and binding["capacity_id_hex"] == SERVICE_CAPACITY
                    and plan["nam_owners"] == keys["owners"]
                    and protected["owners"] == {name:keys["owners"][name] for name in ("alice", "bob", "carol")}
                    and plan["nam_admission_key_hex"] == keys["admission_key_hex"]
                    and plan["local"]["checkpoint_interval_ms"] == BLOCK_INTERVAL_MS
                    and plan["dpos_s06"]["local_profile_hex"] == LOCAL_PROFILE,
                    "S06_R1_PROTECTED_ORIGINAL_PLAN")
        binding["workers"] = workers
        path = RECORD / "plan.json"
        save(lab, path, plan)
        return path
    plan = read(SOURCE / "crates/cec-lab/examples/local-plan.json")
    plan.update(wallets=["alice", "bob", "carol"], validator_count=4,
                nam_owners=keys["owners"], nam_admission_key_hex=keys["admission_key_hex"],
                pndr_local_authorization=True,
                resource_policy={"weights": [1, 63, 884499, 812, 1349, 84929, 134442],
                                 "max_public_bytes": 131072, "max_work": "40000000"})
    plan["dpos_s06"] = dict(initial_height=1, protocol_minimum=1_000_000,
                            trust_seconds=500, evidence_seconds=600, unbonding_seconds=700,
                            local_profile_hex=LOCAL_PROFILE)
    plan["dpos_s06_binding"] = dict(schema_version=binding_schema, owners=owners, workers=workers,
                                    restored_owner_root=str(ROOT / "restored/bob"),
                                    capacity_id_hex=SERVICE_CAPACITY)
    if request_signer is not None:
        plan["dpos_s06_binding"]["request_signer"] = request_signer
    if runtime_roles is not None:
        plan["dpos_s06_binding"]["runtime_roles"] = runtime_roles
    if binding_schema in {"cec-wallet-gui-s05-batch-r1-binding-v1", "cec-wallet-gui-s05-batch-r2-binding-v1",
                          "cec-wallet-gui-s05-batch-r3-binding-v1", "cec-wallet-gui-s07-repeat-r1-binding-v1",
                          "cec-wallet-gui-s07-repeat-r2-binding-v1", "cec-wallet-gui-s07-composition-r3-binding-v1"}:
        plan["dpos_s06_binding"]["service_seconds"] = FUNDED_SECONDS
    plan["consensus_limits"].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                    max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
    plan["local"].update(checkpoint_interval_ms=BLOCK_INTERVAL_MS,
                         initializer_proof_threads=4, node_proof_threads=4, proof_workers=4,
                         verification_workers=1, collector_workers=1, engine_workers=1,
                         aggregate_worker_budget=32, request_timeout_ms=30000,
                         optional_selection={"max_public_bytes": 131072, "max_work": "10000000"})
    path = ROOT / "plan.json"
    save(lab, path, plan)
    return path


class History:
    def __init__(self, lab, run):
        self.lab = lab
        self.run = run
        self.address = run.manifest["validators"][0]["api_address"]
        self.last = 0
        self.checkpoints = {}
        self.manifest = read(NATIVE / "pndr-local-authorization.json")
        while (HISTORY / f"block-{self.last + 1}.json").is_file():
            self.last += 1
            lab.require((HISTORY / f"commit-{self.last}.json").is_file(), "S06_PARTIAL_RETAINED_CHECKPOINT")
        self.retained = self.last
        self.checked_vectors = 2 * EPOCH_BLOCKS + 1 if PRIOR_REPLAY is not None else 0

    def vector(self, height, block):
        header = block.get("result", block)["block"]["header"]
        if header["next_validators_hash"] == header["validators_hash"]:
            return
        following = height + 1
        path = HISTORY / f"validators-{following}.json"
        if not path.exists():
            result = self.run.public_request(self.address, {"operation": "get_native_validators", "height": following}, timeout=15)
            vector = result.get("result", result)
            self.lab.require(int(vector["block_height"]) == following
                             and int(vector["count"]) == int(vector["total"]) == len(vector["validators"]) == 4,
                             "S06_NATIVE_AUTHORITY_VECTOR")
            save(self.lab, path, {"result":vector})

    def checkpoint_hash(self, height):
        if height in self.checkpoints:
            return self.checkpoints[height].engine_block_hash.hex()
        raw = read(HISTORY / f"block-{height}.json")
        return raw.get("result", raw)["block_id"]["hash"].lower()

    def checkpoint_state(self, height):
        if height in self.checkpoints:
            return self.checkpoints[height].state_hash.hex()
        raw = read(HISTORY / f"block-{height + 1}.json")
        return raw.get("result", raw)["block"]["header"]["app_hash"].lower()

    def advance(self, height):
        while self.checked_vectors < self.retained:
            prior = self.checked_vectors + 1
            self.vector(prior, read(HISTORY / f"block-{prior}.json"))
            self.checked_vectors = prior
        while self.last < height:
            current = self.last + 1
            page = self.run.public_request(self.address, {"operation": "stream_checkpoints",
                       "from_height": current, "limit": min(height - self.last, 16)}, timeout=15)
            if not page.checkpoints:
                return
            for row in page.checkpoints:
                self.lab.require(row.height == self.last + 1, "S06_CHECKPOINT_SEQUENCE")
                self.vector(row.height, json.loads(row.block))
                self.lab.write_new(HISTORY / f"block-{row.height}.json", row.block)
                self.lab.write_new(HISTORY / f"commit-{row.height}.json", row.commit)
                self.last = row.height
                self.checkpoints[row.height] = row.replay

    def current_height(self):
        health = self.run.public_request(self.address, {"operation": "get_health"})
        self.lab.require(health["consensus_ready"] and not health["signing_halted"], "S06_NATIVE_CONSENSUS_NOT_READY")
        return health["height"]

    def progress(self, handovers, *, readiness=None):
        start = time.monotonic()
        for height, name in [(1, "block"), (EPOCH_BLOCKS, "epoch"), (2 * EPOCH_BLOCKS, "two-epochs")]:
            path = ROOT / f"coverage-{name}.json"
            if path.exists():
                self.lab.require(height + 1 <= self.retained and read(path)["height"] == height,
                                 "S06_RETAINED_PROGRESS_COVERAGE")
                continue
            deadline = time.monotonic() + 100
            while self.last < height + 1:
                handovers.tick()
                current = self.current_height() if readiness is None else readiness(self)
                if current is not None:
                    self.advance(min(current - 1, height + 1))
                self.lab.require(time.monotonic() < deadline, "S06_PROGRESSIVE_BRINGUP_TIMEOUT")
                if self.last < height + 1:
                    time.sleep(0.5)
            save(self.lab, path,
                 {"height": height, "successor_height": height + 1,
                  "node_state_hash": self.checkpoint_state(height),
                  "native_tip": self.checkpoint_hash(height),
                  "elapsed_seconds": time.monotonic() - start})
        result = PRIOR_REPLAY or invoke(self.lab, [self.run.binary("generator"), "__replay", NATIVE,
                                                  HISTORY, 2 * EPOCH_BLOCKS], "authenticate-bringup", 180)
        replay = read(result)
        at = 2 * EPOCH_BLOCKS
        self.lab.require(replay["native_tip_hex"] == self.checkpoint_hash(at)
                         and replay["state_hash_hex"] == self.checkpoint_state(at)
                         and replay["height"] == at, "S06_SIGNED_PROGRESSIVE_REPLAY")
        self.save_pin(at + 1)
        print("S06 authenticated block 1, epoch at 5, two epochs at 10" +
              (" (retained replay)" if PRIOR_REPLAY is not None else ""), flush=True)

    def save_pin(self, height):
        manifest = self.manifest
        path = NATIVE / f"independent-pin-{height}.json"
        if path.exists():
            return
        save(self.lab, path, {
            "schema": "cec-s07-independent-header-pin-v1", "chain_id": "cec0-" + manifest["config_hash_hex"][:40],
            "engine_genesis_sha256": manifest["engine_genesis_sha256_hex"],
            "cec_genesis_hash": manifest["genesis_hash_hex"],
            "descriptor": manifest["descriptor_id_hex"],
            "config_hash": manifest["config_hash_hex"], "local_profile": manifest["local_profile_hex"],
            "header_height": height, "header_hash": self.checkpoint_hash(height),
        })

    def fresh_successor(self, height):
        raw = read(HISTORY / f"block-{height}.json")
        timestamp = raw.get("result", raw)["block"]["header"]["time"]
        signed_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
        return 0 <= time.time() - signed_time <= 3 * BLOCK_INTERVAL_MS / 1000

    def observe_process(self, argv, label, timeout, handovers, prior_anchor=None, funded_cap=False):
        with (RECORD / (label + ".log")).open("xb") as output:
            process = subprocess.Popen([str(argument) for argument in argv], cwd=SOURCE,
                                       env={**os.environ, "RAYON_NUM_THREADS": "4"},
                                       stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + timeout
                funding_origin = ROOT / "funding-origin" if funded_cap else None
                while process.poll() is None:
                    if funding_origin is not None and funding_origin.exists():
                        deadline = min(deadline, time.monotonic() + max(0, funded_until() - time.time()))
                        funding_origin = None
                    handovers.tick()
                    self.advance(self.current_height() - 1)
                    requested = ROOT / "wallet-start-anchor.json"
                    if ((ROOT / "wallet-start-anchor-request.json").is_file()
                            and not requested.exists() and self.fresh_successor(self.last)):
                        self.save_pin(self.last)
                        save(self.lab, requested, self.last)
                    if prior_anchor is not None and not (RECORD / "wallet-resumed-anchor.json").exists():
                        latest = self.last
                        if latest > prior_anchor and self.fresh_successor(latest):
                            self.save_pin(latest)
                            save(self.lab, RECORD / "wallet-resumed-anchor.json", latest)
                    handovers.selected_fee_window()
                    self.lab.require(time.monotonic() < deadline, "S06_MANAGED_PHASE_TIMEOUT")
                    time.sleep(1)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=45)
            self.lab.require(process.returncode == 0, "S06_" + label.upper() + "_FAILED")

    def monetary_counts(self):
        counts = {}
        for operator in self.run.manifest["validators"]:
            name = operator["operator_id"]
            token = (NATIVE / "validators" / name / "metrics-token").read_text().strip()
            metrics = self.run._local_public_request(operator["api_address"], {"operation":"get_metrics"},
                                                     token=token, timeout=10)
            counts[name] = dict(metrics["fee_market_requests"], ordinary_submissions=metrics["submitted"])
        return counts


class FinancialAuthority:
    """Run the maintained H01 controller against each real same-membership cut."""

    def __init__(self, lab, run, manifest):
        self.lab = lab
        self.run = run
        self.s06 = load("w16_fee_handover", SOURCE / "scripts/dpos-s06.py")
        shared = self.s06.base
        shared.ROOT = ROOT
        self.journey = self.s06.Journey.__new__(self.s06.Journey)
        journey = self.journey
        journey.run = run
        journey.lab = lab
        journey.native_directory = NATIVE
        journey.capture = shared.Capture(RECORD / "handover-captures")
        journey.capture.deadline_ns = time.monotonic_ns() + 7_200_000_000_000
        journey.handover_assembler_path = run.binary("generator")
        journey.handover_pair = None
        journey.active_indices = list(range(4))
        journey.nodes = [dict(operator, **owner) for operator, owner in
                         zip(run.manifest["validators"], manifest["nodes"], strict=True)]
        self.lab.require(len(journey.nodes) == 4 and all(
            operator["api_address"] == owner["api_address"] and operator["engine_node_id"] == owner["engine_node_id"]
            for operator, owner in zip(run.manifest["validators"], manifest["nodes"], strict=True)),
            "S06_HANDOVER_ORIGINAL_MEMBER_BINDING")
        (ROOT / "results").mkdir(mode=0o700, exist_ok=True)
        self.window = None

    def sample(self):
        try:
            rows = [self.journey.api(index, "get_health") for index in self.journey.active_indices]
        except (OSError, self.lab.LabError):
            return None
        self.lab.require(not any(row["signing_halted"] for row in rows), "S06_NATIVE_SIGNING_HALTED")
        if not all(row["consensus_ready"] and row["height"] > 0 for row in rows):
            return None
        return rows

    def tick(self):
        health = self.sample()
        if health is None:
            return False
        if all(row["ready"] for row in health):
            return True
        journey = self.journey
        states = [journey.fee_control(node, "status", allow_status_busy=True) for node in journey.nodes]
        if any(state is None for state in states):
            return False
        if len({row["effective_authority_hex"] for row in states}) != 1:
            return False
        if all(row["financial_ready"] for row in states):
            return False  # The normal health poll owns the independent node ready checks.
        ready = [row for row in states if row.get("pending_transition_b64") is not None]
        selected = ready[0].get("pending_transition_b64") if ready else None
        self.lab.require(all(row["pending_transition_b64"] == selected for row in ready),
                         "S06_CONFLICTING_FINANCIAL_TRANSITIONS")
        source = states.index(ready[0]) if ready else 0
        pin = journey.pinned_transition(journey.fee_control(journey.nodes[source], "transition"))
        self.lab.require(selected in (None, pin["transition_b64"])
                         and pin["old_signers"] == pin["target_signers"] == journey.active_indices,
                         "S06_EXACT_FROZEN_FOUR_HANDOVER")
        epoch = pin["target_epoch"]
        pending = ROOT / "results" / f"handover-pending-{epoch}.json"
        if pending.exists():
            self.lab.require(read(pending) == pin, "S06_RETAINED_HANDOVER_CHANGED")
        else:
            save(self.lab, pending, pin)
        journey.handover_pair = self.s06.HandoverAssembler(journey)
        try:
            result = journey.complete_handover(pin, journey.nodes, journey.nodes)
        finally:
            journey.handover_pair.close()
            journey.handover_pair = None
        saved = ROOT / "results" / f"handover-{epoch}.json"
        self.lab.require(not saved.exists(), "S06_DUPLICATE_HANDOVER_COMPLETION")
        save(self.lab, saved, result)
        print(f"S06 financial handover installed for epoch {epoch}", flush=True)
        return False

    def selected_fee_window(self):
        certificate = ROOT / "selected-network-certificate.json"
        if self.window is not None or not certificate.is_file():
            return
        evidence = read(certificate)
        candidate = evidence["transaction_id_hex"]
        # The protected owner's retained result follows the actual SubmitFeeContribution.
        # Rejoin the exact certificate and group at the live writer before opening
        # one ordinary optional opportunity. Never submit bytes from the controller.
        writer = self.journey.nodes[0]
        data = self.run.public_request(writer["api_address"], {
            "operation":"get_fee_contribution","tx_id_hex":candidate,
        })
        self.lab.require(data["tx_id_hex"] == candidate and data["group_b64"] == evidence["group_b64"],
                         "S06_EXACT_SUBMITTED_GROUP")
        rows = self.sample()
        if rows is None or not all(row["ready"] for row in rows):
            return
        heights = {row["height"] for row in rows}
        if len(heights) != 1:
            return
        head = heights.pop()
        # Observe the next common commit before selecting its successor, leaving
        # the normal cadence for all kernels to receive the same optional window.
        first = getattr(self, "window_head", head)
        self.window_head = first
        if head <= first:
            return
        height = head + 1
        self.window = height
        replies = []
        for operator in self.journey.nodes:
            token = (NATIVE / "validators" / operator["operator_id"] / "metrics-token").read_text().strip()
            response = self.run._local_public_request(operator["api_address"], {
                "operation":"nam_s10_fee_window","height":height,
            }, token=token, timeout=10)
            self.lab.require(response["head"] == head and response["height"] == height
                             and response["status"] == "LOCAL_OPTIONAL_WINDOW", "S06_OPTIONAL_WINDOW_ACK")
            replies.append(response)
            save(self.lab, RECORD / f"fee-window-{height}-{operator['operator_id']}.json", response)
        save(self.lab, RECORD / "fee-optional-window.json", {"height":height,"candidate":candidate,"replies":replies})

    def stop(self):
        if self.journey.handover_pair is not None:
            self.journey.handover_pair.close()
        self.journey.capture.stop()


def start_retained(lab, command, authority):
    # Original cec-lab.start still owns process custody and all readiness checks.
    # Its wait overlaps only the authentic financial handover needed at H6.
    with (RECORD / "native-start.log").open("xb") as output:
        process = subprocess.Popen([str(argument) for argument in command], cwd=SOURCE,
                                   stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 600
            while process.poll() is None:
                authority.tick()
                lab.require(time.monotonic() < deadline, "S06_RETAINED_NATIVE_START_TIMEOUT")
                time.sleep(0.5)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=30)
        lab.require(process.returncode == 0, "S06_RETAINED_NATIVE_START_FAILED")


def run(lab, selection, selected, version):
    if ROOT.is_symlink() or ROOT.resolve(strict=True) != ROOT:
        raise ValueError("S06 canonical owned root required")
    example = pin(lab, selected["executable"])
    for worker in selected["workers"].values():
        pin(lab, worker)
    if version in (9, 10):
        pin(lab, selected["resume_server"])
    if RECORD == ROOT or version == 11:
        artifacts = load("s06_artifacts", SOURCE / "scripts/cec_artifacts.py").Store(
            Path(selected["artifact_store"]), create=False)
        _, build = artifacts.select(selected["artifact_build"])
        if version != 11:
            invoke(lab, [example, selection, "--phase", "identity"], "protected-identities", 180)
        plan = make_plan(lab, selected, build, artifacts, retained_r1=version == 11)
        invoke(lab, [sys.executable, "-B", SOURCE / "scripts/cec-lab", "init", "--run", NATIVE,
                     "--input", plan, "--artifact-store", selected["artifact_store"],
                     "--artifact-build", selected["artifact_build"], "--engine-guard-candidate", selected["guard_candidate"]],
               "native-init", 2400)
    driver = NATIVE / "bin/cec-lab-driver.py"
    base = [sys.executable, "-B", driver]
    lab = load("s06_frozen_cec_lab", driver)
    history = History(lab, lab.Run(NATIVE))
    handovers = FinancialAuthority(lab, history.run, history.manifest)
    try:
        start_retained(lab, [*base, "start", "--run", NATIVE], handovers)
        history.progress(handovers)
        deadline = time.monotonic() + 120
        while not handovers.tick():
            lab.require(time.monotonic() < deadline, "S06_FINANCIAL_HANDOVER_READINESS")
            time.sleep(0.5)
        save(lab, RECORD / "monetary-counters-before.json", history.monetary_counts())
        if version >= 12:
            retained_reserve = {}
            for node in history.run.manifest["validators"]:
                health = history.run.public_request(node["api_address"], {"operation":"get_health"})
                lab.require(health["ready"] and not health["signing_halted"]
                             and health["reserve_count"] == 1, "S06_R3_DURABLE_SINGLE_WRITER_RESERVE")
                retained_reserve[node["operator_id"]] = {"height":health["height"],
                                                          "reserve_count":health["reserve_count"]}
            save(lab, RECORD / "original-reserve-writer-state.json", retained_reserve)
        cap, prior_anchor, phase = 4200, None, "full"
        if 5 <= version <= 10 or version >= 12:
            cap = min(cap, funded_until() - time.time())
            lab.require(cap > 0, "S06_ORIGINAL_FUNDED_WINDOW_EXPIRED")
            if version in (5, 12):
                prior_anchor = read(ROOT / "wallet-start-anchor.json")
                phase = "resume" if version == 5 else "reconcile-proved-reserve"
            elif version in (13, 14):
                previous = "retained-reserve-v2" if version == 13 else "retained-reserve-v3"
                prior_anchor = read(ROOT / previous / "wallet-resumed-anchor.json")
                phase = "reconcile-proved-reserve"
            else:
                prior_anchor = read(ROOT / f"continuation-v{version - 1}/wallet-resumed-anchor.json")
                phase = ({6:"reconcile-target", 9:"continue-prepared-target", 10:"continue-prepared-target"}
                         .get(version, "continue-target"))
        try:
            history.observe_process([example, selection, "--phase", phase],
                                    "managed-full", cap, handovers, prior_anchor, funded_cap=version in (1, 11))
        finally:
            save(lab, RECORD / "monetary-counters-after-managed.json", history.monetary_counts())
        before = history.monetary_counts()
        save(lab, RECORD / "monetary-counters-before-cold.json", before)
        history.observe_process([example, selection, "--phase", "cold"], "managed-cold", 600, handovers)
        after = history.monetary_counts()
        save(lab, RECORD / "monetary-counters-after-cold.json", after)
        lab.require(before == after, "S06_COLD_NETWORK_EFFECT")
    finally:
        handovers.stop()
        invoke(lab, [*base, "stop", "--run", NATIVE], "native-stop", 90)


def funded_until():
    return int.from_bytes((ROOT / "funding-origin").read_bytes(), "big") + FUNDED_SECONDS


def main():
    global ROOT, NATIVE, HISTORY, RECORD, PRIOR_REPLAY
    os.umask(0o077)
    os.environ["CEC_LAB_REPOSITORY"] = str(SOURCE)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selection", type=Path)
    parser.add_argument("--inside", action="store_true")
    args = parser.parse_args()
    selection = args.selection.resolve(strict=True)
    selected = read(selection)
    if selected["fixture"] not in tuple(map(str, ROOTS)):
        raise ValueError("S06 exact selection required")
    ROOT = Path(selected["fixture"])
    NATIVE = ROOT / "native"
    HISTORY = ROOT / "history"
    lab = load("s06_cec_lab", SOURCE / "scripts/cec-lab")
    helpers = load("s06_fixture_helpers", SOURCE / "scripts/wallet-w16-w20-s05.py")
    continuation = selected.get("continuation")
    version = {None:1, "cec-wallet-w16-w20-s06-pre-monetary-continuation-v2":2,
               "cec-wallet-w16-w20-s06-pre-monetary-continuation-v3":3,
               "cec-wallet-w16-w20-s06-pre-monetary-continuation-v4":4,
               "cec-wallet-w16-w20-s06-pre-dispatch-continuation-v5":5,
               "cec-wallet-w16-w20-s06-retained-reserve-observation-v6":6,
               "cec-wallet-w16-w20-s06-retained-reserve-continue-v7":7,
               "cec-wallet-w16-w20-s06-retained-reserve-fresh-anchor-v8":8,
               "cec-wallet-w16-w20-s06-retained-prepared-provider-v9":9,
               "cec-wallet-w16-w20-s06-retained-pending-prepared-v10":10,
               R1_REPAIR_SCHEMA:11,
               R3_ORIGINAL_RESERVE_SCHEMA:12,
               R3_RETAINED_READBACK_SCHEMA:13,
               R3_COVERED_RESERVE_SCHEMA:14}[
        continuation["schema"] if continuation is not None else None]
    suffix = {11:"guard-repair-v11", 12:"retained-reserve-v2",
              13:"retained-reserve-v3", 14:"retained-reserve-v4"}.get(version, f"continuation-v{version}")
    RECORD = ROOT if version == 1 else ROOT / suffix
    prior = (ROOT if version in (2, 11, 12)
             else ROOT / f"retained-reserve-v{version - 11}" if version in (13, 14)
             else ROOT / f"continuation-v{version - 1}")
    PRIOR_REPLAY = (ROOT / "continuation-v2/authenticate-bringup.log" if 3 <= version <= 10
                    else ROOT / "authenticate-bringup.log" if version >= 12
                    else None)
    if args.inside:
        if os.getpid() > 3:
            raise RuntimeError("S06 owned PID namespace required")
        try:
            if 5 <= version <= 10 or version >= 12:
                helpers.restore_services(ROOT, prior, SERVICE_SCOPE)
                helpers.clear_stale_client_sockets(ROOT)
            run(lab, selection, selected, version)
        finally:
            helpers.retain_services(ROOT, RECORD, SERVICE_SCOPE)
        return
    if selected["source_head"] != subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SOURCE, text=True).strip():
        raise ValueError("S06 source selection differs")
    for name, digest in selected["source_files"].items():
        lab.require(lab.digest(SOURCE / name) == digest, "S06_SOURCE_PIN")
    if continuation is None:
        ROOT.mkdir(parents=True, mode=0o700)
        HISTORY.mkdir(mode=0o700)
    elif version == 11:
        failure = ROOT / "native-init.log"
        expected = {
            "schema":R1_REPAIR_SCHEMA,
            "prior_selection_sha256":lab.digest(ROOT / "selection.json"),
            "prior_guard_failure_sha256":lab.digest(failure),
            "prior_plan_sha256":lab.digest(ROOT / "plan.json"),
            "prior_identity_selection_sha256":lab.digest(ROOT / "identities.json"),
            "original_protected_owner_keys_sha256":lab.digest(ROOT / "protected-owner-keys.json"),
            "original_identity_input_sha256":lab.digest(ROOT / "identity-input.json"),
        }
        lab.require(ROOT == ROOTS[0] and continuation == expected
                     and read(failure) == {"status":"FAIL","error":"ENGINE_GUARD_BINARY_PIN_MISMATCH"}
                     and not NATIVE.exists() and HISTORY.is_dir() and not any(HISTORY.iterdir())
                     and all(not (ROOT / name).exists() for name in (
                         "funding-origin", "owner-p.json", "target-original.json", "selected-original.json")),
                     "S06_R1_UNFUNDED_GUARD_FAILURE")
        RECORD.mkdir(mode=0o700)
    elif version >= 12:
        inputs = {
            "prior_selection_sha256":prior / "selection.json",
            "prior_guarded_stop_sha256":prior / "native-stop.log",
            "native_manifest_sha256":NATIVE / "manifest.json",
            "prior_signed_progress_sha256":PRIOR_REPLAY,
            "prior_services_sha256":prior / "services.aesgcm",
            "original_funding_origin_sha256":ROOT / "funding-origin",
            "original_owner_request_sha256":ROOT / "owner-p.json",
            "original_funding_selection_sha256":ROOT / "authenticated-disjoint-funding.json",
            "original_provider_setup_sha256":ROOT / "provider-setup-plan",
            "original_wallet_anchor_sha256":ROOT / "wallet-start-anchor.json",
            "original_target_sha256":ROOT / "target-original.json",
            "original_displayed_reserve_sha256":ROOT / "target-exact-reserve-only-review.json",
            "prior_network_effects_sha256":prior / "monetary-counters-after-managed.json",
            "prior_owner_exact_query_sha256":ROOT / "first-query-after-reserve-reply.json",
            "prior_release_diagnostics_sha256":ROOT / "managed-full.log",
        }
        schema = R3_ORIGINAL_RESERVE_SCHEMA
        if version >= 13:
            schema = R3_RETAINED_READBACK_SCHEMA if version == 13 else R3_COVERED_RESERVE_SCHEMA
            init_diagnostics = ROOT / "retained-reserve-v2"
            inputs.update(
                original_network_effects_sha256=ROOT / "monetary-counters-after-managed.json",
                prior_pre_effect_query_sha256=init_diagnostics / "target-before-continue.json",
                prior_guarded_candidate_sha256=init_diagnostics / "guarded-target-before-continue.json",
                prior_resume_anchor_sha256=prior / "wallet-resumed-anchor.json",
                prior_pre_effect_failure_sha256=init_diagnostics / "managed-full.log",
            )
        if version == 14:
            inputs.update(
                prior_history_refusal_sha256=prior / "managed-full.log",
                prior_readonly_continue_receipt_sha256=prior / "target-continue-transport.json",
                prior_exact_current_query_sha256=prior / "target-current-query-before-reconcile.json",
            )
        original = read(inputs["prior_selection_sha256"])
        expected = {"schema":schema,
                    "prior_consumer_sha256":original["executable"]["sha256_hex"],
                    **{field:lab.digest(path) for field, path in inputs.items()}}
        lab.require(ROOT == ROOTS[2] and expected == continuation
                     and all(selected[key] == original[key] for key in (
                         "fixture", "workers", "artifact_store", "artifact_build", "guard_candidate")),
                     "S06_R3_EXACT_RETAINED_RESERVE_SELECTION")
        stopped = read(inputs["prior_guarded_stop_sha256"])
        receiver = read(ROOT / "monetary-counters-after-managed.json")
        zero = {"reserve":0, "certify":0, "submit_contribution":0, "submit_group":0,
                "conditional_votes":0, "ordinary_submissions":0}
        expected_receiver = {f"v{index:03}":dict(zero, reserve=int(index == 0)) for index in range(4)}
        lab.require(stopped["status"] == "STOPPED" and stopped["history_preserved"]
                     and stopped["run_id"] == read(NATIVE / "manifest.json")["run_id"]
                     and receiver == expected_receiver
                     and not (ROOT / "selected-original.json").exists()
                     and time.time() < funded_until(), "S06_R3_SINGLE_RESERVE_BEFORE_RECONCILE")
        if version >= 13:
            observed = read(inputs["prior_pre_effect_query_sha256"])
            original = read(inputs["original_target_sha256"])
            op = observed["owner_query"]["contact_payment"]["operation"]
            guarded = read(inputs["prior_guarded_candidate_sha256"])
            state = guarded["retained"]
            lab.require(guarded["workflow_present"] and state["intent"] == "proved"
                         and state["proof_dispatched"] and state["outbox_present"]
                         and state["potential_external_exposure"] and state["send_request_present"]
                         and op["command_id"] == original["original"]
                         and op["original_request_sha256_hex"] == original["request_sha256"]
                         and op["reserve_only"] and op["financial"] == "outcome_uncertain"
                         and op["transaction_id_hex"] == read(prior / "reconciled-candidate-id.json")
                         and observed["new_financial_dispatches"] == [0, 0, 0]
                         and observed["new_contribution_dispatches"] == 0
                         and read(inputs["prior_network_effects_sha256"]) ==
                             {name:dict(zero) for name in expected_receiver}
                         and "LocalAuthRequired" in inputs["prior_pre_effect_failure_sha256"].read_text()
                         and not (init_diagnostics / "target-continue-transport.json").exists(),
                         "S06_R3_EXACT_CANDIDATE_BEFORE_DIAGNOSTIC_REFUSAL")
        if version == 14:
            failure = inputs["prior_history_refusal_sha256"].read_text()
            continuation_receipt = read(inputs["prior_readonly_continue_receipt_sha256"])
            exact = read(inputs["prior_exact_current_query_sha256"])["contact_payment"]["operation"]
            lab.require("PNDR_SUBMIT stage=FEE_AUTHORITY_HISTORY" in failure
                         and "PNDR_NATIVE_TRANSPORT_REFUSAL op=3 phase=ADMISSION" in failure
                         and "dispatched=false" in failure
                         and continuation_receipt["status"] == "unknown"
                         and exact["command_id"] == original["original"]
                         and exact["original_request_sha256_hex"] == original["request_sha256"]
                         and exact["transaction_id_hex"] == op["transaction_id_hex"]
                         and not (prior / "reserve-reconciliation-effects.json").exists(),
                         "S06_R3_EXACT_CANDIDATE_BEFORE_REDUNDANT_HISTORY_REFUSAL")
        RECORD.mkdir(mode=0o700)
    else:
        previous = prior / "selection.json"
        stop = prior / "native-stop.log"
        original = read(previous)
        match = {
            "schema":{5:"cec-wallet-w16-w20-s06-pre-dispatch-continuation-v5",
                      6:"cec-wallet-w16-w20-s06-retained-reserve-observation-v6",
                      7:"cec-wallet-w16-w20-s06-retained-reserve-continue-v7",
                      8:"cec-wallet-w16-w20-s06-retained-reserve-fresh-anchor-v8",
                      9:"cec-wallet-w16-w20-s06-retained-prepared-provider-v9",
                      10:"cec-wallet-w16-w20-s06-retained-pending-prepared-v10"}.get(
                          version, f"cec-wallet-w16-w20-s06-pre-monetary-continuation-v{version}"),
            "prior_selection_sha256":lab.digest(previous),
            "prior_guarded_stop_sha256":lab.digest(stop),
            "native_manifest_sha256":lab.digest(NATIVE / "manifest.json"),
        }
        if version >= 3:
            match.update(prior_signed_progress_sha256=lab.digest(PRIOR_REPLAY),
                         prior_consumer_sha256=original["executable"]["sha256_hex"],
                         original_owner_request_sha256=lab.digest(ROOT / "owner-p.json"))
        else:
            lab.require(selected["executable"] == original["executable"], "S06_RETAINED_CONSUMER_BYTES")
        if version >= 5:
            match.update(prior_services_sha256=lab.digest(prior / "services.aesgcm"),
                         original_funding_origin_sha256=lab.digest(ROOT / "funding-origin"),
                         original_funding_selection_sha256=lab.digest(ROOT / "authenticated-disjoint-funding.json"),
                         original_provider_setup_sha256=lab.digest(ROOT / "provider-setup-plan"),
                         original_wallet_anchor_sha256=lab.digest(ROOT / "wallet-start-anchor.json"))
        if version >= 6:
            match.update(original_target_sha256=lab.digest(ROOT / "target-original.json"),
                         original_displayed_reserve_sha256=lab.digest(ROOT / "target-exact-reserve-only-review.json"),
                         prior_wallet_resumed_anchor_sha256=lab.digest(prior / "wallet-resumed-anchor.json"))
        if version >= 7:
            observed = ROOT / "target-first-retained-readback.json"
            counters = prior / "monetary-counters-after-managed.json"
            match.update(prior_exact_target_readback_sha256=lab.digest(observed),
                         prior_no_effects_sha256=lab.digest(counters))
            readback = read(observed)
            retained = read(ROOT / "target-original.json")
            operation = readback["owner_query"]["contact_payment"]["operation"]
            lab.require(readback["initial_transport"]["status"] == "unknown"
                         and readback["reserve_evidence"] is None and readback["pending_commands"] == 0
                         and readback["new_financial_dispatches"] == [0, 0, 0]
                         and readback["new_contribution_dispatches"] == 0
                         and operation["command_id"] == retained["original"]
                         and operation["original_request_sha256_hex"] == retained["request_sha256"]
                         and operation["reserve_only"] and operation["financial"] == "intent_retained"
                         and operation["transaction_id_hex"] is None
                         and read(counters) == read(prior / "monetary-counters-before.json"),
                         "S06_EXACT_UNDISPATCHED_RESERVE_WORKFLOW")
        if version >= 8:
            original_observation = ROOT / "continuation-v6"
            original_counters = original_observation / "monetary-counters-after-managed.json"
            match.update(original_observation_no_effects_sha256=lab.digest(original_counters))
            lab.require(read(original_counters) == read(original_observation / "monetary-counters-before.json"),
                         "S06_ORIGINAL_TARGET_OBSERVATION_EFFECTS")
        if version == 8:
            lab.require(selected["executable"] == original["executable"]
                         and not (ROOT / "target-continue-transport.json").exists()
                         and not (prior / "guarded-target-before-continue.json").exists()
                         and not (prior / "target-before-continue.json").exists(),
                         "S06_RETAINED_CONSUMER_BEFORE_CONTINUE")
        if version >= 9:
            failure = ROOT / "continuation-v8/managed-full.log"
            receipt = ROOT / "target-continue-transport.json"
            match.update(prior_preproof_failure_sha256=lab.digest(failure),
                         prior_continue_receipt_sha256=lab.digest(receipt),
                         resume_server_sha256=selected["resume_server"]["sha256_hex"])
            reported = failure.read_text()
            lab.require("stage=BEGIN_CONFIRMED event=END status=PASS" in reported
                         and "stage=PREFLIGHT_BEFORE_DISPATCH event=END status=FAIL class=limit" in reported
                         and "stage=capacity_funding_preproof class=limit" in reported
                         and read(receipt)["status"] == "unknown",
                         "S06_EXACT_PREPROOF_PROVIDER_REFUSAL")
        if version == 10:
            guarded = prior / "guarded-target-before-continue.json"
            readback = prior / "target-before-continue.json"
            match.update(prior_guarded_prepared_sha256=lab.digest(guarded),
                         prior_prepared_readback_sha256=lab.digest(readback))
            owning = read(guarded)
            prepared = owning["retained"]
            observed = read(readback)
            operation = observed["owner_query"]["contact_payment"]["operation"]
            lab.require(selected["resume_server"] == original["resume_server"]
                         and owning["workflow_present"]
                         and prepared["intent"] == "prepared" and prepared["send_request_present"]
                         and not prepared["proof_dispatched"] and not prepared["outbox_present"]
                         and not prepared["receipt_present"] and not prepared["potential_external_exposure"]
                         and observed["initial_transport"]["status"] == "unknown"
                         and observed["pending_commands"] == 1 and observed["reserve_evidence"] is None
                         and observed["new_financial_dispatches"] == [0, 0, 0]
                         and observed["new_contribution_dispatches"] == 0
                         and operation["command_id"] == retained["original"]
                         and operation["original_request_sha256_hex"] == retained["request_sha256"]
                         and operation["financial"] == "preparing" and operation["reserve_only"]
                         and operation["transaction_id_hex"] is None
                         and not (prior / "target-continue-transport.json").exists(),
                         "S06_EXACT_PREPARED_BEFORE_FIRST_PROOF")
        lab.require(ROOT == ROOTS[1] and continuation == match, "S06_EXACT_RETAINED_CONTINUATION")
        lab.require(all(selected[key] == original[key] for key in (
            "fixture", "workers", "artifact_store", "artifact_build", "guard_candidate")),
            "S06_RETAINED_NATIVE_AND_CONSUMER_BINDINGS")
        stopped = read(stop)
        lab.require(stopped["status"] == "STOPPED" and stopped["history_preserved"]
                     and stopped["run_id"] == read(NATIVE / "manifest.json")["run_id"]
                     and (version >= 5 or not (ROOT / "funding-origin").exists())
                     and (ROOT / "target-original.json").exists() == (version >= 6)
                     and not (ROOT / "selected-original.json").exists(), "S06_PRE_MONETARY_STOP_REQUIRED")
        if version >= 5:
            lab.require(time.time() < funded_until(), "S06_ORIGINAL_FUNDED_WINDOW_EXPIRED")
        RECORD.mkdir(mode=0o700)
    save(lab, RECORD / "selection.json", selected)
    command = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--die-with-parent",
               "--bind", "/", "/", "--proc", "/proc", "--dev", "/dev"]
    for name in helpers.MOUNTS:
        path = ROOT / name
        if RECORD == ROOT:
            path.mkdir(mode=0o700)
        else:
            lab.require(path.is_dir() and not any(path.iterdir()), "S06_FRESH_SERVICE_MOUNT_REQUIRED")
        command.extend(["--perms", "0700", "--tmpfs", str(path)])
    command.extend([sys.executable, "-B", __file__, str(RECORD / "selection.json"), "--inside"])
    raise SystemExit(subprocess.run(command, cwd=SOURCE).returncode)


if __name__ == "__main__":
    main()
