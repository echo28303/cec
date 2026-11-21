#!/usr/bin/env python3
"""Run the S04 operator-envelope workload on fresh isolated native custody."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
from threading import Barrier
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dpos_s04_protected import measure_native_overlap, optional_writer_absence, run_deposit
from dpos_s04_resources import ValidatorEnvelope, environment_record

CHECKOUT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, CHECKOUT / "scripts" / filename)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


s02 = module("s02", "dpos-s02.py")
s04_build = module("s04_build", "dpos-s04-build.py")
vote_codec = module("s04_native_vote_codec", "dpos-b03-f1.py")
a7, a8 = s02.a7, s02.a8
artifacts, need, read, save, digest = s02.artifacts, s02.need, s02.read, s02.save, s02.digest
MEASURED = 0
CAPACITY_COUNT = 16
PROTECTED_COUNT = 16
VERIFICATION_PROBES = 2
GROUP_FIXTURE = "dpos_s02_fee_fixture::s04_group::phase"
CAPACITY_FIXTURE = "dpos_s02_fee_fixture::s04_capacity::phase"
SEGMENT_BLOCKS = 20


def load_build(selection, correction=None, writer_revision=False):
    need(artifacts.HEX.fullmatch(selection), "S04_EXACT_BUILD_ID")
    store = artifacts.Store(create=False)
    build_id, selected = store.select(selection)
    roles = selected["roles"]
    provenance = selected["provenance"]
    need(set(roles) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive"},
         "S04_BUILD_ROLES")
    need(provenance["boundary"] == s04_build.BOUNDARY and provenance["profile"] == s02.build.PROFILE,
         "S04_NATIVE_BUILD_PROFILE")
    if not writer_revision:
        need(provenance["rust"]["source"] == s04_build.build.rust_inputs(), "S04_NATIVE_BUILD_SOURCE")
    archive_id = provenance["protected_worker_build"]
    need(artifacts.HEX.fullmatch(archive_id), "S04_EXACT_ARCHIVE_BUILD_ID")
    archive = artifacts.read_json(store.root / "builds" / (archive_id + ".json"))
    need(archive["roles"]["archive"] == roles["archive"]
         and archive["provenance"]["boundary"] == s04_build.ARCHIVE_BOUNDARY
         and archive["provenance"]["profile"] == s02.build.PROFILE,
         "S04_ARCHIVE_ROLE_SOURCE")
    if not writer_revision:
        need(archive["provenance"]["source"] == s04_build.build.rust_inputs(s04_build.ARCHIVE_INPUTS),
             "S04_ARCHIVE_SOURCE_CLOSURE")
    need(hashlib.sha256(artifacts.encoded(archive)).hexdigest() == archive_id, "S04_ARCHIVE_BUILD_ID")
    s04_build.build.verify_hashes(archive["provenance"]["locks"])
    engine = read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]["binary_sha256"]
    observer = read(CHECKOUT / s02.build.OBSERVER_LOCK)
    need(roles["engine"]["sha256"] == engine and roles["helper"]["sha256"] == observer["binary_sha256"]
         and observer["capability"] == s02.build.CAPABILITY, "S04_PINNED_NATIVE_ENGINE_OBSERVER")
    sources = provenance["selected_source_sha256"]
    if correction is not None:
        checked = correction["provenance"]["selected_source_sha256"]
        controller_paths = {"scripts/dpos-s04.py", "scripts/dpos_s04_protected.py"}
        changed = {name for name in sources.keys() | checked.keys() if sources.get(name) != checked.get(name)}
        need("scripts/dpos-s04.py" in changed, "S04_CONTROLLER_CORRECTION_REQUIRED")
        if writer_revision:
            writer = "crates/cec-store/src/financial_handover.rs"
            replay_fixtures = {"crates/cec-wallet/src/dpos_s04_capacity_fixture.rs",
                               "crates/cec-wallet/src/dpos_s04_fee_group.rs"}
            next_roles = correction["roles"]
            need(writer in changed and changed <= controller_paths | replay_fixtures | {writer}
                 and roles.keys() == next_roles.keys() and roles["node"] != next_roles["node"]
                 and all(next_roles[role] == roles[role] for role in ("archive", "guard", "engine", "helper")),
                 "S04_CONDITIONAL_WRITER_ROLE_CORRECTION")
        else:
            need(selected["roles"] == correction["roles"] and changed <= controller_paths,
                 "S04_CORRECTION_CONTROLLER_ONLY")
        sources = checked
    for name, expected in sources.items():
        need(digest(CHECKOUT / name) == expected, "S04_SOURCE_CHANGED_" + name)
    need(set(s04_build.RUNNER) <= sources.keys(), "S04_CONTROLLER_SET")
    return store, build_id, selected


def fixture(owned, root, phase, *, label=None, seconds=240, poll=None, executable=None, **fields):
    group = phase.startswith("w3-")
    label = label or phase
    request = owned.root / (label + ".request.json")
    timeout = seconds - 20
    if phase in {"w3-reserve", "w3-certify", "w3-submit"}:
        timeout = min(timeout, 120)  # cec-api HTTP request ceiling
    save(request, {"phase": phase, "root": str(root), "timeout_seconds": timeout, **fields})
    test = GROUP_FIXTURE if group else CAPACITY_FIXTURE
    command = [executable or root / "bin/owner", "--exact", test, "--ignored", "--nocapture", "--test-threads=1"]
    env = {"CEC_DPOS_S02_FEE_REQUEST": str(request)}
    started = time.monotonic()
    if poll is None:
        owned.finite(label, command, seconds, env)
    else:
        process = owned.spawn(label, command, env)
        try:
            while process.poll() is None and time.monotonic() < started + seconds - 15:
                poll()
                if process.poll() is None:
                    time.sleep(.25)
            need(process.poll() == 0, "S04_PHASE_CHILD_FAILED_" + label)
        finally:
            cleanup = a8.b01.reaper.reap_owned_group(label, process, started + seconds)
            save(owned.root / (label + "-finite.json"), cleanup)
        need(cleanup["group_empty"] and not cleanup["forced"], "S04_PHASE_GROUP_CLEANUP_" + label)
    marker = "S04_GROUP_RESULT " if group else "S04_CAPACITY_RESULT "
    output = (owned.root / (label + ".stdout")).read_text()
    rows = [json.loads(line.split(marker, 1)[1]) for line in output.splitlines() if marker in line]
    need(len(rows) == 1 and rows[0]["phase"] == phase and "1 passed; 0 failed; 0 ignored" in output,
         "S04_EXACT_WORKLOAD_PHASE_" + label)
    return rows[0], time.monotonic() - started


def prepare(args):
    root = s02.root_path(args.name)
    need(root.name.startswith("s04-") and args.min_free_bytes > 0 and args.min_free_inodes > 0,
         "S04_FRESH_ROOT_AND_STORAGE_FLOORS")

    def execution():
        environment = environment_record(root, args.cpus)
        policy_path = CHECKOUT.parent / "dpos-s04-support/config/resource-policy.json"
        support = a8.b07.s08.git("-C", str(policy_path.parents[1]), "rev-parse", "HEAD")
        need(support == args.support_commit, "S04_RESOURCE_POLICY_SUPPORT_COMMIT")
        policy = read(policy_path)
        need(policy["max_cpu_threads"] == 30 and policy["cargo_jobs"] == 16, "S04_RESOURCE_POLICY")
        environment["resource_policy"] = {"sha256": digest(policy_path), **policy}
        save(root / "s04-environment.json", environment)
        output = root / "fee-genesis"
        a8.b07.private_directory(output)
        owned = a8.b01.Owned(output, {**os.environ, "RAYON_NUM_THREADS": "2"})
        try:
            keys, _ = s02.fee_phase(owned, root, "keys", seconds=45)
            save(root / "fee-owner-keys.json", {key: keys[key] for key in
                                              ("fee_payer_owner_key_hex", "fee_target_owner_key_hex")})
            generated, _ = fixture(owned, root, "w3-keys", seconds=45,
                                   load_note_count=CAPACITY_COUNT + PROTECTED_COUNT)
            save(root / "s04-funding.json", generated["funding"])
        finally:
            save(output / "cleanup.json", a8.b01.cleanup(owned))
        return {"min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}

    a8.prepare_loopback(root, args.build, args.support_commit, load_build, execution,
                        selection_schema=s02.SELECTION, network_schema=s02.NETWORK, controller=Path(__file__))
    save(root / "s04-selection.json", {
        "schema": "cec-dpos-s04-operator-trial-v1", "prepared_sha256": digest(root / "prepared.json"),
        "environment_sha256": digest(root / "s04-environment.json"),
        "funding_sha256": digest(root / "s04-funding.json"), "native_selection_sha256": digest(root / "selection.json"),
    })


class Owned(a8.b01.Owned):
    def __init__(self, root, env, envelope):
        super().__init__(root, env)
        self.envelope = envelope

    def spawn(self, label, argv, extra=None):
        if label.startswith(("node-0-", "engine-create-0-")):
            if label.startswith("node-0-"):
                extra = {**(extra or {}), "CEC_P1_METRICS": "1"}
            process = super().spawn(label, self.envelope.wrap(label, argv), extra)
            self.envelope.register(label, process, argv)
            return process
        return super().spawn(label, argv, extra)


class Live(s02.Live):
    def __init__(self, root, output, envelope, correction=None, writer_revision=False):
        self.build_loader = lambda selection: load_build(selection, correction, writer_revision)
        a8.Live.__init__(self, root, output)
        enrolled_controller = read(root / "artifact-build.json")["build"]["provenance"][
            "selected_source_sha256"]["scripts/dpos-s04.py"]
        need(self.selection["schema"] == s02.SELECTION and self.network["schema"] == s02.NETWORK
             and self.public["profile"] == s02.build.PROFILE and self.network["block_interval_ms"] == 12000
             and self.network["epoch_blocks"] == 5 and self.prepared["controller_sha256"] == enrolled_controller,
             "S04_PREPARED_PROFILE")
        self.envelope = envelope
        self.owned = Owned(output, self.owned.env, envelope)
        self.next_sample = 0

    def monitor(self):
        now = time.monotonic()
        if now >= self.next_sample:
            self.envelope.sample()
            self.next_sample = now + 1

    def wait(self, observe, label, seconds, actors=None):
        def sampled():
            self.monitor()
            return observe()
        return super().wait(sampled, label, seconds, actors)

    def launch(self, indices, **kwargs):
        started = time.monotonic()
        super().launch(indices, **kwargs)
        if MEASURED in indices:
            self.envelope.sample(f"measured-generation-{self.generations[MEASURED]}-started")
            self.mark("s04_measured_launch", generation=self.generations[MEASURED],
                      seconds_through_abci_and_guard_spawn=time.monotonic() - started)

    def fee(self, phase, *, label=None, seconds=240, maintain=True, **fields):
        self.envelope.sample((label or phase) + "-begin")
        def poll():
            self.monitor()
            if maintain:
                self.join_financial_cut(a8.ORIGINALS, MEASURED)
        result, seconds = fixture(self.owned, self.root, phase, label=label, seconds=seconds, executable=self.owner,
                                  poll=poll if self.engines else None, api_address=self.nodes[MEASURED]["api"], **fields)
        self.mark("s04_workload_phase", phase=phase, worker_seconds=seconds, result=result)
        return result

    def cut(self, label, through=None, *, live=True):
        through = self.tip(a8.ORIGINALS) if through is None else through
        if live:
            self.capture(through, MEASURED)
        self.envelope.sample(label)
        measured = self.role_home(MEASURED)
        self.envelope.cut(label + "-measured-validator", roots=[measured])
        self.envelope.cut(label + "-other-retained", roots=[self.root], excluded=(measured, self.root / "bin", self.output))
        self.mark("s04_retention_cut", label=label, financial_height=through - 1, signed_successor=through,
                  configured_segment_blocks=SEGMENT_BLOCKS)

    def basic(self):
        for height in (1, 5, 10):
            self.observe_height(height, a8.ORIGINALS)
            self.cut(f"bringup-h{height}", height)
        self.readiness()
        self.checkpoint_probe()
        self.wait(lambda: self.common_financial_cut(a8.ORIGINALS, MEASURED), "S04_FINANCIAL_READINESS", 120)
        self.metrics("idle-ready")

    def metrics(self, label):
        save(self.output / ("node-metrics-" + label + ".json"), self.performance_counters())

    def joined(self, label):
        self.wait(lambda: self.common_financial_cut(a8.ORIGINALS, MEASURED), label, 180)

    def group(self, target=None, retained_additions=False):
        self.joined("S04_TARGET_INITIAL_CUT")
        if target is None:
            target = self.fee("w3-prepare", **self.history_inputs())["target_id"]
        self.at_joined_cut("w3-reserve")
        if not retained_additions:
            finite_cut = self.tip(a8.ORIGINALS) + 120
            self.fee("w3-additions", seconds=480, approvals=[
                {"target_id_hex": target, "slot": slot, "fee": 2,
                 "admit_through": finite_cut if slot == 0 else None}
                for slot in range(8)
            ], **self.history_inputs())
        self.at_joined_cut("w3-certify", seconds=420)
        self.at_joined_cut("w3-submit")
        height = self.wait(lambda: self.inclusion(target), "S04_EIGHT_GROUP_INCLUSION", 180)
        self.observe_height(height + 1, a8.ORIGINALS)
        self.mark("s04_eight_group_inclusion", transaction=target, height=height)
        return height

    def inclusion(self, transaction):
        reply = self.api(MEASURED, "get_payment_status", tx_id_hex=transaction)
        data = reply.get("data") or {}
        if data.get("status") == "CHECKPOINTED":
            return data["checkpoint_height"]
        self.join_financial_cut(a8.ORIGINALS, MEASURED)
        return None

    def at_joined_cut(self, phase, seconds=180):
        prior = 0
        attempts = 0

        def attempt():
            nonlocal prior, attempts
            if self.tip((MEASURED,)) <= prior:
                return None
            cuts = self.common_financial_cut(a8.ORIGINALS, MEASURED)
            if not cuts or cuts[0]["height"] <= prior:
                return None
            prior = cuts[0]["height"]
            attempts += 1
            result = self.fee(phase, label=f"{phase}-{attempts:02}", seconds=seconds, maintain=False)
            if result["ok"]:
                return result
            failures = [row for row in result.get("rows", [result]) if not row["ok"]]
            need(failures and all(row.get("code") in {"NOT_READY", "BUSY", "UNAVAILABLE", "ADMISSION_REQUIRED"}
                                  for row in failures),
                 "S04_EXACT_ORIGINAL_PHASE_REFUSAL_" + phase)
            return None

        return self.wait(attempt, "S04_JOINED_ORIGINAL_" + phase, seconds + 180)


def measure_capacity(live):
    live.fee("s04-capacity-prepare", seconds=500, **live.history_inputs())
    live.joined("S04_ORDINARY_LOAD_INITIAL_CUT")
    run_result = live.fee("s04-capacity-run", seconds=260,
                          engine_genesis=str(live.root / "v0/engine/config/genesis.json"),
                          authorization={"path": str(live.root / "authorization.json"),
                                         "sha256_hex": live.prepared["permit_sha256"]})
    drained = live.fee("s04-capacity-drain", seconds=360)
    live.metrics("ordinary-load-drained")
    live.mark("s04_capacity_settled", capacity=run_result, drained=drained)
    need(not drained["unresolved"] and drained["selected_after"]["admission"]["queued"]["count"] == 0
         and drained["selected_after"]["admission"]["active"]["count"] == 0, "S04_SAFE_ORDINARY_DRAIN")
    return run_result["pass"] and drained["pass"], [
        {"transaction": row["transaction"], "height": row["height"]} for row in drained["included"]]


def verification_metrics(live):
    connection = http.client.HTTPConnection(*a8.b07.address(live.nodes[MEASURED]["api"]), timeout=5)
    try:
        connection.request("POST", "/v0", b'{"operation":"get_metrics"}', {
            "Content-Type": "application/json", "Authorization": "Bearer " + live.tokens[MEASURED],
        })
        reply = connection.getresponse()
        raw = reply.read(2 * 1024 * 1024 + 1)
        need(reply.status == 200 and len(raw) <= 2 * 1024 * 1024, "S04_VERIFICATION_METRICS_REPLY")
        result = json.loads(raw)
        need(result["ok"], "S04_AUTHENTICATED_VERIFICATION_METRICS")
        return result["data"]
    finally:
        connection.close()


def verify_first_over(live, retained=None):
    first = CAPACITY_COUNT + PROTECTED_COUNT - VERIFICATION_PROBES
    rows = retained["candidates"] if retained else live.fee(
        "s04-load-prepare", label="w2-verification-prepare", load_start=first,
        load_count=VERIFICATION_PROBES, **live.history_inputs())["candidates"]
    need({row["index"] for row in rows} == set(range(first, first + VERIFICATION_PROBES)) and
         len({row["tx_id_hex"] for row in rows}) == VERIFICATION_PROBES, "S04_INDEPENDENT_VERIFICATION_PROBES")
    payloads = {}
    for row in rows:
        raw = (live.root / f"fee-custody/fee-load-{row['index']}.candidate").read_bytes()
        need(len(raw) == row["candidate_bytes"] and hashlib.sha256(raw).hexdigest() == row["candidate_sha256"],
             "S04_EXACT_VERIFICATION_PROBE_BYTES")
        payloads[row["tx_id_hex"]] = base64.b64encode(raw).decode()

    live.joined("S04_VERIFICATION_INITIAL_CUT")
    def submit(tx):
        return live.api(MEASURED, "submit_payment", timeout=35, payment_b64=payloads[tx])

    if retained:
        winner, loser = retained["winner"], retained["loser"]
        need({winner, loser} == payloads.keys(), "S04_RETAINED_VERIFICATION_IDENTITIES")
        refusal = {"retained_event": retained["refusal"]}
    else:
        before = verification_metrics(live)
        before_pool = before["verification_work_pool"]
        need(before_pool["limit"] == 1 and before_pool["active"] == 0 and before_pool["available"] == 1,
             "S04_FREE_SINGLE_VERIFICATION_PERMIT")
        live.envelope.sample("w2-verification-burst")
        gate = Barrier(VERIFICATION_PROBES)

        def simultaneous(tx):
            gate.wait(timeout=5)
            return submit(tx)

        with ThreadPoolExecutor(max_workers=VERIFICATION_PROBES) as pool:
            calls = {tx: pool.submit(simultaneous, tx) for tx in payloads}
            observed = {tx: call.result() for tx, call in calls.items()}
        after = verification_metrics(live)
        wins = [tx for tx, reply in observed.items() if reply.get("ok")]
        losses = [tx for tx, reply in observed.items() if reply.get("code") == "BUSY"]
        live.mark("s04_verification_burst_replies", replies=observed)
        need(len(wins) == len(losses) == 1, "S04_ONE_VALID_VERIFICATION_REFUSAL")
        winner, loser = wins[0], losses[0]
        need(observed[winner]["data"] == {"tx_id_hex": winner, "status": "PENDING_UNKNOWN"},
             "S04_VERIFICATION_WINNER_ADMITTED")
        after_pool = after["verification_work_pool"]
        events = [event for event in after["diagnostics"]["events"]
                  if event["tx_id_hex"] == loser and event["stage"] == "ADMISSION"
                  and int(event["sequence"]) > int(before["diagnostics"]["last_sequence"])]
        need(len(events) == 1 and events[0]["origin"] == "VERIFICATION_PERMIT" and events[0]["code"] == "BUSY"
             and after_pool["admission_refused"] == before_pool["admission_refused"] + 1
             and after_pool["active_peak"] == after_pool["limit"] == 1, "S04_ACTUAL_VERIFICATION_LIMIT")
        refusal = {"event": events[0], "before_pool": before_pool, "after_pool": after_pool}
    live.mark("s04_verification_permit_refused", accepted=winner, refused=loser, **refusal)

    # The current-vote endpoint also refuses absence when no current intent
    # authorizes emission. Historical duty status owns that readback.
    kinds = ("payment", "reservation_certificate", "receipt")

    def absent_before_retry():
        status = live.api(MEASURED, "get_payment_status", tx_id_hex=loser)
        absent = {kind: live.api(MEASURED, "get_artifact", tx_id_hex=loser, kind=kind)["code"] for kind in kinds}
        duty = live.api(MEASURED, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": loser})
        if any(code in {"BUSY", "NOT_READY"} for code in (status["code"], duty["code"], *absent.values())):
            live.join_financial_cut(a8.ORIGINALS, MEASURED)
            return None
        data = status.get("data") or {}
        details = {field: data.get(field) for field in ("tx_id_hex", "status", "checkpoint_height")}
        live.mark("s04_verification_refused_readback", status=details, artifacts=absent, writer=duty)
        need(status.get("ok") and status["data"]["status"] == "UNKNOWN" and status["data"]["tx_id_hex"] == loser
             and status["data"]["receipt_b64"] is None and status["data"]["checkpoint_height"] is None
             and all(code == "NOT_FOUND" for code in absent.values()) and duty.get("ok")
             and not duty["data"]["historical_duty"] and not duty["data"]["fact_known"]
             and not duty["data"]["payment_known"] and duty["data"]["restriction_count"] == 0,
             "S04_VERIFICATION_REFUSAL_NO_OBLIGATION")
        return status["data"], absent, duty["data"]

    status, absent, duty = live.wait(absent_before_retry, "S04_VERIFY_NO_DURABLE_OBLIGATION", 90)
    live.mark("s04_verification_first_over", accepted=winner, refused=loser,
              status=status, artifacts=absent, writer_duty=duty,
              candidate_charges=[{k: row[k] for k in ("tx_id_hex", "candidate_bytes", "candidate_work")} for row in rows])
    if retained and live.inclusion(winner) is None:
        live.joined("S04_VERIFICATION_WINNER_RECONCILE_CUT")
        retry = submit(winner)
        need(retry.get("ok") and retry["data"]["tx_id_hex"] == winner,
             "S04_SAME_ACCEPTED_VERIFICATION_ORIGINAL")
    winner_height = live.wait(lambda: live.inclusion(winner), "S04_VERIFICATION_WINNER_DRAIN", 120)
    live.joined("S04_VERIFICATION_EXACT_RETRY_CUT")
    retry = submit(loser)
    need(retry.get("ok") and retry["data"] == {"tx_id_hex": loser, "status": "PENDING_UNKNOWN"},
         "S04_EXACT_VERIFICATION_FIRST_OVER_RETRY")
    retry_height = live.wait(lambda: live.inclusion(loser), "S04_VERIFICATION_EXACT_RETRY_DRAIN", 120)
    live.metrics("verification-bound-drained")
    return [{"transaction": winner, "height": winner_height}, {"transaction": loser, "height": retry_height}]


def checked_vote(live, journal, height):
    block = read(live.root / f"history/block-{height}.json")["result"]
    successor = read(live.root / f"history/block-{height+1}.json")["result"]["block"]
    commit = successor["last_commit"]
    need(int(commit["height"]) == height and commit["block_id"] == block["block_id"], "S04_LOADED_CANONICAL_BLOCK")
    key = live.nodes[MEASURED]["public_key_hex"]
    public_key = bytes.fromhex(key)
    address = hashlib.sha256(public_key).digest()[:20].hex().upper()
    validators = read(live.root / f"history/validators-{height}.json")["result"]["validators"]
    roster = [row for row in validators if row["address"].upper() == address]
    need(len(roster) == 1 and base64.b64decode(roster[0]["pub_key"]["value"], validate=True) == public_key,
         "S04_MEASURED_VOTING_ROSTER")
    need(journal[0]["kind"] == "CREATE" and journal[0]["data"]["public_key"] == key, "S04_MEASURED_CUSTODY")
    in_commit = [row for row in commit["signatures"] if row["validator_address"].upper() == address
                 and row["block_id_flag"] == 2 and row["signature"]]
    need(len(in_commit) <= 1, "S04_DUPLICATE_MEASURED_VOTE")
    parent = read(live.root / f"history/block-{height-1}.json")["result"]
    proof = None
    for row in journal:
        if row["kind"] != "COMMIT":
            continue
        state = json.loads(bytes.fromhex(row["data"]["native_state_hex"]))
        if (int(state["height"]), state["round"], state["step"]) != (height, int(commit["round"]), 3):
            continue
        prepare = journal[row["data"]["intent_sequence"] - 1]
        need(prepare["kind"] == "PREPARE" and prepare["sequence"] < row["sequence"]
             and prepare["data"]["kind"] == "vote", "S04_DURABLE_VOTE_PREPARE")
        data = vote_codec.probe.pb_fields(bytes.fromhex(row["data"]["response_hex"]))
        if not data.get(4):  # nil vote
            continue
        parts = vote_codec.probe.pb_fields(data[4])
        if parts.get(1, b"").hex().upper() != commit["block_id"]["hash"].upper():
            continue
        part_set = vote_codec.probe.pb_fields(parts[2])
        need(part_set[1] == int(commit["block_id"]["parts"]["total"])
             and part_set[2].hex().upper() == commit["block_id"]["parts"]["hash"].upper()
             and data[1] == 2 and data[2] == height and data.get(3, 0) == int(commit["round"])
             and data[6].hex().upper() == address, "S04_EXACT_MEASURED_PRECOMMIT_CONTEXT")
        authority = journal[prepare["data"]["authority_sequence"] - 1]
        need(authority["kind"] == "OPERATIONAL_AUTHORITY" and authority["sequence"] < prepare["sequence"]
             and authority["data"]["key_hex"] == key, "S04_CURRENT_MEASURED_SIGNING_AUTHORITY")
        floor = authority["data"]["floor"]
        current_header = block["block"]["header"]
        need(floor["height"] == height - 1 and floor["block_hash_hex"] == parent["block_id"]["hash"].lower()
             and floor["app_hash_hex"] == current_header["app_hash"].lower()
             and floor["next_validators_hash_hex"] == current_header["validators_hash"].lower(),
             "S04_MEASURED_WRITER_PROCESSED_CANONICAL_PARENT")
        stamp = vote_codec.probe.pb_fields(data[5])
        when = datetime.fromtimestamp(stamp.get(1, 0), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        timestamp = f"{when}.{stamp.get(2, 0):09}Z"
        signature = base64.b64decode(state["signature"], validate=True)
        need(data[8] == signature and all(base64.b64decode(v["signature"], validate=True) == signature
                                         for v in in_commit), "S04_EXACT_MEASURED_SIGNATURE_BYTES")
        canonical = vote_codec.canonical_precommit(
            {"signed_header": {"header": block["block"]["header"], "commit": commit}},
            {"block_id_flag": 2, "timestamp": timestamp}, live.public["chain_id"],
        )
        need(all(vote_codec.canonical_precommit(
            {"signed_header": {"header": block["block"]["header"], "commit": commit}},
            slot, live.public["chain_id"]) == canonical for slot in in_commit), "S04_COMMIT_VOTE_TIMESTAMP")
        need(bytes.fromhex(state["signbytes"]) == canonical and proof is None, "S04_EXACT_SIGNED_VOTE_BYTES")
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical)
        proof = {"height": height, "block": commit["block_id"]["hash"].lower(), "round": int(commit["round"]),
                 "commit_member": bool(in_commit), "journal_sequence": row["sequence"], "vote_time": timestamp,
                 "processed_height": floor["height"], "processed_app_hash": floor["app_hash_hex"],
                 "signed_bytes_sha256": hashlib.sha256(canonical).hexdigest()}
    need(proof is not None, f"S04_MEASURED_CANONICAL_PRECOMMIT_H{height}")
    return proof


def cadence(live, through):
    blocks = [read(live.root / f"history/block-{height}.json")["result"]["block"]
              for height in range(1, through + 1)]
    times = [datetime.fromisoformat(block["header"]["time"]) for block in blocks]
    save(live.output / "signed-cadence.json", [
        {"height": height, "time": block["header"]["time"],
         "interval_seconds": None if height == 1 else (times[height - 1] - times[height - 2]).total_seconds(),
         "entries": len(block["data"]["txs"] or []),
         "entry_bytes": sum(len(base64.b64decode(tx, validate=True)) for tx in (block["data"]["txs"] or []))}
        for height, block in enumerate(blocks, start=1)
    ])


def retained_transport_stop(root, build_id, conditional=False):
    previous = root / "operator-live"
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    cleanup = read(previous / "cleanup.json")
    need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S04_PREVIOUS_CUSTODY_STOPPED")
    sizing = next(event for event in events if event["event"] == "s04_capacity_settled")
    need(sizing["drained"]["pass"] and not sizing["drained"]["unresolved"], "S04_PRIOR_LOAD_DRAINED")
    phases = [event for event in events if event["event"] == "s04_workload_phase" and event["phase"].startswith("w3-")]
    need(len(phases) >= 2 and phases[0]["phase"] == "w3-prepare"
         and all(event["phase"] == "w3-reserve" and event["result"]["code"] == "MALFORMED"
                 and event["result"]["observation"] == "TRANSPORT_UNKNOWN"
                 and event["result"]["elapsed_ms"] == 0 for event in phases[1:]), "S04_TRANSPORT_STOP_SCOPE")
    for request in previous.glob("w3-reserve-*.request.json"):
        need(read(request)["timeout_seconds"] > 120, "S04_EXACT_OBSERVED_TRANSPORT_FAILURE")
    target = phases[0]["result"]
    custody = root / "fee-custody/s04-group"
    need(digest(custody / "target.candidate") == target["target"]["sha256"]
         and (custody / "target.reserve").is_file() == conditional, "S04_ORIGINAL_TARGET_CUSTODY")
    _, corrected, correction = load_build(build_id)
    stopped = next(event["height"] for event in reversed(events) if event["event"] == "failure_history_retained")
    return correction, {"status": "CONTROLLER_CORRECTION", "changed_request_budget": "120-second HTTP ceiling",
                        "corrected_build": corrected, "stopped_height": stopped,
                        "target": target["target_id"], "target_sha256": target["target"]["sha256"],
                        "ordinary_capacity_reached": sizing["capacity"]["pass"], "prior_drained": sizing["drained"]["included"]}


def retained_verification_stop(root):
    previous = root / "operator-live-resumed"
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    cleanup = read(previous / "cleanup.json")
    need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S04_VERIFICATION_CUSTODY_STOPPED")
    prepared, = (event["result"]["candidates"] for event in events
                 if event["event"] == "s04_workload_phase" and event["phase"] == "s04-load-prepare")
    replies, = (event["replies"] for event in events if event["event"] == "s04_verification_burst_replies")
    winner, = (tx for tx, reply in replies.items() if reply.get("ok") and reply["data"] == {
        "tx_id_hex": tx, "status": "PENDING_UNKNOWN"})
    loser, = (tx for tx, reply in replies.items() if not reply.get("ok") and reply["code"] == "BUSY")
    need({winner, loser} == {row["tx_id_hex"] for row in prepared} and
         not any(row["event"] == "s04_verification_first_over" for row in events), "S04_TWO_ORIGINAL_PROBE_STOP")
    log = previous / "node-0-1.events.jsonl"
    refused, = (row for line in log.read_text().splitlines() if (row := json.loads(line)).get("tx_id_hex") == loser
                and row["stage"] == "ADMISSION" and row["origin"] == "VERIFICATION_PERMIT" and row["code"] == "BUSY")
    stopped, = (event["height"] for event in events if event["event"] == "failure_history_retained")
    diagnosed = root / "operator-live-reconciled"
    if diagnosed.exists():
        cleanup = read(diagnosed / "cleanup.json")
        need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
             "S04_READBACK_CUSTODY_STOPPED")
        observed = [read(path) for path in sorted(diagnosed.glob("event-*.json"))]
        prior, = (row for row in observed if row["event"] == "s04_verification_refused_readback")
        need(prior["status"]["data"]["tx_id_hex"] == loser and prior["status"]["data"]["status"] == "UNKNOWN"
             and prior["artifacts"]["publish_vote"] == "SAFETY_HALT"
             and not prior["writer"]["data"]["historical_duty"]
             and not any(row["event"] == "s04_verification_first_over" for row in observed), "S04_READBACK_EMISSION_FENCE")
        stopped, = (row["height"] for row in observed if row["event"] == "failure_history_retained")
    return {"winner": winner, "loser": loser, "refusal": refused, "candidates": prepared}, stopped


def retained_conditional_stop(root, target, settled=False):
    previous = root / "operator-live-reconciled-02"
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    cleanup = read(previous / "cleanup.json")
    need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S04_CONDITIONAL_CUSTODY_STOPPED")
    phases = [event for event in events if event["event"] == "s04_workload_phase" and event["phase"].startswith("w3-")]
    need([event["phase"] for event in phases[:2]] == ["w3-reserve", "w3-additions"]
         and all(event["phase"] == "w3-certify" and not event["result"]["ok"] for event in phases[2:])
         and phases[0]["result"]["ok"] and phases[1]["result"]["target_id"] == target,
         "S04_EXACT_CONDITIONAL_STOP_SCOPE")
    published = {row["slot"] for row in phases[-1]["result"]["rows"] if row["ok"]}
    need(published == set(range(1, 7)), "S04_SIX_RETAINED_CONDITIONAL_CERTIFICATES")
    custody = root / "fee-custody/s04-group"
    approvals = read(custody / "approved-contributions.json")
    need(len(approvals) == 8 and all(approval["slot"] == slot and approval["target_id_hex"] == target
                                     for slot, approval in enumerate(approvals)), "S04_EXACT_APPROVED_SLOTS")
    for row in phases[1]["result"]["rows"]:
        slot = row["slot"]
        need(row["admit_through"] == approvals[slot]["admit_through"] and row["fee"] == approvals[slot]["fee"]
             and digest(custody / f"contribution-{slot}.candidate") == row["sha256"], "S04_EXACT_APPROVED_CANDIDATE")
    certified = {str(slot): digest(custody / f"contribution-{slot}.group") for slot in sorted(published)}
    need((custody / "canonical.group").is_file() == settled, "S04_RETAINED_GROUP_DISPOSITION")
    probe, = (event for event in events if event["event"] == "s04_verification_first_over")
    stopped, = (event["height"] for event in events if event["event"] == "failure_history_retained")
    return {"previous": previous.name, "stopped_height": stopped, "approved_cutoff": approvals[0]["admit_through"],
            "reserve_sha256": digest(custody / "target.reserve"), "approvals_sha256": digest(custody / "approved-contributions.json"),
            "certified_sha256": certified, "probe_transactions": [probe["accepted"], probe["refused"]]}


def retained_deposit_stop(root, target):
    previous = root / "operator-live-conditional-revision"
    cleanup = read(previous / "cleanup.json")
    need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S04_DEPOSIT_CUSTODY_STOPPED")
    events = [read(path) for path in sorted(previous.glob("event-*.json"))]
    group, = (row for row in events if row["event"] == "s04_eight_group_inclusion")
    dispatch, = (row["result"] for row in events if row.get("phase") == "w3-submit" and row["result"]["ok"])
    need(group["transaction"] == target and
         dispatch["group_sha256"] == digest(root / "fee-custody/s04-group/canonical.group"), "S04_EXACT_SETTLED_GROUP")
    deposit, = (row for row in events if row["event"] == "protected_original_native_completed")
    held, = (row for row in events if row["event"] == "protected_original_held")
    terms = read(root / "owner-deposit-intent.json")
    need(deposit["transaction"] == held["transaction"] and terms["principal_atoms"] == 25 and terms["fee"] == 0,
         "S04_EXACT_DEPOSIT_STOP")
    rows = [row for event in events if event["event"] == "protected_optional_wave_completed" for row in event["attempts"]]
    attempts = {row["index"]: row for row in rows}
    need(attempts and len(attempts) == len(rows) == len({row["tx_id_hex"] for row in rows}), "S04_EXACT_OPTIONAL_STOP")
    successor = read(root / f"history/block-{deposit['successor']}.json")["result"]
    need(successor["block_id"] == deposit["signed_successor_block"]
         and successor["block"]["last_commit"]["block_id"] == deposit["native_block"], "S04_ORIGINAL_DEPOSIT_SIGNED_SUCCESSOR")
    overlap = measure_native_overlap(previous, deposit["height"], attempts, transaction=deposit["transaction"],
                                     block_hash=deposit["native_block"]["hash"],
                                     next_app_hash=successor["block"]["header"]["app_hash"])
    need(overlap["proof_overlap"], "S04_NO_MEASURED_OPTIONAL_WORK_AT_DEPOSIT_COMMIT")
    stopped, = (event["height"] for event in events if event["event"] == "failure_history_retained")
    return {"stopped_height": stopped, "group_height": group["height"], "transaction": deposit["transaction"],
            "source": terms["source"], "pool": terms["pool"], "candidate_sha256": held["candidate_sha256"],
            "inclusion_height": deposit["height"], "optional_attempts": attempts,
            "measured_overlap": overlap}


def confirm_retained_deposit(live, facts):
    applied, absent, absence_cuts = [], [], {}
    for index, attempt in facts["optional_attempts"].items():
        tx = attempt["tx_id_hex"]
        live.joined("S04_OPTIONAL_READBACK_CUT")
        statuses = [live.api(slot, "get_payment_status", tx_id_hex=tx) for slot in a8.ORIGINALS]
        need(all(row.get("ok") and row["data"]["tx_id_hex"] == tx for row in statuses), "S04_OPTIONAL_EXACT_STATUS")
        scopes = {row["data"]["status"] for row in statuses}
        if scopes == {"CHECKPOINTED"}:
            heights = {row["data"]["checkpoint_height"] for row in statuses}
            height, = heights
            applied.append({"transaction": tx, "height": height})
        else:
            need(scopes == {"UNKNOWN"} and all(row["data"]["receipt_b64"] is None for row in statuses),
                 "S04_OPTIONAL_NO_PENDING_ORIGINAL")
            need(attempt["observation"] == "NATIVE_REPLY" and (attempt.get("code") == "NOT_READY"
                 or index in facts["measured_overlap"]["zero_vote_refusals"]), "S04_OPTIONAL_STOPPED_TYPED_REFUSAL")

            def current_absence():
                readback = optional_writer_absence(live, tx, a8.ORIGINALS)
                if readback is None:
                    live.join_financial_cut(a8.ORIGINALS, MEASURED)
                return readback

            absence_cuts[str(index)] = live.wait(current_absence, "S04_OPTIONAL_NO_WRITER_OBLIGATION", 90)
            absent.append({"index": index, "transaction": tx})
    archive = live.root / "bin/archive"
    confirmed = a7.owner_phase(live.owned, live.root, {
        **live.history_inputs(), "phase": "confirm", "api_address": live.nodes[MEASURED]["api"],
        "archive_worker": {"path": str(archive), "sha256_hex": digest(archive)},
    }, lambda: live.join_financial_cut(a8.ORIGINALS, MEASURED), executable=live.owner)
    need(confirmed["transaction"] == facts["transaction"] and confirmed["height"] == facts["inclusion_height"]
         and confirmed["principal_atoms"] == 25 and confirmed["fee"] == 0 and confirmed["claim_outputs"] == 1
         and confirmed["duplicate_refused"] and confirmed["retained_lookup"], "S04_RETAINED_WALLET_CONFIRMATION")
    live.mark("s04_original_deposit_confirmed", result=confirmed, optional_applied=applied, optional_no_duty=absent,
              measured_overlap=facts["measured_overlap"], absence_cuts=absence_cuts)
    return {**facts, "optional_transfers": applied, "optional_absent": absent}


def select_writer_revision(live, revised, build_id):
    store = artifacts.Store(create=False)
    roles = revised["roles"]
    for role, prefix in (("node", "node-s02"), ("fixture", "fixture-s04"), ("owner", "owner-s04")):
        row = roles[role]
        selected = live.root / "bin" / (prefix + "-" + row["sha256"])
        if selected.exists():
            need(os.path.samefile(selected, store.verify(row["sha256"], row["bytes"])), "S04_EXACT_RETAINED_ROLE_ALIAS")
            artifacts.observe(selected, row["sha256"], readonly=True)
        else:
            store.materialize(row["sha256"], selected, row["bytes"])
        setattr(live, role, selected)
    source = revised["provenance"]["rust"]["source"]
    record = {"schema_version": "cec-dpos-s02-node-role-revision-v1", "run_root": str(live.root),
              "original_authorization_sha256_hex": live.prepared["permit_sha256"],
              "original_node_sha256_hex": live.selection["native_artifacts"]["node_sha256_hex"],
              "node_sha256_hex": roles["node"]["sha256"], "source_commit": source["head"], "build_id": build_id,
              "source_delta_sha256_hex": source["delta_sha256"]}
    raw = a8.b07.encoded(record).removesuffix(b"\n")
    pinned = hashlib.sha256(raw).hexdigest()
    directory = live.root / "role-revisions"
    if not directory.exists():
        a8.b07.private_directory(directory)
    a8.put(directory / (pinned + ".json"), raw)
    live.owned.env["CEC_S02_NODE_REVISION_SHA256"] = pinned
    live.mark("s04_selected_writer_revision", record_sha256=pinned, **{key: val for key, val in record.items() if key != "run_root"})


def run(args):
    root = s02.root_path(args.name)
    with s02.s01.controller_lock(root):
        selection = read(root / "s04-selection.json")
        need(selection["schema"] == "cec-dpos-s04-operator-trial-v1", "S04_PRIVATE_TRIAL_SELECTION")
        for key, name in (("prepared", "prepared"), ("environment", "s04-environment"),
                          ("funding", "s04-funding"), ("native_selection", "selection")):
            need(selection[key + "_sha256"] == digest(root / (name + ".json")), "S04_SELECTED_BYTES_" + key)
        correction, prior = retained_transport_stop(root, args.resume_build, args.resume_conditional) if args.resume_build else (None, None)
        retained_probe = None
        conditional = None
        closeout = None
        need(not args.closeout or args.resume_conditional, "S04_CLOSEOUT_REQUIRES_RETAINED_WRITER")
        if args.resume_conditional:
            need(prior is not None, "S04_CONDITIONAL_REQUIRES_CORRECTED_BUILD")
            conditional = retained_conditional_stop(root, prior["target"], settled=args.closeout)
            prior["stopped_height"] = conditional["stopped_height"]
            output = root / "operator-live-conditional-revision"
            if args.closeout:
                closeout = retained_deposit_stop(root, prior["target"])
                prior["stopped_height"] = closeout["stopped_height"]
                output = root / "operator-live-closeout"
        elif args.reconcile_probe:
            need(prior is not None, "S04_RECONCILIATION_REQUIRES_CORRECTED_BUILD")
            retained_probe, prior["stopped_height"] = retained_verification_stop(root)
            output = root / ("operator-live-reconciled-02" if (root / "operator-live-reconciled").exists()
                             else "operator-live-reconciled")
        else:
            output = root / ("operator-live-resumed" if prior is not None else "operator-live")
        a8.b07.private_directory(output)
        environment = read(root / "s04-environment.json")
        with ValidatorEnvelope(output, root / "v0", cpus=environment["validator_cpus"]) as envelope:
            live = Live(root, output, envelope, correction, writer_revision=conditional is not None)
            try:
                effective_path = output / "validator-environment.json"
                effective = read(effective_path)
                for field in ("host", "kernel", "validator_cpus", "requested_cpu_quota",
                              "requested_memory_max_bytes", "requested_swap_max_bytes"):
                    need(effective[field] == environment[field], "S04_ENVIRONMENT_CHANGED_" + field)
                need(effective["validator_filesystem"]["mount"] == environment["validator_filesystem"]["mount"],
                     "S04_VALIDATOR_BACKING_CHANGED")
                live.mark("s04_environment_bound", environment_sha256=selection["environment_sha256"],
                          effective_sha256=digest(effective_path), environment_class=effective["class"],
                          native_build=live.prepared["build_id"], genesis_sha256=live.prepared["genesis_sha256"],
                          permit_sha256=live.prepared["permit_sha256"], source=live.selection["source_commit"],
                          support=live.selection["support_commit"])
                if conditional is not None:
                    select_writer_revision(live, correction, args.resume_build)
                    live.mark("s04_exact_conditional_continuation", **conditional)
                live.launch(a8.ORIGINALS)
                if prior is None:
                    live.basic()
                    capacity_passed, transfers = measure_capacity(live)
                else:
                    live.mark("s04_same_custody_controller_correction", **prior)
                    live.wait(lambda: live.tip(a8.ORIGINALS) > prior["stopped_height"],
                              "S04_SAME_CUSTODY_AFTER_TRANSPORT_STOP", 145)
                    live.readiness()
                    capacity_passed = prior["ordinary_capacity_reached"]
                    transfers = [{"transaction": row["transaction"], "height": row["height"]}
                                 for row in prior["prior_drained"]]
                    live.joined("S04_RETAINED_FINANCIAL_READINESS")
                if conditional is not None:
                    for tx in conditional["probe_transactions"]:
                        height = live.inclusion(tx)
                        need(height is not None, "S04_RETAINED_VERIFICATION_ORIGINAL_CHECKPOINT")
                        transfers.append({"transaction": tx, "height": height})
                elif not capacity_passed:
                    transfers += verify_first_over(live, retained_probe)
                if closeout is not None:
                    group_height = closeout["group_height"]
                    deposit = confirm_retained_deposit(live, closeout)
                else:
                    group_height = live.group(
                        prior["target"] if prior is not None else None, retained_additions=conditional is not None)
                    live.metrics("full-group")
                    deposit = run_deposit(live, s02, load_start=CAPACITY_COUNT,
                                          load_count=PROTECTED_COUNT - VERIFICATION_PROBES)
                live.metrics("protected-finished")
                live.observe_height(max(SEGMENT_BLOCKS + 2, group_height + 2, deposit["inclusion_height"] + 2,
                                        max((row["height"] for row in transfers), default=0) + 2), a8.ORIGINALS)
                live.cut("retained-after-load")
                live.restart(MEASURED)
                live.joined("S04_REOPEN_FINANCIAL_READY")
                live.metrics("reopened")
                restart = next(event for event in live.events if event["event"] == "same_custody_restart")
                live.observe_height(restart["signed_successor"] + 1, a8.ORIGINALS)
                final = live.history_inputs()
                signed = final["history_height"] + 1
                live.cut("retained-after-reopen", signed)
                live.stop(a8.ORIGINALS)
                envelope.assert_stopped()
                live.cut("retained-stopped", signed, live=False)
                journal, _ = a7.s11.journal(root / "v0/guard/journal.bin")
                transfers += deposit["optional_transfers"]
                loaded = {row["height"] for row in transfers} | {group_height, deposit["inclusion_height"]}
                vote_heights = loaded | {height + 1 for height in loaded} | {restart["signed_successor"]}
                votes = [checked_vote(live, journal, height) for height in sorted(vote_heights)]
                save(output / "measured-validator-precommits.json", votes)
                cadence(live, signed)
                audit = live.fee("w3-audit", seconds=540, **final, expected_transfers=transfers,
                                 expected_deposit={"transaction": deposit["transaction"],
                                                   "height": deposit["inclusion_height"], "pool": deposit["pool"],
                                                   "source": deposit["source"],
                                                   "candidate_sha256": deposit["candidate_sha256"]},
                                 expected_absent_transfers=deposit["optional_absent"])
                live.verify_final_cut(signed, audit)
            finally:
                try:
                    if live.apps or live.engines:
                        live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
                finally:
                    cleanup = a8.b01.cleanup(live.owned)
                    save(output / "cleanup.json", cleanup)
                    need(all(row["group_empty"] and not row["forced"] for row in cleanup), "S04_OWNED_GROUP_CLEANUP")
            live.mark("s04_runtime_verified", signed_height=signed, measured_votes=len(votes),
                      scope="original-closeout" if closeout else "full")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    setup.add_argument("name")
    setup.add_argument("--build", required=True)
    setup.add_argument("--support-commit", required=True)
    setup.add_argument("--cpus", type=int, nargs=8)
    setup.add_argument("--min-free-bytes", type=int, default=64 * 1024**3)
    setup.add_argument("--min-free-inodes", type=int, default=65_536)
    setup.set_defaults(action=prepare)
    execute = commands.add_parser("run")
    execute.add_argument("name")
    execute.add_argument("--resume-build", help="exact controller correction after the preserved W3 HTTP-budget stop")
    retained = execute.add_mutually_exclusive_group()
    retained.add_argument("--reconcile-probe", action="store_true", help="read and settle the exact stopped verification originals")
    retained.add_argument("--resume-conditional", action="store_true", help="continue the exact original eight-slot group with the corrected writer")
    execute.add_argument("--closeout", action="store_true", help="verify the settled originals and reopen the measured validator")
    execute.set_defaults(action=run)
    args = parser.parse_args()
    args.action(args)


if __name__ == "__main__":
    main()
