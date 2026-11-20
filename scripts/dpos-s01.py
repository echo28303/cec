#!/usr/bin/env python3
"""Run the inactive S01 profile with its original loopback custody and one protected Deposit."""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import fcntl
from functools import partial
import hashlib
import importlib.util
from itertools import combinations
import json
import os
from pathlib import Path
import stat
import struct
import time

CHECKOUT = Path(__file__).resolve().parents[1]
ROOTS = CHECKOUT / ".local/dpos-s01"
PROFILE = "78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412"
ORIGINALS = (0, 1, 2, 3)
SELECTION_SCHEMA = "cec-dpos-s01-selection-v1"
NETWORK_SCHEMA = "cec-dpos-s01-native-loopback-v1"
spec = importlib.util.spec_from_file_location("b10_a8", CHECKOUT / "scripts/dpos-b10-a8.py")
a8 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a8)
a7, artifacts = a8.a7, a8.artifacts
need, read, save, digest = a8.need, a8.read, a8.save, a8.digest
journey = a7.base.module("a8_journey", CHECKOUT / "scripts/dpos-b10-a8-journey.py")


def root_path(name):
    need(artifacts.NAME.fullmatch(name), "S01_SELECTION_NAME")
    return artifacts.canonical(ROOTS / name)


@contextmanager
def controller_lock(root):
    owner = root.stat()
    need(stat.S_ISDIR(owner.st_mode) and owner.st_uid == os.getuid() and stat.S_IMODE(owner.st_mode) == 0o700,
         "S01_PRIVATE_CONTROLLER_ROOT")
    path = root / "controller.lock"
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        identity = os.fstat(descriptor)
        named = path.stat(follow_symlinks=False)
        need(stat.S_ISREG(identity.st_mode) and identity.st_uid == os.getuid() and identity.st_nlink == 1
             and stat.S_IMODE(identity.st_mode) == 0o600 and os.path.samestat(identity, named), "S01_CONTROLLER_LOCK_FILE")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("S01_CONTROLLER_ALREADY_ACTIVE") from None
        yield
    finally:
        os.close(descriptor)


def load_build(selection, prior_controller_sha=None):
    need(artifacts.HEX.fullmatch(selection), "S01_EXACT_BUILD_ID")
    store = artifacts.Store(create=False)
    build_id, build = store.select(selection)
    need(set(build["roles"]) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive"},
         "S01_BUILD_ROLE_SET")
    provenance = build["provenance"]
    need(provenance["boundary"] == "DPOS-S01" and provenance["profile"] == PROFILE, "S01_BUILD_PROFILE")
    need(build["roles"]["engine"]["sha256"] ==
         read(CHECKOUT / "artifacts/abci-engine-lock.json")["engine"]["binary_sha256"], "S01_ENGINE_PIN")
    need(build["roles"]["helper"]["sha256"] ==
         read(CHECKOUT / "artifacts/abci-observer-dpos-s01-lock.json")["binary_sha256"], "S01_OBSERVER_PIN")
    for name in ("scripts/dpos-s01.py", "scripts/dpos-b10-a8.py", "scripts/dpos-b10-a7.py",
                 "scripts/dpos-b10-a8-journey.py", "scripts/cec_artifacts.py"):
        expected = prior_controller_sha if name == "scripts/dpos-s01.py" and prior_controller_sha else digest(CHECKOUT / name)
        need(expected == provenance["selected_source_sha256"][name], "S01_CONTROLLER_CHANGED")
    return store, build_id, build


def prepare(args):
    floors = {"min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}
    need(all(value > 0 for value in floors.values()), "S01_RESOURCE_FLOORS")
    a8.prepare_loopback(root_path(args.name), args.build, args.support_commit, load_build, lambda: floors,
                        selection_schema=SELECTION_SCHEMA, network_schema=NETWORK_SCHEMA, controller=Path(__file__))


def strict_quorum(power, total):
    return power * 3 > total * 2


class Live(a8.Live):
    build_loader = staticmethod(load_build)

    def __init__(self, root, output, prior_controller_sha=None):
        if prior_controller_sha is not None:
            self.build_loader = partial(load_build, prior_controller_sha=prior_controller_sha)
        super().__init__(root, output)
        need(self.selection["schema"] == SELECTION_SCHEMA and self.network["schema"] == NETWORK_SCHEMA
             and self.public["profile"] == PROFILE and self.network["block_interval_ms"] == 12000
             and self.network["epoch_blocks"] == 5
             and self.prepared["controller_sha256"] == (prior_controller_sha or digest(Path(__file__))),
             "S01_PREPARED_PROFILE")

    def run_deadline(self):
        # Each actual operation has a bounded wait; the selected authorization has resource floors only.
        return float("inf")

    def pin_profile(self):
        return PROFILE

    def original_addresses(self):
        return {hashlib.sha256(bytes.fromhex(self.nodes[i]["public_key_hex"])).hexdigest()[:40].upper(): i
                for i in ORIGINALS}

    def native_power(self, height):
        raw, result = self.rpc(0, f"/validators?height={height}&per_page=100")
        return raw, self.original_power_at(result, height)

    def original_power_at(self, result, height):
        rows = result["validators"]
        addresses = self.original_addresses()
        need(int(result["block_height"]) == height and len(rows) == int(result["total"]) == len(ORIGINALS)
             and {row["address"] for row in rows} == set(addresses)
             and all(row["pub_key"] == self.nodes[addresses[row["address"]]]["pub_key"] for row in rows),
             "S01_EXACT_ORIGINAL_ROSTER")
        powers = {addresses[row["address"]]: int(row["voting_power"]) for row in rows}
        need(all(value > 0 for value in powers.values()), "S01_POSITIVE_NATIVE_POWER")
        return powers

    def service_state(self, index):
        health = self.api(index, "get_health")
        need(health.get("ok"), "S01_GET_HEALTH")
        data = health["data"]
        service = data["operator_service"]
        return {"role": index, "consensus_ready": data["consensus_ready"], "native": service["native"],
                "financial_ready": service["financial"]["ready"], "ready": data["ready"]}

    def capability_refusals(self):
        response = self.api(0, "get_network")
        need(response.get("ok"), "S01_GET_NETWORK")
        network = response["data"]
        info = self.public["permit_context"]
        parameters = network["candidate"]
        raw = json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode()
        need(network["network_id_hex"] == info["network_id_hex"]
             and network["profile_id_hex"] == info["proof_profile_id_hex"]
             and network["config_hash_hex"] == self.public["config_hash_hex"]
             and network["engine_genesis_sha256_hex"] == self.prepared["genesis_sha256"]
             and hashlib.sha256(raw).hexdigest() == PROFILE and parameters["fee_acceleration"] is False,
             "S01_EXACT_ADVERTISED_CAPABILITY")

        def census():
            reply = self.api(0, "get_health")
            need(reply.get("ok"), "S01_EFFECT_CENSUS")
            return {key: reply["data"][key] for key in ("height", "state_hash_hex", "durable_sequence",
                    "reserve_count", "payment_backlog", "backlog", "verification_active", "verification_queued")}

        def check():
            before = census()
            malformed = {"target_b64": "!", "reserve_b64": "!", "payment_b64": "!", "slot": 0}
            replies = {operation: self.api(0, operation, **malformed)
                       for operation in ("certify_fee_contribution", "submit_fee_contribution")}
            replies["nam_s10_fee_window"] = self.api(0, "nam_s10_fee_window", height=before["height"] + 1)
            need(all(reply.get("ok") is False and reply.get("code") == "FAST_PATH_DISABLED"
                     for reply in replies.values()), "S01_EXCLUDED_ACCELERATION_REFUSED_BEFORE_DECODE")
            after = census()
            # A native stage can advance the journal before its block changes
            # the committed head. Retry the same refused reads at a stable cut.
            if (before["height"], before["durable_sequence"]) != (after["height"], after["durable_sequence"]):
                return None
            need(before == after, "S01_EXCLUDED_ACCELERATION_ZERO_EFFECT")
            return replies, after

        refusals, unchanged = self.wait(check, "S01_ACCELERATION_REFUSALS_AT_ONE_CUT", 30)
        self.mark("candidate_capability_and_excluded_acceleration", profile=PROFILE, parameters=parameters,
                  refusals=refusals, unchanged_writer_census=unchanged)

    def recovery_commit(self, restart, signers, height):
        self.observe_height(height + 1, signers)
        self.capture(height + 1, 0)
        self.verify_recovery(restart, signers, height)

    def recovery_facts(self, restart, signers, height):
        history = self.root / "history"
        signed_block = read(history / f"block-{height}.json")["result"]
        following = read(history / f"block-{height+1}.json")["result"]
        commit = following["block"]["last_commit"]
        addresses = self.original_addresses()
        votes = [addresses[row["validator_address"]] for row in commit["signatures"]
                 if row["block_id_flag"] == 2 and row["signature"]]
        powers = self.original_power_at(read(history / f"validators-{height}.json")["result"], height)
        total = sum(powers.values())
        signed = sum(powers[i] for i in votes)
        need(int(commit["height"]) == height and int(following["block"]["header"]["height"]) == height + 1
             and following["block"]["header"]["last_block_id"] == commit["block_id"] == signed_block["block_id"]
             and set(votes) == set(signers)
             and len(votes) == len(set(votes)) and restart in votes and strict_quorum(signed, total)
             and not strict_quorum(signed - powers[restart], total), "S01_NEEDED_ORIGINAL_SIGNATURE")
        return {"role": restart, "signed_height": height, "follow_on": height + 1, "signed_power": signed,
                "signed_without_restored_power": signed - powers[restart], "total_power": total,
                "powers_at_signature_height": powers, "block_id": commit["block_id"],
                "follow_on_block_id": following["block_id"]}

    def verify_recovery(self, restart, signers, height, prior_frame_sha256=None):
        facts = self.recovery_facts(restart, signers, height)
        self.owned.finite("recovery-observer", [self.root / "bin/helper", "--cec-dpos-s01-candidate",
                          "--verify-evidence", "--genesis", self.root / "engine-genesis.json", "--genesis-sha256",
                          self.prepared["genesis_sha256"], "--height", str(height + 1), "--blocks", self.root / "history"], 45)
        frame_sha256 = digest(self.output / "recovery-observer.stdout")
        need(prior_frame_sha256 is None or frame_sha256 == prior_frame_sha256, "S01_EXACT_RETAINED_OBSERVER_FRAME")
        self.mark("original_custody_needed_signature", **facts, observer_frame_sha256=frame_sha256)

    def quorum_loss_and_restore(self):
        self.wait(lambda: self.common_financial_cut(ORIGINALS, 0), "S01_PRE_LOSS_FINANCIAL_CUT", 160)
        self.capability_refusals()
        pre_height = self.tip(ORIGINALS)
        _, powers = self.native_power(pre_height)
        total = sum(powers.values())
        # Use an inclusion-minimal quorum containing a surviving observation node.
        # Every member other than node 0 is eligible to be the one necessary restored signer.
        group = next(group for size in range(2, len(ORIGINALS) + 1) for group in combinations(ORIGINALS, size)
                     if group[0] == 0 and strict_quorum(sum(powers[i] for i in group), total))
        restart = next(i for i in group[1:] if not strict_quorum(sum(powers[j] for j in group if j != i), total))
        surviving = tuple(i for i in group if i != restart)
        stopped = tuple(i for i in ORIGINALS if i not in surviving)
        left = sum(powers[i] for i in surviving)
        prior = {i: self.service_state(i) for i in surviving}
        need(all(row["native"]["progress"]["state"] == "RECENT_PROGRESS"
                 and row["consensus_ready"] for row in prior.values()), "S01_PRE_LOSS_RECENT_PROGRESS")
        self.mark("quorum_loss_selected", committed_height=pre_height, powers=powers, available_roles=surviving,
                  stopped_roles=stopped, available_power=left, total_power=total)
        custody = self.stop(stopped)
        need(set(custody) == set(stopped) and not strict_quorum(left, total), "S01_STOPPED_ORIGINAL_QUORUM")

        def stalled():
            rows = [self.service_state(i) for i in surviving]
            for row in rows:
                native = row["native"]
                progress = native["progress"]
                if (progress["state"] != "NO_RECENT_PROGRESS" or row["consensus_ready"] is not False
                        or native["consensus_available"] is not None or row["financial_ready"] is not False
                        or row["ready"] is not False):
                    return None
                tip = self.tip((row["role"],))
                need(progress["height"] == tip and progress["age_ms"] > progress["window_ms"], "S01_STALL_EXACT_CUT")
                status = self.api(row["role"], "dpos_p5_control", action={"kind": "status"})
                if status.get("ok") and status["data"]["financial_ready"] is not False:
                    return None
                need(status.get("ok") or status.get("code") == "NOT_READY", "S01_STALL_FINANCIAL_RESPONSE")
                row["financial_status"] = {"ok": status.get("ok"), "code": status.get("code"),
                                           "ready": (status.get("data") or {}).get("financial_ready")}
            return rows if len({row["native"]["progress"]["height"] for row in rows}) == 1 else None

        rows = self.wait(stalled, "S01_FAIL_CLOSED_WITHOUT_RECENT_NATIVE_PROGRESS", 105)
        stall_height = rows[0]["native"]["progress"]["height"]
        _, stall_power = self.native_power(stall_height)
        need(powers == stall_power and stall_height >= pre_height, "S01_STALLED_ORIGINAL_AUTHORITY")
        self.mark("quorum_loss_fail_closed", committed_height=stall_height, states=rows)
        self.capture(stall_height, 0)
        self.launch((restart,))
        restored_height = max(stall_height, custody[restart]["highest_private_height"]) + 1
        self.recovery_commit(restart, group, restored_height)
        self.finish_original_reopen(stall_height, group)
        return restart, custody[restart]

    def finish_original_reopen(self, stall_height, group):
        outstanding = tuple(i for i in ORIGINALS if i not in group)
        if outstanding:
            self.capture(self.tip(group), 0)
            self.launch(outstanding)

        def restored():
            cuts = self.common_financial_cut(ORIGINALS, 0)
            if not cuts or cuts[0]["height"] <= stall_height:
                return None
            states = [self.service_state(i) for i in ORIGINALS]
            return (cuts, states) if all(row["native"]["progress"]["state"] == "RECENT_PROGRESS"
                   and row["consensus_ready"] and row["financial_ready"] and row["ready"] for row in states) else None

        cuts, recovered = self.wait(restored, "S01_RESTORED_AUTHENTICATED_FINANCIAL_CUT", 160)
        self.mark("restored_current_cut", cuts=cuts, states=recovered)

    def initial_archive_and_intervals(self):
        facts = []
        for i in ORIGINALS:
            state = self.financial_status(i)
            need(state is not None and state["retained_public_generation"] == state["retained_private_generation"] == 0
                 and state["archived_financial_dependencies"] == state["active_financial_dependencies"] == 0,
                 "S01_EMPTY_ORIGINAL_DEPENDENCY_AND_INITIAL_INTERVAL")
            facts.append({"role": i, "public_generation": 0, "private_generation": 0,
                          "active_financial_dependencies": 0, "archived_financial_dependencies": 0})
        self.mark("initial_retained_interval_and_dependencies", statuses=facts)

    def archived_at_common_cut(self, transaction, candidate_hash, included, prior_handovers):
        def observe():
            if self.tip(ORIGINALS) < max(21, included + 1):
                return None
            cuts = self.common_financial_cut(ORIGINALS, 0)
            if cuts is None:
                return None
            found = []
            for i in ORIGINALS:
                status = self.financial_status(i)
                reply = self.api(i, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": transaction})
                if not status or not reply.get("ok"):
                    return None
                candidate = reply["data"]
                if (not candidate["settled_archived"] or not status["financial_ready"]
                        or status["completed_handovers"] <= prior_handovers[i]
                        or status["retained_public_generation"] != status["retained_private_generation"]
                        or status["retained_public_generation"] < 1
                        or candidate["checked_height"] != cuts[i]["height"]
                        or candidate["checked_state_hash_hex"] != cuts[i]["app_hash"]):
                    return None
                need(candidate["tx_id_hex"] == transaction and candidate["payment_known"] is True
                     and candidate["fact_known"] is True and candidate["historical_duty"] is True
                     and candidate["restriction_count"] == 0
                     and status["active_financial_dependencies"] == 0
                     and status["archived_financial_dependencies"] == 1, "S01_ARCHIVAL_WRITER_ACCOUNTING")
                found.append({"role": i, "candidate": candidate, "status": {key: status[key] for key in (
                    "installed_root_hex", "financial_authority_hex", "completed_handovers", "active_financial_dependencies",
                    "archived_financial_dependencies", "retained_public_generation", "retained_private_generation")}})
            return found if len({row["status"]["installed_root_hex"] for row in found}) == 1 else None

        facts = self.wait(observe, "S01_COMPLETED_COMMON_CUT_ARCHIVES_EXACT_ORIGINAL", 180)
        for i in ORIGINALS:
            payment = self.api(i, "get_payment_status", tx_id_hex=transaction)
            saved = self.api(i, "get_artifact", tx_id_hex=transaction, kind="payment")
            need(payment.get("ok") and payment["data"]["status"] == "CHECKPOINTED"
                 and payment["data"]["checkpoint_height"] == included and saved.get("ok")
                 and hashlib.sha256(base64.b64decode(saved["data"]["artifact_b64"], validate=True)).hexdigest()
                 == candidate_hash, "S01_ARCHIVED_EXACT_ORIGINAL_LOOKUP")
        first_covering_cut = None
        for event in self.events:
            if event["event"] != "financial_handover":
                continue
            directory = self.root / "collections" / (event["transition"] + "-" + self.output.name)
            effective = read(directory / "handover-view.json")["target_effective_height"]
            if effective - 1 >= included:
                first_covering_cut = {"effective_height": effective, "transition": event["transition"],
                                      "authority_hex": read(directory / "transition.json")["target_authority_hex"]}
                break
        need(first_covering_cut is not None, "S01_ARCHIVED_AFTER_INSTALLED_CUT")
        at_first = all(row["status"]["financial_authority_hex"] == first_covering_cut["authority_hex"] for row in facts)
        self.mark("one_original_archived_at_completed_cut", transaction=transaction, inclusion=included,
                  first_covering_cut=first_covering_cut, observed_at_first_covering_cut=at_first, writers=facts)

    def verify_first_interval(self):
        first = read(self.root / "history/block-19.json")["result"]
        next_block = read(self.root / "history/block-20.json")["result"]
        need(int(first["block"]["header"]["height"]) == 19 and int(next_block["block"]["header"]["height"]) == 20
             and next_block["block"]["header"]["last_block_id"] == first["block_id"]
             and next_block["block"]["last_commit"]["block_id"] == first["block_id"], "S01_AUTHENTICATED_INTERVAL_BOUNDARY")
        self.mark("first_retained_interval_boundary", selection=19, private_successor=20,
                  selection_block=first["block_id"], successor_block=next_block["block_id"])

    def deposit_and_audit(self):
        prior_handovers = {i: self.financial_status(i)["completed_handovers"] for i in ORIGINALS}
        common = self.deposit()
        confirmed = next(event for event in reversed(self.events) if event["event"] == "deposit_confirmed")
        result = confirmed["result"]
        need(result["principal_atoms"] == 25 and result["fee"] == 0, "S01_PROTECTED_ZERO_FEE_DEPOSIT")
        candidate = read(self.root / "owner-deposit-candidate.json")
        need(result["transaction"] == candidate["transaction"], "S01_EXACT_PROTECTED_ORIGINAL")
        self.archived_at_common_cut(result["transaction"], candidate["candidate_sha256"], result["height"], prior_handovers)
        height = self.tip(ORIGINALS)
        self.capture(height, 0)
        pin = self.independent_pin(height, 1)
        audit = a7.owner_phase(self.owned, self.root, {**common, "phase": "audit", "history_height": height - 1,
                               "history_pin": {"path": str(pin), "sha256_hex": digest(pin)}}, executable=self.owner)
        ledger = audit["accounting"]
        need(ledger["transaction"] == result["transaction"] and ledger["height"] == result["height"]
             and ledger["source_consumed"] and ledger["principal_atoms"] == 25 and ledger["fee"] == 0
             and ledger["collected_fees"] == "0", "S01_EXACT_ZERO_FEE_ACCOUNTING")

        matches = []
        for block_height in range(1, height):
            block = read(self.root / "history" / f"block-{block_height}.json")["result"]["block"]
            for tx in block["data"]["txs"] or []:
                envelope = base64.b64decode(tx, validate=True)
                if len(envelope) < 8 or struct.unpack_from("<I", envelope)[0] != len(envelope) - 4:
                    continue
                length = struct.unpack_from("<I", envelope, 4)[0]
                original = envelope[8:8 + length]
                if len(original) == length and hashlib.sha256(original).hexdigest() == candidate["candidate_sha256"]:
                    matches.append(block_height)
        need(matches == [result["height"]], "S01_ONCE_ONLY_AUTHENTICATED_DEPOSIT")
        self.verify_first_interval()
        self.mark("protected_deposit_accounted_once", accounting=ledger, current=audit["current"],
                  native_inclusions=matches, duplicate_refused=result["duplicate_refused"])


def finish(live, restore):
    try:
        restart, prior = restore()
        live.deposit_and_audit()
        final = live.stop(ORIGINALS)[restart]
        need(final["custody_sha256"] == prior["custody_sha256"] and final["config_sha256"] == prior["config_sha256"]
             and final["highest_private_height"] > prior["highest_private_height"]
             and journey.prefix_hash(live.role_home(restart) / "guard/journal.bin", prior["journal_bytes"])
             == prior["journal_sha256"], "S01_ORIGINAL_PRIVATE_CUSTODY_APPEND_ONLY")
        live.mark("original_custody_prefix_retained", role=restart, before=prior, after=final)
    finally:
        try:
            if live.apps or live.engines:
                live.stop(tuple(dict.fromkeys([*live.apps, *live.engines])), audit=False)
        finally:
            save(live.output / "cleanup.json", a8.b01.cleanup(live.owned))


def run(root):
    output = root / "ordinary-live"
    a8.b07.private_directory(output)
    live = Live(root, output)

    def restore():
        live.launch(ORIGINALS)
        for height in (1, 5, 10):
            live.observe_height(height, ORIGINALS)
        live.readiness()
        live.sample_space("after_two_epochs")
        live.mark("basic_gates_passed", epoch_blocks=5, block_interval_ms=12000)
        live.initial_archive_and_intervals()
        return live.quorum_loss_and_restore()

    finish(live, restore)


def retained_failure(live):
    previous = artifacts.canonical(live.root / "ordinary-live")
    event_files = sorted(previous.glob("event-*.json"))
    events = [read(file) for file in event_files]
    cleanup_file = previous / "cleanup.json"
    cleanup = {row["label"]: row for row in read(cleanup_file)}
    need(cleanup and all(row["group_empty"] and not row["forced"] for row in cleanup.values()), "S01_PRIOR_GROUPS_STOPPED")
    need(all(cleanup[f"node-{i}-1"]["exit_code"] == cleanup[f"engine-create-{i}-1"]["exit_code"] == 0
             for i in ORIGINALS), "S01_PRIOR_ORIGINAL_SERVICES_CLOSED")
    need([row["height"] for row in events if row["event"] == "committed" and row["indices"] == list(ORIGINALS)]
         == [1, 5, 10], "S01_RETAINED_BASIC_PROGRESSION")

    def event(name):
        selected = [row for row in events if row["event"] == name]
        need(len(selected) == 1, f"S01_RETAINED_EVENT_{name}")
        return selected[0]

    gates = event("basic_gates_passed")
    need(gates["epoch_blocks"] == 5 and gates["block_interval_ms"] == 12000, "S01_RETAINED_BASIC_PROFILE")
    need(event("candidate_capability_and_excluded_acceleration")["profile"] == PROFILE, "S01_RETAINED_CAPABILITY")
    partition = event("quorum_loss_selected")
    offline = [row for row in events if row["event"] == "ordered_stop" and row["native_floors"]]
    need(len(offline) == 1 and [row["event"] for row in events[-3:]] ==
         ["quorum_loss_fail_closed", "failure_history_retained", "ordered_stop"], "S01_RETAINED_FAILED_REOPEN_TAIL")
    stalled = events[-3]
    floor = stalled["committed_height"]
    surviving = tuple(partition["available_roles"])
    stopped = tuple(partition["stopped_roles"])
    need(partition["committed_height"] <= floor == events[-2]["height"] and 0 in surviving
         and sorted(surviving + stopped) == list(ORIGINALS) and tuple(offline[0]["indices"]) == stopped
         and {row["role"] for row in stalled["states"]} == set(surviving)
         and len(stalled["states"]) == len(surviving), "S01_RETAINED_FAILED_REOPEN_COORDINATES")
    for row in stalled["states"]:
        progress = row["native"]["progress"]
        need(row["ready"] is False and row["consensus_ready"] is False and row["financial_ready"] is False
             and row["native"]["consensus_available"] is None and progress["state"] == "NO_RECENT_PROGRESS"
             and progress["height"] == floor and progress["age_ms"] > progress["window_ms"] == 36000,
             "S01_RETAINED_FAIL_CLOSED")

    final_group = tuple(events[-1]["indices"])
    failed = tuple(i for i in final_group if i not in surviving)
    need(len(failed) == 1 and failed[0] in stopped and sorted(final_group) == sorted(surviving + failed),
         "S01_PRIOR_FIRST_REOPEN_ROLE")
    restart = failed[0]
    label = f"node-{restart}-2"
    error_file = previous / f"{label}.stderr"
    need(cleanup[label]["exit_code"] == 1 and error_file.read_text().strip() == "MALFORMED"
         and f"engine-create-{restart}-2" not in cleanup and not list(live.root.glob("owner-deposit-*"))
         and not (live.root / "owner-setup.json").exists() and not list(previous.glob("owner-*.request.json")),
         "S01_PRIOR_REOPEN_REFUSED_BEFORE_NATIVE_OR_MONEY")

    history = live.root / "history"
    need(not (history / f"block-{floor+1}.json").exists() and not (history / f"commit-{floor+1}.json").exists(),
         "S01_RETAINED_COMMITTED_HISTORY_EXACT_END")
    block_id = None
    for h in range(1, floor+1):
        block = read(history / f"block-{h}.json")["result"]
        signed = read(history / f"commit-{h}.json")["result"]["signed_header"]
        header = block["block"]["header"]
        validators = read(history / f"validators-{h}.json")["result"]
        need(header == signed["header"] and signed["commit"]["block_id"] == block["block_id"]
             and header["chain_id"] == live.public["chain_id"] and int(header["height"]) == h
             and int(signed["commit"]["height"]) == int(validators["block_height"]) == h
             and (block_id is None or header["last_block_id"] == block_id), "S01_RETAINED_NATIVE_HISTORY_FRAMING")
        block_id = block["block_id"]
    selected = {int(role): power for role, power in partition["powers"].items()}
    powers = live.original_power_at(validators, floor)
    next_powers = live.original_power_at(read(history / f"validators-{floor+1}.json")["result"], floor+1)
    total = sum(powers.values())
    left = sum(powers[i] for i in surviving)
    need(powers == selected == next_powers and left == partition["available_power"] and total == partition["total_power"]
         and not strict_quorum(left, total) and strict_quorum(left+powers[restart], total), "S01_RETAINED_WEIGHTED_QUORUM")

    native = {i: a8.b01.cut(live.root, str(i)) for i in ORIGINALS}
    financial = {}
    for i in ORIGINALS:
        home = live.role_home(i)
        projection = read(home / "engine/config/cec-native-authority.json")
        need(native[i]["floor_height"] == floor and projection["block_hash_hex"] == block_id["hash"].lower()
             and native[i]["floor_sha256"] == native[0]["floor_sha256"], "S01_RETAINED_COMMITTED_AND_PRIVATE_FLOORS")
        if i in stopped:
            need(native[i] == offline[0]["native_floors"][str(i)], "S01_STOPPED_ORIGINAL_CUSTODY_UNCHANGED")
        else:
            row = next(row for row in stalled["states"] if row["role"] == i)
            need(native[i]["highest_private_height"] >= int(row["native"]["guard"]["private_signing_height"]),
                 "S01_SURVIVOR_PRIVATE_FLOOR_NOT_REWOUND")
        writer = home / "writer/identity/cec-continuity.bin"
        financial[i] = {"bytes": writer.stat().st_size, "sha256": digest(writer)}

    return {"schema": "cec-dpos-s01-original-reopen-continuation-v1", "previous_attempt": previous.name,
            "previous_event_sha256": {path.name: digest(path) for path in event_files},
            "previous_cleanup_sha256": digest(cleanup_file), "previous_failure_sha256": digest(error_file),
            "failed_pid": cleanup[label]["pid"], "previous_successful_pid": cleanup[f"engine-create-{restart}-1"]["pid"],
            "prepared_sha256": digest(live.root / "prepared.json"), "build_id": live.prepared["build_id"],
            "artifact_build_sha256": digest(live.root / "artifact-build.json"),
            "permit_sha256": live.prepared["permit_sha256"], "genesis_sha256": live.prepared["genesis_sha256"],
            "original_controller_sha256": live.prepared["controller_sha256"], "controller_sha256": digest(Path(__file__)),
            "floor": floor, "block_id": block_id, "restart": restart, "group": final_group, "powers": powers,
            "stopped_native": native, "stopped_financial": financial}


def resume(root, args):
    need(artifacts.NAME.fullmatch(args.attempt) and args.attempt.startswith("ordinary-live-"), "S01_CONTINUATION_NAME")
    output = artifacts.canonical(root / args.attempt)
    prepared = read(root / "prepared.json")
    live = Live(root, output, prior_controller_sha=prepared["controller_sha256"])
    selected = retained_failure(live)
    a8.b07.private_directory(output)
    save(output / "resume-selection.json", selected)
    live.captured = selected["floor"]

    def restore():
        restart, group = selected["restart"], selected["group"]
        native, financial = selected["stopped_native"], selected["stopped_financial"]
        live.mark("retained_original_halt_selected", floor=live.captured, original_build=selected["build_id"],
                  first_reopen=restart, continuing_group=group, previous_attempt=selected["previous_attempt"])
        live.launch(group)
        height = max(live.captured, *(row["highest_private_height"] for row in native.values())) + 1
        live.recovery_commit(restart, group, height)
        live.finish_original_reopen(selected["floor"], group)
        for i in ORIGINALS:
            home = live.role_home(i)
            need(digest(home / "engine/config/priv_validator_key.json") == native[i]["custody_sha256"]
                 and journey.prefix_hash(home / "guard/journal.bin", native[i]["journal_bytes"]) == native[i]["journal_sha256"]
                 and journey.prefix_hash(home / "writer/identity/cec-continuity.bin", financial[i]["bytes"])
                 == financial[i]["sha256"], "S01_REOPENED_ORIGINAL_CUSTODY_PREFIXES")
        need(live.engines[restart].pid != selected["previous_successful_pid"], "S01_NEW_PROCESS_SAME_ORIGINAL")
        live.mark("reopened_original_native_and_financial_prefixes", roles=list(ORIGINALS), signed_height=height,
                  previous_pid=selected["previous_successful_pid"], new_pid=live.engines[restart].pid)
        return restart, native[restart]

    finish(live, restore)


def retained_recovery(live, previous):
    prior_path = previous / "resume-selection.json"
    prior = read(prior_path)
    retained = live.root / "ordinary-live"
    need(prior["schema"] == "cec-dpos-s01-original-reopen-continuation-v1" and prior["previous_attempt"] == retained.name
         and prior["build_id"] == live.prepared["build_id"] and prior["permit_sha256"] == live.prepared["permit_sha256"]
         and prior["genesis_sha256"] == live.prepared["genesis_sha256"]
         and prior["original_controller_sha256"] == live.prepared["controller_sha256"]
         and prior["prepared_sha256"] == digest(live.root / "prepared.json")
         and prior["artifact_build_sha256"] == digest(live.root / "artifact-build.json")
         and prior["previous_cleanup_sha256"] == digest(retained / "cleanup.json")
         and prior["previous_event_sha256"] == {path.name: digest(path) for path in retained.glob("event-*.json")},
         "S01_RETAINED_RECOVERY_SOURCE_SELECTION")
    need(not list(live.root.glob("owner-deposit-*")) and not (live.root / "owner-setup.json").exists()
         and not list(live.root.glob("ordinary-live*/owner-*.request.json")), "S01_RECOVERY_REQUIRES_NO_DEPOSIT_INTENT")
    group, restart = prior["group"], prior["restart"]
    need(0 in group and restart in group and len(group) == len(set(group))
         and set(group).issubset(ORIGINALS) and len(group) < len(ORIGINALS), "S01_RETAINED_RECOVERY_SIGNING_GROUP")
    failure = (retained / f"node-{restart}-2.stderr").read_bytes()
    need(failure.strip() == b"MALFORMED" and hashlib.sha256(failure).hexdigest() == prior["previous_failure_sha256"],
         "S01_RETAINED_RECOVERY_ORIGINAL_FAILURE")
    event_paths = sorted(previous.glob("event-*.json"))
    events = [read(path) for path in event_paths]
    need([row["event"] for row in events] == ["retained_original_halt_selected", "services_started", "committed",
         "failure_history_retained", "ordered_stop"], "S01_RETAINED_RECOVERY_STOP_SCOPE")
    height = max(prior["floor"], *(row["highest_private_height"] for row in prior["stopped_native"].values())) + 1
    floor = height + 1
    need(events[0]["original_build"] == prior["build_id"] and events[0]["first_reopen"] == restart
         and events[0]["floor"] == prior["floor"] and events[0]["continuing_group"] == group
         and events[1]["indices"] == events[2]["indices"] == events[4]["indices"] == group
         and events[2]["height"] == events[3]["height"] == floor, "S01_RETAINED_RECOVERY_EXACT_FOLLOW_ON")
    cleanup_path = previous / "cleanup.json"
    cleanup = read(cleanup_path)
    need({row["label"] for row in cleanup} == {f"{label}-{i}-1" for i in group for label in ("engine-create", "node")}
         and len(cleanup) == 2 * len(group)
         and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S01_RETAINED_RECOVERY_GROUPS_CLOSED")
    history = live.root / "history"
    need(not (history / f"block-{floor+1}.json").exists() and not (history / f"commit-{floor+1}.json").exists(),
         "S01_RETAINED_RECOVERY_EXACT_HISTORY_END")
    facts = live.recovery_facts(restart, group, height)
    frame_path = previous / f"signed-h{floor}-observer.frame"
    block_hash = facts["follow_on_block_id"]["hash"].lower()
    recovered_native = {i: a8.b01.cut(live.root, str(i)) for i in ORIGINALS}
    for i in ORIGINALS:
        home = live.role_home(i)
        old = prior["stopped_native"][str(i)]
        financial = prior["stopped_financial"][str(i)]
        native = recovered_native[i]
        need(native["custody_sha256"] == old["custody_sha256"] and native["config_sha256"] == old["config_sha256"]
             and journey.prefix_hash(home / "guard/journal.bin", old["journal_bytes"]) == old["journal_sha256"]
             and journey.prefix_hash(home / "writer/identity/cec-continuity.bin", financial["bytes"]) == financial["sha256"],
             "S01_RETAINED_RECOVERY_ORIGINAL_PRIVATE_PREFIXES")
        if i in group:
            projection = read(home / "engine/config/cec-native-authority.json")
            need(native["floor_height"] == floor and projection["block_hash_hex"] == block_hash
                 and native["floor_sha256"] == recovered_native[0]["floor_sha256"]
                 and native["highest_private_height"] >= height, "S01_RETAINED_RECOVERY_COMMITTED_AND_PRIVATE_FLOORS")
        else:
            need(native == old, "S01_RETAINED_RECOVERY_WITHHELD_ORIGINAL_UNCHANGED")

    return {"schema": "cec-dpos-s01-recovered-original-continuation-v1", "build_id": prior["build_id"],
            "permit_sha256": prior["permit_sha256"], "genesis_sha256": prior["genesis_sha256"], "floor": floor,
            "previous_attempt": previous.name, "prior_selection_sha256": digest(prior_path),
            "prior_cleanup_sha256": digest(cleanup_path), "prior_event_sha256": {path.name: digest(path) for path in event_paths},
            "original_controller_sha256": prior["original_controller_sha256"], "prior_controller_sha256": prior["controller_sha256"],
            "controller_sha256": digest(Path(__file__)), "prior_observer_frame_sha256": digest(frame_path),
            "group": group, "stopped_native": recovered_native, "recovery": facts}


def resume_recovered(root, args):
    for name in (args.previous, args.attempt):
        need(artifacts.NAME.fullmatch(name) and name.startswith("ordinary-live-"), "S01_CONTINUATION_NAME")
    need(args.previous != args.attempt, "S01_NEW_CONTINUATION_OUTPUT")
    output = artifacts.canonical(root / args.attempt)
    prepared = read(root / "prepared.json")
    live = Live(root, output, prior_controller_sha=prepared["controller_sha256"])
    selected = retained_recovery(live, artifacts.canonical(root / args.previous))
    a8.b07.private_directory(output)
    save(output / "resume-selection.json", selected)
    live.captured = selected["floor"]

    def restore():
        witnesses = selected["recovery"]
        restart = witnesses["role"]
        live.verify_recovery(restart, selected["group"], witnesses["signed_height"], selected["prior_observer_frame_sha256"])
        live.mark("retained_recovered_original_selected", floor=live.captured, previous_attempt=args.previous,
                  original_build=selected["build_id"], retained_private_floors=selected["stopped_native"])
        live.launch(ORIGINALS)
        live.finish_original_reopen(selected["floor"], ORIGINALS)
        return restart, selected["stopped_native"][restart]

    finish(live, restore)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    setup.add_argument("name")
    setup.add_argument("--build", required=True)
    setup.add_argument("--support-commit", required=True)
    setup.add_argument("--min-free-bytes", type=int, required=True)
    setup.add_argument("--min-free-inodes", type=int, required=True)
    start = commands.add_parser("run")
    start.add_argument("name")
    resume_start = commands.add_parser("resume-after-quorum-loss")
    resume_start.add_argument("name")
    resume_start.add_argument("--attempt", required=True)
    recovered_start = commands.add_parser("resume-after-recovery")
    recovered_start.add_argument("name")
    recovered_start.add_argument("--previous", required=True)
    recovered_start.add_argument("--attempt", required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args)
    else:
        root = root_path(args.name)
        with controller_lock(root):
            if args.command == "run":
                run(root)
            elif args.command == "resume-after-quorum-loss":
                resume(root, args)
            else:
                resume_recovered(root, args)


if __name__ == "__main__":
    main()
