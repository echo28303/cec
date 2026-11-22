#!/usr/bin/env python3
"""Run ordinary wallet staking actions against a fresh guarded S01 chain."""

import argparse
import base64
from contextlib import contextmanager
from functools import partial
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import signal
import struct
import subprocess
import time


SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("wallet_actions_s01", SOURCE / "scripts/dpos-s01.py")
s01 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s01)
need, read, save, digest = s01.need, s01.read, s01.save, s01.digest
MEMBERS = s01.ORIGINALS
BOUNDARY = "W21-W27-S06-WALLET-ACTIONS"
SCHEMA = "cec-w21-w27-s06-staking-actions-fixture-v1"
CONTINUATION_HOST_SOURCES = {
    "crates/cec-wallet/examples/staking_actions.rs",
    "crates/cec-wallet/src/native_session.rs",
    "crates/cec-wallet/src/native_staking_actions.rs",
}
COLD_OWNER_HOST_SOURCES = {
    "crates/cec-wallet/src/dpos_owner_frontier.rs",
    "crates/cec-wallet/src/dpos_owner_store.rs",
}


def pinned(path):
    return {"path": str(path), "sha256_hex": digest(path)}


def load_build(selection, prior_controller=None, host_sources=()):
    need(s01.artifacts.HEX.fullmatch(selection), "S06_EXACT_BUILD_ID")
    store = s01.artifacts.Store(create=False)
    build_id, build = store.select(selection)
    purpose = build["provenance"]
    need(set(build["roles"]) == {"engine", "guard", "helper", "node", "fixture", "owner", "archive"}
         and purpose["profile"] == s01.PROFILE and purpose["boundary"] == BOUNDARY,
         "S06_SELECTED_NATIVE_ROLES")
    driver = "scripts/dpos-s06-wallet-actions-fixture.py"
    controller = prior_controller or digest(Path(__file__))
    need(purpose["selected_source_sha256"][driver] == controller, "S06_EXACT_FIXTURE_DRIVER")
    for path, checksum in purpose["selected_source_sha256"].items():
        if path != driver and path not in host_sources:
            need(digest(SOURCE / path) == checksum, "S06_CURRENT_MANAGED_SOURCE " + path)
    return store, build_id, build


def prepare(args, root):
    need(not os.path.lexists(root), "S06_FRESH_ABSENT_RUN_ROOT")
    floors = {"min_free_bytes": args.min_free_bytes, "min_free_inodes": args.min_free_inodes}
    need(all(value > 0 for value in floors.values()), "S06_STORAGE_FLOORS")
    s01.a8.prepare_loopback(root, args.build, args.support_commit, load_build, lambda: floors,
                           selection_schema=s01.SELECTION_SCHEMA, network_schema=s01.NETWORK_SCHEMA,
                           controller=Path(__file__))


class Live(s01.Live):
    build_loader = staticmethod(load_build)

    def __init__(self, root, output, prior_controller=None, host_sources=()):
        # S01 verbatim native roles and permit. Bind the separate S06 driver.
        if prior_controller is not None:
            self.build_loader = partial(load_build, prior_controller=prior_controller, host_sources=host_sources)
        s01.a8.Live.__init__(self, root, output)
        need(self.selection["schema"] == s01.SELECTION_SCHEMA
             and self.network["schema"] == s01.NETWORK_SCHEMA
             and self.public["profile"] == s01.PROFILE
             and self.network["block_interval_ms"] == self.public["block_interval_ms"] == 12_000
             and self.network["epoch_blocks"] == self.public["epoch_blocks"] == 5
             and self.prepared["controller_sha256"] == (prior_controller or digest(Path(__file__))),
             "S06_EXACT_NATIVE_TIMING_AND_PROFILE")
        self.engine_genesis = pinned(root / "v0/engine/config/genesis.json")
        self.authorization = pinned(root / "authorization.json")
        self.archive = pinned(root / "bin/archive")
        self.helper = pinned(root / "bin/helper")
        self.selection_number = 0

    def maintain(self):
        self.join_financial_cut(MEMBERS, 0)

    def financial_window(self):
        return self.common_financial_cut(MEMBERS, 0)

    def signed_cut(self, minimum=0):
        def available():
            self.maintain()
            current = self.tip((0, 1))
            return current if current > minimum else None

        height = self.wait(available, f"S06_SIGNED_SUCCESSOR_{minimum}", 130)
        self.capture(height, 0)
        pin = self.independent_pin(height, 1)
        block = read(self.root / f"history/block-{height}.json")["result"]
        signed = read(self.root / f"history/commit-{height}.json")["result"]["signed_header"]
        need(block["block_id"]["hash"].lower() == read(pin)["header_hash"]
             and signed["header"] == block["block"]["header"]
             and signed["commit"]["block_id"] == block["block_id"], "S06_INDEPENDENT_SIGNED_SUCCESSOR")
        return {"height": height - 1, "successor": pinned(pin)}

    def replay_input(self, cut):
        return {"engine_genesis": self.engine_genesis["path"],
                "engine_genesis_sha256_hex": self.engine_genesis["sha256_hex"],
                "config_hash_hex": self.public["config_hash_hex"],
                "profile_directory": str(self.root / "profile"),
                "history_helper": self.helper["path"], "archive_worker": self.archive,
                "authorization": self.authorization, "api_address": self.nodes[0]["api"],
                "history_height": cut["height"], "history_pin": cut["successor"]}

    def enroll(self, cut):
        result = s01.a7.owner_phase(self.owned, self.root, {
            **self.replay_input(cut), "phase": "fixture-enroll",
        }, self.maintain, executable=self.owner)
        need(result == {"phase": "fixture-enroll", "height": cut["height"]}, "S06_SETUP_ONLY_OWNER")

    def host_selection(self, cut):
        self.selection_number += 1
        root = self.root
        file = self.output / f"host-selection-{self.selection_number}.json"
        save(file, {
            "schema": SCHEMA, "root": str(root), "profile": {
                "id_hex": s01.PROFILE, "directory": str(root / "profile"),
                "block_interval_ms": 12_000, "epoch_blocks": 5,
            },
            "history_blocks": str(root / "history"), "archive_worker": self.archive,
            "history_helper": self.helper, "authorization": self.authorization,
            "engine_genesis": self.engine_genesis, "api_address": self.nodes[0]["api"], "cut": cut,
            "owner": {"vault": str(root / "owner"), "directory": str(root / "owner/account"),
                      "identity": pinned(root / "owner-identity.json"),
                      "password_file": str(root / "owner-password.bin"),
                      "chain_guard": str(root / "owner-chain-guard"),
                      "original_height": read(root / "owner-setup.json")["height"]},
        })
        return file

    def live_inclusion(self, transaction):
        def covered():
            result = self.api(0, "get_payment_status", tx_id_hex=transaction)
            if result.get("ok"):
                row = result["data"]
                if row["status"] == "CHECKPOINTED":
                    need(row["tx_id_hex"] == transaction, "S06_EXACT_OBSERVED_PAYMENT")
                    return row["checkpoint_height"]
            self.maintain()
            return None

        height = self.wait(covered, "S06_REAL_ORIGINAL_INCLUDED", 210)
        return height, self.signed_cut(height)

    def accounting(self, cut, stage):
        phase = f"fixture-accounting-{stage}"
        result = s01.a7.owner_phase(self.owned, self.root, {
            **self.replay_input(cut), "phase": phase,
        }, self.maintain, executable=self.owner)
        need(result["phase"] == phase and result["accounting"]["height"] == cut["height"],
             "S06_INDEPENDENT_SIGNED_ACCOUNTING")
        return result["accounting"]


class Host:
    def __init__(self, live, executable, cut, *, view_only=False):
        self.live = live
        self.cut = cut
        self.log = live.output / f"host-{live.selection_number + 1}"
        s01.a8.b07.private_directory(self.log)
        command = [str(executable), str(live.host_selection(cut))]
        if view_only:
            command.append("--view-only")
        with (self.log / "stderr").open("xb") as errors:
            self.child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                          cwd=SOURCE, start_new_session=True, env=live.owned.env)
        self.buffer = bytearray()
        self.sequence = 0
        self.lost_reply = False

    def send(self, value):
        self.child.stdin.write(json.dumps(value).encode() + b"\n")
        self.child.stdin.flush()

    def receive(self):
        deadline = time.monotonic() + 245
        descriptor = self.child.stdout.fileno()
        while b"\n" not in self.buffer:
            need(time.monotonic() < deadline, "S06_NATIVE_HOST_REPLY_DEADLINE")
            ready, _, _ = select.select([descriptor], [], [], .35)
            if ready:
                raw = os.read(descriptor, 16_384)
                need(raw, f"S06_NATIVE_HOST_CLOSED {self.log}")
                self.buffer.extend(raw)
                need(len(self.buffer) <= 2 * 1024 * 1024, "S06_BOUNDED_HOST_REPLY")
            else:
                self.live.maintain()
        newline = self.buffer.index(b"\n")
        value = json.loads(self.buffer[:newline])
        del self.buffer[:newline + 1]
        return value

    def command(self, name, *, approve=True, lose_reply=False, expected="ok", after_review=None,
                review_delay=0, check_review=None, **fields):
        self.sequence += 1
        step = self.log / f"{self.sequence:03d}-{name}"
        request = {"op": name, **fields}
        save(step.with_suffix(".request.json"), request)
        self.send(request)
        result = self.receive()
        if not approve or after_review is not None or review_delay or lose_reply or check_review is not None:
            need(result["phase"] == "review", "S06_ACTUAL_REVIEW_BEFORE_NEGATIVE_OR_LOST_REPLY")
        if result["phase"] == "review":
            save(step.with_suffix(".review.json"), result)
            verify_review(request, result, self.cut)
            if check_review is not None:
                check_review(result["review"])
            authorization = {"approve": result["review_sha256"] if approve else "declined"}
            if after_review is not None:
                authorization["after_review"] = after_review
            if review_delay:
                time.sleep(review_delay)
            if lose_reply:
                need(approve and name == "submit" and not self.buffer, "S06_EXACT_LOST_REPLY_BOUNDARY")
                self.child.stdout.close()
                self.lost_reply = True
            self.send(authorization)
            save(step.with_suffix(".approval.json"), authorization)
            if lose_reply:
                deadline = time.monotonic() + 245
                while self.child.poll() is None:
                    self.live.maintain()
                    need(time.monotonic() < deadline, "S06_LOST_REPLY_HOST_DEADLINE")
                    time.sleep(.35)
                need(self.child.returncode != 0 and b"Broken pipe" in (self.log / "stderr").read_bytes(),
                     "S06_ACTUAL_REPLY_PIPE_LOSS")
                save(step.with_suffix(".lost.json"), {"original": result["original"], "pipe_closed": True,
                                                    "host_exit": self.child.returncode})
                return result
            result = self.receive()
        save(step.with_suffix(".result.json"), result)
        need(result["phase"] == "result" and result["outcome"] == expected,
             f"S06_HOST_{name.upper()}_{result.get('outcome')}: {result.get('reason', '')}; {step}")
        return result

    def refresh(self, cut):
        self.command("refresh_cut", cut=cut)
        observed = self.command("sync")
        need(int(observed["height"]) == cut["height"], "S06_EXACT_OWNER_SIGNED_CUT")
        self.cut = cut

    def close(self, completed):
        if not self.child.stdin.closed:
            self.child.stdin.close()
        if self.child.poll() is None:
            try:
                self.child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(self.child.pid, signal.SIGTERM)
        reaper = s01.a8.b01.reaper
        result = reaper.reap_owned_group(self.log.name, self.child, time.monotonic() + 15)
        save(self.log / "cleanup.json", result)
        need(result["group_empty"] and not result["forced"], "S06_NATIVE_HOST_STOP")
        if completed and not self.lost_reply:
            need(self.child.returncode == 0, "S06_ORDERED_NATIVE_HOST_EXIT")


@contextmanager
def session(live, executable, cut, **options):
    host = Host(live, executable, cut, **options)
    completed = False
    try:
        yield host
        completed = True
    finally:
        host.close(completed)


def host_binary(build_id, output):
    store = s01.artifacts.Store(create=False)
    need(s01.artifacts.HEX.fullmatch(build_id), "S06_EXACT_HOST_BUILD_ID")
    selected, build = store.select(build_id)
    provenance = build["provenance"]
    need(set(build["roles"]) == {"host"} and provenance["boundary"] == BOUNDARY
         and provenance["profile"] == s01.PROFILE and provenance["source"]["head"]
         == s01.a8.b07.s08.git("rev-parse", "HEAD")
         and set(provenance["role"]["artifact"]["features"]) >= {
             "wallet-accounts-candidate", "pndr-local-network-candidate",
         } and "local-fault-tests" not in provenance["role"]["artifact"]["features"],
         "S06_BUILD_NATIVE_NORMAL_HOST")
    for path, checksum in provenance["source"]["files"].items():
        need(digest(SOURCE / path) == checksum, "S06_CURRENT_HOST_SOURCE " + path)
    save(output / "host-build.json", {"build_id": selected, "build": build})
    role = build["roles"]["host"]
    return store.object(role["sha256"])


def initial_gates(live):
    for height in (1, 5, 10):
        deadline = 45 if height == 1 else 105
        live.wait(lambda: live.tip((0, 1)) >= height, f"S06_PROGRESSIVE_HEIGHT_{height}", deadline)
        live.mark("progressive_committed", height=height)
    cut = live.signed_cut(10)
    accounting = live.accounting(cut, "before")
    need(accounting["originals"] == {} and accounting["total_fee_atoms"] == "0", "S06_SIGNED_PREFUNDING_STOCK")
    live.readiness()
    live.wait(lambda: live.common_financial_cut(MEMBERS, 0), "S06_COMMON_FINANCIAL_CUT", 120)
    return live.signed_cut(cut["height"]), accounting


def visible(display):
    need(display["visibility"] == "visible", "S06_EXACT_NATIVE_DISPLAY_AVAILABLE")
    return display["value"]


def verify_review(request, frame, cut):
    request_op = request["op"]
    review = frame["review"]
    if request_op in ("prove", "check", "submit", "confirm"):
        need(frame["original"] == request["original"] and review == {"stage": request_op},
             "S06_EXACT_ORIGINAL_STAGE_REVIEW")
    elif request_op == "continue_submission":
        cutoff = review["admission_through_height"]
        need(frame["original"] == review["original"] == request["original"]
             and int(review["cut"]["finalized_height"]) == cut["height"]
             and (cutoff is None or int(cutoff) > cut["height"]),
             "S06_EXACT_SAME_ORIGINAL_CONTINUATION_REVIEW")
    elif request_op == "unstake_all":
        positions = review["positions"]
        need(frame["group"] == review["group"] and int(review["cut"]["finalized_height"]) == cut["height"]
             and len(positions) > 1 and len({row["pool"] for row in positions}) > 1
             and int(review["total_fee_atoms"]) == len(positions) * int(request["fee"])
             and all(row["fee_atoms"] == request["fee"] for row in positions)
             and int(review["estimated_total_quanta"]) == sum(int(row["estimated_quanta"]) for row in positions)
             and any(row["reason"] == "exit_stage" for row in review["exclusions"]),
             "S06_EXACT_GROUP_SCOPE_AND_RISK_REVIEW")
    else:
        action = "request_exit" if request_op in ("exit", "unstake_child") else request_op
        need(frame["original"] == review["original"] and review["action"] == action
             and int(review["cut"]["finalized_height"]) == cut["height"]
             and review["epoch_blocks"] == "5" and int(review["estimated_quanta"]) > 0
             and int(review["evidence_seconds"]) > 0 and int(review["unbonding_seconds"]) > 0,
             "S06_EXACT_NATIVE_ACTION_REVIEW")
        if request_op == "delegate":
            need(review["pool"]["pool_hex"] == request["pool"] and review["principal_atoms"] == request["principal_atoms"]
                 and int(review["funding_atoms"]) >= int(request["principal_atoms"]) + int(request["fee"])
                 and len(review["funding_sources"]) > 0
                 and int(review["estimated_quanta"]) == int(request["principal_atoms"]) * review["quanta_per_atom"]
                 and review["pool"]["amounts"]["commission"] is not None,
                 "S06_EXACT_DELEGATION_AMOUNT_COMMISSION_AND_FUNDING")
        if "fee" in request:
            need(review["fee_atoms"] == request["fee"], "S06_EXACT_APPROVED_FEE")
        if "claim" in request:
            need(review["claim"] == request["claim"], "S06_EXACT_APPROVED_CLAIM")
        if request_op == "exit" and "amount_atoms" in request:
            need(int(review["remainder_units"]) > 0
                 and int(review["estimated_quanta"]) == int(request["amount_atoms"]) * review["quanta_per_atom"],
                 "S06_EXACT_PARTIAL_EXIT_AMOUNT_AND_REMAINDER")
        if request_op == "unstake_child":
            need(review["group"] == request["group"] and review["remainder_units"] == "0",
                 "S06_EXACT_GUIDED_CHILD_SCOPE")


def selected_positions(display):
    need(display["status"] == "verified" and display["account"]["coverage"] == "supported_claims",
         "S06_AUTHENTICATED_COMPLETE_OWNER_VIEW")
    return visible(display["account"]["positions"])["inventory"]["positions"]


def verify_refusal_inventory(display):
    positions = visible(display["account"]["positions"])["inventory"]
    need(positions["positions"] == [] and positions["pending_operations"] == 0
         and positions["included_unconfirmed"] == 0, "S06_NO_OWNER_RESERVATION_AFTER_REFUSALS")


def advance(host, height):
    if host.cut["height"] < height:
        host.refresh(host.live.signed_cut(height))


def epoch_effect(height):
    # The authenticated S01 profile schedules at the next five-block snapshot
    # and makes that emitted selection effective two heights later.
    return ((height + 4) // 5) * 5 + 2


def prove_and_submit(host, original, *, lost=False):
    prove = host.command("prove", original=original)["status"]
    check = host.command("check", original=original)["status"]
    transaction = prove["transaction"]
    need(s01.artifacts.HEX.fullmatch(transaction) and check["transaction"] == transaction,
         "S06_EXACT_PROVED_CANDIDATE")
    retained = visible(host.command("observe", original=original)["status"])
    need(retained["transaction"] == transaction and s01.artifacts.HEX.fullmatch(retained["candidate_sha256"]),
         "S06_EXACT_RETAINED_CANDIDATE")
    return submit_retained(host, retained, lost=lost)


def submit_retained(host, retained, *, lost=False):
    original = retained["original"]
    transaction = retained["transaction"]
    host.live.wait(host.live.financial_window, "S06_SUBMIT_CURRENT_FINANCIAL_WINDOW", 120)
    reply = host.command("submit", original=original, lose_reply=lost)
    submission = None
    if lost:
        need(reply["original"] == original, "S06_LOST_EXACT_ORIGINAL")
    else:
        status = reply["status"]
        need(status["original"] == original and status["stage"] == "submit"
             and status["transaction"] == transaction, "S06_EXACT_SUBMITTED_CANDIDATE")
        submission = status["submission"]
        need(submission in ("pending", "finality_reported", "deferred"),
             f"S06_RETAINED_SUBMISSION_{submission}: {original}")
    return {"original": original, "transaction": transaction, "candidate_sha256": retained["candidate_sha256"],
            "submission": submission, "reply_lost": lost}


def include(live, original):
    height, cut = live.live_inclusion(original["transaction"])
    return {**original, "inclusion": height, "cut": cut}


def confirm(host, original):
    acknowledged = host.command("confirm", original=original["original"])["status"]
    need(int(acknowledged["confirmed_height"]) == original["inclusion"]
         and acknowledged["transaction"] == original["transaction"], "S06_EXACT_ORIGINAL_CONFIRMED")
    return {**original, "outputs": acknowledged["outputs"], "fee_change": acknowledged["fee_change"]}


def action(host, operation, **terms):
    original = host.command(operation, **terms)["original"]
    submitted = {**prove_and_submit(host, original), "operation": operation, "fee": int(terms.get("fee", "1"))}
    return finish_submitted(host, submitted)


def finish_submitted(host, submitted):
    if submitted["submission"] == "deferred":
        return reconcile_deferred(host, submitted)
    included = include(host.live, submitted)
    if host.cut != included["cut"]:
        host.refresh(included["cut"])
    result = confirm(host, included)
    host.live.mark("covered_original", operation=submitted["operation"], height=included["inclusion"])
    return result


def journey(live, executable, cut, accounting_before, *, view_only_checked=False, retained_originals=(), deferred=None):
    originals = list(retained_originals)
    fee = "1"
    if not view_only_checked:
        with session(live, executable, cut, view_only=True) as denied:
            denied.command("unstake_all", fee=fee, expected="refused")
    if not retained_originals:
        check_refusals(live, executable, cut, fee)
        cut = live.signed_cut(cut["height"])

    with session(live, executable, cut) as host:
        host.command("sync")
        before = host.command("inspect")["status"]
        quanta_per_atom = before["pools"]["quanta_per_atom"]
        pools = eligible_pools(before)
        for original in originals:
            retained = visible(host.command("observe", original=original["original"])["status"])
            need(retained["phase"] == "confirmed" and retained["transaction"] == original["transaction"]
                 and retained["candidate_sha256"] == original["candidate_sha256"]
                 and int(retained["confirmed_height"]) == original["inclusion"]
                 and retained["outputs"] == original["outputs"] and retained["fee_change"] == original["fee_change"],
                 "S06_REOPEN_EXACT_EXISTING_ORIGINAL")
        if deferred is not None:
            deposit = reconcile_deferred(host, deferred)
            need(len(deposit["outputs"]) == 1, "S06_EXACT_DEFERRED_DEPOSIT_CONFIRMED")
            originals.append(deposit)
            advance(host, epoch_effect(deposit["inclusion"]))
            originals.append(realize_entry(host, deposit, fee))
        elif any(row["operation"] == "realize_entry" for row in originals):
            already_active = active_claims(before, originals)
            need(len(already_active) == 2 and len({pool for _, pool in already_active}) == 2,
                 "S06_TWO_RETAINED_ACTIVE_AND_EXPLICIT_ENTRY_RESIDUAL")
            # The earlier same-pool entries used the same E cohort. Preserve
            # the residual original and approve a new entry at a later E.
            seed_entry(host, originals, already_active[0][1], 100, fee)
        else:
            pending = list(originals)
            if not pending:
                verify_refusal_inventory(before)
                # One entry per pool can activate in a native cohort. The
                # preceding entry realizes before another in the same pool.
                seed_entry(host, originals, pools[0], 100, fee, check_pending=True)
                seed_entry(host, originals, pools[0], 110, fee)
                first_pool = pools[0]
            else:
                pending_positions = selected_positions(host.command("inspect")["status"])
                need(len(pending_positions) == len(pending)
                     and all(row["class"] == "pending_entry" for row in pending_positions),
                     "S06_PENDING_IS_A_DISTINCT_SIGNED_OWNER_POSITION")
                host.command("exit", claim=pending[0]["outputs"][0], fee=fee, expected="refused")
                advance(host, max(epoch_effect(deposit["inclusion"]) for deposit in pending))
                for deposit in pending:
                    originals.append(realize_entry(host, deposit, fee))
                first_pool = pending[0]["pool"]
            third_pool = next(pool for pool in pools if pool != first_pool)
            seed_entry(host, originals, third_pool, 120, fee)
        positions = active_claims(host.command("inspect")["status"], originals)
        need(len(positions) == 3 and len({pool for _, pool in positions}) == 2,
             "S06_THREE_ACTIVE_DELEGATIONS_ACROSS_TWO_POOLS")
        active = [claim for claim, _ in positions]
        requested = action(host, "exit", claim=active[0], amount_atoms="25", fee=fee)
        need(len(requested["outputs"]) == 2, "S06_PARTIAL_EXIT_RETURNS_RESERVED_AND_REMAINDER")
        originals.append(requested)
        advance(host, epoch_effect(requested["inclusion"]))
        realized = action(host, "realize_exit", claim=requested["outputs"][-1], fee=fee)
        originals.append(realized)
        need(len(realized["outputs"]) == 1, "S06_MANUAL_EXIT_REALIZED")

        def group_claims(review):
            need({row["claim"] for row in review["positions"]} == {requested["outputs"][0], *active[1:]},
                 "S06_GROUP_INCLUDES_THE_ACTUAL_ACTIVE_REMAINDER")

        group = host.command("unstake_all", fee=fee, check_review=group_claims)["group"]
        planned = visible(host.command("observe_group", group=group)["status"])
        need(len(planned["positions"]) == 3 and len({row["pool"] for row in planned["positions"]}) == 2,
             "S06_COMPLETE_ACROSS_POOL_GROUP")
        originals.append(action(host, "unstake_child", group=group))
        first = visible(host.command("observe_group", group=group)["status"])
        need(first["partial"] and not first["complete"]
             and [row["state"] for row in first["positions"]] == ["confirmed", "unapproved", "unapproved"],
             "S06_PARTIAL_GROUP_PRESERVES_REMAINING_CHILDREN")
        second = host.command("unstake_child", group=group)["original"]
        lost = prove_and_submit(host, second, lost=True)
        last_owner_cut = host.cut

    return finish_journey(live, executable, last_owner_cut, accounting_before, originals,
                          group, second, lost, fee, quanta_per_atom)


def reconcile_deferred(host, original):
    retained = visible(host.command("observe", original=original["original"])["status"])
    need(retained["original"] == original["original"] and retained["transaction"] == original["transaction"]
         and retained["candidate_sha256"] == original["candidate_sha256"]
         and retained["phase"] in ("submission_unknown", "submitted_awaiting_confirmation"),
         "S06_EXACT_DEFERRED_ORIGINAL_LOOKUP_FIRST")
    transaction = original["transaction"]
    observations = []
    for index in MEMBERS:
        status = host.live.api(index, "get_payment_status", tx_id_hex=transaction)
        need(status.get("ok") and status["data"]["tx_id_hex"] == transaction, "S06_CURRENT_WRITER_ORIGINAL_LOOKUP")
        disposition = status["data"]["status"]
        need(disposition in ("UNKNOWN", "PENDING_UNKNOWN", "FINAL_NOT_YET_SPENDABLE", "CHECKPOINTED"),
             "S06_TYPED_NATIVE_ORIGINAL_DISPOSITION")
        if disposition == "UNKNOWN":
            need(all(status["data"][key] is None for key in ("receipt_b64", "checkpoint_height", "last_error")),
                 "S06_NO_OBSERVED_ORIGINAL_FEE_OR_RECEIPT")
        result = host.live.api(index, "get_artifact", tx_id_hex=transaction, kind="payment")
        if result.get("ok"):
            row = result["data"]
            raw = base64.b64decode(row["artifact_b64"], validate=True)
            need(row["tx_id_hex"] == transaction and row["kind"] == "payment" and 0 < len(raw) <= 67_000
                 and hashlib.sha256(raw).hexdigest() == original["candidate_sha256"], "S06_EXACT_WRITER_CANDIDATE")
        else:
            need(result.get("code") == "NOT_FOUND", "S06_WRITER_CANDIDATE_LOOKUP_UNAVAILABLE")
        observations.append({"role": index, "status": disposition, "candidate_exists": result.get("ok") is True})
    save(host.log / f"deferred-{original['original']}-writer-census.json", {"original": original["original"],
                                                                          "writers": observations})
    if all(row["status"] == "UNKNOWN" and not row["candidate_exists"] for row in observations):
        def terms(review):
            need(review["transaction"] == transaction and review["candidate_sha256"] == original["candidate_sha256"]
                 and review["fee_atoms"] == str(original["fee"]), "S06_EXACT_DEFERRED_ORIGINAL_CONSENT")
            host.live.wait(host.live.financial_window, "S06_CONTINUATION_CURRENT_FINANCIAL_WINDOW", 120)

        response = host.command("continue_submission", original=original["original"], check_review=terms)["status"]
        need(response["original"] == original["original"] and response["transaction"] == transaction
             and response["stage"] == "continue_submission"
             and response["submission"] in ("pending", "finality_reported"),
             "S06_SAME_ORIGINAL_CONTINUATION_STILL_UNCONFIRMED")
    covered = include(host.live, original)
    if host.cut != covered["cut"]:
        host.refresh(covered["cut"])
    result = confirm(host, covered)
    host.live.mark("covered_original", operation=original["operation"], height=covered["inclusion"], continued=True)
    return result


def eligible_pools(display):
    pools = [row["pool_hex"] for row in display["pools"]["pools"]
             if row["active_at_finalized_cut"] and row["candidate_eligibility"] == "selected_at_emitted_snapshot"]
    need(len(pools) >= 2 and len(set(pools)) == len(pools), "S06_TWO_AUTHENTIC_ELIGIBLE_POOLS")
    return pools


def deposit_for(host, pool, principal, fee):
    deposit = action(host, "delegate", pool=pool, principal_atoms=str(principal), fee=fee)
    need(len(deposit["outputs"]) == 1, "S06_ONE_PROTECTED_PENDING_ENTRY_OUTPUT")
    return {**deposit, "pool": pool, "principal": principal}


def realize_entry(host, deposit, fee):
    result = action(host, "realize_entry", claim=deposit["outputs"][0], fee=fee)
    need(1 <= len(result["outputs"]) <= 2 and s01.artifacts.HEX.fullmatch(result["fee_change"]),
         "S06_ACTIVE_CLAIM_AND_FEE_CHANGE")
    return result


def seed_entry(host, originals, pool, principal, fee, *, check_pending=False):
    deposit = deposit_for(host, pool, principal, fee)
    originals.append(deposit)
    if check_pending:
        pending = selected_positions(host.command("inspect")["status"])
        need(len(pending) == 1 and pending[0]["class"] == "pending_entry", "S06_ACTUAL_PENDING_ENTRY")
        host.command("exit", claim=deposit["outputs"][0], fee=fee, expected="refused")
    advance(host, epoch_effect(deposit["inclusion"]))
    originals.append(realize_entry(host, deposit, fee))


def active_claims(display, originals):
    realized = {row["transaction"]: row for row in originals if row["operation"] == "realize_entry"}
    active = []
    for position in selected_positions(display):
        source = position["source"]
        original = realized[source["transaction"]]
        need(source["height"] == original["inclusion"] and position["role"] == "delegation"
             and not position["locked"], "S06_EXACT_REALIZATION_OUTPUT_POSITION")
        if position["class"] == "active":
            active.append((original["inclusion"], original["outputs"][source["output_index"]], position["pool"]))
        else:
            need(position["class"] == "entry_residual", "S06_AUTHENTICATED_ENTRY_RESIDUAL")
    return [(claim, pool) for _, claim, pool in sorted(active)]


def check_refusals(live, executable, cut, fee):
    with session(live, executable, cut) as checking:
        synced = checking.command("sync")
        need(int(synced["height"]) == cut["height"], "S06_SELECTED_PREVIEW_CUT_SYNCED")
        before = checking.command("inspect")["status"]
        need(not selected_positions(before), "S06_NO_PREEXISTING_POSITIONS")
        pools = eligible_pools(before)
        terms = {"pool": pools[0], "principal_atoms": "100", "fee": fee}
        checking.command("hide_amounts", operation=secrets.token_hex(32), hidden=True)
        masked = checking.command("inspect")["status"]
        need(masked["account"]["positions"] == {"visibility": "hidden"}, "S06_PASSIVE_CONCEALMENT")
        checking.command("delegate", **terms, approve=False, expected="refused")
        checking.command("hide_amounts", operation=secrets.token_hex(32), hidden=False)
        checking.command("delegate", **{**terms, "pool": "ff" * 32}, expected="refused")
        checking.command("delegate", **terms, expected="refused", after_review={
            "action": "selection_round_trip", "away_operation": secrets.token_hex(32),
            "back_operation": secrets.token_hex(32),
        })
        checking.command("delegate", **terms, expected="refused", review_budget_ms="2000", review_delay=2.5)
        checking.command("delegate", **terms, expected="refused", after_review={"action": "lock"})

def finish_journey(live, executable, last_owner_cut, accounting_before, originals, group, second,
                   lost, fee, quanta_per_atom, *, signed_lost=False):
    # The previous host dropped its only result pipe after the exact review.
    # This independent process observes existing custody before continuation.
    with session(live, executable, last_owner_cut) as host:
        host.command("sync")
        retained = visible(host.command("observe", original=second)["status"])
        need(retained["original"] == second and retained["candidate_sha256"] == lost["candidate_sha256"]
             and retained["transaction"] == lost["transaction"], "S06_COLD_LOOKUP_EXACT_LOST_ORIGINAL")
        partial = visible(host.command("observe_group", group=group)["status"])
        phases = [row["state"] for row in partial["positions"]]
        need(partial["partial"] and not partial["complete"]
             and phases[0] == "confirmed" and phases[1] in ("unknown", "in_progress") and phases[2] == "unapproved",
             "S06_UNCERTAINTY_PRESERVES_OTHER_GROUP_CHILDREN")
        host.command("unstake_child", group=group, expected="refused")
        included = {**lost, "cut": last_owner_cut} if signed_lost else include(live, lost)
        if host.cut != included["cut"]:
            host.refresh(included["cut"])
        originals.append({**confirm(host, included), "operation": "unstake_child", "fee": 1})
        originals.append(action(host, "unstake_child", group=group))
        current = visible(host.command("observe_group", group=group)["status"])
        need(current["complete"] and len({row["original"] for row in current["positions"]}) == 3,
             "S06_SEPARATELY_CONFIRMED_GROUP_CHILDREN")
        for child in [row for row in originals if row["operation"] == "unstake_child"]:
            advance(host, epoch_effect(child["inclusion"]))
            need(len(child["outputs"]) == 1, "S06_FULL_EXIT_HAS_NO_ACTIVE_REMAINDER")
            originals.append(action(host, "realize_exit", claim=child["outputs"][0], fee=fee))
        cut = group_holdings_cut(host)
    return final_journey_evidence(live, executable, cut, accounting_before, originals, current, partial, quanta_per_atom)


def group_holdings_cut(host):
    held = selected_positions(host.command("inspect")["status"])
    exits = [row for row in held if row["class"] == "exit"]
    need(len(exits) == 4 and all(row["withdrawal"] == "before_maturity" for row in exits)
         and not any(row["class"] == "active" for row in held), "S06_CONFIRMED_EXIT_MATURITY_GATE")
    return host.cut


def finish_remaining_realizations(live, executable, cut, accounting_before, originals, recovery):
    current, pending, last = recovery["complete_group"], recovery["pending"], recovery["last_child"]
    with session(live, executable, cut) as host:
        host.command("sync")
        found = visible(host.command("observe_group", group=current["group"])["status"])
        need(found == current, "S06_COLD_COMPLETE_GROUP_NO_CHANGED_ORIGINALS")
        retained = visible(host.command("observe", original=pending["original"])["status"])
        need(retained["phase"] == "proof_retained"
             and all(retained[key] == pending[key] for key in ("original", "transaction", "candidate_sha256")),
             "S06_COLD_EXACT_PROVED_WITHOUT_SUBMISSION")
        submitted = {**pending, **submit_retained(host, retained)}
        originals.append(finish_submitted(host, submitted))
        advance(host, epoch_effect(last["inclusion"]))
        originals.append(action(host, "realize_exit", claim=last["outputs"][0], fee="1"))
        cut = group_holdings_cut(host)
    return final_journey_evidence(live, executable, cut, accounting_before, originals, current,
                                  recovery["group_while_reply_lost"], recovery["quanta_per_atom"])


def final_journey_evidence(live, executable, cut, accounting_before, originals, current, partial, quanta_per_atom):
    with session(live, executable, cut) as cold:
        cold.command("sync")
        final_group = visible(cold.command("observe_group", group=current["group"])["status"])
        need(final_group == current, "S06_COLD_GROUP_ORIGINALS")
        for original in originals:
            status = visible(cold.command("observe", original=original["original"])["status"])
            need(status["phase"] == "confirmed" and status["transaction"] == original["transaction"]
                 and status["candidate_sha256"] == original["candidate_sha256"]
                 and status["outputs"] == original["outputs"], "S06_COLD_EXACT_CONFIRMED_ORIGINAL")
    accounting = live.accounting(cut, "after")
    signed = accounting["originals"]
    need(len(signed) == len(originals), "S06_SIGNED_EXACT_ORIGINAL_CENSUS")
    for original in originals:
        observed = signed[original["transaction"]]
        need(observed["height"] == original["inclusion"] and observed["candidate_sha256"] == original["candidate_sha256"]
             and observed["fee"] == original["fee"] and observed["principal"] == original.get("principal", 0)
             and observed["payout"] == 0,
             "S06_SIGNED_HISTORY_ONCE_ONLY_EXACT_CANDIDATE")
    change = lambda key: int(accounting[key]) - int(accounting_before[key])
    issued_atoms = change("funded_subsidy_atoms") - change("burned_atoms")
    need(-change("liquid_atoms") == sum(row["fee"] + row.get("principal", 0) for row in originals)
         and change("issued_quanta") == issued_atoms * quanta_per_atom,
         "S06_SIGNED_STOCK_AND_FEE_CONSERVATION")
    return {"status": "PASS", "profile": s01.PROFILE, "block_interval_ms": 12_000, "epoch_blocks": 5,
            "originals": originals, "group": final_group, "group_while_reply_lost": partial, "cut": cut,
            "accounting_before": accounting_before, "accounting_after": accounting}


def stopped_custody(live, previous, expected_payments, last_payment=None):
    cleanup = read(previous / "cleanup.json")
    labels = {f"{role}-{i}-1" for i in MEMBERS for role in ("node", "engine-create")}
    need(labels <= {row["label"] for row in cleanup}
         and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0 for row in cleanup),
         "S06_PREVIOUS_SERVICES_OWNED_AND_STOPPED")
    history = live.root / "history"
    floor = max(int(path.stem.removeprefix("block-")) for path in history.glob("block-*.json"))
    payments = 0
    last = None
    for height in range(1, floor + 1):
        block = read(history / f"block-{height}.json")["result"]["block"]
        for entry in block["data"]["txs"] or []:
            envelope = base64.b64decode(entry, validate=True)
            if len(envelope) >= 8:
                outer, candidate = struct.unpack_from("<II", envelope)
                # The retained interval's native control envelope also has an
                # outer size, but no enclosed canonical payment candidate.
                if outer == len(envelope) - 4 and 0 < candidate <= len(envelope) - 8:
                    payments += 1
                    if last_payment:
                        last = (height, hashlib.sha256(envelope[8:8 + candidate]).hexdigest())
    need(floor >= 11 and payments == expected_payments, "S06_RETAINED_CHAIN_EXACT_PAYMENT_CENSUS")
    if last_payment:
        need(last == last_payment, "S06_LOST_REPLY_CANDIDATE_EXACT_RETAINED_SIGNED_COORDINATE")
    native = {i: s01.a8.b01.cut(live.root, str(i)) for i in MEMBERS}
    need(all(int(row["floor_height"]) >= floor for row in native.values()), "S06_ORIGINAL_NATIVE_FLOOR_RETAINED")
    live.captured = floor
    return native


def original_accounting(live):
    before_file = live.root / "s06-wallet-actions/owner-fixture-accounting-before.stdout"
    evidence = [json.loads(line.split("A7_OWNER_RESULT ", 1)[1]) for line in before_file.read_text().splitlines()
                if "A7_OWNER_RESULT " in line]
    need(len(evidence) == 1 and evidence[0]["accounting"]["originals"] == {}, "S06_ORIGINAL_SIGNED_PREFUNDING_CUT")
    return before_file, evidence[0]["accounting"]


def stopped_before_actions(live):
    previous = live.root / "s06-wallet-actions"
    commands = {str(path.relative_to(previous)): read(path)["op"]
                for path in previous.glob("host-*/*.request.json")}
    need(commands == {"host-1/001-unstake_all.request.json": "unstake_all",
                      "host-2/001-sync.request.json": "sync", "host-2/002-inspect.request.json": "inspect"}
         and not list(previous.glob("host-*/*.review.json")), "S06_ORIGINAL_STOPPED_BEFORE_FINANCIAL_REVIEW")
    refusal = read(previous / "host-1/001-unstake_all.result.json")
    need(refusal["outcome"] == "refused", "S06_RETAINED_VIEW_ONLY_REFUSAL")
    verify_refusal_inventory(read(previous / "host-2/002-inspect.result.json")["status"])
    native = stopped_custody(live, previous, 0)
    before_file, accounting = original_accounting(live)
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-preaction-continuation-v1",
        "selected_build": live.prepared["build_id"],
        "previous_controller_sha256": live.prepared["controller_sha256"],
        "controller_sha256": digest(Path(__file__)),
        "correction": "Host command parameter no longer collides with Hide Amounts operation ID",
        "history_floor": live.captured, "original_custody_floors": native,
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, (), None


def stopped_after_deposits(live):
    previous = live.root / "s06-wallet-actions-resume-01"
    host = previous / "host-2"
    refusal = read(host / "019-delegate.result.json")
    need(refusal["outcome"] == "refused" and refusal["reason"] == "LOCAL_WALLET_RESOURCE_LIMIT"
         and not (host / "019-delegate.review.json").exists()
         and max(path.name for path in host.glob("*.request.json")) == "019-delegate.request.json",
         "S06_THIRD_PENDING_ENTRY_REFUSED_BEFORE_REVIEW")
    native = stopped_custody(live, previous, 2)
    originals = []
    for prefix, principal in ((3, 100), (11, 110)):
        def record(offset, op, kind):
            return read(host / f"{prefix + offset:03d}-{op}.{kind}.json")

        request = record(0, "delegate", "request")
        prepare = record(0, "delegate", "result")
        prior = visible(record(3, "observe", "result")["status"])
        cut = record(5, "refresh_cut", "request")["cut"]
        result = record(7, "confirm", "result")["status"]
        need(int(request["principal_atoms"]) == principal and request["fee"] == "1"
             and prepare["original"] == prior["original"] == result["original"]
             and prior["transaction"] == result["transaction"] and len(result["outputs"]) == 1
             and s01.artifacts.HEX.fullmatch(prior["candidate_sha256"]), "S06_RETAINED_DEPOSIT_ORIGINAL_TRACE")
        originals.append({"operation": "delegate", "original": result["original"], "transaction": result["transaction"],
                          "candidate_sha256": prior["candidate_sha256"], "inclusion": int(result["confirmed_height"]),
                          "cut": cut, "outputs": result["outputs"], "fee_change": result["fee_change"],
                          "pool": request["pool"], "fee": 1, "principal": principal, "reply_lost": False})
    need(originals[0]["pool"] == originals[1]["pool"]
         and originals[0]["inclusion"] < originals[1]["inclusion"], "S06_TWO_PENDING_EXACT_RETAINED_DEPOSITS")
    before_file, accounting = original_accounting(live)
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-deposit-continuation-v1", "selected_build": live.prepared["build_id"],
        "prior_continuation": pinned(previous / "resume-selection.json"),
        "controller_sha256": digest(Path(__file__)), "history_floor": live.captured,
        "original_custody_floors": native, "refused_third_deposit": pinned(host / "019-delegate.result.json"),
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
        "retained_deposits": originals,
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, originals, None


def stopped_after_active_census(live):
    previous = live.root / "s06-wallet-actions"
    host = previous / "host-3"
    reports = sorted(host.glob("*-confirm.result.json"))
    latest = max(host.glob("*.request.json"))
    need(len(reports) == 6 and latest.name == "057-inspect.request.json", "S06_RETAINED_SIX_COMPLETED_ORIGINALS")
    native = stopped_custody(live, previous, 6)
    originals = []
    for report in reports:
        index = int(report.name.split("-", 1)[0])
        result = read(report)["status"]
        (request_path,) = host.glob(f"{index - 7:03d}-*.request.json")
        request = read(request_path)
        action_name = request["op"]
        prepared = read(host / f"{index - 7:03d}-{action_name}.result.json")
        retained = visible(read(host / f"{index - 4:03d}-observe.result.json")["status"])
        submitted = read(host / f"{index - 3:03d}-submit.result.json")["status"]
        cut = read(host / f"{index - 2:03d}-refresh_cut.request.json")["cut"]
        need(prepared["original"] == retained["original"] == submitted["original"] == result["original"]
             and retained["transaction"] == submitted["transaction"] == result["transaction"]
             and request["fee"] == "1" and action_name in ("delegate", "realize_entry"),
             "S06_RETAINED_AUDITED_ORIGINAL_TRACE")
        original = {"operation": action_name, "original": result["original"], "transaction": result["transaction"],
                    "candidate_sha256": retained["candidate_sha256"], "inclusion": int(result["confirmed_height"]),
                    "cut": cut, "outputs": result["outputs"], "fee_change": result["fee_change"],
                    "fee": 1, "reply_lost": False, "submission": submitted["submission"]}
        if action_name == "delegate":
            original.update(pool=request["pool"], principal=int(request["principal_atoms"]))
        originals.append(original)
    inspection = host / "057-inspect.result.json"
    view = read(inspection)["status"]
    active = active_claims(view, originals)
    need(len(active) == 2 and len({pool for _, pool in active}) == 2
         and sum(row["class"] == "entry_residual" for row in selected_positions(view)) == 1,
         "S06_RETAINED_CASE_EXACTLY_TWO_ACTIVE_AND_ONE_ENTRY_RESIDUAL")
    before_file, accounting = original_accounting(live)
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-active-census-continuation-v1", "selected_build": live.prepared["build_id"],
        "previous_controller_sha256": live.prepared["controller_sha256"],
        "controller_sha256": digest(Path(__file__)), "history_floor": live.captured,
        "original_custody_floors": native, "retained_inventory": pinned(inspection),
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
        "retained_originals": originals,
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, originals, None


def stopped_after_deferred(live):
    previous = live.root / "s06-wallet-actions-resume-active-census"
    host = previous / "host-1"
    prior = read(previous / "resume-selection.json")
    originals = prior["retained_originals"]
    native = stopped_custody(live, previous, len(originals))
    need(prior["selected_build"] == live.prepared["build_id"] and len(originals) == 6
         and max(host.glob("*.request.json")).name == "013-submit.request.json", "S06_EXACT_SINGLE_DEFERRED_TAIL")
    request = read(host / "009-delegate.request.json")
    review = read(host / "009-delegate.review.json")["review"]
    retained = visible(read(host / "012-observe.result.json")["status"])
    receipt = read(host / "013-submit.result.json")["status"]
    need(request["op"] == "delegate" and request["principal_atoms"] == review["principal_atoms"] == "100"
         and request["fee"] == review["fee_atoms"] == "1" and receipt["submission"] == "deferred"
         and receipt["stage"] == "submit" and receipt["original"] == retained["original"] == review["original"]
         and receipt["transaction"] == retained["transaction"]
         and s01.artifacts.HEX.fullmatch(retained["candidate_sha256"]), "S06_EXACT_APPROVED_DEFERRED_DEPOSIT")
    deferred = {"operation": "delegate", "original": retained["original"], "transaction": retained["transaction"],
                "candidate_sha256": retained["candidate_sha256"], "pool": request["pool"], "principal": 100,
                "fee": 1, "submission": "deferred", "reply_lost": False}
    before_file, accounting = original_accounting(live)
    build = read(live.root / "artifact-build.json")["build"]["provenance"]["selected_source_sha256"]
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-deferred-original-continuation-v1", "selected_build": live.prepared["build_id"],
        "controller_sha256": digest(Path(__file__)), "prior_continuation": pinned(previous / "resume-selection.json"),
        "prior_host": pinned(previous / "host-build.json"), "selected_host": pinned(live.output / "host-build.json"),
        "caller_changes": {path: {"before": build[path], "selected": digest(SOURCE / path)}
                           for path in sorted(CONTINUATION_HOST_SOURCES)},
        "history_floor": live.captured, "original_custody_floors": native,
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
        "retained_originals": originals, "deferred_original": deferred,
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, originals, deferred


def verify_signed_originals(accounting, originals):
    signed = accounting["originals"]
    need(set(signed) == {original["transaction"] for original in originals}, "S06_RESUME_EXACT_SIGNED_ORIGINALS")
    for original in originals:
        row = signed[original["transaction"]]
        need(row["height"] == original["inclusion"] and row["candidate_sha256"] == original["candidate_sha256"]
             and row["principal"] == original.get("principal", 0)
             and row["fee"] == original["fee"] and row["payout"] == 0,
             "S06_RESUME_SIGNED_EXACT_ORIGINAL_EFFECT")


def confirmed_from_trace(host, operation, prepare, observe, submit, confirm, extra=None):
    review = read(host / f"{prepare:03d}-{operation}.review.json")["review"]
    retained = visible(read(host / f"{observe:03d}-observe.result.json")["status"])
    submit_op = "continue_submission" if extra is not None else "submit"
    submitted = read(host / f"{submit:03d}-{submit_op}.result.json")["status"]
    confirmed = read(host / f"{confirm:03d}-confirm.result.json")["status"]
    need(review["fee_atoms"] == "1"
         and review["original"] == retained["original"] == submitted["original"] == confirmed["original"]
         and retained["transaction"] == submitted["transaction"] == confirmed["transaction"]
         and s01.artifacts.HEX.fullmatch(retained["candidate_sha256"])
         and submitted["submission"] in ("pending", "finality_reported")
         and confirmed["stage"] == "confirm", "S06_LOST_RECOVERY_PRIOR_EXACT_CONFIRMED_TRACE")
    return {**(extra or {}), "operation": operation, "original": confirmed["original"],
            "transaction": confirmed["transaction"], "candidate_sha256": retained["candidate_sha256"],
            "inclusion": int(confirmed["confirmed_height"]), "outputs": confirmed["outputs"],
            "fee_change": confirmed["fee_change"], "fee": 1, "reply_lost": False,
            "submission": submitted["submission"]}


def stopped_after_lost_group(live):
    previous = live.root / "s06-wallet-actions-resume-deferred"
    first = previous / "host-1"
    second = previous / "host-2"
    prior = read(previous / "resume-selection.json")
    originals = list(prior["retained_originals"])
    need(prior["selected_build"] == live.prepared["build_id"] and len(originals) == 6
         and max(first.glob("*.request.json")).name == "058-submit.request.json"
         and list(second.glob("*.request.json")) == [second / "001-observe.request.json"]
         and not list(second.glob("*.approval.json")), "S06_LOST_GROUP_NO_LATER_EFFECT_APPROVAL")
    deferred = prior["deferred_original"]
    deposit = confirmed_from_trace(first, "continue_submission", 10, 9, 10, 13, extra=deferred)
    need(deposit["original"] == deferred["original"] and deposit["transaction"] == deferred["transaction"]
         and deposit["candidate_sha256"] == deferred["candidate_sha256"], "S06_SAME_CONTINUED_DEPOSIT")
    originals.append({**deposit, "operation": "delegate"})
    for coordinates in (("realize_entry", 16, 19, 20, 23), ("exit", 25, 28, 29, 32),
                        ("realize_exit", 35, 38, 39, 42), ("unstake_child", 45, 48, 49, 52)):
        originals.append(confirmed_from_trace(first, *coordinates))

    group_review = read(first / "043-unstake_all.review.json")["review"]
    group = read(first / "043-unstake_all.result.json")["group"]
    prior_group = visible(read(first / "053-observe_group.result.json")["status"])
    need(group_review["group"] == group == prior_group["group"] and len(group_review["positions"]) == 3
         and [child["state"] for child in prior_group["positions"]] == ["confirmed", "unapproved", "unapproved"]
         and prior_group["positions"][0]["original"] == originals[-1]["original"], "S06_EXACT_PRIOR_GUIDED_GROUP")
    prepared = read(first / "054-unstake_child.result.json")["original"]
    no_reply = read(first / "058-submit.lost.json")
    stage = read(first / "058-submit.review.json")
    approved = read(first / "058-submit.approval.json")
    retained = visible(read(first / "057-observe.result.json")["status"])
    failed = read(second / "001-observe.result.json")
    need(no_reply["pipe_closed"] and no_reply["host_exit"] != 0 and stage["review"] == {"stage": "submit"}
         and approved == {"approve": stage["review_sha256"]} and not (first / "058-submit.result.json").exists()
         and prepared == no_reply["original"] == stage["original"] == retained["original"]
         and prepared == read(second / "001-observe.request.json")["original"]
         and failed["outcome"] == "refused" and failed["reason"] == "INVALID_WALLET_ARTIFACT"
         and retained["phase"] == "proof_retained" and s01.artifacts.HEX.fullmatch(retained["candidate_sha256"]),
         "S06_EXACT_PRIOR_BROKEN_PIPE_AND_REFUSED_COLD_OBSERVATION")
    lost = {"operation": "unstake_child", "original": prepared, "transaction": retained["transaction"],
            "candidate_sha256": retained["candidate_sha256"], "fee": 1, "inclusion": 98, "reply_lost": True}
    native = stopped_custody(live, previous, len(originals) + 1, (lost["inclusion"], lost["candidate_sha256"]))
    before_file, accounting = original_accounting(live)
    prior_host = read(previous / "host-build.json")["build"]["provenance"]["source"]["files"]
    selected_host = read(live.output / "host-build.json")["build"]["provenance"]["source"]["files"]
    need(set(prior_host) == set(selected_host)
         and {path for path, checksum in prior_host.items() if selected_host[path] != checksum} == COLD_OWNER_HOST_SOURCES,
         "S06_ONLY_EXACT_COLD_AUDIT_CALLER_SOURCE_CHANGES")
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-signed-lost-child-continuation-v1", "selected_build": live.prepared["build_id"],
        "controller_sha256": digest(Path(__file__)), "prior_continuation": pinned(previous / "resume-selection.json"),
        "prior_host": pinned(previous / "host-build.json"), "selected_host": pinned(live.output / "host-build.json"),
        "caller_changes": {path: {"before": prior_host[path], "selected": selected_host[path]}
                           for path in sorted(COLD_OWNER_HOST_SOURCES)},
        "history_floor": live.captured, "original_custody_floors": native,
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
        "retained_originals": originals, "lost_original": lost, "group": group,
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, originals, {
        "group": group, "lost": lost, "quanta_per_atom": group_review["quanta_per_atom"],
    }


def stopped_after_first_realization(live):
    previous = live.root / "s06-wallet-actions-resume-lost-group"
    host = previous / "host-1"
    prior = read(previous / "resume-selection.json")
    originals = list(prior["retained_originals"])
    need(prior["selected_build"] == live.prepared["build_id"] and len(originals) == 11
         and max(host.glob("*.request.json")).name == "026-observe.request.json"
         and not list(host.glob("027-*.approval.json")), "S06_RETAINED_REALIZATION_NO_SUBMIT_REVIEW_OR_APPROVAL")
    lost = prior["lost_original"]
    cold = visible(read(host / "002-observe.result.json")["status"])
    confirmed = read(host / "005-confirm.result.json")["status"]
    need(cold["phase"] == "submission_unknown" and int(confirmed["confirmed_height"]) == lost["inclusion"]
         and confirmed["stage"] == "confirm" and confirmed["original"] == cold["original"] == lost["original"]
         and confirmed["transaction"] == cold["transaction"] == lost["transaction"]
         and cold["candidate_sha256"] == lost["candidate_sha256"], "S06_PRIOR_COLD_LOST_ORIGINAL_MATCH")
    originals.append({**lost, "outputs": confirmed["outputs"], "fee_change": confirmed["fee_change"]})
    last_child = confirmed_from_trace(host, "unstake_child", 6, 9, 10, 13)
    first_realization = confirmed_from_trace(host, "realize_exit", 15, 18, 19, 22)
    originals.extend((last_child, first_realization))

    partial = visible(read(host / "003-observe_group.result.json")["status"])
    complete = visible(read(host / "014-observe_group.result.json")["status"])
    need(partial["group"] == complete["group"] == prior["group"]
         and [row["state"] for row in partial["positions"]] == ["confirmed", "unknown", "unapproved"]
         and read(host / "004-unstake_child.result.json")["outcome"] == "refused" and complete["complete"]
         and [row["original"] for row in complete["positions"]] == [row["original"] for row in originals
                                                                     if row["operation"] == "unstake_child"],
         "S06_RETAINED_GUIDED_COMPLETE_AND_PRIOR_REFUSAL")
    review = read(host / "023-realize_exit.review.json")["review"]
    prepared = read(host / "023-realize_exit.result.json")["original"]
    retained = visible(read(host / "026-observe.result.json")["status"])
    proved = read(host / "024-prove.result.json")["status"]
    checked = read(host / "025-check.result.json")["status"]
    need(review["claim"] == confirmed["outputs"][0] and review["fee_atoms"] == "1"
         and review["original"] == prepared == proved["original"] == checked["original"] == retained["original"]
         and retained["transaction"] == proved["transaction"] == checked["transaction"]
         and retained["phase"] == "proof_retained" and s01.artifacts.HEX.fullmatch(retained["candidate_sha256"]),
         "S06_RETAINED_EXACT_PROVED_REALIZATION")
    pending = {"operation": "realize_exit", "original": prepared, "transaction": retained["transaction"],
               "candidate_sha256": retained["candidate_sha256"], "fee": 1}
    native = stopped_custody(live, previous, len(originals),
                             (first_realization["inclusion"], first_realization["candidate_sha256"]))
    before_file, accounting = original_accounting(live)
    previous_host = read(previous / "host-build.json")
    selected_host = live.output / "host-build.json"
    need(previous_host == read(selected_host), "S06_REUSE_EXACT_FINAL_COLD_HOST")
    terms = read(live.root / "s06-wallet-actions-resume-deferred/host-1/043-unstake_all.review.json")["review"]
    recovery = {"complete_group": complete, "group_while_reply_lost": partial, "pending": pending,
                "last_child": last_child, "quanta_per_atom": terms["quanta_per_atom"]}
    save(live.output / "resume-selection.json", {
        "schema": "cec-w21-w27-s06-proved-realization-continuation-v1", "selected_build": live.prepared["build_id"],
        "controller_sha256": digest(Path(__file__)), "prior_continuation": pinned(previous / "resume-selection.json"),
        "selected_host": pinned(selected_host), "correction": "Wait for the ordinary authenticated common writer cut",
        "history_floor": live.captured, "original_custody_floors": native,
        "previous_cleanup": pinned(previous / "cleanup.json"), "before_accounting": pinned(before_file),
        "retained_originals": originals, **recovery,
    })
    return max(int(row["highest_private_height"]) for row in native.values()), accounting, originals, recovery


def run(args, root):
    with s01.controller_lock(root):
        resumes = {"resume-before-actions": ("s06-wallet-actions-resume-01", stopped_before_actions),
                   "resume-after-deposits": ("s06-wallet-actions-resume-02-verified", stopped_after_deposits),
                   "resume-active-census": ("s06-wallet-actions-resume-active-census", stopped_after_active_census),
                   "resume-deferred": ("s06-wallet-actions-resume-deferred", stopped_after_deferred),
                   "resume-lost-group": ("s06-wallet-actions-resume-lost-group", stopped_after_lost_group),
                   "resume-realizations": ("s06-wallet-actions-resume-realizations", stopped_after_first_realization)}
        resume = args.phase in resumes
        output_name, recover = resumes.get(args.phase, ("s06-wallet-actions", None))
        output = root / output_name
        s01.a8.b07.private_directory(output)
        prior = read(root / "prepared.json")["controller_sha256"] if resume else None
        lost_group = args.phase == "resume-lost-group"
        final_realizations = args.phase == "resume-realizations"
        host_sources = CONTINUATION_HOST_SOURCES if args.phase == "resume-deferred" else ()
        if lost_group or final_realizations:
            host_sources = CONTINUATION_HOST_SOURCES | COLD_OWNER_HOST_SOURCES
        live = Live(root, output, prior_controller=prior, host_sources=host_sources)
        executable = host_binary(args.host_build, output)
        stopped = False
        try:
            retained_originals = ()
            deferred = None
            if resume:
                floor, accounting_before, retained_originals, deferred = recover(live)
            live.launch(MEMBERS)
            if resume:
                cut = live.signed_cut(floor)
                live.mark("original_custody_committed_successor", height=cut["height"] + 1, previous_floor=floor)
                live.readiness()
                live.wait(lambda: live.common_financial_cut(MEMBERS, 0), "S06_REOPENED_FINANCIAL_CUT", 120)
                if retained_originals:
                    signed_originals = [*retained_originals, deferred["lost"]] if lost_group else retained_originals
                    verify_signed_originals(live.accounting(cut, "before"), signed_originals)
                    cut = live.signed_cut(cut["height"])
            else:
                cut, accounting_before = initial_gates(live)
                live.enroll(cut)
                cut = live.signed_cut(cut["height"])
            if final_realizations:
                result = finish_remaining_realizations(live, executable, cut, accounting_before, retained_originals,
                                                       deferred)
            elif lost_group:
                lost = deferred["lost"]
                result = finish_journey(live, executable, cut, accounting_before, retained_originals,
                                        deferred["group"], lost["original"], lost, "1", deferred["quanta_per_atom"],
                                        signed_lost=True)
            else:
                result = journey(live, executable, cut, accounting_before, view_only_checked=resume,
                                 retained_originals=retained_originals, deferred=deferred)
            floor = live.stop(MEMBERS)
            stopped = True
            need(set(floor) == set(MEMBERS)
                 and min(int(row["floor_height"]) for row in floor.values()) >= live.captured,
                 "S06_STOPPED_SIGNER_AUTHENTICATED_FLOOR")
        finally:
            try:
                if not stopped and (live.engines or live.apps):
                    live.stop(MEMBERS, audit=False)
            finally:
                cleanup = s01.a8.b01.cleanup(live.owned)
                save(output / "cleanup.json", cleanup)
        need(cleanup and all(row["group_empty"] and not row["forced"] and row["exit_code"] == 0
                             for row in cleanup), "S06_OWNED_SERVICE_CLEANUP")
        save(output / "result.json", {"schema": "cec-w21-w27-s06-journey-result-v1", **result})
        print(output / "result.json", flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    prep = phases.add_parser("prepare")
    prep.add_argument("name")
    prep.add_argument("--build", required=True)
    prep.add_argument("--support-commit", required=True)
    prep.add_argument("--min-free-bytes", type=int, required=True)
    prep.add_argument("--min-free-inodes", type=int, required=True)
    for phase in ("run", "resume-before-actions", "resume-after-deposits", "resume-active-census", "resume-deferred",
                  "resume-lost-group", "resume-realizations"):
        execute = phases.add_parser(phase)
        execute.add_argument("name")
        execute.add_argument("--host-build", required=True)
    args = parser.parse_args()
    need(args.name.startswith("w21-s06-") and len(args.name) > len("w21-s06-"),
         "S06_WALLET_DISPOSABLE_RUN_NAME")
    root = s01.root_path(args.name)
    if args.phase == "prepare":
        prepare(args, root)
    else:
        run(args, root)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda number, frame: (_ for _ in ()).throw(SystemExit(128 + number)))
    main()
