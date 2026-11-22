#!/usr/bin/env python3
"""Build and exercise one fresh protected S12 operator on the inactive S01 profile."""

import argparse
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import signal
import subprocess
import time
import tomllib

SOURCE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("local_signer_lifecycle", SOURCE.with_name("w21-s11-local-signer.py"))
s11 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s11)
s10, s01, a8, artifacts = s11.s10, s11.s01, s11.a8, s11.artifacts
need, read, save, digest = s11.need, s11.read, s11.save, s11.digest
MANAGED, PEERS = s11.MANAGED, s11.PEERS
PURPOSE = "W21–W27.03 S12 independent local operator"
SCHEMA = "cec-s12-local-operator-selection-v1"
WALLET = "local_operator"
RUST_ROLES = {**s11.build_source.RUST_ROLES,
              "wallet": (WALLET, False, ["build", "-p", "cec-wallet", "--example", WALLET])}
ADMIN = 0
METADATA_NAME = "S12 original pool metadata"


def check_cadence(live):
    authorized = read(live.root / "authorization.json")["nodes"]
    for index in (*PEERS, MANAGED):
        config = live.role_home(index) / "engine/config/config.toml"
        selected = authorized[index]
        consensus = tomllib.loads(config.read_text())["consensus"]
        need(digest(config) == selected["engine_config_sha256_hex"]
             and consensus["timeout_commit"] == "12000ms" and not consensus["skip_timeout_commit"]
             and consensus["create_empty_blocks"] and consensus["create_empty_blocks_interval"] == "12000ms",
             "S12_AUTHENTICATED_ENGINE_CADENCE")


def passive_cut(live):
    reply = live.api(MANAGED, "get_health")
    need(reply["ok"], "S12_READ_ONLY_OPERATOR_EFFECT_SNAPSHOT")
    facts = reply["data"]
    fields = ("height", "state_hash_hex", "durable_sequence", "reserve_count", "backlog", "payment_backlog")
    return {"writer": {name: facts[name] for name in fields},
            "journal_identity": s10.file_identity(live.role_home(MANAGED) / "guard/journal.bin")}


def stopped_identity(home):
    paths = ("guard/journal.bin", "writer/db", "writer/identity/cec-continuity.bin",
             "engine/data/priv_validator_state.json", "engine/config/priv_validator_key.json")
    return {name: s10.file_identity(home / name) for name in paths}


def checked_s12_stop(live, wallet, original, status):
    cut = original["cut"]
    generation = cut["owner_generation"]
    node_log = live.role_home(MANAGED) / f"s10-node-{generation}.stdout"
    events = [row for row in a8.b07.events(node_log) if row.get("event") == "APPLICATION_STOPPED"]
    need(len(events) == 1, "S12_EXACT_OWNED_APPLICATION_STOPPED_EVENT")
    event = events[0]
    receipt = status["last_stop"]
    reserves = event["reserve_count"]
    need(event["abci_joined"] is True and event["application_signing_barrier"] is True
         and event["active_workers"] == event["active_collectors"] == event["pending_payments"] == 0
         and event["signing_halted"] is False and type(reserves) is int and reserves in (0, 1)
         and event["durable_sequence"] == receipt["final_durable_sequence"],
         "S12_STOPPED_RETAINED_FINANCIAL_DUTIES")
    approved = {"journal_sequence": cut["journal_sequence"], "journal_tip_sha256": bytes(cut["journal_tip"]).hex(),
                "height": cut["private_height"], "round": cut["private_round"], "step": cut["private_step"],
                "public_key_hex": bytes(cut["signer_public_key"]).hex()}
    stopped = s11.checked_stop(status, live, wallet, approved, financial_duties_clear=reserves == 0)
    return {**stopped, "financial_duties_clear": receipt["financial_duties_clear"],
            "retained_reservations": reserves, "pending_payments": event["pending_payments"],
            "signing_halted": event["signing_halted"]}


def joined_operator_cut(live, height, block_hash, *, financial=False):
    reply = live.api(MANAGED, "get_health")
    if not reply["ok"]:
        return False
    data = reply["data"]
    service = data["operator_service"]
    native = service["native"]
    guard = native.get("guard") or {}
    lifecycle = service["lifecycle"]
    age = service["observation_age_ms"]
    return (data["height"] == height and data["consensus_ready"]
            and native["consensus_available"] and native["state"] == "VERIFIED_SYNCHRONIZED"
            and lifecycle["state"] == "SERVING" and not lifecycle["admission_closed"]
            and service["sync"]["state"] == "CONSISTENT"
            and str(guard.get("committed_height")) == str(height)
            and (guard.get("block_id_hash") or "").lower() == block_hash.lower()
            and guard.get("app_hash") == data["state_hash_hex"]
            and (not financial or (data["ready"] and service["financial"]["ready"]
                                   and not service["financial"]["signing_halted"]))
            and age is not None and age <= service["fresh_for_ms"])


def contains_candidate(raw, expected):
    if len(raw) < 8 or int.from_bytes(raw[:4], "little") != len(raw) - 4:
        return False
    receipt = s01.journey.receipt_fields(raw[4:])
    return bool(receipt and receipt[1] and receipt[2] and hashlib.sha256(receipt[0]).hexdigest() == expected)


def exercise(live, wallet_image, wallet, manifest, selection):
    start = time.monotonic()
    seconds = {}
    root, output = live.root, live.output
    home = live.role_home(MANAGED)
    endpoints = s10.endpoints_for(live.nodes[MANAGED])
    roles = (*PEERS, MANAGED)

    def marker(name, budget=90, *, finishing=False):
        def published():
            path = output / name
            if path.is_file():
                return path
            need(wallet.poll() is None, "S12_WALLET_EXITED_BEFORE_" + name)
            return None

        actors = None if finishing else [*live.apps.values(), *live.engines.values(), wallet]
        return read(live.wait(published, name, budget, actors))

    enabled = marker("wallet-enabled.json", 150)
    s10.expect_endpoints_closed(endpoints)
    need(enabled["state"] == "enabled" and not s10.child_pids(wallet.pid)
         and digest(home / "guard/journal.bin") == selection["initial_journal_sha256_hex"]
         and digest(home / "engine/data/priv_validator_state.json") == selection["initial_file_pv_sha256_hex"],
         "S12_INFORMATION_AND_ENABLE_DO_NOT_START_SIGNING")
    public_roles = s11.public_roles(live, enabled["wallet_owner_hex"])
    pool = live.public["nodes"][ADMIN]
    need(pool["operator_hex"] == public_roles[f"pool_operator_{ADMIN}"], "S12_SELECTED_ORIGINAL_ADMIN")
    save(output / "public-role-check.json", public_roles)
    save(output / "start-ready.json", {"genesis_sha256": live.prepared["genesis_sha256"],
                                      "permit_sha256": live.prepared["permit_sha256"]})
    live.launch(PEERS)
    marker("wallet-started.json", 210)
    first = live.wait(lambda: s10.managed_processes(root, wallet), "S12_OWNED_ACTORS", 30)
    s11.check_native_owner_locks(home, held=True)

    # Capture the basic milestones before settling the actual S01 writer handover.
    for label, height in (("first_block", 1), ("one_epoch", 5), ("two_epochs", 10)):
        live.wait(lambda: live.tip(roles) >= height, f"S12_{label}", 150)
        observed = s10.observe_signed(live, height)
        verification = s10.verify_history(live, height, f"verify-{label}", wallet)
        live.mark(label, **observed, verification_sha256=verification)
        seconds[label] = time.monotonic() - start
    marker("wallet-genesis-ready.json", 180)
    financial_start = time.monotonic()

    def financially_joined_successor():
        # The maintained S01 controller completes the real pending transition
        # when needed. No wallet review or admin signature exists at this step.
        cuts = live.common_financial_cut(roles, MANAGED)
        if not cuts or cuts[0]["height"] < 11:
            return None
        height = cuts[0]["height"]
        s10.capture_history(live, height, wallet)
        pin = live.independent_pin(height, 1)
        anchor = read(pin)["header_hash"]
        if not joined_operator_cut(live, height, anchor, financial=True):
            return None
        if not all((live.financial_status(role) or {}).get("financial_ready") for role in roles):
            return None
        return height, pin

    header_height, pin = live.wait(financially_joined_successor, "S12_FINANCIALLY_READY_SIGNED_SUCCESSOR", 160,
                                    [*live.apps.values(), *live.engines.values(), wallet])
    seconds["financial_handover_and_current_successor"] = time.monotonic() - financial_start
    live.mark("ready_admin_source", header_height=header_height, finalized_height=header_height - 1,
              writer_roles=list(roles), pin_sha256=digest(pin))
    passive_before = passive_cut(live)
    save(output / "admin-ready.json", {"header_height": header_height, "pin_sha256": digest(pin),
                                      "pool": pool["pool_hex"], "administrator": pool["operator_hex"],
                                      "metadata_name": METADATA_NAME})
    before = marker("wallet-live-status.json", 180)
    current = before["current"]
    need(before["state"] == "signing_ready" and current["committed_height"] >= 10
         and current["public_key_hex"] == selection["signer_public_key_hex"], "S12_LIVE_SELECTED_SIGNER")

    live_health = marker("wallet-live-health.json", 180)
    participation = live_health["operator"]["participation_sample"]
    need(live_health["signer"]["state"] == "signing_ready" and live_health["signer"]["current"] is not None
         and live_health["chain"]["observed"] is not None
         and live_health["chain"]["signer_agreement"] == "same"
         and live_health["financial"]["ready"] is True
         and live_health["operator"]["registry"]["pool"]["voting_power"] is not None
         and live_health["operator"]["registry"]["local_agreement"] == "signed_successor"
         and participation["slot"] in {"commit", "signed_nil", "absent"}
         and int(participation["duty_height"]) == header_height - 1
         and live_health["operator"]["participation_observation_only"]
         and live_health["resource"]["facts"]["filesystem_available_bytes"] is not None,
         "S12_CURRENT_HEALTH_LIVE_SELECTED_SOURCES")
    passive_after = passive_cut(live)
    same_height = passive_before["writer"]["height"] == passive_after["writer"]["height"]
    same_journal = passive_before["journal_identity"] == passive_after["journal_identity"]
    if same_height:
        need(passive_before["writer"] == passive_after["writer"], "S12_PASSIVE_VIEW_CHANGED_WRITER_AT_FIXED_HEIGHT")
    passive = {"before": passive_before, "after": passive_after, "fixed_writer_height": same_height,
               "fixed_native_journal": same_journal}
    save(output / "passive-live-effects.json", passive)
    admin_start = time.monotonic()
    save(output / "admin-effect-ready.json", {})
    submitted = marker("wallet-admin-submitted.json", 60)
    candidate_sha = submitted["candidate_sha256"]
    need(artifacts.HEX.fullmatch(candidate_sha), "S12_CANONICAL_ORIGINAL_CANDIDATE_HASH")
    if submitted["dispatch_reply"] == "Unknown":
        live.owned.finite("cold-admin-original", [wallet_image, root, output, manifest, "--cold-admin"], 60)
    searched = header_height - 1

    def included():
        nonlocal searched
        tip = live.tip(roles)
        if tip > searched:
            s10.capture_history(live, tip, wallet)
        for height in range(searched + 1, tip + 1):
            block = read(root / "history" / f"block-{height}.json")["result"]
            transactions = block["block"]["data"]["txs"]
            if any(contains_candidate(base64.b64decode(raw, validate=True), candidate_sha)
                   for raw in transactions or []):
                return height
            searched = height
        # A later epoch can close financial admission while the collector owns
        # the same original. Settle that transition without a second dispatch.
        live.join_financial_cut(roles, MANAGED)
        return None

    inclusion = live.wait(included, "S12_EXACT_ADMIN_BYTES_INCLUDED", 150)
    seconds["admin_dispatch_to_inclusion"] = time.monotonic() - admin_start
    live.wait(lambda: live.tip(roles) >= inclusion + 1, "S12_SIGNED_ADMIN_SUCCESSOR", 45)
    s10.capture_history(live, inclusion + 1, wallet)
    successor = live.independent_pin(inclusion + 1, 1)
    save(output / "admin-included.json", {"header_height": inclusion + 1, "pin_sha256": digest(successor)})
    admin = marker("wallet-admin-included.json", 190)
    seconds["admin_dispatch_to_verified_effect"] = time.monotonic() - admin_start

    stale = marker("wallet-stop-stale-review.json")
    advanced = stale["height"] + 1
    live.wait(lambda: live.tip(roles) >= advanced, "S12_STOP_CUT_ADVANCED", 45)
    advanced_block = s10.observe_signed(live, advanced)["block_id"]["hash"]
    live.wait(lambda: joined_operator_cut(live, advanced, advanced_block),
              "S12_ADVANCED_STOP_CUT_JOINED", 10)
    save(output / "stale-stop-advanced.json", {"height": advanced})

    stop = marker("wallet-stop-original.json")
    stop_start = time.monotonic()
    health = marker("wallet-stopped-health.json", 75)
    settled_status = marker("wallet-stopped-status.json", 20)
    need(health["signer"]["state"] == "stopped" and health["signer"]["current"] is None
         and health["chain"]["observed"] is None, "S12_STOPPED_HEALTH_REFUSES_STALE_SIGNER_AS_CURRENT")
    stopped = checked_s12_stop(live, wallet, stop, settled_status)
    seconds["stop_until_checked_barriers_observed"] = time.monotonic() - stop_start
    stopped_files = stopped_identity(home)
    stopped_height = stopped["native"]["highest_private_height"]
    peer_successor = max(live.tip(PEERS), stopped_height) + 1
    live.wait(lambda: live.tip(PEERS) >= peer_successor, "S12_PEERS_PROGRESS_AFTER_STOP", 75)
    successor_after_stop = s10.observe_signed(live, peer_successor, present=False)
    need(successor_after_stop is not None, "S12_STOPPED_SIGNER_SIGNED_SUCCESSOR")
    live.wait(lambda: live.tip(PEERS) >= peer_successor + 1, "S12_STOPPED_DUTY_SIGNED_SUCCESSOR", 60)
    s10.capture_history(live, peer_successor + 1, wallet)
    stopped_pin = live.independent_pin(peer_successor + 1, 1)
    save(output / "stopped-history-ready.json",
         {"header_height": peer_successor + 1, "pin_sha256": digest(stopped_pin)})
    stopped_verified = marker("wallet-stopped-verified-health.json", 165, finishing=True)
    participation = stopped_verified["operator"]["participation_sample"]
    need(stopped_verified["signer"]["current"] is None and participation["slot"] == "absent"
         and int(participation["duty_height"]) == peer_successor
         and stopped_verified["operator"]["participation_observation_only"]
         and "missed_duty_at_verified_cut" in stopped_verified["attention"], "S12_STOPPED_DUTY_OBSERVATION_ONLY")
    need(wallet.wait(timeout=20) == 0, "S12_ORIGINAL_WALLET_ORDERED_EXIT")
    cold_start = time.monotonic()
    cold = live.owned.spawn("s12-wallet-cold-original", [wallet_image, root, output, manifest, "--cold"])
    need(os.path.samestat(wallet_image.stat(), Path(f"/proc/{cold.pid}/exe").stat())
         and cold.wait(timeout=70) == 0 and not s10.child_pids(cold.pid), "S12_COLD_ORIGINAL_ONLY")
    recovered = read(output / "wallet-cold-original.json")
    seconds["cold_lookup"] = time.monotonic() - cold_start
    need(recovered["original"] == stop["original"] and recovered["cut"] == stop["cut"]
         and recovered["receipt"] == settled_status["last_stop"],
         "S12_COLD_LOOKUP_SAME_IMMUTABLE_STOP")
    need(stopped_identity(home) == stopped_files
         and digest(home / "guard/journal.bin") == stopped["native"]["journal_sha256"]
         and digest(home / "writer/identity/cec-continuity.bin") == stopped["financial_sha256"],
         "S12_COLD_LOOKUP_CHANGED_STOPPED_JOURNAL_OR_WRITER")
    accounting = s11.check_financial_history(root, peer_successor + 1, expected_payment=candidate_sha)
    need(accounting["financial_operations"] == 1 and accounting["included_payment_height"] == inclusion,
         "S12_ONLY_EXACT_METADATA_CHECKPOINTED")
    return {"wallet_child_processes": first, "admin": admin, "submitted": submitted,
            "inclusion_height": inclusion, "stop": stopped, "survivor": successor_after_stop,
            "live_health": live_health, "stopped_verified_health": stopped_verified,
            "cold_original": recovered, "accounting": accounting,
            "passive_live_effects": passive, "stopped_passive_and_cold_writer_journal_unchanged": True,
            "controller_observed_seconds": seconds}


def run(args):
    root = s01.root_path(args.name)
    output = root.with_name(root.name + "-wallet")
    need(args.min_free_bytes > 0 and args.min_free_inodes > 0
         and not any(os.path.lexists(path) for path in (root, output)), "S12_FRESH_OWNED_ROOT")
    store, _, build = s01.load_build(args.build)
    provenance = build["provenance"]
    need(provenance["purpose"] == PURPOSE and provenance["rust"]["source"] == s11.build_source.rust_inputs(),
         "S12_CURRENT_FROZEN_BUILD_REQUIRED")
    wallet_image = store.verify(provenance["wallet_sha256"])
    s01.prepare(args)
    a8.b07.private_directory(output)
    with s01.controller_lock(root):
        live = s01.Live(root, output)
        wallet = failure = None
        try:
            check_cadence(live)
            selection = s11.signer_manifest(live, SCHEMA)
            path = root / "s12-operator.json"
            save(path, selection)
            manifest = digest(path)
            live.mark("prepared", source=live.selection["source_commit"], build_id=live.prepared["build_id"],
                      manifest_sha256=manifest, wallet_sha256=provenance["wallet_sha256"],
                      profile=live.public["profile"], block_interval_ms=12_000, epoch_blocks=5,
                      managed_role=MANAGED, admin_role=ADMIN, genesis_sha256=live.prepared["genesis_sha256"],
                      authorization_sha256=live.prepared["permit_sha256"])
            wallet = live.owned.spawn("s12-wallet", [wallet_image, root, output, manifest])
            need(os.path.samestat(wallet_image.stat(), Path(f"/proc/{wallet.pid}/exe").stat()),
                 "S12_RUNNING_WALLET_EXECUTABLE_IDENTITY")
            result = exercise(live, wallet_image, wallet, manifest, selection)
        except BaseException as error:
            failure = error
            try:
                save(output / "abort.json", {})
                if wallet is not None and wallet.poll() is None:
                    wallet.wait(timeout=285)
            except (OSError, subprocess.TimeoutExpired) as shutdown_error:
                failure.add_note(f"Wallet ordered abort: {type(shutdown_error).__name__}")
            raise
        finally:
            s10.cleanup(live, failure)
    endpoints = [endpoint for node in live.nodes for endpoint in s10.endpoints_for(node)]
    s10.expect_endpoints_closed(endpoints)
    save(output / "result.json", {"status": "PASS", "selected_endpoints_closed": len(endpoints), **result})
    print(output / "result.json")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    rust = commands.add_parser("rust", help="seal current Rust sources and build in one target")
    rust.add_argument("name")
    rust.add_argument("--target-dir", type=Path, required=True)
    freeze = commands.add_parser("freeze", help="freeze exact current Rust and authenticated native roles")
    freeze.add_argument("name")
    freeze.add_argument("--guard-candidate", type=Path, required=True)
    live = commands.add_parser("run", help="create a fresh S12 selection and exercise the protected host")
    live.add_argument("name")
    live.add_argument("--build", required=True)
    live.add_argument("--support-commit", required=True)
    live.add_argument("--min-free-bytes", type=int, default=2**30)
    live.add_argument("--min-free-inodes", type=int, default=1024)
    args = parser.parse_args()
    need(re.fullmatch(r"s12-[a-z0-9-]{1,40}", args.name), "S12_VERSIONED_NEW_NAME")
    output = s11.CHECKOUT / ".local" / "w21-s12-builds" / args.name
    if args.command == "rust":
        s11.rust_build(output, args.target_dir, rust_roles=RUST_ROLES, build_label="s12")
    elif args.command == "freeze":
        s11.freeze(output, args.guard_candidate, rust_roles=RUST_ROLES, build_label="s12", purpose=PURPOSE,
                   scripts=(*s11.SCRIPTS, SOURCE.name))
    else:
        def interrupted(_signum, _frame):
            raise InterruptedError("S12 fixture interrupted")

        signal.signal(signal.SIGTERM, interrupted)
        run(args)


if __name__ == "__main__":
    main()
