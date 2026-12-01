"""Fresh isolated controller for one funded, open-wallet payment term expiry."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from cec_artifacts import Store, need, read_json, write_json
import wallet_gui_s20 as s20


SELECTION = "cec-wallet-gui-s21-open-expiry-selection-v1"
BACKING = re.compile(r"gui-s21-r1-(?:0[1-9]|[1-9][0-9])")
REUSED_ROLES = "213150bf4f1fdc4de7366b3eb93f7b02242f6dddf1b57abc18f5a319d74c39f9"
OBSERVATION_TAG = b"CEC-GUI-S21-READ-ONLY-OBSERVATION\x01"
NATIVE_STOPPED = "s21-native-stop.json"
TIMING = {
    "reattach_before_seconds": 260,
    "pause_before_seconds": 75,
    "post_term_observation_seconds": 210,
    "desktop_join_before_seconds": 180,
    "initial_funding_headroom_seconds": 720,
    "trust_seconds": 500,
    "block_seconds": s20.BLOCK_SECONDS,
    "epoch_blocks": s20.EPOCH_BLOCKS,
    "terminal_height": s20.SIGNER_MAX_HEIGHT,
}
READY = "s21-reattach-ready.json"
PAUSED = "s21-guard-paused.json"
EXPIRED = "s21-cutoff-observed.json"
SIDECARS = ("receiver-discovery-initial-v1.json", "receiver-endpoint-evidence-initial-v1")
AUDIT_INPUTS = {
    "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs",
    "crates/cec-wallet/examples/send_financial/gui_s18_accounting.rs",
}


def is_selected(selected):
    return selected.get("qualification", {}).get("schema") == SELECTION


def check_backing(owner, root):
    need(root.resolve() == root and root.parent == owner.SOURCE / ".local" and BACKING.fullmatch(root.name),
         "S21_OWNED_FRESH_BACKING_PATH")


def initial_action_seconds(owner, selected):
    purpose = selected["qualification"]
    backing = Path(purpose["backing"])
    seconds = purpose["initial_action_seconds"]
    need(is_selected(selected) and type(seconds) is int and seconds == s20.SHORT_INITIAL_ACTION_SECONDS
         and backing.is_absolute() and backing.parent.name == ".local" and BACKING.fullmatch(backing.name)
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and selected["funded_seconds"] == owner.WINDOW and purpose["timing"] == TIMING,
         "S21_EXACT_FRESH_TERM_AND_OBSERVATION_POLICY")
    return seconds


def initial_installation(owner, selected, path):
    descriptor = read_json(path)
    seconds = initial_action_seconds(owner, selected)
    origin, cutoff = (descriptor[name] for name in ("clock_seconds", "funded_until"))
    need(descriptor["schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and descriptor["initial_action_seconds"] == seconds
         and type(origin) is int and type(cutoff) is int and cutoff == origin + seconds,
         "S21_EXACT_ISSUER_ORIGINAL_TERM")
    return origin, cutoff


def check_archive(owner, selected, build, *, probe=None):
    archive = selected["qualification"]["archive_verifier"]
    role, source, pin = (archive[name] for name in ("role", "source", "selected"))
    image = Path(pin["path"])
    artifact = role["artifact"]
    need(archive["schema"] == s20.ARCHIVE_VERIFIER_SELECTION
         and archive["previous"]["sha256_hex"] == build["provenance"]["frozen_roles"]["verifier"]["binary_sha256"]
         and selected["workers"]["verifier"] == pin
         and owner.git("rev-parse", source["head"] + "^{tree}") == source["tree"]
         and owner.git("merge-base", source["head"], "HEAD") == source["head"]
         and len(role["inputs"]) == 432
         and set(artifact["features"]) == s20.ARCHIVE_VERIFIER_FEATURES
         and artifact["target"]["name"] == s20.ARCHIVE_VERIFIER
         and artifact["target"]["kind"] == artifact["target"]["crate_types"] == ["bin"]
         and not artifact["profile"]["test"] and str(artifact["profile"]["opt_level"]) == "3",
         "S21_COMPATIBLE_READ_ONLY_ARCHIVE_ROLE")
    s20.exact_compiler_inputs(owner, role, source["head"], s20.REVIEWED_CHANGE_VERIFIER_INPUTS, pin["sha256_hex"])
    need(all(owner.digest(owner.SOURCE / name) == value for name, value in role["inputs"].items())
         and Store(archive["store"], create=False).verify(pin["sha256_hex"]) == image,
         "S21_FROZEN_ARCHIVE_BINARY_AND_CURRENT_INPUTS")
    if probe is None:
        probe = s20.reviewed_change_probe(pin)
    need(probe == archive["reviewed_change_probe"], "S21_EXACT_REVIEWED_CHANGE_VERIFIER_CAPABILITY")


def check_catalog(owner, selected, build):
    frozen = build["provenance"]
    need(selected["artifact_build"] == owner.S19_BASE_BUILD
         and selected["qualification"]["catalog_source"] == frozen["source"]
         and owner.digest(owner.GUARD) == frozen["guard_candidate_sha256"]
         and owner.digest(owner.RESOURCE) == owner.RESOURCE_SHA == frozen["resource_policy_sha256"],
         "S21_REUSED_AUTHENTICATED_ROLE_CATALOG_AND_RESOURCES")
    provider = frozen["frozen_roles"]["coordinator"]
    daemon = provider["retained_daemon_source"]
    successor = provider["discovery_only_source"]
    changed = set(provider["discovery_only_inputs"])
    baseline = owner.s13.PROVIDER_BASELINE
    need(owner.git("merge-base", baseline, daemon["head"]) == baseline
         and owner.git("rev-parse", daemon["head"] + "^{tree}") == daemon["tree"]
         and daemon["dirty_tree"] == [] and len(provider["inputs"]) == 49
         and successor == owner.INITIAL_RECEIVER_ONLY_SOURCE
         and changed == {f"experiments/pndr-mailbox/src/bin/s17_coordinator/{name}"
                         for name in ("delivery.rs", "mod.rs")}
         and not provider["artifact"]["profile"]["test"]
         and int(provider["artifact"]["profile"]["opt_level"]) > 0
         and provider["binary_sha256"] == selected["workers"]["coordinator"]["sha256_hex"],
         "S21_OPTIMIZED_PROVIDER_COMPILER_PROVENANCE")
    for name, expected in provider["inputs"].items():
        need(owner.git_file_digest(daemon["head"], name) == expected
             and owner.digest(owner.SOURCE / name) == (
                 owner.git_file_digest(successor, name) if name in changed else expected),
             "S21_EXACT_REUSED_PROVIDER_INPUT")
    for role, name in (("driver", "scripts/cec-lab"), ("artifact_helper", "scripts/cec_artifacts.py")):
        need(owner.digest(owner.SOURCE / name) == build["roles"][role]["sha256"],
             "S21_UNCHANGED_EXECUTION_DRIVER")


def check_selection(owner, selected, build, *, probe=None):
    need(initial_action_seconds(owner, selected) == 1800, "S21_EXACT_30_MINUTE_SELECTION")
    purpose = selected["qualification"]
    check_backing(owner, Path(purpose["backing"]))
    need(purpose["reused_role_selection_sha256"] == REUSED_ROLES
         and purpose["controller_sha256"] == owner.digest(Path(__file__))
         and purpose["funding_primitive_sha256"] == owner.digest(Path(s20.__file__)),
         "S21_EXACT_CONTROLLER_AND_FUNDING_PRIMITIVE")
    check_catalog(owner, selected, build)
    check_archive(owner, selected, build, probe=probe)
    helper = purpose["native_helper_build"]
    role, source = helper["role"], helper["source"]
    pin = purpose["native_helper"]
    path = Path(pin["path"])
    need(pin == selected["executable"] and path.resolve(strict=True) == path
         and path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o500
         and owner.digest(path) == pin["sha256_hex"]
         and owner.git("rev-parse", source["head"] + "^{tree}") == source["tree"]
         and owner.git("merge-base", source["head"], "HEAD") == source["head"],
         "S21_EXACT_FRESH_NATIVE_HELPER")
    s20.check_peer_helper_artifact(owner, role["artifact"])
    s20.exact_compiler_inputs(owner, role, source["head"], AUDIT_INPUTS | s20.SHORT_INITIAL_NATIVE_INPUTS
                             | s20.REVIEWED_CHANGE_INPUTS | s20.LINKED_ARCHIVE_INPUTS, pin["sha256_hex"])


def seal(owner, args):
    root, output = args.backing, args.output
    check_backing(owner, root)
    need(output.resolve() == output and output.parent == owner.SOURCE / ".local/s21-selections"
         and output.name == f"s21-{root.name[-2:]}.json"
         and not os.path.lexists(output) and not os.path.lexists(root)
         and not owner.git("status", "--porcelain", "--untracked-files=no"), "S21_NEW_SELECTION_AND_CLEAN_SOURCE")
    need(s20.record_digest(owner, args.reused_roles, 2**21) == REUSED_ROLES, "S21_REUSED_ROLE_RECEIPT_DIGEST")
    retained = read_json(args.reused_roles)
    historic = retained["qualification"]
    need(historic["schema"] == s20.SELECTION
         and historic["observe_binary_receipt_sha256"] == s20.OBSERVE_SELECTION
         and retained["schema"] == owner.SCHEMA and retained["fixture"] == str(owner.ROOT),
         "S21_BASE_CATALOG_ONLY")
    store = Store(retained["artifact_export"], create=False)
    _, build = store.select(retained["artifact_build"])

    directory = args.native_helper_build
    head, tree, receipt, revision, artifact = s20.compiler_build(
        owner, directory, s20.PEER_HELPER, args.native_helper_sha256)
    s20.check_peer_helper_artifact(owner, artifact)
    role = owner.build_roles(None, receipt, directory, {s20.PEER_HELPER: "setup"}, fixture=True)["setup"]
    helper = owner.file_pin(directory / s20.PEER_HELPER)
    archive = {name: historic["archive_verifier"][name] for name in
               ("schema", "previous", "selected", "source", "store", "role", "source_receipt_sha256")}
    probe = s20.reviewed_change_probe(archive["selected"])
    need(probe == historic["archive_verifier"]["reviewed_change_probe"], "S21_REUSED_EXACT_VERIFIER_CAPABILITY")
    archive["reviewed_change_probe"] = probe
    selected = {
        **retained,
        "source": {"head": owner.git("rev-parse", "HEAD"), "tree": owner.git("rev-parse", "HEAD^{tree}"), "dirty_tree": []},
        "script_sha256": owner.digest(Path(owner.__file__)),
        "executable": helper,
        "qualification": {
            "schema": SELECTION,
            "backing": str(root),
            "initial_action_seconds": s20.SHORT_INITIAL_ACTION_SECONDS,
            "timing": TIMING,
            "reused_role_selection_sha256": REUSED_ROLES,
            "catalog_source": historic["catalog_source"],
            "controller_sha256": owner.digest(Path(__file__)),
            "funding_primitive_sha256": owner.digest(Path(s20.__file__)),
            "archive_verifier": archive,
            "native_helper": helper,
            "native_helper_build": {"source": {"head": head, "tree": tree},
                                    "source_receipt_sha256": owner.digest(revision), "role": role},
        },
    }
    check_selection(owner, selected, build, probe=probe)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(output, selected)
    print(owner.digest(output), flush=True)


def scope(owner, root):
    check_backing(owner, root)
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    maps = read_json(root / "backing.json")
    selected = read_json(main / "selection.json")
    need(Path(maps["main"]) == main and Path(maps["memory"]) == memory
         and all(path.is_dir() and path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077
                 for path in (root, main, memory))
         and is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and selected["script_sha256"] == owner.digest(Path(owner.__file__))
         and selected["qualification"]["controller_sha256"] == owner.digest(Path(__file__))
         and maps["selection_sha256"] == owner.digest(main / "selection.json"), "S21_EXACT_OWNED_BACKING")
    receipt = read_json(root / "namespace.json")
    need(owner.s13_setup.proc_identity(receipt["pid"]) == receipt, "S21_CURRENT_NAMESPACE")
    return main, memory, maps["selection_sha256"]


def protect(owner, args):
    main, _, _ = scope(owner, args.backing)
    selected = read_json(main / "selection.json")
    admission = main / "installed-admission.json"
    peer = Path(selected["qualification"]["native_helper"]["path"])
    request = owner.peer_protect_request(main, admission, peer)
    write_json(main / "peer-protect-request.json", request)


def fund(owner, args):
    main, _, selected = scope(owner, args.backing)
    share = main / "exchange/receiving-share.bin"
    peer = main / "peer-protect-result.json"
    need(read_json(peer)["result"] == "PASS"
         and s20.record_digest(owner, share, 32768) == args.share_sha256
         and not os.path.lexists(main / "peer-incoming-original.json"), "S21_EXACT_INITIAL_RECEIVING_PACKAGE")
    write_json(main / "funding-request.json", {"selection_sha256": selected, "share_sha256": args.share_sha256,
                                              "peer_protect_sha256": owner.digest(peer)})


def joined_wallet(owner, root, path, expected, phase):
    need(path.resolve(strict=True) == path and path.name == "journey.json"
         and path.is_relative_to(root), "S21_EXACT_PRIVATE_JOINED_JOURNEY")
    cleanup = path.with_name("cleanup.json")
    joined = path.with_name("native-owner-join.json")
    data, stop, writer = (read_json(item) for item in (path, cleanup, joined))
    effects = writer["effect_totals"]
    main = root / "main"
    installation = owner.digest(main / "public-retained/installation.json")
    namespace = owner.digest(root / "namespace.json")
    need(s20.record_digest(owner, path) == expected == writer["journey_sha256"]
         and data["lane"] == f"s21-{phase}" and data["result"] == "PASS"
         and data["bindings"]["selection_sha256"] == installation
         and data["bindings"]["namespace_sha256"] == namespace
         and data["closed"] == [app["local"] for app in data["processes"]]
         and data["processes"] and stop["sandbox_exit_code"] == 0
         and not stop["forced"] and stop["relay_socket_removed"]
         and writer["result"] == "PASS" and writer["writer"]["actor_socket_absent"]
         and writer["writer"]["writer_lock_released"] and writer["native_stops"] > 0
         and effects["discovery_imported_payments"] == int(phase == "initial")
         and all(effects[key] == 0 for key in ("dispatch_attempts", "dispatch_writes", "proof_jobs_started")),
         "S21_EXACT_ZERO_EFFECT_ORDINARY_JOIN")
    for app in data["processes"]:
        identity = app["host"]
        try:
            live = owner.s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((live["boot_id"], live["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S21_PRIOR_DESKTOP_REALLY_JOINED")
    return {"journey_sha256": expected, "cleanup_sha256": s20.record_digest(owner, cleanup),
            "owner_join_sha256": s20.record_digest(owner, joined), "installation_sha256": installation,
            "namespace_sha256": namespace, "app_sha256": data["bindings"]["app_sha256"],
            "effect_totals": effects}


def join(owner, args):
    main, _, selection = scope(owner, args.backing)
    pins = joined_wallet(owner, args.backing, args.warm, args.sha256, args.lane)
    if args.lane == "initial":
        need((main / "s21-funding-joined.json").is_file() and not (main / READY).exists(),
             "S21_FUNDED_INITIAL_OWNER_READY_TO_JOIN")
    else:
        first = read_json(main / "s21-initial-join-request.json")
        expired = read_json(main / EXPIRED)
        need(pins["app_sha256"] == first["app_sha256"]
             and time.time() < expired["initial_valid_until"] + TIMING["desktop_join_before_seconds"],
             "S21_JOIN_SAME_APP_WITHIN_READ_ONLY_WINDOW")
    write_json(main / f"s21-{args.lane}-join-request.json", {"selection_sha256": selection, **pins})


def plans(owner, args):
    main, memory, _ = scope(owner, args.backing)
    phase = args.lane
    if phase == "initial":
        need(args.prior is None and args.prior_sha256 is None
             and not os.path.lexists(memory / "desktop/source"), "S21_VIRGIN_INSTALLATION_PLAN")
    else:
        ready = read_json(main / READY)
        need(args.prior is not None and args.prior_sha256 is not None
             and time.time() < ready["initial_valid_until"] - TIMING["pause_before_seconds"]
             and not os.path.lexists(memory / "admission/managed-successor-01.json"),
             "S21_FRESH_REATTACH_TO_ORIGINAL_TERM")
        pins = joined_wallet(owner, args.backing, args.prior, args.prior_sha256, "initial")
        joined = read_json(main / "s21-initial-join-request.json")
        need(all(joined[name] == value for name, value in pins.items()), "S21_EXACT_SEPARATE_INITIAL_JOIN")
    base_args = argparse.Namespace(backing=args.backing, lane="create" if phase == "initial" else "cold",
                                   warm=None if args.prior is None else args.prior.parent, retained=None)
    owner.plans(base_args, output=args.backing / f"launch-s21-{phase}.json")


def exchange(owner, args):
    main, _, _ = scope(owner, args.backing)
    inbox = main / "exchange"
    evidence = args.evidence
    need(evidence.resolve(strict=True) == evidence and evidence.is_dir()
         and evidence.is_relative_to(args.backing), "S21_EXISTING_PRIVATE_DESKTOP_EXCHANGE")
    if args.lane == "initial":
        pairs = [(evidence / "receiving-share.bin", inbox / "receiving-share.bin", 32768),
                 (main / "funded-initial.json", evidence / "funded.json", 65536)]
    else:
        pairs = [(main / name, evidence / name, 65536) for name in (READY, PAUSED, EXPIRED)]
    while not (inbox / "stop").exists():
        for source, target, maximum in pairs:
            if not source.is_file():
                continue
            raw = owner.owner_file(source, maximum)
            if source.name == "receiving-share.bin":
                journey = evidence / "journey.json"
                checked = read_json(journey)["checks"].get("checked_receiving") if journey.is_file() else None
                if checked is None:
                    continue
                need(checked["filename"] == source.name
                     and hashlib.sha256(raw).hexdigest() == checked["public_share_sha256"],
                     "S21_EXACT_DESKTOP_RECEIVING_SHARE")
            if os.path.lexists(target):
                need(owner.owner_file(target, maximum) == raw, "S21_IDENTICAL_EXCHANGE_COPY")
            else:
                owner.publish(target, raw)
        if pairs[-1][1].is_file():
            return
        time.sleep(s20.SOCKET_WAIT)


class Journey(s20.Journey):
    FUNDING_PREFIX = "s21"

    def __init__(self, owner, selected, expected, ctl, lab, runner, history, handover,
                 provider, peer, peer_job, installation, key, setup, initial_tick):
        term = initial_installation(owner, selected, installation)
        super().__init__(owner, selected, expected, ctl, lab, runner, history, handover,
                         provider, peer, peer_job, installation, key, setup, initial_tick,
                         installation_term=term)
        self.timing = self.purpose["timing"]
        self.observation_end = self.initial_until + self.timing["post_term_observation_seconds"]
        self.actor = self.root / "desktop/source/account/actor.sock"

    def provider_headroom_until(self):
        return self.observation_end

    def funding_headroom(self):
        self.check_budget(self.root / "s21-funding-headroom.json", self.initial_seconds, self.initial_until,
                          self.cut(self.tick_initial), action_seconds=self.timing["initial_funding_headroom_seconds"])

    def await_time(self, target, tick):
        while time.time() < target:
            tick()
            time.sleep(min(s20.SOCKET_WAIT, max(0, target - time.time())))

    def endpoint(self, path):
        info = path.stat()
        need(stat.S_ISSOCK(info.st_mode), "S21_EXPECTED_OWNED_SOCKET_ENDPOINT")
        return {"inode": info.st_ino, "device": info.st_dev}

    def original_bindings(self):
        admit = self.root / "admission"
        need(not os.path.lexists(admit / "managed-successor-01.json")
             and not os.path.lexists(admit / "successor-01-current-pin.json"),
             "S21_ORIGINAL_TERM_WITHOUT_RENEWAL")
        return {
            "admission": self.owner.admission_snapshot(self.root, self.root),
            "receiver_sidecars": {name: s20.record_digest(self.owner, admit / name, 131072) for name in SIDECARS},
            "provider": self.owner.provider_snapshot(self.root, self.root),
            "installation": self.owner.digest(self.installation),
            "payer_receiving": self.owner.digest(self.root / "peer-receiving.json"),
            "q_receiving": self.owner.digest(self.exchange / "receiving-share.bin"),
            "funding": self.owner.digest(self.root / "peer-incoming-settlement.json"),
        }

    def checked_pin(self, *, fresh):
        admit = self.root / "admission"
        envelope = admit / "current-pin.json"
        raw_envelope = self.owner.owner_file(envelope, 32768)
        selected = json.loads(raw_envelope)
        raw = base64.b64decode(selected["pin_b64"], validate=True)
        header = json.loads(raw)
        height = header["header_height"]
        pin = hashlib.sha256(raw).digest()
        message = self.owner.PIN_TAG + bytes.fromhex(self.owner.digest(self.installation)) + pin
        self.owner.verify_signature_bytes(self.key, message, bytes.fromhex(selected["signature_hex"]))
        need(self.owner.owner_file(admit / f"pin-{pin.hex()}.json", 16384) == raw
             and header["header_hash"] == self.history.checkpoint_hash(height)
             and height <= self.history.last and (not fresh or self.history.fresh_successor(height)),
             "S21_EXACT_FRESH_INDEPENDENT_DESCENDANT_PIN")
        return {
            "signed_through": height,
            "verified_height": height - 1,
            "signed_hash": header["header_hash"],
            "pin_height": height,
            "pin_sha256": pin.hex(),
            "pin_envelope_sha256": hashlib.sha256(raw_envelope).hexdigest(),
        }

    def reattach(self, signed, effect):
        joined = self.expect(self.root / "s21-initial-join-request.json", self.tick_initial)
        desktop = self.verify_handshake(joined)
        need(joined["effect_totals"]["discovery_imported_payments"] == 1,
             "S21_INITIAL_IMPORT_AND_ORDERLY_Q_JOIN")
        originals = self.original_bindings()
        started = self.initial_until - self.timing["reattach_before_seconds"]
        self.await_time(started, self.tick_initial)
        min_height = signed["signed_successor"]
        while not self.history.fresh_successor(self.history.last) or self.history.last <= min_height:
            self.tick_initial()
            time.sleep(s20.SOCKET_WAIT)
        self.owner.header_pin(self.history, self.key, self.installation)
        pin = self.checked_pin(fresh=True)
        replay_pin = pin
        path, replay = self.replay(pin["verified_height"], "s21-independent-reattach-history", tick=self.tick_initial)
        need(replay["monetary_records"] == [effect]
             and self.history.checkpoint_hash(10) == read_json(self.installation)["history_tip_hash"]
             and self.history.checkpoint_hash(min_height) == signed["signed_successor_hash"]
             and self.original_bindings() == originals, "S21_SAME_ORIGINAL_FUNDING_AND_SIGNED_ANCESTRY")
        # Issuing a fresh pin leaves the joined custody and its prior guard in
        # place. Only the later ordinary Auth and deliberate Start may reopen it.
        pin = self.checked_pin(fresh=True)
        write_json(self.root / READY, {
            "schema": "cec-wallet-gui-s21-reattach-ready-v1",
            **pin, "desktop": desktop, "initial_valid_until": self.initial_until,
            "observed_at_ns": time.time_ns(), "replay_sha256": self.owner.digest(path),
            "independent_ancestor_pin": replay_pin, "original_bindings": originals,
        })
        return originals, pin

    def guarded_node_facts(self, phase):
        run = self.history.run
        selected = {}
        diagnostics = {}
        for validator in run.manifest["validators"]:
            row = run.public_request(validator["api_address"], {"operation": "get_health"}, timeout=10)
            financial = row["financial"] or {}
            backlog = row["payment_backlog"]
            name = validator["operator_id"]
            selected[name] = {
                "height": row["height"], "state": row["state_hash_hex"],
                "config": row["config_hash_hex"], "profile": row["profile_id_hex"],
                "completed_handovers": financial.get("completed_handovers"),
                "remaining_handovers": financial.get("remaining_handovers"),
                "lifetime_reservations": row["reserve_count"], "pending_payments": backlog["pending_total"],
            }
            diagnostics[name] = {
                **selected[name], "ready": row["ready"], "consensus_ready": row["consensus_ready"],
                "financial_ready": financial.get("ready"), "signing_halted": row["signing_halted"],
                "durable_sequence": row["durable_sequence"], "queued_or_active": row["backlog"],
                "payment_backlog": {key: backlog[key] for key in (
                    "state", "observation", "pending_total", "final_total", "retained_total", "unavailable_reason")},
            }
        write_json(self.root / f"s21-node-health-{phase}.json", {
            "phase": phase, "observed_at_ns": time.time_ns(), "nodes": diagnostics,
        })
        need(all(row["config"] == run.manifest["config_hash_hex"]
                 and row["profile"] == run.manifest["profile_id_hex"]
                 and row["signing_halted"] is False and row["financial_ready"] is True
                 and type(row["lifetime_reservations"]) is int
                 and row["payment_backlog"]["state"] == "complete"
                 and row["payment_backlog"]["observation"] == "durable_aggregate"
                 and type(row["pending_payments"]) is int and row["pending_payments"] == 0
                 for row in diagnostics.values()), "S21_GUARDED_NODE_CONTEXT_AND_SETTLED_RESERVATION_CENSUS")
        facts = list(selected.values())
        if phase != "before-pause":
            need(all(row == facts[0] for row in facts), "S21_SAME_GUARDED_PUBLIC_CUT_ON_ALL_NODES")
        return selected

    def guarded_endpoints(self, original):
        self.check()
        return {
            "actor": self.endpoint(self.actor),
            "provider_pid": self.provider.pid,
            "provider_sockets": {name: self.endpoint(self.root / "public-view/q" / name)
                                 for name in self.owner.SOCKETS},
            "process_registry_sha256": self.owner.digest(self.native / "processes.json"),
            "original_bindings": original,
        }

    def current_commit_is_early(self, height):
        if self.history.last != height or not self.history.fresh_successor(height):
            return False
        commit = read_json(self.owner.HISTORY / f"commit-{height}.json")
        signatures = commit.get("result", commit)["signed_header"]["commit"]["signatures"]
        observed = [datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp()
                    for row in signatures if row["block_id_flag"] == 2]
        # Vote times are only a scheduling hint. Independent replay verifies
        # the exact signed cut after the guarded stop.
        return len(observed) >= 3 and 0 <= time.time() - max(observed) <= self.timing["block_seconds"] / 3

    def pause(self, originals, reattach):
        pause_target = self.initial_until - self.timing["pause_before_seconds"]
        self.await_time(pause_target - self.timing["block_seconds"], self.tick_initial)
        need(self.actor.is_socket(), "S21_ORDINARY_Q_ACTOR_ATTACHED_BEFORE_PAUSE")
        while True:
            cut = self.cut(self.tick_initial)
            need(time.time() < self.initial_until - 30, "S21_FINAL_OBSERVATION_NEEDS_PRE_CUTOFF_MARGIN")
            height = cut["native_height"]
            # Mirror the common signed header while the engine RPCs can still
            # serve the raw block and commit. Stop early in the commit interval
            # and away from a handover boundary.
            if height % s20.EPOCH_BLOCKS in (1, 2, 3):
                self.owner.advance_ready_paid_tip(self.history, height)
                if self.current_commit_is_early(height):
                    break
            time.sleep(s20.SOCKET_WAIT)
        self.owner.header_pin(self.history, self.key, self.installation)
        self.check_budget(self.root / "s21-signer-headroom.json", 2 * s20.BLOCK_SECONDS,
                          self.initial_until, {**cut, "signed_through": self.history.last})
        run = self.history.run
        before_pause = self.guarded_node_facts("before-pause")
        # The sole payer consumed one lifetime reservation, which stays
        # counted after settlement. Compare it across the guarded pause.
        need(all(row["lifetime_reservations"] == 1 for row in before_pause.values()),
             "S21_ONE_LIFETIME_PAYER_RESERVATION")
        pin = self.checked_pin(fresh=True)
        need(pin["pin_height"] == height and reattach["pin_height"] < height,
             "S21_EXACT_PREPAUSE_SIGNED_DESCENDANT")
        pause = run.pause_native()
        need(pause["status"] == "NATIVE_PAUSED" and pause["history_preserved"]
             and pause["original_signing_stores_required_on_resume"], "S21_GUARDED_ORIGINAL_ENGINES_PAUSED")
        nodes = self.guarded_node_facts("paused")
        common = next(iter(nodes.values()))
        head = common["height"]
        need(height == head == self.history.last and self.history.fresh_successor(head)
             and common["completed_handovers"] == cut["completed_handovers"]
             and common["remaining_handovers"] == cut["remaining_handovers"]
             and all(nodes[name]["lifetime_reservations"] == row["lifetime_reservations"]
                     for name, row in before_pause.items()),
             "S21_PAUSE_PRESERVES_EXACT_SIGNED_HEAD_EPOCH_AND_SIGNER_COUNTS")
        need(self.checked_pin(fresh=True) == pin and self.original_bindings() == originals,
             "S21_PAUSED_CUT_DESCENDS_FROM_THE_REATTACHED_ORIGINAL")

        plan = self.native / "normalized-plan.json"
        need(self.owner.digest(plan) == run.manifest["immutable_files_sha256"][plan.name]
             and read_json(plan)["dpos_s06"]["trust_seconds"] == self.timing["trust_seconds"],
             "S21_AUTHENTICATED_TRUST_LIMIT")
        def trust_until(height):
            block = read_json(self.owner.HISTORY / f"block-{height}.json")
            timestamp = block.get("result", block)["block"]["header"]["time"]
            return int(datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()) + self.timing["trust_seconds"]

        # The final ordinary Start may have admitted an anchor no older than
        # this freshly authenticated original pin. Budget against that minimum,
        # even if a later ordinary Sync advances its own guarded observation.
        need(self.observation_end < min(trust_until(reattach["pin_height"]),
                                        trust_until(head), self.storage_ceiling),
             "S21_SIGNED_TRUST_AND_PROVIDER_OBSERVATION_HEADROOM")
        replay_path, replay = self.replay(pin["verified_height"], "s21-independent-paused-history",
                                          tick=self.tick_storage_only)
        need(replay["signed_state_checkpoint"]["signed_follow_on_height"] == head
             and replay["signed_state_checkpoint"]["signed_follow_on_block_hash_hex"] == pin["signed_hash"],
             "S21_INDEPENDENT_EXACT_PAUSED_FOLLOW_ON")
        endpoints = self.guarded_endpoints(originals)
        observed = time.time_ns()
        scope = {
            "schema": "cec-wallet-gui-s21-read-only-observation-v1",
            "selection_sha256": self.expected,
            "installation_sha256": self.owner.digest(self.installation),
            "initial_valid_until": self.initial_until,
            "ownership_observation_until": self.observation_end,
            "provider_funded_until": self.storage_ceiling,
            "minimum_reattach_trust_until": trust_until(reattach["pin_height"]),
            "paused_signed_trust_until": trust_until(head),
            "native_height": head, "epoch": head // s20.EPOCH_BLOCKS,
            "guard_cut": pin, "paused_at_ns": observed,
        }
        path = self.root / "s21-observation-selection.json"
        signature = path.with_suffix(".sig")
        message = OBSERVATION_TAG + self.owner.canonical(scope)
        self.owner.publish(path, scope, mode=0o400)
        self.owner.publish(signature, self.owner.sign(self.key, message), mode=0o400)
        need(observed < self.initial_until * 10**9, "S21_GUARD_ESTABLISHED_BEFORE_CUTOFF")
        record = {
            "schema": "cec-wallet-gui-s21-guard-paused-v1", **pin,
            "native_height": head, "epoch": scope["epoch"],
            "initial_valid_until": self.initial_until, "ownership_observation_until": self.observation_end,
            "observed_at_ns": observed, "paused_nodes": nodes, "pause": pause,
            "independent_replay_sha256": self.owner.digest(replay_path),
            "observation_selection_sha256": self.owner.digest(path),
            "observation_signature_sha256": self.owner.digest(signature),
            "endpoints": endpoints,
        }
        write_json(self.root / PAUSED, record)
        return record

    def authenticate_boundary(self, phase, guard, horizon, originals):
        record = self.root / f"s21-{phase}-provider-check"
        record.mkdir(mode=0o700)
        checked = self.verify_provider_horizon(record, self.tick_storage_only)
        need(checked["probe"] == horizon["probe"] and checked["inputs_sha256"] == horizon["inputs_sha256"],
             "S21_SAME_AUTHENTICATED_PROVIDER_CAPACITY_ACROSS_CUTOFF")
        pin = self.checked_pin(fresh=False)
        path = self.root / "s21-observation-selection.json"
        signature = path.with_suffix(".sig")
        self.owner.verify_signature(self.key, OBSERVATION_TAG + self.owner.owner_file(path, 16384), signature)
        nodes = self.guarded_node_facts(f"{phase}-cutoff")
        endpoints = self.guarded_endpoints(self.original_bindings())
        counters = self.history.monetary_counts()
        stop_state = {row["kind"]: [] for row in self.history.run.processes()}
        for row in self.history.run.processes():
            if self.history.run.check_process(row):
                stop_state[row["kind"]].append(row["pid"])
        now = time.time_ns()
        after = phase == "after"
        cutoff = self.initial_until * 10**9
        need((cutoff <= now if after else now < cutoff)
             and now < self.observation_end * 10**9
             and nodes == guard["paused_nodes"] and endpoints == guard["endpoints"]
             and endpoints["original_bindings"] == originals
             and all(guard[name] == value for name, value in pin.items())
             and not stop_state["engine"] and stop_state["node"] == guard["pause"]["node_pids"]
             and counters == self.owner.s07.expected_counters(1)
             and self.owner.digest(path) == guard["observation_selection_sha256"]
             and self.owner.digest(signature) == guard["observation_signature_sha256"],
             "S21_ONLY_REAL_ORIGINAL_TERM_CHANGED_AT_CUTOFF")
        return {
            "schema": "cec-wallet-gui-s21-boundary-v1", "phase": phase, **pin,
            "native_height": guard["native_height"], "epoch": guard["epoch"],
            "initial_valid_until": self.initial_until, "ownership_observation_until": self.observation_end,
            "observed_at_ns": now, "clock_seconds": int.from_bytes(self.owner.owner_file(self.root / "clock", 8), "big"),
            "guard_pause_sha256": self.owner.digest(self.root / PAUSED),
            "provider_probe_sha256": checked["probe_log_sha256"], "monetary_counters": counters,
            "endpoints": endpoints, "paused_nodes": nodes,
        }

    def finish(self, stopped, signed, effect, guard):
        target = self.root / "s21-expiry-join-request.json"
        def joining():
            self.tick_storage_only()
            need(time.time() < self.initial_until + self.timing["desktop_join_before_seconds"],
                 "S21_JOIN_ORDINARY_OWNER_INSIDE_SIGNED_OBSERVATION_WINDOW")
        request = self.expect(target, joining)
        joining()
        desktop = self.verify_handshake(request)
        self.check_writer(self.root / "custody/p/account")
        counters = self.history.monetary_counts()
        need(counters == self.owner.s07.expected_counters(1), "S21_MONETARY_CENSUS_UNCHANGED_AFTER_CLOSE")
        signed_height = guard["signed_through"]
        native = self.history.run
        joined = native.stop()
        need(joined["status"] == "STOPPED" and joined["history_preserved"]
             and joined["run_id"] == guard["pause"]["run_id"]
             and not any(native.check_process(row) for row in native.processes()), "S21_EXACT_NATIVE_RUN_JOIN")
        write_json(self.root / NATIVE_STOPPED, joined)
        path, replay = self.replay(signed_height - 1, "s21-independent-final-stopped-replay")
        need(replay["operation_count"] == 1 and replay["monetary_records"] == [effect],
             "S21_SOLE_SIGNED_FUNDING_AND_COLLECTED_FEE")
        actor = self.peer_job("installed-expiry-audit", signed_height, guard["signed_hash"], custody="installed")
        self.join_actor(actor, "installed-expiry-audit", self.helper, self.tick_storage_only)
        self.check_writer(self.root / "desktop/source/account")
        payer = self.root / "s21-payer-stopped-accounting.json"
        payee = self.root / "s21-installed-stopped-accounting.json"
        p, q = read_json(payer), read_json(payee)
        expected = signed["principal"]
        fee = signed["fee"]
        need(p["original"] == stopped["original"] and p["request_sha256"] == stopped["request_sha256"]
             and p["candidate"] == q["funding_candidate"] == signed["candidate"]
             and p["approved_principal_atoms"] == q["held_atoms"] == expected
             and p["collected_fee_atoms"] == fee == effect["fee"]
             and p["remainder_atoms"] + expected + fee == p["opening_atoms"]
             and p["reserved_atoms"] == q["reserved_atoms"] == 0 and q["owned_imports"] == 1
             and q["retained_payment_approvals"] == 0 and q["service_actor_started"] is False,
             "S21_STOPPED_OWNED_CONSERVATION_AND_ZERO_Q_EFFECTS")
        write_json(self.root / "s21-final-journey.json", {
            "schema": "cec-wallet-gui-s21-controller-final-v1", "result": "PASS",
            "desktop": desktop, "q_effect_totals": request["effect_totals"],
            "payer_stopped_sha256": self.owner.digest(payer), "installed_stopped_sha256": self.owner.digest(payee),
            "final_stopped_replay_sha256": self.owner.digest(path), "monetary_counters": counters,
            "signed_through": signed_height, "signed_hash": guard["signed_hash"],
            "terminal_process_registry_sha256": self.owner.digest(self.native / "processes.json"),
        })

    def run(self):
        horizon, stopped, signed, effect, _ = self.initial_funding()
        originals, reattach = self.reattach(signed, effect)
        guard = self.pause(originals, reattach)
        self.await_time(self.initial_until - 6, self.tick_storage_only)
        before = self.authenticate_boundary("before", guard, horizon, originals)
        before_path = self.root / "s21-before-cutoff.json"
        write_json(before_path, before)
        self.await_time(self.initial_until, self.tick_storage_only)
        self.tick_storage_only()
        expired = self.authenticate_boundary("after", guard, horizon, originals)
        need(before["clock_seconds"] < self.initial_until <= expired["clock_seconds"],
             "S21_REAL_TIMES_ON_BOTH_SIDES_OF_ORIGINAL_CUTOFF")
        write_json(self.root / EXPIRED, {**expired, "schema": "cec-wallet-gui-s21-cutoff-observed-v1",
                                        "before_cutoff_sha256": self.owner.digest(before_path)})
        self.finish(stopped, signed, effect, guard)


def run_journey(*args):
    try:
        return Journey(*args).run()
    except s20.StopRequested:
        return


COMMANDS = {
    "seal-s21": seal,
    "plans-s21": plans,
    "protect-s21": protect,
    "fund-s21": fund,
    "exchange-s21": exchange,
    "join-s21": join,
}


def add_commands(commands):
    for name in COMMANDS:
        command = commands.add_parser(name)
        if name != "seal-s21":
            command.add_argument("backing", type=Path)
    parsers = commands.choices
    for name in ("backing", "output", "reused-roles", "native-helper-build"):
        parsers["seal-s21"].add_argument("--" + name, type=Path, required=True)
    parsers["seal-s21"].add_argument("--native-helper-sha256", required=True)
    parsers["fund-s21"].add_argument("--share-sha256", required=True)
    for name in ("plans-s21", "join-s21", "exchange-s21"):
        parsers[name].add_argument("--lane", choices=("initial", "expiry"), required=True)
    parsers["plans-s21"].add_argument("--prior", type=Path)
    parsers["plans-s21"].add_argument("--prior-sha256")
    parsers["join-s21"].add_argument("--warm", type=Path, required=True)
    parsers["join-s21"].add_argument("--sha256", required=True)
    parsers["exchange-s21"].add_argument("evidence", type=Path)
