"""One installed-owner journey across a real signed chain observation expiry."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from cec_artifacts import Store, fsync_dir, need, read_json, write_json
import wallet_gui_s20 as s20
import wallet_gui_s21 as s21
import wallet_gui_s22 as s22


SELECTION = "cec-wallet-gui-s23-warm-chain-recovery-selection-v1"
BACKING = re.compile(r"gui-s23-r1-(?:0[1-9]|[1-9][0-9])")
ROLE_CATALOG = "ddbb1b012c9b28a2f327fd4dc13e359fac4408e2dbb95ff3a68f569624b7c720"
TRUST_SECONDS = 500
# S22 Run02 needed 417 seconds from funding request through detached signed
# replay. Allow 540 seconds here and keep 240 for warm recovery, cold and joins.
FUNDING_SECONDS = 540
CLOSURE_SECONDS = 240
WITHHOLD = "s23-hold-current-pin.json"
NATIVE_STOPPED = "s23-native-stop.json"
AUDIT_PHASE = "installed-receipt-audit"
PREFLIGHT_PHASE = "preflight-initial-funding"
PREFLIGHT = "s23-payer-preflight.json"
PREFLIGHT_JOIN = "s23-payer-preflight-join.json"
COLD_CONTINUATION = re.compile(r"s23-cold-reattachment-(?:0[1-9]|[1-9][0-9]+)")
TIMING = {**s22.TIMING, "trust_seconds": TRUST_SECONDS}


def is_selected(selected):
    return selected.get("qualification", {}).get("schema") == SELECTION


def is_cold_continuation(name):
    return name is not None and COLD_CONTINUATION.fullmatch(name) is not None


def continuation_record(main, attempt):
    name = f"s23-cold-reattachment-{attempt:02d}"
    need(is_cold_continuation(name), "S23_VERSIONED_COLD_REATTACHMENT")
    return main / name


def check_backing(owner, root):
    need(root.resolve() == root and root.parent == owner.SOURCE / ".local" and BACKING.fullmatch(root.name),
         "S23_PRIVATE_FRESH_BACKING")


def initial_action_seconds(owner, selected):
    purpose = selected["qualification"]
    need(is_selected(selected) and purpose["timing"] == TIMING
         and purpose["initial_action_seconds"] == s22.INITIAL_SECONDS
         and purpose["payer_action_seconds"] == s22.PAYER_SECONDS
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and selected["funded_seconds"] == owner.WINDOW, "S23_EXACT_SIGNED_TIMING")
    return s22.INITIAL_SECONDS


def initial_installation(owner, selected, path):
    seconds = initial_action_seconds(owner, selected)
    value = read_json(path)
    origin, until = value["clock_seconds"], value["funded_until"]
    need(value["schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and value["initial_action_seconds"] == seconds
         and type(origin) is int and type(until) is int and until == origin + seconds,
         "S23_EXACT_ORIGINAL_INSTALLATION_TERM")
    return origin, until


def current_role(owner, row, check, required):
    pin, source, role = (row[name] for name in ("pin", "source", "role"))
    s22.immutable_role(owner, pin)
    check(owner, role["artifact"])
    head = s22.matched_source(owner, source)
    need(head == owner.git("rev-parse", "HEAD"), "S23_EXACT_CURRENT_ROLE_BUILD")
    s20.exact_compiler_inputs(owner, role, head, required, pin["sha256_hex"])


def check_selection(owner, selected, build):
    initial_action_seconds(owner, selected)
    purpose = selected["qualification"]
    check_backing(owner, Path(purpose["backing"]))
    need(purpose["retained_role_catalog_sha256"] == ROLE_CATALOG
         and purpose["controller_sha256"] == owner.digest(Path(__file__))
         and purpose["funding_controller_sha256"] == owner.digest(Path(s22.__file__))
         and purpose["funding_primitive_sha256"] == owner.digest(Path(s20.__file__)),
         "S23_EXACT_CONTROLLER_AND_FUNDING_INPUTS")
    s21.check_catalog(owner, selected, build)
    peer, archive = (purpose[name] for name in ("peer", "archive"))
    need(peer["pin"] == purpose["native_helper"] == selected["executable"]
         and archive["pin"] == selected["workers"]["verifier"], "S23_EXACT_WORKER_ROLES")
    current_role(owner, peer, s20.check_peer_helper_artifact,
                 s21.AUDIT_INPUTS | s20.SHORT_INITIAL_NATIVE_INPUTS | s20.REVIEWED_CHANGE_INPUTS)
    current_role(owner, archive, s20.check_archive_verifier_artifact,
                 s20.REVIEWED_CHANGE_VERIFIER_INPUTS)
    need(s20.reviewed_change_probe(archive["pin"]) == archive["probe"], "S23_CURRENT_VERIFIER_CAPABILITY")

    app = purpose["ordinary_app"]
    s22.immutable_role(owner, app["executable"])
    binding_path = Path(app["binding_path"])
    need(s20.record_digest(owner, binding_path) == app["binding_sha256"], "S23_EXACT_ORDINARY_BINDING")
    binding = read_json(binding_path)
    gui = owner.SOURCE.parent / "cec-tauri"
    gui_source = subprocess.check_output(["git", "-C", gui, "rev-parse", "HEAD", "HEAD^{tree}"],
                                         text=True).splitlines()
    app_cec, app_gui = (binding["source"][name] for name in ("cec", "gui"))
    need(binding["artifact_sha256"] == app["executable"]["sha256_hex"]
         and binding["app_artifact"]["features"] == [] and not binding["app_artifact"]["profile"]["test"]
         and Path(app_cec["root"]) == owner.SOURCE and Path(app_gui["root"]) == gui
         and app_cec["commit"] == selected["source"]["head"] and app_cec["tree"] == selected["source"]["tree"]
         and gui_source == [app_gui["commit"], app_gui["tree"]], "S23_EXACT_ORDINARY_PAIRED_SOURCE")
    s22.verify_focused_receipt(owner, purpose["focused_payer"])


def freeze_role(owner, directory, name, kind):
    image = directory / name
    pin = owner.file_pin(image)
    head, tree, receipt, revision, _ = s20.compiler_build(owner, directory, name, pin["sha256_hex"])
    role = owner.build_roles(None, receipt, directory, {name: kind}, fixture=kind == "setup")[kind]
    return {"pin": pin, "source": {"head": head, "tree": tree}, "role": role,
            "source_receipt_sha256": owner.digest(revision)}


def seal(owner, args):
    check_backing(owner, args.backing)
    need(args.output.resolve() == args.output and args.output.parent == owner.SOURCE / ".local/s23-selections"
         and args.output.name == f"s23-{args.backing.name[-2:]}.json"
         and not os.path.lexists(args.output) and not os.path.lexists(args.backing)
         and not owner.git("status", "--porcelain", "--untracked-files=no"), "S23_NEW_CLEAN_SELECTION")
    need(s20.record_digest(owner, args.role_catalog) == ROLE_CATALOG, "S23_EXACT_COMPATIBLE_ROLE_CATALOG")
    retained = read_json(args.role_catalog)
    need(s22.is_selected(retained) and retained["schema"] == owner.SCHEMA
         and retained["fixture"] == str(owner.ROOT), "S23_IMMUTABLE_REUSED_ROLES_ONLY")
    store = Store(retained["artifact_export"], create=False)
    _, build = store.select(retained["artifact_build"])
    peer = freeze_role(owner, args.native_helper_build, s20.PEER_HELPER, "setup")
    archive = freeze_role(owner, args.archive_verifier_build, s20.ARCHIVE_VERIFIER, "verifier")
    archive["probe"] = s20.reviewed_change_probe(archive["pin"])
    binding = args.ordinary_app.with_name("artifact-binding.json")
    selected = {
        **retained,
        "source": {"head": owner.git("rev-parse", "HEAD"), "tree": owner.git("rev-parse", "HEAD^{tree}"),
                   "dirty_tree": []},
        "script_sha256": owner.digest(Path(owner.__file__)),
        "executable": peer["pin"],
        "workers": {**retained["workers"], "verifier": archive["pin"]},
        "qualification": {
            "schema": SELECTION, "backing": str(args.backing), "timing": TIMING,
            "initial_action_seconds": s22.INITIAL_SECONDS, "payer_action_seconds": s22.PAYER_SECONDS,
            "retained_role_catalog_sha256": ROLE_CATALOG,
            "catalog_source": retained["qualification"]["catalog_source"],
            "controller_sha256": owner.digest(Path(__file__)),
            "funding_controller_sha256": owner.digest(Path(s22.__file__)),
            "funding_primitive_sha256": owner.digest(Path(s20.__file__)),
            "peer": peer, "native_helper": peer["pin"], "archive": archive,
            # The short initial term uses the existing selected verifier grammar.
            "archive_verifier": {"schema": s20.ARCHIVE_VERIFIER_SELECTION},
            "ordinary_app": {"executable": owner.file_pin(args.ordinary_app), "binding_path": str(binding),
                             "binding_sha256": owner.digest(binding)},
            "focused_payer": {"path": str(args.focused_payer), "sha256": owner.digest(args.focused_payer)},
        },
    }
    check_selection(owner, selected, build)
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(args.output, selected)
    print(owner.digest(args.output), flush=True)


def scope(owner, root):
    check_backing(owner, root)
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    record = read_json(root / "backing.json")
    selected = read_json(main / "selection.json")
    need(record == {"main": str(main), "memory": str(memory), "selection_sha256": owner.digest(main / "selection.json")}
         and is_selected(selected) and selected["qualification"]["backing"] == str(root), "S23_EXACT_OWNED_BACKING")
    return main, memory, record["selection_sha256"]


def fund(owner, args):
    main, _, selection = scope(owner, args.backing)
    peer = main / "peer-protect-result.json"
    share = main / "exchange/receiving-share.bin"
    need(read_json(peer)["result"] == "PASS" and s20.record_digest(owner, share, 32768) == args.share_sha256
         and not os.path.lexists(main / "peer-incoming-original.json"), "S23_EXACT_ORDINARY_COPIED_RECIPIENT")
    write_json(main / "funding-request.json", {"selection_sha256": selection, "share_sha256": args.share_sha256,
                                              "peer_protect_sha256": owner.digest(peer)})


def validate_desktop_join(owner, evidence, joined, lane, *, app_sha256, installation_sha256, namespace_sha256):
    pins = {"journey_sha256": "journey.json", "cleanup_sha256": "cleanup.json",
            "owner_join_sha256": "native-owner-join.json"}
    need(all(s20.record_digest(owner, evidence / name) == joined[key] for key, name in pins.items()),
         "S23_EXACT_JOINED_DESKTOP_FILES")
    cleanup = read_json(evidence / "cleanup.json")
    writer = read_json(evidence / "native-owner-join.json")
    journey = read_json(evidence / "journey.json")
    need(joined["result"] == journey["result"] == "PASS" and journey["lane"] == f"s23-{lane}"
         and journey["executable_sha256"] == app_sha256
         and journey["bindings"]["selection_sha256"] == installation_sha256
         and journey["bindings"]["namespace_sha256"] == namespace_sha256
         and journey["processes"] and journey["closed"] == [entry["local"] for entry in journey["processes"]]
         and not cleanup["forced"]
         and cleanup["sandbox_exit_code"] == 0 and cleanup["relay_socket_removed"]
         and writer["result"] == "PASS" and writer["writer"]["writer_lock_released"]
         and writer["writer"]["actor_socket_absent"], "S23_NORMAL_ORDINARY_OWNER_JOIN")
    for entry in journey["processes"]:
        previous = entry["host"]
        try:
            actual = owner.s13_setup.proc_identity(previous["pid"])
        except FileNotFoundError:
            continue
        need((actual["boot_id"], actual["start_ticks"]) != (previous["boot"], previous["start_ticks"]),
             "S23_EXACT_DESKTOP_PROCESS_JOINED")
    totals = writer["effect_totals"]
    # An epoch transition can retire a Discover acknowledgment while its
    # committed import remains owned. The stopped auditor counts inventory.
    acknowledgments = (0, 1) if lane == "warm" else (0,)
    need(joined["funded_sha256"] == journey["checks"]["funded_original"]["funded_sha256"]
         and writer["journey_sha256"] == joined["journey_sha256"] and totals == joined["effect_totals"]
         and totals["discovery_imported_payments"] in acknowledgments
         and journey["checks"]["incoming"]["row"]["transaction_id"] == journey["checks"]["funded_original"]["candidate"]
         and all(totals[key] == 0 for key in ("dispatch_attempts", "dispatch_writes", "proof_jobs_started")),
         "S23_EXACT_SAME_ORIGINAL_AND_DESKTOP_EFFECTS")


def verify_host_join(owner, root, main, memory, evidence, lane, *, continued=None):
    markers = {"warm": "s23-warm-joined.json", "cold": "s23-cold-closed.json"}
    marker = (continued or main) / "exchange" / markers[lane]
    joined = read_json(marker)
    directory = root / (f"desktop-cold-{continued.name}" if continued else f"desktop-{lane}")
    need(evidence.resolve(strict=True) == evidence == directory
         and joined["evidence_dir"] == str(evidence), "S23_EXACT_JOINED_DESKTOP_DIRECTORY")
    selected = read_json(main / "selection.json")
    app = selected["qualification"]["ordinary_app"]["executable"]["sha256_hex"]
    installation = owner.digest(main / "public-retained/installation.json")
    namespace = owner.digest((continued or root) / "namespace.json")
    validate_desktop_join(owner, evidence, joined, lane, app_sha256=app,
                          installation_sha256=installation, namespace_sha256=namespace)
    account = memory / "desktop/source/account"
    with (account / "keyring/writer.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(not os.path.lexists(account / "actor.sock"), "S23_ORDINARY_WRITER_JOINED_IN_HOST")
    return {"join_marker_sha256": owner.digest(marker), "selection_sha256": owner.digest(main / "selection.json"),
            "ordinary_app_sha256": app, "installation_sha256": installation, "namespace_sha256": namespace,
            "funded_sha256": joined["funded_sha256"], "writer_lock_released": True, "actor_socket_absent": True}


def plans(owner, args):
    main, memory, _ = scope(owner, args.backing)
    warm = args.lane == "warm"
    need(warm == (args.warm is None), "S23_COLD_NEEDS_EXACT_WARM_JOIN")
    if not warm:
        ready = read_json(main / "exchange/s23-cold-ready.json")
        warm_join = verify_host_join(owner, args.backing, main, memory, args.warm, "warm")
        need(ready["warm_join_sha256"] == warm_join["join_marker_sha256"]
             and ready["fresh_pin_sha256"] == owner.digest(memory / "admission/current-pin.json"),
             "S23_SAME_RECOVERED_WARM_OWNER_AND_EXACT_COLD_PIN")
    native = argparse.Namespace(backing=args.backing, lane="create" if warm else "cold",
                                warm=args.warm, retained=None)
    return owner.plans(native, output=args.backing / f"launch-s23-{args.lane}.json", recovery_exchange=True)


def finish(owner, args):
    main, memory, _ = scope(owner, args.backing)
    continued = continuation_record(main, args.attempt) if args.continued else None
    cold_join = verify_host_join(owner, args.backing, main, memory, args.cold, "cold", continued=continued)
    need(cold_join["funded_sha256"] == owner.digest((continued or main) / "exchange/funded-initial.json"),
         "S23_COLD_JOIN_SAME_SIGNED_ORIGINAL")
    write_json((continued or main) / "s23-cold-verified.json", cold_join)


COMMANDS = {"seal-s23": seal, "plans-s23": plans, "fund-s23": fund, "finish-s23": finish}


def add_commands(commands):
    create = commands.add_parser("seal-s23")
    for name in ("backing", "output", "role-catalog", "native-helper-build", "archive-verifier-build",
                 "ordinary-app", "focused-payer"):
        create.add_argument("--" + name, type=Path, required=True)
    plan = commands.add_parser("plans-s23")
    plan.add_argument("backing", type=Path)
    plan.add_argument("--lane", choices=("warm", "cold"), required=True)
    plan.add_argument("--warm", type=Path)
    payer = commands.add_parser("fund-s23")
    payer.add_argument("backing", type=Path)
    payer.add_argument("--share-sha256", required=True)
    closed = commands.add_parser("finish-s23")
    closed.add_argument("backing", type=Path)
    closed.add_argument("--cold", type=Path, required=True)
    closed.add_argument("--continued", action="store_true")
    resume = commands.add_parser("resume-s23-cold")
    resume.add_argument("backing", type=Path)
    plan = commands.add_parser("plans-s23-cold-continued")
    plan.add_argument("backing", type=Path)
    for command in (closed, resume, plan):
        command.add_argument("--attempt", type=int, default=1)


def same_guard(previous, current):
    def floor(guard):
        stamp = guard["time_floor"]
        return stamp["seconds"], stamp["nanos"]
    return (all(previous[key] == current[key] for key in ("directory", "lock", "identity_sha256"))
            and current["revision"] >= previous["revision"] and floor(current) >= floor(previous))


class Journey(s22.Journey):
    FUNDING_PREFIX = "s23"

    def provider_headroom_until(self):
        return self.origin + s22.PAYER_SECONDS

    def check_initial_peer_term(self, package):
        super().check_initial_peer_term(package)
        write_json(self.exchange / "s23-draft-recipient.json", {
            name: package[name] for name in ("contact_root", "destination", "delivery_generation", "package_hex")
        })

    def signed_header(self, height):
        record = read_json(self.owner.HISTORY / f"block-{height}.json")
        block = record.get("result", record)
        stamp = datetime.fromisoformat(block["block"]["header"]["time"].replace("Z", "+00:00"))
        since_epoch = stamp - datetime(1970, 1, 1, tzinfo=timezone.utc)
        unix_ms = (since_epoch.days * 86400 + since_epoch.seconds) * 1000 + since_epoch.microseconds // 1000
        return height, self.history.checkpoint_hash(height), unix_ms

    def check_guard_anchor(self, guard):
        anchor = guard["anchor"]
        height, block_hash, block_time = self.signed_header(anchor["height"])
        millis = anchor["time"]["seconds"] * 1000 + anchor["time"]["nanos"] // 1_000_000
        need(anchor["hash"] == block_hash and millis == block_time
             and guard["state_height"] + 1 == height
             and guard["state_hash"] == self.history.checkpoint_state(guard["state_height"]),
             "S23_SELECTED_NATIVE_GUARD_BINDS_SIGNED_PREFIX")
        return height, block_hash, block_time

    def checked_payer_preflight(self, share_pin):
        ready = read_json(self.root / PREFLIGHT)
        joined = read_json(self.root / PREFLIGHT_JOIN)
        body_path = self.root / "s22-initial-funding-mandate.body"
        mandate = read_json(self.root / "s22-initial-funding-mandate.json")["mandate"]
        report = joined["report"]
        need(ready["schema"] == "cec-wallet-gui-s23-payer-preflight-v1"
             and ready["selection_sha256"] == self.expected
             and ready["mandate_sha256"] == self.owner.digest(body_path)
             and bytes(mandate["q_package"]).hex() == share_pin
             and ready["joined_sha256"] == self.owner.digest(self.root / PREFLIGHT_JOIN)
             and ready["financial_dispatches"] == report["proof_jobs_started"] == report["network_jobs_started"] == 0
             and not joined["access_active"] and not joined["cleanup_pending"] and not joined["cleanup_failed"]
             and not (self.root / "peer-incoming-original.json").exists()
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S23_EXACT_PAYER_STARTED_AND_JOINED_WITHOUT_PAYMENT")
        self.check_writer(self.root / "custody/p/account")

    def start_initial_funding(self, share_pin):
        self.checked_payer_preflight(share_pin)
        return self.peer_job("fund-installed")

    def funding_headroom(self):
        self.check_budget(self.root / "s23-before-expiry-headroom.json",
                          TRUST_SECONDS + FUNDING_SECONDS + CLOSURE_SECONDS, self.initial_until,
                          self.cut(self.tick_initial))
        warm_path = self.exchange / "s23-warm-current.json"
        warm = self.expect(warm_path, self.tick_initial)
        height, cutoff = warm["verified_height"], warm["old_anchor_expiry_unix_ms"]
        policy = read_json(self.root / "native/normalized-plan.json")
        need(type(height) is int and type(cutoff) is int and height >= 10
             and warm["service_deadline_unix"] == self.initial_until
             and warm["receiving_sha256"] == self.owner.digest(self.exchange / "receiving-share.bin")
             and self.origin * 1000 <= warm["observed_current_unix_ms"] < cutoff
             and time.time_ns() // 1_000_000 < cutoff < self.initial_until * 1000
             and policy["dpos_s06"]["trust_seconds"] == TRUST_SECONDS, "S23_CURRENT_OWNER_OBSERVATION_BEFORE_REAL_EXPIRY")
        guard = warm["guard"]
        old_height, old_hash, old_time = self.check_guard_anchor(guard)
        need(guard["state_height"] == height and old_time + TRUST_SECONDS * 1000 == cutoff,
             "S23_EXACT_OLD_CUT_BINDS_SIGNED_HEADER_TIME")
        pin = self.root / "admission/current-pin.json"
        raw = self.owner.owner_file(pin, 32768)
        self.owner.publish(self.root / "s23-retained-withheld-envelope.json", raw, mode=0o400)
        write_json(self.root / WITHHOLD, {"warm_sha256": self.owner.digest(warm_path),
                                          "withdrawn_envelope_sha256": hashlib.sha256(raw).hexdigest()})
        pin.unlink()
        fsync_dir(pin.parent)
        old_replay, checked = self.replay(old_height - 1, "s23-independent-old-cut", tick=self.tick_initial)
        checkpoint = checked["signed_state_checkpoint"]
        need(checked["operation_count"] == 0 and checkpoint["signed_follow_on_height"] == old_height
             and checkpoint["signed_follow_on_block_hash_hex"] == old_hash and not pin.exists(),
             "S23_SIGNED_OLD_ANCHOR_WITH_ZERO_PAYMENTS")
        withheld = self.exchange / "s23-pin-withheld.json"
        write_json(withheld, {"old_anchor_height": old_height, "old_anchor_hash": old_hash,
                              "old_anchor_unix_ms": old_time, "old_anchor_expiry_unix_ms": cutoff,
                              "service_until": self.initial_until, "warm_sha256": self.owner.digest(warm_path),
                              "old_replay_sha256": self.owner.digest(old_replay)})
        share_pin = self.owner.digest(self.exchange / "receiving-share.bin")
        self.stage_initial_funding(share_pin)
        self.join_actor(self.peer_job(PREFLIGHT_PHASE), PREFLIGHT_PHASE, self.peer, self.tick_initial)
        self.checked_payer_preflight(share_pin)
        stale = self.expect(self.exchange / "s23-stale-witness.json", self.tick_initial)
        stale_guard = stale["guard"]
        need(stale["withheld_sha256"] == self.owner.digest(withheld)
             and stale["old_anchor_expiry_unix_ms"] == cutoff
             and stale["owner"] == warm["owner"] and stale["context"] == warm["context"]
             and all(stale_guard[key] == guard[key] for key in ("anchor", "state_hash", "state_height"))
             and same_guard(guard, stale_guard) and stale["passive_home_retired"] is True
             and cutoff <= stale["observed_refusal_unix_ms"] < self.initial_until * 1000
             and cutoff <= time.time_ns() // 1_000_000 < self.initial_until * 1000
             and not pin.exists() and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S23_STALE_WITH_LIVE_ORIGINAL_TERM_BEFORE_PEER_EFFECT")
        self.check_budget(self.root / "s23-before-funding-headroom.json", FUNDING_SECONDS + CLOSURE_SECONDS,
                          self.initial_until, self.cut(self.tick_initial))

    def release_pin(self, signed, funding):
        withheld = self.exchange / "s23-pin-withheld.json"
        prior = read_json(withheld)
        result = self.exchange / "funded-initial.json"
        write_json(result, {**funding, "successor_height": signed["signed_successor"],
                            "successor_hash": signed["signed_successor_hash"],
                            "payer_join_sha256": self.owner.digest(self.root / "s23-funding-joined.json"),
                            "settled_after_old_anchor_expiry": self.signed_header(signed["height"])[2]
                            >= prior["old_anchor_expiry_unix_ms"]})
        need(read_json(result)["settled_after_old_anchor_expiry"], "S23_SIGNED_PAYMENT_WHILE_Q_TRUST_STALE")
        asked = self.expect(self.exchange / "s23-release-pin-request.json", self.tick_initial)
        need(asked["funded_sha256"] == self.owner.digest(result) and asked["withheld_sha256"] == self.owner.digest(withheld)
             and asked["old_anchor_expiry_unix_ms"] == prior["old_anchor_expiry_unix_ms"], "S23_SAME_ORIGINAL_PIN_RELEASE")
        pin = self.root / "admission/current-pin.json"
        while not pin.exists():
            self.tick_initial()
            self.owner.header_pin(self.history, self.key, self.installation)
            time.sleep(s20.SOCKET_WAIT)
        raw = self.owner.owner_file(pin, 32768)
        envelope = read_json(pin)
        pin_bytes = base64.b64decode(envelope["pin_b64"], validate=True)
        pin_sha = hashlib.sha256(pin_bytes).digest()
        immutable = self.root / "admission" / f"pin-{pin_sha.hex()}.json"
        need(self.owner.owner_file(immutable, 16384) == pin_bytes, "S23_EXACT_IMMUTABLE_DESCENDANT_PIN")
        checked = read_json(immutable)
        height = checked["header_height"]
        need(height >= signed["signed_successor"] > prior["old_anchor_height"]
             and checked["header_hash"] == self.history.checkpoint_hash(height)
             and self.history.checkpoint_hash(prior["old_anchor_height"]) == prior["old_anchor_hash"],
             "S23_FRESH_DESCENDANT_PIN_WITH_EXACT_OLD_ANCHOR_AND_PAYMENT")
        self.owner.verify_signature_bytes(self.key, self.owner.PIN_TAG + bytes.fromhex(self.owner.digest(self.installation))
                                          + pin_sha, bytes.fromhex(envelope["signature_hex"]))
        self.owner.publish(self.root / "s23-retained-released-envelope.json", raw, mode=0o400)
        published = self.exchange / "s23-pin-published.json"
        write_json(published, {"height": height, "hash": checked["header_hash"],
                   "envelope_sha256": hashlib.sha256(raw).hexdigest(), "funded_sha256": self.owner.digest(result),
                   "withheld_sha256": self.owner.digest(withheld)})
        recovered_path = self.exchange / "s23-recovered-witness.json"
        recovered = self.expect(recovered_path, self.tick_initial)
        new_height, new_hash, new_time = self.check_guard_anchor(recovered["guard"])
        stale = read_json(self.exchange / "s23-stale-witness.json")
        need(self.owner.owner_file(pin, 32768) == raw
             and recovered["signed_pin_marker_sha256"] == self.owner.digest(published)
             and recovered["service_deadline_unix"] == self.initial_until
             and recovered["owner"] == stale["owner"] and recovered["context"] == stale["context"]
             and same_guard(stale["guard"], recovered["guard"])
             and recovered["guard"]["state_height"] == int(recovered["height"])
             and recovered["new_anchor_expiry_unix_ms"] == new_time + TRUST_SECONDS * 1000
             and (new_height > height or (new_height == height and new_hash == checked["header_hash"])),
             "S23_WARM_SELECTED_GUARD_DESCENDS_FROM_EXACT_FROZEN_RECOVERY_PIN")
        warm_join = self.exchange / "s23-warm-joined.json"
        joined = self.expect(warm_join, self.tick_initial)
        self.check_writer(self.root / "desktop/source/account")
        need(joined["funded_sha256"] == self.owner.digest(result) and self.owner.owner_file(pin, 32768) == raw,
             "S23_EXACT_RELEASED_PIN_REMAINS_SELECTED_THROUGH_WARM_JOIN")
        while True:
            self.tick_initial()
            self.owner.header_pin(self.history, self.key, self.installation)
            latest = self.owner.owner_file(pin, 32768)
            candidate = json.loads(base64.b64decode(json.loads(latest)["pin_b64"], validate=True))
            if latest != raw and candidate["header_height"] >= new_height:
                break
            time.sleep(s20.SOCKET_WAIT)
        write_json(self.exchange / "s23-cold-ready.json", {"warm_join_sha256": self.owner.digest(warm_join),
                   "recovered_witness_sha256": self.owner.digest(recovered_path),
                   "fresh_pin_sha256": self.owner.digest(pin), "fresh_pin_height": candidate["header_height"],
                   "fresh_pin_hash": candidate["header_hash"]})

    def close_and_account(self, signed, admission, *, continued=None):
        result = self.exchange / "funded-initial.json"
        cold_path = self.exchange / "s23-cold-closed.json"
        cold = self.expect(cold_path, self.tick_initial)
        verified_path = (continued or self.root) / "s23-cold-verified.json"
        verified = self.expect(verified_path, self.tick_initial)
        cold_pin = read_json(self.exchange / "s23-cold-ready.json")
        need(cold["funded_sha256"] == self.owner.digest(result)
             and verified["join_marker_sha256"] == self.owner.digest(cold_path)
             and verified["selection_sha256"] == self.expected
             and verified["installation_sha256"] == self.owner.digest(self.installation)
             and verified["ordinary_app_sha256"] == self.purpose["ordinary_app"]["executable"]["sha256_hex"]
             and verified["funded_sha256"] == cold["funded_sha256"]
             and cold_pin["fresh_pin_sha256"] == self.owner.digest(self.root / "admission/current-pin.json")
             and verified["writer_lock_released"] and verified["actor_socket_absent"],
             "S23_COLD_CLOSE_BINDS_SAME_FINANCIAL_RECORD")
        need(self.owner.admission_snapshot(self.root, self.root) == admission
             and not (self.root / "admission/managed-successor-01.json").exists(),
             "S23_SAME_ORIGINAL_SIGNED_SERVICE_ADMISSION")
        self.check_writer(self.root / "desktop/source/account")
        self.check_writer(self.root / "custody/p/account")
        cut = self.cut(self.tick_initial)
        height = cut["signed_through"]
        need(height > signed["signed_successor"], "S23_FINAL_SIGNED_DESCENDANT")
        self.join_actor(self.peer_job(AUDIT_PHASE, height, self.history.checkpoint_hash(height), custody="installed"),
                        AUDIT_PHASE, self.peer, self.tick_initial)
        self.check_writer(self.root / "desktop/source/account")
        counters = self.history.monetary_counts()
        need(counters == self.owner.s07.expected_counters(0 if continued else 1),
             "S23_EXACT_ONE_SIGNED_PAYMENT_ADMISSION")
        terminal = self.history.last
        stop = self.history.run.stop()
        need(stop["status"] == "STOPPED" and stop["history_preserved"]
             and all(not self.history.run.check_process(row) for row in self.history.run.processes()),
             "S23_ALL_NATIVE_SIGNERS_JOINED")
        write_json(self.root / NATIVE_STOPPED, stop)
        final_path, final = self.replay(terminal - 1, "s23-independent-final-stopped-replay")
        [record] = final["monetary_records"]
        p_path = self.root / "s23-payer-stopped-accounting.json"
        q_path = self.root / "s23-installed-stopped-accounting.json"
        p, q = read_json(p_path), read_json(q_path)
        need(final["operation_count"] == 1 and record["transaction"] == signed["candidate"]
             and record["height"] == signed["height"] and record["fee"] == signed["fee"]
             and p["collected_fee_atoms"] == record["fee"] and final["outstanding_fee_holdings_atomic"] == "0"
             and (p["opening_atoms"], p["remainder_atoms"], q["held_atoms"], record["fee"]) == (1070, 1019, 50, 1)
             and q["owned_imports"] == 1 and q["funding_candidate"] == signed["candidate"]
             and p["reserved_atoms"] == q["reserved_atoms"] == q["retained_payment_approvals"] == 0
             and p["remainder_atoms"] + q["held_atoms"] + record["fee"] == p["opening_atoms"],
             "S23_STOPPED_SIGNED_ORIGINAL_AND_NATIVE_CONSERVATION")
        write_json(self.root / "s23-final-journey.json", {"result": "PASS", "signed_through": terminal,
                   "stopped_replay_sha256": self.owner.digest(final_path), "payer_accounting_sha256": self.owner.digest(p_path),
                   "installed_accounting_sha256": self.owner.digest(q_path), "cold": cold, "monetary_counters": counters,
                   **({"original_monetary_counters": read_json(self.root / "monetary-counters-after.json"),
                       "cold_continuation_sha256": self.owner.digest(continued / "selection.json")} if continued else {}),
                   "host_verified_cold_join_sha256": self.owner.digest(verified_path),
                   "retained_signed_admission": admission,
                   "process_registry_sha256": self.owner.digest(self.native / "processes.json")})

    def run(self):
        admission = self.root / "installed-admission.json"
        initial_admission = self.owner.admission_snapshot(self.root, self.root)
        write_json(self.root / "peer-protect-request.json", self.owner.peer_protect_request(self.root, admission, self.peer))
        _, _, signed, _, funding = self.initial_funding()
        self.release_pin(signed, funding)
        self.close_and_account(signed, initial_admission)


def run_journey(owner, selected, expected, ctl, lab, runner, history, handover,
                provider, peer, peer_job, installation, key, setup, tick):
    try:
        return Journey(owner, selected, expected, ctl, lab, runner, history, handover, provider, peer,
                       peer_job, installation, key, setup, tick,
                       installation_term=initial_installation(owner, selected, installation)).run()
    except s20.StopRequested:
        return


def resume_cold(owner, args):
    main, _, _ = scope(owner, args.backing)
    with (main / "s23-cold-reattachment.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return resume_cold_owned(owner, args)


def resume_cold_owned(owner, args):
    root = args.backing
    main, memory, expected = scope(owner, root)
    record = continuation_record(main, args.attempt)
    owner.retired_namespace(root / "namespace.json")
    selected = read_json(main / "selection.json")
    head, tree = (selected["source"][key] for key in ("head", "tree"))
    need(owner.git("merge-base", head, "HEAD") == head
         and owner.git("rev-parse", head + "^{tree}") == tree, "S23_REATTACH_EXACT_COMPILED_SOURCE")
    for name, expected_sha in (("scripts/wallet-gui-s18-live.py", selected["script_sha256"]),
            ("scripts/wallet_gui_s23.py", selected["qualification"]["controller_sha256"])):
        need(owner.git_file_digest(head, name) == expected_sha, "S23_ORIGINAL_CONTROLLER_BINDING")
    purpose = selected["qualification"]
    store = Store(selected["artifact_export"], create=False)
    _, build = store.select(selected["artifact_build"])
    s21.check_catalog(owner, selected, build)
    for pin in (selected["wallet"], selected["history_helper"], selected["initial_receiver_worker"],
                *(pin for name, pin in selected["workers"].items() if name != "verifier")):
        need(store.verify(pin["sha256_hex"]) == Path(pin["path"]), "S23_RETAINED_COMPATIBLE_ROLE_PIN")
    for label, check, required in (("peer", s20.check_peer_helper_artifact, s21.AUDIT_INPUTS | s20.SHORT_INITIAL_NATIVE_INPUTS | s20.REVIEWED_CHANGE_INPUTS),
                                   ("archive", s20.check_archive_verifier_artifact, s20.REVIEWED_CHANGE_VERIFIER_INPUTS)):
        original = purpose[label]
        need(original["source"] == {"head": head, "tree": tree}, "S23_ORIGINAL_ROLE_SOURCE")
        s22.immutable_role(owner, original["pin"])
        check(owner, original["role"]["artifact"])
        s20.exact_compiler_inputs(owner, original["role"], head, required, original["pin"]["sha256_hex"])
    s22.immutable_role(owner, purpose["ordinary_app"]["executable"])
    app = purpose["ordinary_app"]
    need(s20.record_digest(owner, Path(app["binding_path"])) == app["binding_sha256"], "S23_RETAINED_ORDINARY_BINDING")
    initial = main / "public-retained/installation.json"
    origin, until = initial_installation(owner, selected, initial)
    stopped_path = main / "native-stop.log"
    for prior in sorted(main.iterdir(), key=lambda p: int(p.name.rsplit("-", 1)[-1])
                        if is_cold_continuation(p.name) else 0):
        if not is_cold_continuation(prior.name):
            continue
        prior_namespace = prior / "namespace.json"
        if prior_namespace.is_file():
            owner.retired_namespace(prior_namespace)
        prior_join = prior / "joined.json"
        prior_stop = prior / "native-stop.log"
        if prior_stop.is_file():
            closure = read_json(prior_join)
            need(closure == {"provider_exit": 0, "sockets_remaining": [],
                             "native_stop_sha256": owner.digest(prior_stop)}, "S23_PREDECESSOR_CONTINUATION_JOINED")
            stopped_path = prior_stop
    stop = read_json(stopped_path)
    registry = read_json(main / "native/processes.json")
    counters = read_json(main / "monetary-counters-after.json")
    need(origin <= time.time() < until and not os.path.lexists(record)
         and not (main / "s23-final-journey.json").exists()
         and read_json(main / "joined.json") == {"provider_exit": 0, "sockets_remaining": [],
                   "native_stop_sha256": owner.digest(main / "native-stop.log")}
         and stop["status"] == "STOPPED" and stop["history_preserved"]
         and registry["run_id"] == stop["run_id"] and stop["process_records"] == len(registry["processes"])
         and counters == owner.s07.expected_counters(1),
         "S23_RETAINED_CURRENT_TERM_AND_ONE_STOPPED_ORIGINAL")
    warm = root / "desktop-warm"
    journey = read_json(warm / "journey.json")
    writer = read_json(warm / "native-owner-join.json")
    clean = read_json(warm / "cleanup.json")
    funded_path = main / "exchange/funded-initial.json"
    recovered_path = main / "exchange/s23-recovered-witness.json"
    funded = read_json(funded_path)
    signed = read_json(main / "peer-incoming-settlement.json")
    [effect] = read_json(main / "s23-independent-funding-replay.log")["monetary_records"]
    need(journey["result"] == "PASS" and journey["lane"] == "s23-warm"
         and journey["executable_sha256"] == purpose["ordinary_app"]["executable"]["sha256_hex"]
         and journey["bindings"]["namespace_sha256"] == owner.digest(root / "namespace.json")
         and journey["closed"] == [row["local"] for row in journey["processes"]]
         and journey["checks"]["warm_recovered"] == read_json(recovered_path)
         and journey["checks"]["funded_original"]["funded_sha256"] == owner.digest(funded_path)
         and journey["checks"]["incoming"]["row"]["transaction_id"] == signed["candidate"]
         and len(journey["checks"]["incoming"]["receipt"]["outputs"]) == 1
         and journey["checks"]["incoming"]["receipt"]["outputs"][0]["amount"] ==
             {"state": "visible", "atoms": str(signed["principal"])}
         and (signed["candidate"], signed["height"], signed["fee"]) == (effect["transaction"], effect["height"], effect["fee"])
         and funded["settled_after_old_anchor_expiry"] and not clean["forced"] and clean["sandbox_exit_code"] == 0
         and clean["relay_socket_removed"] and writer["journey_sha256"] == owner.digest(warm / "journey.json")
         and writer["result"] == "FAIL" and writer["native_stops"] == 1 and writer["chain_guard_lock_released"]
         and writer["writer"]["writer_lock_released"] and writer["writer"]["actor_socket_absent"]
         and writer["owners"][0]["unfinished_workers"] == "0" and writer["owners"][0]["terminal_error"] == "none"
         and not any(writer["effect_totals"][key] for key in ("dispatch_attempts", "dispatch_writes", "proof_jobs_started",
                                                             "discovery_imported_payments")),
         "S23_EXACT_WARM_RESULT_AND_ACKNOWLEDGEMENT_COUNTER_REFUSAL")
    for account in (memory / "desktop/source/account", main / "custody/p/account"):
        with (account / "keyring/writer.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(not os.path.lexists(account / "actor.sock"), "S23_ORIGINAL_WRITER_JOINED")
    record.mkdir(mode=0o700)
    registry_path = main / "native/processes.json"
    owner.publish(record / "original-process-registry.json", owner.owner_file(registry_path, 131072), mode=0o400)
    exchange = record / "exchange"
    exchange.mkdir(mode=0o700)
    for name in ("funded-initial.json", "receiving-share.bin", recovered_path.name):
        owner.publish(exchange / name, owner.owner_file(main / "exchange" / name, 65536), mode=0o400)
    warm_join = {"result": "PASS", "evidence_dir": str(warm), "journey_sha256": owner.digest(warm / "journey.json"),
                 "cleanup_sha256": owner.digest(warm / "cleanup.json"),
                 "owner_join_sha256": owner.digest(warm / "native-owner-join.json"),
                 "funded_sha256": owner.digest(funded_path), "effect_totals": writer["effect_totals"]}
    write_json(exchange / "s23-warm-joined.json", warm_join)
    write_json(record / "selection.json", {"schema": "cec-wallet-gui-s23-reconciled-warm-join-v1",
        "original_selection_sha256": expected, "native_run_id": stop["run_id"],
        "stopped_result_path": str(stopped_path.relative_to(main)), "stopped_result_sha256": owner.digest(stopped_path),
        "process_registry_sha256": owner.digest(record / "original-process-registry.json"),
        "original_admission": owner.admission_snapshot(main, memory),
        "original_provider": owner.provider_snapshot(main, memory), "installation_sha256": owner.digest(initial),
        "warm_namespace_sha256": owner.digest(root / "namespace.json"), "warm_join": warm_join,
        "recovered_witness_sha256": owner.digest(recovered_path), "settled_replay_sha256": owner.digest(main / "s23-independent-funding-replay.log"),
        "discovery_ack_import_delta": 0})
    return owner.launch_namespace(root, main, memory, selected, expected, record=record)


def continued_cold_plan(owner, args):
    main, memory, _ = scope(owner, args.backing)
    record = continuation_record(main, args.attempt)
    exchange = record / "exchange"
    ready = read_json(exchange / "s23-cold-ready.json")
    need(ready["warm_join_sha256"] == owner.digest(exchange / "s23-warm-joined.json")
         and ready["fresh_pin_sha256"] == owner.digest(memory / "admission/current-pin.json"), "S23_BOUND_COLD_CONTINUATION_PIN")
    warm = args.backing / "desktop-warm"
    native = argparse.Namespace(backing=args.backing, lane="cold", warm=warm, retained=None)
    return owner.plans(native, output=record / "launch-cold.json", namespace_receipt=record / "namespace.json",
                       recovery_exchange=True, exchange_path=exchange)


def join_cold_services(stop_provider, retire_aliases, stop_native):
    failures = []

    def attempt(stage, action):
        try:
            return action()
        except Exception as error:
            failures.append((stage, error))

    code = attempt("provider", stop_provider)
    attempt("provider_aliases", retire_aliases)
    if stop_native is not None:
        attempt("native", stop_native)
    return code, failures


def resume_inside(owner, selected, expected, retained, record):
    con_path = record / "selection.json"
    con = read_json(con_path)
    root = owner.ROOT
    installation = root / "public-retained/installation.json"
    origin, until = initial_installation(owner, selected, installation)
    stopped_path = Path(con["stopped_result_path"])
    need(not stopped_path.is_absolute() and stopped_path.name == "native-stop.log"
         and (len(stopped_path.parts) == 1 or (len(stopped_path.parts) == 2 and is_cold_continuation(stopped_path.parent.name)))
         and owner.digest(con_path) == retained and con["original_selection_sha256"] == expected
         and con["stopped_result_sha256"] == owner.digest(root / stopped_path)
         and con["process_registry_sha256"] == owner.digest(owner.NATIVE / "processes.json")
         == owner.digest(record / "original-process-registry.json")
         and con["installation_sha256"] == owner.digest(installation)
         and con["original_admission"] == owner.admission_snapshot(root, root)
         and con["original_provider"] == owner.provider_snapshot(root, root), "S23_EXACT_REATTACHMENT_INPUTS")
    ctl = owner.s07.load_controller()
    ctl.ROOT, ctl.NATIVE, ctl.HISTORY, ctl.RECORD, ctl.PRIOR_REPLAY = root, owner.NATIVE, owner.HISTORY, record, None
    ctl.FUNDED_SECONDS = owner.WINDOW
    runner = owner.NATIVE / "bin/cec-lab-driver.py"
    lab = ctl.load("gui_s23_receipt_frozen_lab", runner)
    native = lab.Run(owner.NATIVE)
    history = ctl.History(lab, native)
    plan = read_json(root / "installed-plan.json")
    need(native.manifest["run_id"] == con["native_run_id"]
         and all(not native.check_process(proc) for proc in native.processes())
         and native.manifest["resources"]["checkpoint_interval_ms"] == ctl.BLOCK_INTERVAL_MS
         and history.manifest["pndr_binding"] == plan["dpos_s06_binding"]
         and history.manifest["local_profile_hex"] == ctl.LOCAL_PROFILE, "S23_SAME_STOPPED_SIGNER_RUN")
    handover = ctl.FinancialAuthority(lab, native, history.manifest)
    key = root / "issuer/key.pem"
    setup = owner.owner_file(root / "w/q/setup-admission", 160)
    need(setup[:32].hex() == owner.digest(installation)
         and owner.public_key(key).hex() == read_json(installation)["admission_public_key"], "S23_SAME_ORIGINAL_ISSUER")
    peer = Path(selected["executable"]["path"])
    driver = Path(selected["workers"]["coordinator"]["path"])
    ready = owner.s13.LiveReadiness("S23-cold")
    exchange = root / "exchange"
    provider = owner.isolated_child([driver, "--local-current", root / "provider-setup-plan"], "provider", record=record)
    started, start_attempted = False, False
    try:
        def tick():
            if (exchange / "stop").is_file():
                raise s20.StopRequested
            need(provider.poll() is None, "S23_RETAINED_PROVIDER_OWNED")
            owner.clock_update(origin, until)
            if started:
                handover.tick()
                height = ready(history)
                if height is not None:
                    history.advance(height - 1)

        signals = [root / role / "c.sock" for role in owner.ROLES] + [root / "q" / name for name in owner.SOCKETS[1:]]
        while not all(path.exists() for path in signals):
            tick()
            time.sleep(s20.SOCKET_WAIT)
        owner.project_provider()
        need(owner.provider_snapshot(root, root) == con["original_provider"], "S23_SAME_PROJECTED_PROVIDER")
        old_height = history.last
        start_attempted = True
        ctl.start_retained(lab, [sys.executable, "-B", runner, "start", "--run", owner.NATIVE], handover)
        started = True
        while history.last <= old_height or not history.fresh_successor(history.last):
            tick()
            time.sleep(s20.SOCKET_WAIT)
        signed = read_json(root / "peer-incoming-settlement.json")
        need(history.checkpoint_hash(signed["signed_successor"]) == signed["signed_successor_hash"]
             and history.monetary_counts() == owner.s07.expected_counters(0), "S23_SAME_SIGNED_ORIGINAL_NO_NEW_ADMISSIONS")
        owner.header_pin(history, key, installation)
        pin = root / "admission/current-pin.json"
        candidate = json.loads(base64.b64decode(read_json(pin)["pin_b64"], validate=True))
        warm_join = exchange / "s23-warm-joined.json"
        need(read_json(warm_join) == con["warm_join"] and candidate["header_height"] > old_height,
             "S23_NO_NEW_CUSTODY_AND_EXACT_FRESH_DESCENDANT")
        write_json(exchange / "s23-cold-ready.json", {"warm_join_sha256": owner.digest(warm_join),
            "recovered_witness_sha256": con["recovered_witness_sha256"], "fresh_pin_sha256": owner.digest(pin),
            "fresh_pin_height": candidate["header_height"], "fresh_pin_hash": candidate["header_hash"]})

        def peer_job(name, *arguments, custody="installed"):
            need(name == AUDIT_PHASE and custody == "installed", "S23_REATTACHMENT_READ_ONLY_PEER_AUDIT")
            return owner.isolated_child([peer, root / "selection.json", "--phase", f"gui-s23-{name}", *arguments],
                                        f"peer-{name}", custody=custody, record=root)

        journey = Journey(owner, selected, expected, ctl, lab, runner, history, handover, provider, peer,
                          peer_job, installation, key, setup, tick, installation_term=(origin, until))
        journey.storage_ceiling = read_json(root / "s23-provider-horizon.json")["minimum_provider_ceiling"]
        ctl.RECORD = root  # Final replay has its own distinct label in the original signed evidence.
        journey.close_and_account(signed, con["original_admission"], continued=record)
    except s20.StopRequested:
        pass
    finally:
        def retire_aliases():
            for name in owner.SOCKETS:
                alias = root / "public-view/q" / name
                if alias.exists():
                    need(stat.S_ISSOCK(alias.lstat().st_mode), "S23_RETAINED_PROVIDER_SOCKET_TYPE")
                    alias.unlink()

        def stop_native():
            ctl.RECORD = record
            try:
                handover.stop()
            finally:
                ctl.invoke(lab, [sys.executable, "-B", runner, "stop", "--run", owner.NATIVE], "native-stop", 90)

        code, failures = join_cold_services(lambda: owner.s13_setup.shut_down(provider, driver), retire_aliases,
                                            stop_native if start_attempted else None)
        if failures:
            write_json(record / "cleanup-failures.json", {stage: type(error).__name__ for stage, error in failures})
        sockets = [str(path.relative_to(root)) for role in owner.ROLES for path in (root / role).rglob("*")
                   if stat.S_ISSOCK(path.lstat().st_mode)]
        native_stop = record / "native-stop.log"
        write_json(record / "joined.json", {"provider_exit": code, "sockets_remaining": sockets,
                    "native_stop_sha256": owner.digest(native_stop) if native_stop.is_file() else None})
        if failures:
            raise ExceptionGroup("S23 retained cleanup failed", [error for _, error in failures])
        need(code == 0 and not sockets, "S23_RETAINED_PROVIDER_JOINED")


COMMANDS.update({"resume-s23-cold": resume_cold, "plans-s23-cold-continued": continued_cold_plan})
