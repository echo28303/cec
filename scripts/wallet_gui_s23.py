"""One installed-owner journey across a real signed chain observation expiry."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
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
TIMING = {**s22.TIMING, "trust_seconds": TRUST_SECONDS}


def is_selected(selected):
    return selected.get("qualification", {}).get("schema") == SELECTION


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


def validate_desktop_join(owner, evidence, joined):
    pins = {"journey_sha256": "journey.json", "cleanup_sha256": "cleanup.json",
            "owner_join_sha256": "native-owner-join.json"}
    need(all(s20.record_digest(owner, evidence / name) == joined[key] for key, name in pins.items()),
         "S23_EXACT_JOINED_DESKTOP_FILES")
    cleanup = read_json(evidence / "cleanup.json")
    writer = read_json(evidence / "native-owner-join.json")
    need(read_json(evidence / "journey.json")["result"] == "PASS" and not cleanup["forced"]
         and cleanup["sandbox_exit_code"] == 0 and cleanup["relay_socket_removed"]
         and writer["result"] == "PASS" and writer["writer"]["writer_lock_released"]
         and writer["writer"]["actor_socket_absent"], "S23_NORMAL_ORDINARY_OWNER_JOIN")


def plans(owner, args):
    main, memory, _ = scope(owner, args.backing)
    warm = args.lane == "warm"
    need(warm == (args.warm is None), "S23_COLD_NEEDS_EXACT_WARM_JOIN")
    if not warm:
        need(args.warm.resolve(strict=True) == args.warm and args.warm == args.backing / "desktop-warm"
             and (main / "exchange/s23-pin-published.json").is_file(), "S23_SAME_RECOVERED_WARM_OWNER")
        validate_desktop_join(owner, args.warm, read_json(main / "exchange/s23-warm-joined.json"))
        account = memory / "desktop/source/account"
        with (account / "keyring/writer.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(not os.path.lexists(account / "actor.sock"), "S23_WARM_OWNER_JOINED_BEFORE_COLD")
    native = argparse.Namespace(backing=args.backing, lane="create" if warm else "cold",
                                warm=args.warm, retained=None)
    return owner.plans(native, output=args.backing / f"launch-s23-{args.lane}.json", recovery_exchange=True)


COMMANDS = {"seal-s23": seal, "plans-s23": plans, "fund-s23": fund}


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
        headers = [self.signed_header(at) for at in range(max(10, height - 1), min(self.history.last, height + 2) + 1)]
        matched = [row for row in headers if row[2] + TRUST_SECONDS * 1000 == cutoff]
        need(len(matched) == 1, "S23_EXACT_OLD_CUT_BINDS_SIGNED_HEADER_TIME")
        old_height, old_hash, old_time = matched[0]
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
        stale = self.expect(self.exchange / "s23-stale-witness.json", self.tick_initial)
        need(stale["withheld_sha256"] == self.owner.digest(withheld)
             and stale["old_anchor_expiry_unix_ms"] == cutoff
             and stale["owner"] == warm["owner"] and stale["context"] == warm["context"]
             and stale["guard"] == warm["guard"] and stale["passive_home_retired"] is True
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
        (self.root / WITHHOLD).unlink()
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
        write_json(self.exchange / "s23-pin-published.json", {"height": height, "hash": checked["header_hash"],
                   "envelope_sha256": hashlib.sha256(raw).hexdigest(), "funded_sha256": self.owner.digest(result),
                   "withheld_sha256": self.owner.digest(withheld)})

    def close_and_account(self, signed, admission):
        result = self.exchange / "funded-initial.json"
        cold = self.expect(self.exchange / "s23-cold-closed.json", self.tick_initial)
        need(cold["funded_sha256"] == self.owner.digest(result)
             and all(s20.HEX256.fullmatch(cold[field]) for field in ("journey_sha256", "cleanup_sha256", "owner_join_sha256")),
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
        need(counters == self.owner.s07.expected_counters(1), "S23_EXACT_ONE_SIGNED_PAYMENT_ADMISSION")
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
