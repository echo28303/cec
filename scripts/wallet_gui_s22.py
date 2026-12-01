"""Isolated installed receiving renewal, independent payer, and cold readback."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from cec_artifacts import Store, need, read_json, write_json
import wallet_gui_s20 as s20
import wallet_gui_s21 as s21
import wallet_gui_s22_reconcile as reconcile_path


SELECTION = "cec-wallet-gui-s22-renewed-receiving-selection-v1"
BACKING = re.compile(r"gui-s22-r1-(?:0[1-9]|[1-9][0-9])")
REUSED_ROLES = "d2d665113d990dc1c6842549e76a7fe427502f068a63cbafa8dc62482f68a3eb"
INITIAL_SECONDS = 1800
PAYER_SECONDS = 3600
RECEIVER_TAIL_SECONDS = 1800
TIMING = {
    "block_seconds": s20.BLOCK_SECONDS,
    "epoch_blocks": s20.EPOCH_BLOCKS,
    "terminal_height": s20.SIGNER_MAX_HEIGHT,
}
PEER_PHASES = {"protect-peer", "stage-initial-funding", "fund-installed", "pay-renewed",
               "read-peer-renewed", "reconcile-released", "reconcile-payer-history", "installed-receipt-audit"}
PHASES = ("initial", "expired", "renewed", "cold")
FINAL = "renewed-observed.json"
ORIGINAL_SHARE = "receiving-share.bin"
RENEWED_SHARE = "renewed-receiving-share.bin"
RENEWED_COPY = "renewed-receiving-copied.json"
FUNDING_TAG = b"CEC-GUI-S22-INITIAL-FUNDING\x01"
RECONCILIATION = reconcile_path.NAME
RECONCILIATIONS = (RECONCILIATION, reconcile_path.RENEWED_NAME, reconcile_path.RECEIPT_NAME,
                   reconcile_path.SETTLED_RECEIPT)


def is_selected(selected):
    return selected.get("qualification", {}).get("schema") == SELECTION


def check_backing(owner, root):
    need(root.resolve() == root and root.parent == owner.SOURCE / ".local" and BACKING.fullmatch(root.name),
         "S22_OWNED_FRESH_BACKING_PATH")


def initial_action_seconds(owner, selected):
    purpose = selected.get("qualification", {})
    backing = Path(purpose["backing"])
    need(is_selected(selected) and purpose["initial_action_seconds"] == INITIAL_SECONDS
         and purpose["payer_action_seconds"] == PAYER_SECONDS and backing.is_absolute()
         and backing.parent.name == ".local" and BACKING.fullmatch(backing.name)
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and selected["funded_seconds"] == owner.WINDOW and purpose["timing"] == TIMING,
         "S22_EXACT_ASYMMETRIC_INSTALLATION_SELECTION")
    return INITIAL_SECONDS


def initial_installation(owner, selected, path):
    descriptor = read_json(path)
    seconds = initial_action_seconds(owner, selected)
    origin, cutoff = (descriptor[name] for name in ("clock_seconds", "funded_until"))
    need(descriptor["schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and descriptor["initial_action_seconds"] == seconds
         and type(origin) is int and type(cutoff) is int and cutoff == origin + seconds,
         "S22_EXACT_ISSUER_ORIGINAL_TERM")
    return origin, cutoff


def immutable_role(owner, pin):
    path = Path(pin["path"])
    need(path.resolve(strict=True) == path and path.stat().st_uid == os.getuid()
         and stat.S_IMODE(path.stat().st_mode) == 0o500 and owner.digest(path) == pin["sha256_hex"],
         "S22_EXACT_IMMUTABLE_EXECUTING_ROLE")
    return path


def matched_source(owner, source):
    head, tree = source["head"], source["tree"]
    need(owner.git("rev-parse", head + "^{tree}") == tree and owner.git("merge-base", head, "HEAD") == head,
         "S22_EXACT_ROLE_SOURCE_ANCESTRY")
    return head


def rebuilt_archive(owner, args, retained):
    directory = args.archive_verifier_build
    head, tree, receipt, revision, artifact = s20.compiler_build(
        owner, directory, s20.ARCHIVE_VERIFIER, args.archive_verifier_sha256)
    s20.check_archive_verifier_artifact(owner, artifact)
    store = Store(owner.SOURCE / ".local/s22-role-store")
    role = owner.build_roles(store, receipt, directory, {s20.ARCHIVE_VERIFIER: "verifier"})["verifier"]
    pin = owner.file_pin(store.verify(role["binary_sha256"]))
    return {**retained, "source": {"head": head, "tree": tree}, "role": role, "selected": pin,
            "store": str(store.root), "source_receipt_sha256": owner.digest(revision),
            "reviewed_change_probe": s20.reviewed_change_probe(pin)}


def check_selection(owner, selected, build, *, probe=None):
    initial_action_seconds(owner, selected)
    purpose = selected["qualification"]
    check_backing(owner, Path(purpose["backing"]))
    need(purpose["reused_role_selection_sha256"] == REUSED_ROLES
         and purpose["controller_sha256"] == owner.digest(Path(__file__))
         and purpose["funding_primitive_sha256"] == owner.digest(Path(s20.__file__)),
         "S22_EXACT_CONTROLLER_AND_FUNDING_PRIMITIVE")
    s21.check_catalog(owner, selected, build)

    archive = purpose["archive_verifier"]
    if archive["selected"]["sha256_hex"] == purpose["previous_compatible_archive_sha256"]:
        s21.check_archive(owner, selected, build, probe=probe)
    else:
        role, pin = archive["role"], archive["selected"]
        need(archive["schema"] == s20.ARCHIVE_VERIFIER_SELECTION
             and archive["previous"]["sha256_hex"] == build["provenance"]["frozen_roles"]["verifier"]["binary_sha256"]
             and selected["workers"]["verifier"] == pin
             and Store(archive["store"], create=False).verify(pin["sha256_hex"]) == Path(pin["path"]),
             "S22_EXACT_REBUILT_COMPATIBLE_ARCHIVE_ROLE")
        s20.check_archive_verifier_artifact(owner, role["artifact"])
        s20.exact_compiler_inputs(owner, role, matched_source(owner, archive["source"]),
                                 s20.REVIEWED_CHANGE_VERIFIER_INPUTS, pin["sha256_hex"])
        need((probe or s20.reviewed_change_probe(pin)) == archive["reviewed_change_probe"],
             "S22_REBUILT_ARCHIVE_CAPABILITY")

    helper, pin = purpose["native_helper_build"], purpose["native_helper"]
    role = helper["role"]
    current = selected["source"]
    need(pin == selected["executable"] and helper["source"] == {key: current[key] for key in ("head", "tree")},
         "S22_EXACT_NATIVE_HELPER_AND_CURRENT_SOURCE_SELECTION")
    immutable_role(owner, pin)
    s20.check_peer_helper_artifact(owner, role["artifact"])
    s20.exact_compiler_inputs(owner, role, matched_source(owner, helper["source"]),
                             s21.AUDIT_INPUTS | s20.SHORT_INITIAL_NATIVE_INPUTS
                             | s20.REVIEWED_CHANGE_INPUTS | s20.LINKED_ARCHIVE_INPUTS, pin["sha256_hex"])

    app = purpose["ordinary_app"]
    immutable_role(owner, app["executable"])
    binding_path = Path(app["binding_path"])
    need(s20.record_digest(owner, binding_path, 2**20) == app["binding_sha256"],
         "S22_EXACT_ORDINARY_COMPILER_BINDING")
    binding = read_json(binding_path)
    gui = owner.SOURCE.parent / "cec-tauri"
    actual_gui = subprocess.check_output(["git", "-C", gui, "rev-parse", "HEAD", "HEAD^{tree}"],
                                         text=True).splitlines()
    app_cec = binding["source"]["cec"]
    app_gui = binding["source"]["gui"]
    need(binding["artifact_sha256"] == app["executable"]["sha256_hex"]
         and binding["app_artifact"]["features"] == []
         and not binding["app_artifact"]["profile"]["test"]
         and Path(app_cec["root"]) == owner.SOURCE
         and (app_cec["commit"], app_cec["tree"]) == (current["head"], current["tree"])
         and Path(app_gui["root"]) == gui and actual_gui == [app_gui["commit"], app_gui["tree"]],
         "S22_FEATURE_OFF_ORDINARY_EXACT_PAIRED_SOURCE")
    verify_focused_receipt(owner, purpose["focused_payer"])


def verify_focused_receipt(owner, pin):
    path = Path(pin["path"])
    need(s20.record_digest(owner, path, 2**20) == pin["sha256"], "S22_EXACT_FOCUSED_PAYER_RECEIPT")
    evidence = read_json(path)
    need(evidence["result"] == "PASS" and evidence["contract"] == SELECTION
         and evidence["positive"] > 0 and evidence["refusals"] > 0,
         "S22_PAYER_BOUNDARY_PROVED_BEFORE_CHAIN_SETUP")
    source = matched_source(owner, evidence["source"])
    need(not owner.git("diff", "--name-only", source, "HEAD", "--", *evidence["inputs"]),
         "S22_FOCUSED_CONTRACT_CURRENT_SOURCE")


def seal(owner, args):
    root, output = args.backing, args.output
    check_backing(owner, root)
    need(output.resolve() == output and output.parent == owner.SOURCE / ".local/s22-selections"
         and output.name == f"s22-{root.name[-2:]}.json"
         and not os.path.lexists(output) and not os.path.lexists(root)
         and not owner.git("status", "--porcelain", "--untracked-files=no"),
         "S22_NEW_SELECTION_AND_CLEAN_SOURCE")
    need(s20.record_digest(owner, args.reused_roles, 2**21) == REUSED_ROLES, "S22_REUSED_ROLE_RECEIPT")
    retained = read_json(args.reused_roles)
    historic = retained["qualification"]
    need(s21.is_selected(retained) and retained["schema"] == owner.SCHEMA
         and retained["fixture"] == str(owner.ROOT), "S22_COMPATIBLE_ROLE_CATALOG_ONLY")
    store = Store(retained["artifact_export"], create=False)
    _, build = store.select(retained["artifact_build"])

    directory = args.native_helper_build
    head, tree, receipt, revision, artifact = s20.compiler_build(
        owner, directory, s20.PEER_HELPER, args.native_helper_sha256)
    s20.check_peer_helper_artifact(owner, artifact)
    helper = owner.file_pin(directory / s20.PEER_HELPER)
    role = owner.build_roles(None, receipt, directory, {s20.PEER_HELPER: "setup"}, fixture=True)["setup"]

    archive = historic["archive_verifier"]
    previous_archive_sha = archive["selected"]["sha256_hex"]
    need(bool(args.archive_verifier_build) == bool(args.archive_verifier_sha256), "S22_COMPLETE_ARCHIVE_BUILD_PIN")
    if args.archive_verifier_build:
        archive = rebuilt_archive(owner, args, archive)
    probe = s20.reviewed_change_probe(archive["selected"])
    ordinary_binding = args.ordinary_app.with_name("artifact-binding.json")
    selected = {
        **retained,
        "source": {"head": owner.git("rev-parse", "HEAD"), "tree": owner.git("rev-parse", "HEAD^{tree}"), "dirty_tree": []},
        "script_sha256": owner.digest(Path(owner.__file__)),
        "workers": {**retained["workers"], "verifier": archive["selected"]},
        "executable": helper,
        "qualification": {
            "schema": SELECTION, "backing": str(root), "timing": TIMING,
            "initial_action_seconds": INITIAL_SECONDS, "payer_action_seconds": PAYER_SECONDS,
            "receiver_tail_seconds": RECEIVER_TAIL_SECONDS,
            "initial_active_seconds": args.initial_active_seconds,
            "renewed_active_seconds": args.renewed_active_seconds,
            "approval_active_seconds": args.approval_active_seconds,
            "reused_role_selection_sha256": REUSED_ROLES, "catalog_source": historic["catalog_source"],
            "controller_sha256": owner.digest(Path(__file__)),
            "funding_primitive_sha256": owner.digest(Path(s20.__file__)),
            "previous_compatible_archive_sha256": previous_archive_sha,
            "archive_verifier": archive,
            "native_helper": helper,
            "native_helper_build": {"source": {"head": head, "tree": tree},
                                    "source_receipt_sha256": owner.digest(revision), "role": role},
            "ordinary_app": {"executable": owner.file_pin(args.ordinary_app),
                             "binding_path": str(ordinary_binding),
                             "binding_sha256": args.ordinary_binding_sha256},
            "focused_payer": {"path": str(args.focused_payer), "sha256": args.focused_payer_sha256},
        },
    }
    need(all(type(selected["qualification"][name]) is int and selected["qualification"][name] > 0 for name in
             ("initial_active_seconds", "renewed_active_seconds", "approval_active_seconds")),
         "S22_POSITIVE_MEASURED_WORK_RESERVES")
    check_selection(owner, selected, build, probe=probe)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(output, selected)
    print(owner.digest(output), flush=True)


def scope(owner, root):
    check_backing(owner, root)
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    maps = read_json(root / "backing.json")
    selection = main / "selection.json"
    selected = read_json(selection)
    reconciliation = reconcile_path.latest(main)
    original = not reconciliation.exists()
    need(Path(maps["main"]) == main and Path(maps["memory"]) == memory
         and all(path.is_dir() and path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077
                 for path in (root, main, memory))
         and is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and maps["selection_sha256"] == owner.digest(selection), "S22_EXACT_OWNED_BACKING")
    if original:
        need(selected["script_sha256"] == owner.digest(Path(owner.__file__))
             and selected["qualification"]["controller_sha256"] == owner.digest(Path(__file__)),
             "S22_EXACT_ORIGINAL_CONTROLLER")
    else:
        amended = read_json(reconciliation / "selection.json")
        need(reconcile_path.exact_controller(owner, amended, maps["selection_sha256"]),
             "S22_EXACT_RECONCILIATION_CONTROLLER")
    receipt = read_json(namespace_path(root))
    need(owner.s13_setup.proc_identity(receipt["pid"]) == receipt, "S22_CURRENT_NAMESPACE")
    return main, memory, maps["selection_sha256"], selected["qualification"]


def namespace_path(root):
    amended = reconcile_path.latest(root / "main")
    return (amended if amended.exists() else root) / "namespace.json"


def exchange_path(main):
    amended = reconcile_path.latest(main)
    return (amended if amended.exists() else main) / "exchange"


def joined_wallet(owner, args, path, digest, phase, app):
    need(path.resolve(strict=True) == path and path.name == "journey.json"
         and path.parent.parent == args.backing, "S22_EXACT_PRIVATE_JOINED_JOURNEY")
    cleanup = path.with_name("cleanup.json")
    joined = path.with_name("native-owner-join.json")
    data, stop, writer = (read_json(item) for item in (path, cleanup, joined))
    effects = writer["effect_totals"]
    main = args.backing / "main"
    installation = owner.digest(main / "public-retained/installation.json")
    namespace = owner.digest(namespace_path(args.backing))
    if phase == "expired" and (main / reconcile_path.RENEWED_NAME).exists():
        namespace = owner.digest(main / RECONCILIATION / "namespace.json")
    elif phase == "expired" and (main / reconcile_path.SETTLED_RECEIPT).exists():
        namespace = owner.digest(args.backing / "namespace.json")
    if phase == "initial" and (main / RECONCILIATION).exists():
        receipt = read_json(main / RECONCILIATION / "initial-reconciled.json")
        initial = receipt["initial"]
        need(path == args.backing / "desktop-initial/journey.json"
             and receipt["result"] == "PASS" and initial["app_sha256"] == app
             and digest == initial["journey_sha256"] == owner.digest(path)
             and initial["cleanup_sha256"] == owner.digest(cleanup)
             and initial["owner_join_sha256"] == owner.digest(joined),
             "S22_ONLY_EXACT_PREVIOUSLY_RECONCILED_INITIAL_PHASE")
        return {key: initial[key] for key in
                ("journey_sha256", "cleanup_sha256", "owner_join_sha256", "namespace_sha256")} | {
                    "installation_sha256": initial["selection_sha256"]}
    need(s20.record_digest(owner, path) == digest == writer["journey_sha256"]
         and data["lane"] == f"s22-{phase}" and data["result"] == "PASS"
         and data["bindings"]["selection_sha256"] == installation
         and data["bindings"]["namespace_sha256"] == namespace
         and data["bindings"]["app_sha256"] == app
         and data["closed"] == [process["local"] for process in data["processes"]]
         and data["processes"] and stop["sandbox_exit_code"] == 0
         and not stop["forced"] and stop["relay_socket_removed"]
         and writer["result"] == "PASS" and writer["writer"]["actor_socket_absent"]
         and writer["writer"]["writer_lock_released"]
         and (writer["native_stops"] > 0) == (phase != "expired")
         and effects["discovery_imported_payments"] == int(phase in ("initial", "renewed"))
         and all(effects[key] == 0 for key in ("dispatch_attempts", "dispatch_writes", "proof_jobs_started")),
         "S22_EXACT_NO_Q_OUTGOING_EFFECTS_AND_JOINED_WRITER")
    for process in data["processes"]:
        identity = process["host"]
        try:
            live = owner.s13_setup.proc_identity(identity["pid"])
        except FileNotFoundError:
            continue
        need((live["boot_id"], live["start_ticks"]) != (identity["boot"], identity["start_ticks"]),
             "S22_PRIOR_DESKTOP_REALLY_JOINED")
    return {"journey_sha256": digest, "cleanup_sha256": s20.record_digest(owner, cleanup),
            "owner_join_sha256": s20.record_digest(owner, joined), "installation_sha256": installation,
            "namespace_sha256": namespace}


def wallet_request(owner, args, phase):
    main, memory, selection, purpose = scope(owner, args.backing)
    app = purpose["ordinary_app"]["executable"]["sha256_hex"]
    pins = joined_wallet(owner, args, args.warm, args.sha256, phase, app)
    return main, memory, {"selection_sha256": selection, "report": str(args.warm), **pins}


def protect(owner, args):
    main, _, _, purpose = scope(owner, args.backing)
    peer = Path(purpose["native_helper"]["path"])
    write_json(main / "peer-protect-request.json",
               owner.peer_protect_request(main, main / "installed-admission.json", peer))


def fund(owner, args):
    main, _, selection, _ = scope(owner, args.backing)
    peer = main / "peer-protect-result.json"
    need(read_json(peer)["result"] == "PASS"
         and s20.record_digest(owner, main / "exchange" / ORIGINAL_SHARE, 32768) == args.share_sha256
         and not os.path.lexists(main / "peer-incoming-original.json"), "S22_EXACT_INITIAL_RECIPIENT")
    write_json(main / "funding-request.json", {"selection_sha256": selection, "share_sha256": args.share_sha256,
                                              "peer_protect_sha256": owner.digest(peer)})


def join_initial(owner, args):
    main, _, request = wallet_request(owner, args, "initial")
    need((main / "s20-funding-joined.json").is_file() and not (main / s20.NATIVE_STOPPED).exists(),
         "S22_FUNDED_PREDECESSOR_READY_TO_JOIN")
    write_json(main / "initial-join-request.json", request)


def renew(owner, args):
    main, memory, request = wallet_request(owner, args, "expired")
    horizon = read_json(main / "s20-provider-horizon.json")
    installation = read_json(main / "public-retained/installation.json")
    current = int(time.time())
    selection = read_json(main / "selection.json")
    tail = selection["qualification"].get("receiver_tail_seconds", 120)
    need(tail in (120, RECEIVER_TAIL_SECONDS), "S22_SEALED_RECEIVER_OBSERVATION_INTERVAL")
    until = installation["clock_seconds"] + PAYER_SECONDS + tail
    need((main / "initial-expired.json").is_file()
         and installation["funded_until"] <= current < until
         and (args.valid_until is None or args.valid_until == until)
         and until < horizon["minimum_provider_ceiling"] - s20.PROVIDER_ISSUANCE_RESERVE_SECONDS
         and not os.path.lexists(memory / "admission/managed-successor-01.json"),
         "S22_REAL_EXPIRY_AND_RENEWAL_COVERS_PAYER_TERM")
    write_json(main / "renewal-request.json", {**request, "valid_until": until})


def finish(owner, args):
    main, _, request = wallet_request(owner, args, "cold")
    prior = read_json(main / "renewed-before-cold.json")
    need(s20.record_digest(owner, exchange_path(main) / FINAL) == prior["observation_sha256"],
         "S22_EXACT_SIGNED_COLD_RECEIPT")
    write_json(main / s20.RENEWAL / "cold-audit-request.json", request)


def plans(owner, args):
    main, memory, _, purpose = scope(owner, args.backing)
    phase = args.lane
    if phase == "initial":
        need(args.prior is None and args.prior_sha256 is None
             and not os.path.lexists(memory / "desktop/source"), "S22_VIRGIN_INSTALLATION_PLAN")
    else:
        previous = PHASES[PHASES.index(phase) - 1]
        app = purpose["ordinary_app"]["executable"]["sha256_hex"]
        need(args.prior is not None and args.prior_sha256 is not None, "S22_JOINED_PRIOR_DESKTOP")
        pins = joined_wallet(owner, args, args.prior, args.prior_sha256, previous, app)
        handoff = {key: pins[key] for key in ("journey_sha256", "cleanup_sha256", "owner_join_sha256")}
        if phase == "expired":
            need((main / "initial-expired.json").is_file()
                 and read_json(main / "initial-joined.json")["desktop"] == handoff
                 and not os.path.lexists(memory / "admission/managed-successor-01.json"),
                 "S22_EXPIRED_INERT_PLAN")
        else:
            ready = read_json(main / s20.RENEWAL / "paid-renewal-ready.json")
            term = memory / "admission/managed-successor-01.json"
            need(ready["term_proposal_sha256"] == owner.digest(term)
                 and ready["not_before"] <= time.time() < ready["valid_until"], "S22_EXACT_LIVE_RENEWED_PLAN")
            if phase == "renewed":
                request = read_json(main / "renewal-request.json")
                need(all(request[key] == value for key, value in pins.items()), "S22_EXACT_EXPIRED_REFUSAL")
            else:
                registered = main / "renewed-before-cold.json"
                observed = exchange_path(main) / FINAL
                journey = read_json(args.prior)
                need(journey["checks"]["checked_renewed_receiving"]["public_share_sha256"]
                     == read_json(observed)["recipient_package_sha256"], "S22_SAME_SETTLED_COPIED_PACKAGE")
                write_json(registered, {"desktop": handoff, "observation_sha256": s20.record_digest(owner, observed)})
    original = argparse.Namespace(backing=args.backing, lane="create" if phase == "initial" else "cold",
                                  warm=None if args.prior is None else args.prior.parent, retained=None)
    if (main / reconcile_path.SETTLED_RECEIPT).exists():
        prefix = "launch-s22-settled-receipt"
    elif (main / reconcile_path.RECEIPT_NAME).exists():
        prefix = "launch-s22-receipt-continued"
    else:
        prefix = "launch-s22-renewed-retry" if (main / reconcile_path.RENEWED_NAME).exists() else "launch-s22"
    owner.plans(original, output=args.backing / f"{prefix}-{phase}.json",
                namespace_receipt=namespace_path(args.backing))


def exchange(owner, args):
    main, _, _, _ = scope(owner, args.backing)
    inbox = exchange_path(main)
    evidence = args.evidence
    need(evidence.resolve(strict=True) == evidence and evidence.is_dir() and evidence.parent == args.backing,
         "S22_EXISTING_OWNED_DESKTOP_EXCHANGE")
    copied = {"initial": (ORIGINAL_SHARE, "checked_receiving"), "renewed": (RENEWED_SHARE, "checked_renewed_receiving")}
    if args.lane in copied:
        filename, check = copied[args.lane]
        while not (inbox / "stop").exists():
            journey_path = evidence / "journey.json"
            if (evidence / filename).is_file() and journey_path.is_file():
                checked = read_json(journey_path)["checks"].get(check)
                if checked:
                    raw = owner.owner_file(evidence / filename, 32768)
                    sha = hashlib.sha256(raw).hexdigest()
                    need(checked["filename"] == filename and checked["public_share_sha256"] == sha,
                         "S22_EXACT_ORDINARY_NATIVE_CLIPBOARD_PACKAGE")
                    owner.publish(inbox / filename, raw)
                    if args.lane == "renewed":
                        write_json(inbox / RENEWED_COPY, {"recipient_package_sha256": sha})
                    break
            time.sleep(s20.SOCKET_WAIT)
    result = main / "funded-initial.json" if args.lane == "initial" else inbox / FINAL
    output = evidence / ("funded.json" if args.lane == "initial" else FINAL)
    while not (inbox / "stop").exists():
        if result.is_file():
            owner.publish(output, owner.owner_file(result, 65536))
            return
        time.sleep(s20.SOCKET_WAIT)


def stop(owner, args):
    main, _, _, _ = scope(owner, args.backing)
    owner.publish(exchange_path(main) / "stop", b"join\n")


def reconcile(owner, args):
    return reconcile_path.launch(owner, sys.modules[__name__], args.backing)


def reconcile_renewed(owner, args):
    return reconcile_path.launch_renewed(owner, sys.modules[__name__], args.backing)


def reconcile_receipt(owner, args):
    return reconcile_path.launch_receipt(owner, sys.modules[__name__], args)


def resume_settled_receipt(owner, args):
    return reconcile_path.launch_settled(owner, sys.modules[__name__], args.backing)


def reconcile_inside(owner, selected, expected, retained, record):
    return reconcile_path.inside(owner, sys.modules[__name__], selected, expected, retained, record)


COMMANDS = {"seal-s22": seal, "protect-s22": protect, "fund-s22": fund, "join-s22": join_initial,
            "renew-s22": renew, "finish-s22": finish, "plans-s22": plans, "exchange-s22": exchange,
            "reconcile-s22": reconcile, "resume-renewed-s22": reconcile_renewed,
            "resume-receipt-s22": reconcile_receipt, "resume-settled-receipt-s22": resume_settled_receipt,
            "stop-s22": stop}


def add_commands(commands):
    for name in COMMANDS:
        commands.add_parser(name).add_argument("--backing" if name == "seal-s22" else "backing",
                                               type=Path, **({"required": True} if name == "seal-s22" else {}))
    parsers = commands.choices
    for name in ("reused-roles", "native-helper-build", "ordinary-app", "focused-payer", "output"):
        parsers["seal-s22"].add_argument("--" + name, type=Path, required=True)
    for name in ("native-helper-sha256", "ordinary-binding-sha256", "focused-payer-sha256"):
        parsers["seal-s22"].add_argument("--" + name, required=True)
    parsers["seal-s22"].add_argument("--archive-verifier-build", type=Path)
    parsers["seal-s22"].add_argument("--archive-verifier-sha256")
    for name in ("initial-active-seconds", "renewed-active-seconds", "approval-active-seconds"):
        parsers["seal-s22"].add_argument("--" + name, type=int, required=True)
    parsers["fund-s22"].add_argument("--share-sha256", required=True)
    for name in ("join-s22", "renew-s22", "finish-s22"):
        parsers[name].add_argument("--warm", type=Path, required=True)
        parsers[name].add_argument("--sha256", required=True)
    parsers["renew-s22"].add_argument("--valid-until", type=int)
    parsers["resume-receipt-s22"].add_argument("--helper-build", required=True, type=Path)
    parsers["resume-receipt-s22"].add_argument("--helper-sha256", required=True)
    parsers["plans-s22"].add_argument("--lane", choices=PHASES, required=True)
    parsers["plans-s22"].add_argument("--prior", type=Path)
    parsers["plans-s22"].add_argument("--prior-sha256")
    parsers["exchange-s22"].add_argument("evidence", type=Path)
    parsers["exchange-s22"].add_argument("--lane", choices=("initial", "renewed", "cold"), required=True)


class Journey(s20.Journey):
    def check_initial_peer_term(self, package):
        need(package["valid_until"] == self.origin + PAYER_SECONDS > self.initial_until,
             "S22_AUTHENTICATED_LONGER_ORIGINAL_PEER_TERM")

    def stage_initial_funding(self, share_pin):
        staged = self.peer_job("stage-initial-funding")
        self.join_actor(staged, "stage-initial-funding", self.peer, self.tick_initial)
        self.check_writer(self.root / "custody/p/account")
        observation_path = self.root / "s22-initial-funding-mandate.json"
        observation = json.loads(self.owner.owner_file(observation_path, 65536))
        mandate = observation["mandate"]
        body = self.owner.owner_file(self.root / "s22-initial-funding-mandate.body", 32768)
        permit = read_json(self.root / "admission/live-authorization.json")
        owners = permit["pndr_binding"]["owners"]
        need(observation["schema"] == "cec-wallet-gui-s22-staged-funding-v1"
             and observation["body_sha256"] == hashlib.sha256(body).hexdigest()
             and mandate["schema"] == "cec-wallet-gui-s22-initial-funding-v1"
             and body.startswith(FUNDING_TAG) and json.loads(body[len(FUNDING_TAG):]) == mandate
             and bytes(mandate["selection"]).hex() == self.expected
             and bytes(mandate["installation"]).hex() == self.owner.digest(self.installation)
             and bytes(mandate["p_owner"]).hex() == owners[0]["owner_key_hex"]
             and bytes(mandate["q_destination"]).hex() == owners[1]["owner_key_hex"] == self.setup[32:64].hex()
             and bytes(mandate["p_original"]).hex()
                 == self.owner.digest(self.root / "p/original") == self.owner.digest(self.root / "w/p/original")
             and bytes(mandate["q_root"]).hex() == self.setup[96:128].hex()
             and bytes(mandate["q_package"]).hex() == share_pin
             and [bytes(part).hex() for part in mandate["context"]] == [permit[name] for name in
                  ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex")]
             and mandate["origin"] == self.origin
             and mandate["required_until"] == self.initial_until
             and mandate["payer_until"] == self.origin + PAYER_SECONDS
             and self.origin <= int(time.time()) < mandate["required_until"]
             < mandate["payer_until"] < self.storage_ceiling
             and (mandate["principal"], mandate["fee"]) == (50, 1)
             and not (self.root / "peer-incoming-original.json").exists()
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S22_ONLY_EXACT_INITIAL_FUNDING_MANDATE")
        signature = self.root / "s22-initial-funding-mandate.signature"
        self.owner.stable_publish(signature, self.owner.sign(self.key, body))
        self.owner.verify_signature(self.key, body, signature)

    def start_initial_funding(self, share_pin):
        self.stage_initial_funding(share_pin)
        return self.peer_job("fund-installed")

    def pay_renewed(self, term, funding, tick):
        copied = self.expect(self.exchange / RENEWED_COPY, tick)
        package = self.exchange / RENEWED_SHARE
        package_sha = s20.record_digest(self.owner, package, 32768)
        payer_until = self.origin + PAYER_SECONDS
        need(copied == {"recipient_package_sha256": package_sha}
             and package_sha != s20.record_digest(self.owner, self.exchange / ORIGINAL_SHARE, 32768)
             and self.term_pin and term["not_before"] <= int(time.time()) < payer_until <= term["valid_until"]
             < self.storage_ceiling
             and not (self.root / "peer-renewed-original.json").exists()
             and self.history.monetary_counts() == self.owner.s07.expected_counters(0),
             "S22_EXACT_RENEWED_COPY_AND_CURRENT_FULL_PAYER_TERM")
        self.check_budget(self.record / "s22-approval-headroom.json", self.purpose["approval_active_seconds"],
                          payer_until, self.cut(tick))
        payer = self.peer_job("pay-renewed", package_sha, self.term_pin.hex(), term["valid_until"])
        def payer_tick():
            tick()
            need(payer.poll() is None, "S22_PAYER_EXIT_BEFORE_EXACT_RENEWED_APPROVAL")
        try:
            authority_path = self.root / "s22-payer-renewed-authority.json"
            authority = self.expect(authority_path, payer_tick)
            review_path = self.root / "peer-renewed-review.json"
            review = read_json(review_path)
            initial = read_json(self.root / "s22-payer-initial-authority.json")
            initial_mandate = read_json(self.root / "s22-initial-funding-mandate.json")["mandate"]
            current = int(time.time())
            need(authority["schema"] == "cec-wallet-gui-s22-payer-renewed-authority-v1"
                 and authority["saved_payer_original"] == initial["saved_payer_original"]
                 and authority["original"] == review["command_id"]
                 and re.fullmatch(r"[a-f0-9]{32}", review["command_id"]) is not None
                 and review["command_id"] != bytes(initial_mandate["original"]).hex()
                 and authority["native_review_sha256"] == s20.record_digest(self.owner, review_path, 65536)
                 and authority["copied_package_sha256"] == package_sha
                 and authority["original_package_sha256"] == bytes(initial_mandate["q_package"]).hex()
                 and authority["term_proposal_sha256"] == self.term_pin.hex()
                 and review["disposition"] == "confirm" and review["request_id"] is None
                 and review["recipient_root_hex"] == bytes(initial_mandate["q_root"]).hex()
                 and review["recipient_destination_hex"] == term["owner_q"]
                 and review["recipient_bundle_hex"] == authority["recipient_bundle_id"]
                 and review["recipient_bundle_hex"] != bytes(initial_mandate["q_bundle"]).hex()
                 and review["recipient_policy_commitment_hex"] == authority["recipient_policy_commitment"]
                 and review["recipient_bundle_generation"] == authority["recipient_policy_generation"] == 2
                 and review["sender_bundle_hex"] == bytes(initial_mandate["p_change_bundle"]).hex()
                 and review["sender_policy_commitment_hex"] == bytes(initial_mandate["p_change_policy"]).hex()
                 and review["sender_bundle_generation"] == 1
                 and (review["payment"]["atoms"], review["cec_fee"]["atoms"], review["total_cec_funding"]["atoms"])
                     == ("10", "1", "11")
                 and not review["recipient_message"]
                 and current < min(review["quote_valid_until"], review["plan_valid_until"])
                 and review["sender_valid_until"] == authority["payer_valid_until"]
                     == authority["effective_required_until"] == payer_until
                 and payer_until <= review["recipient_valid_until"] == authority["recipient_valid_until"]
                     == term["valid_until"] < authority["provider_ceiling"] <= self.storage_ceiling
                 and not (self.root / "peer-renewed-original.json").exists(),
                 "S22_EXACT_NATIVE_REVIEW_AND_CURRENT_ORIGINAL_PAYER_AUTHORITY")
            self.check_budget(self.record / "s22-approval-ready-headroom.json", self.purpose["approval_active_seconds"],
                              payer_until, self.cut(payer_tick))
            need(int(time.time()) < min(review["quote_valid_until"], review["plan_valid_until"])
                 and s20.record_digest(self.owner, review_path, 65536) == authority["native_review_sha256"]
                 and self.owner.digest(package) == package_sha
                 and not (self.root / "peer-renewed-original.json").exists(),
                 "S22_EXACT_CURRENT_INDEPENDENT_PAYER_APPROVAL")
            write_json(self.root / "s22-payer-renewed-approval.json", {
                "schema": "cec-wallet-gui-s22-payer-renewed-approval-v1",
                "selection_sha256": self.expected,
                "original": authority["original"],
                "native_review_sha256": authority["native_review_sha256"],
                "copied_package_sha256": package_sha,
                "term_proposal_sha256": self.term_pin.hex(),
            })
            self.join_actor(payer, "pay-renewed", self.peer, tick)
        finally:
            if payer.poll() is None:
                self.owner.s13_setup.shut_down(payer, self.peer)
        self.check_writer(self.root / "custody/p/account")
        original = read_json(self.root / "peer-renewed-original.json")
        release = read_json(self.root / "peer-renewed-released.json")
        candidate = release["candidate"]
        need(release["schema"] == "cec-wallet-gui-s22-payer-released-v1"
             and all(release[name] == value for name, value in original.items())
             and original["recipient_package_sha256"] == package_sha
             and s20.HEX256.fullmatch(candidate)
             and (release["principal"], release["fee"]) == (10, 1)
             and release["owner_submission_receipt_retained"] and release["proof_dispatched"]
             and release["initial_protection"] == "established",
             "S22_EXACT_PAYER_RELEASE_BEFORE_JOIN_INDEPENDENT_SIGNED_OBSERVATION")
        while True:
            tick()
            included = self.owner.included_height(self.history, candidate)
            if type(included) is int and self.history.last > included:
                break
            time.sleep(s20.SOCKET_WAIT)
        args = (original["original"], original["request_sha256"], included, package_sha)
        self.join_actor(self.peer_job("reconcile-released", *args), "reconcile-released", self.peer, tick)
        self.join_actor(self.peer_job("reconcile-payer-history", *args), "reconcile-payer-history", self.peer, tick)
        self.check_writer(self.root / "custody/p/account")
        observation = self.root / "peer-renewed-stopped-observation.json"
        retained = read_json(observation)
        settlement = read_json(self.root / "peer-renewed-settlement.json")
        renewed = settlement["candidate"]
        height = settlement["height"]
        need(all(retained[name] == value for name, value in original.items())
             and original["recipient_package_sha256"] == package_sha
             and self.owner.included_height(self.history, renewed) == height
             and height > funding["height"]
             and height < self.history.last
             and retained["proof_dispatched"] and retained["initial_protection"] == "established"
             and (retained["principal"], retained["fee"]) == (settlement["principal"], settlement["fee"]) == (10, 1)
             and renewed == retained["candidate"] != funding["candidate"]
             and settlement["signed_successor"] == height + 1
             and settlement["signed_successor_hash"] == self.history.checkpoint_hash(height + 1)
             and self.history.monetary_counts() == self.owner.s07.expected_counters(1),
             "S22_ONE_NEW_SETTLED_RENEWED_PAYER_ORIGINAL")
        self.join_actor(self.peer_job("audit", funding["candidate"], renewed, custody=None),
                        "audit", self.peer, tick)
        audit = self.root / "s18-signed-accounting.json"
        ledger = read_json(audit)
        first, second = ledger["payments"]
        need(first["candidate"] == funding["candidate"] and second["candidate"] == renewed
             and first["height"] == funding["height"] and second["height"] == height
             and second["signed_successor_height"] == height + 1
             and second["signed_successor_hash"] == settlement["signed_successor_hash"]
             and second["commitments"][settlement["output_index"]] == settlement["recipient_commitment"]
             and ledger["funded_fee_atoms"] == "2" and ledger["residual_fee_holding_atoms"] == "0",
             "S22_INDEPENDENT_SIGNED_TWO_EFFECT_ACCOUNTING")
        observed = {"schema": "cec-wallet-gui-s22-renewed-observed-v1", "candidate": renewed, "height": height,
                    "successor_height": height + 1, "original_id": original["original"],
                    "request_sha256": original["request_sha256"], "recipient_package_sha256": package_sha,
                    "principal": settlement["principal"], "fee": settlement["fee"],
                    "output_index": settlement["output_index"], "audit_sha256": self.owner.digest(audit),
                    "stopped_observation_sha256": self.owner.digest(observation)}
        write_json(self.exchange / FINAL, observed)
        return observed

    def close_and_verify(self, cutoff, funding, observed, tick, *, active_admissions=1):
        request = self.expect(self.record / "cold-audit-request.json", tick)
        desktop = self.verify_handshake(request)
        self.check_writer(self.root / "custody/p/account")
        self.check_original_provider(cutoff)
        joined_head = self.history.last
        while self.history.last <= joined_head:
            tick()
            time.sleep(s20.SOCKET_WAIT)
        cut = self.cut(tick)
        signed_height = cut["signed_through"]
        signed_hash = self.history.checkpoint_hash(signed_height)
        need(signed_height > observed["successor_height"], "S22_FINAL_SIGNED_RECEIPT_ANCESTRY")
        self.join_actor(self.peer_job("installed-receipt-audit", signed_height, signed_hash, custody="installed"),
                        "installed-receipt-audit", self.peer, tick)
        self.check_writer(self.root / "desktop/source/account")
        counters = self.history.monetary_counts()
        need(counters == self.owner.s07.expected_counters(active_admissions), "S22_EXACT_CURRENT_PROCESS_ADMISSIONS")
        terminal = self.history.last
        stopped = self.history.run.stop()
        need(stopped["status"] == "STOPPED" and stopped["history_preserved"]
             and stopped["run_id"] == cutoff["native_run_id"]
             and all(not self.history.run.check_process(row) for row in self.history.run.processes()),
             "S22_FINAL_NATIVE_SIGNER_JOIN")
        write_json(self.record / "final-native-stop.json", stopped)
        replay_path, final = self.replay(terminal - 1, "s22-independent-final-stopped-replay")
        records = final["monetary_records"]
        q_audit = self.root / "s22-installed-receipt-accounting.json"
        p_audit = self.root / "s22-payer-renewed-stopped-accounting.json"
        p_initial_audit = self.root / "s22-payer-initial-stopped-accounting.json"
        q, p_initial, p = (read_json(path) for path in (q_audit, p_initial_audit, p_audit))
        need(final["operation_count"] == 2 and len(records) == 2
             and [row["transaction"] for row in records] == [funding["candidate"], observed["candidate"]]
             and [row["height"] for row in records] == [funding["height"], observed["height"]]
             and all(row["fee"] == 1 for row in records)
             and q["owned_imports"] == 2 and q["held_atoms"] == 60 and q["reserved_atoms"] == 0
             and p_initial["remainder_atoms"] == p["opening_atoms"]
             and p_initial["opening_atoms"] - p["remainder_atoms"] == q["held_atoms"] + sum(row["fee"] for row in records)
             and p_initial["reserved_atoms"] == p["reserved_atoms"] == 0,
             "S22_STOPPED_SIGNED_AND_NATIVE_CONSERVATION")
        write_json(self.record / "final-journey.json", {
            "schema": "cec-wallet-gui-s22-controller-final-v1", "result": "PASS",
            "cold_desktop": desktop, "prior_process_counters": cutoff["monetary_counters"],
            "renewed_process_counters": counters, "signed_through": terminal,
            "final_stopped_replay_sha256": self.owner.digest(replay_path),
            "signed_accounting_sha256": observed["audit_sha256"],
            "installed_accounting_sha256": self.owner.digest(q_audit),
            "initial_payer_accounting_sha256": self.owner.digest(p_initial_audit),
            "payer_accounting_sha256": self.owner.digest(p_audit),
            "renewed_observation_sha256": self.owner.digest(self.exchange / FINAL),
            "final_process_registry_sha256": self.owner.digest(self.native / "processes.json"),
        })

    def run(self):
        horizon, stopped, signed, effect, funding = self.initial_funding()
        cutoff = self.expiry(horizon)
        term, _ = self.start_renewal(horizon, cutoff, stopped, signed, effect, funding)
        tick = self.renewed_tick(term)
        observed = self.pay_renewed(term, funding, tick)
        self.close_and_verify(cutoff, funding, observed, tick)


def run_journey(owner, selected, expected, ctl, lab, runner, history, handover,
                provider, peer, peer_job, installation, key, setup, tick):
    term = initial_installation(owner, selected, installation)
    try:
        return Journey(owner, selected, expected, ctl, lab, runner, history, handover, provider,
                       peer, peer_job, installation, key, setup, tick, installation_term=term).run()
    except s20.StopRequested:
        return
