"""Exact fixture selection and financial observations for installed recovery."""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from cec_artifacts import Store, need, read_json, write_json
from wallet_gui_s23 import CLOSURE_SECONDS, FUNDING_SECONDS
from wallet_gui_s22 import FUNDING_TAG


ROOT = Path("/run/user/1000/cec-t25")
BINDING = "cec-wallet-gui-s25-installed-recovery-binding-v1"
AUTHORIZATION = "cec-wallet-gui-s25-installed-recovery-local-network-authorization-v1"
HISTORY_SCHEMA = "cec-wallet-gui-s25-installed-recovery-history-source-v1"
PROFILE = "wallet-gui-s25-installed-recovery-local-v1"
SELECTION = "cec-wallet-gui-s25-installed-recovery-selection-v1"
BACKING = re.compile(r"gui-s25-r1-(?:0[1-9]|[1-9][0-9]+)")
REATTACH = re.compile(r"s25-setup-reattach-(?:0[1-9]|[1-9][0-9]+)")
PRIVATE_DIRECTORY_MOUNTS = ("recovery-inputs", "trust", "protected-worker", "ipc")
RETAINED_ROLE_SELECTION = "e30df8d7ed394abb9c852f8e73c02e2a8a9b3ed5255facdb96eafafa5a0bb303"
INITIAL_SECONDS = 1800
SERVICE_SECONDS = 3600
TIMING = {"block_seconds": 12, "epoch_blocks": 5, "trust_seconds": 500, "terminal_height": 255}
NATIVE_ARTIFACTS = {
    "node": "cec-node",
    "wallet": "cec-wallet",
    "generator": "cec-lab",
    "verifier": "pndr-archive-verifier",
    "setup": "send_financial",
    "archive": "s17-archive-owner",
    "coordinator": "s17-coordinator",
    "initial_receiver": "s17-coordinator",
    "receiver_archive_opener": "s17-archive-owner",
}
RECOVERY_TOOLS = {
    "crypto": "f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9",
    "scopes": "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46",
}
CONTROLLER_ONLY = {"scripts/cec-lab", "scripts/wallet-gui-s18-live.py", "scripts/wallet_gui_s25.py"}
SETUP_ONLY = {
    "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs",
    "crates/cec-wallet/examples/send_financial/gui_s18_accounting.rs",
    "crates/cec-wallet/examples/send_financial/fee_fixture.rs",
}
RESTORED_COMPILED_INPUTS = {"crates/cec-wallet/src/s03_financial_fixture.rs"}
TEST_ONLY_MARKERS = {
    "crates/cec-wallet/src/dpos_genesis.rs":
        b"        fn gui_s25_genesis_funds_only_independent_payer_and_never_installed_q() {",
    "experiments/pndr-private/src/bin/s17-archive-owner.rs":
        b"    fn w03_s06_offline_route_only_opens_original_factors_within_one_root() {",
}


def is_selected(selection):
    return selection.get("qualification", {}).get("schema") == SELECTION


def is_reattach(name):
    return name is not None and REATTACH.fullmatch(name) is not None


def activate(owner):
    owner.ROOT = ROOT
    owner.NATIVE = ROOT / "native"
    owner.HISTORY = ROOT / "history"
    owner.BINDING = BINDING
    owner.AUTHORIZATION = AUTHORIZATION
    owner.PROJECTION = Path("/tmp/s25-socket-projection")


def initial_action_seconds(owner, selected):
    purpose = selected["qualification"]
    need(is_selected(selected) and purpose["timing"] == TIMING
         and purpose["initial_action_seconds"] == INITIAL_SECONDS
         and purpose["payer_action_seconds"] == SERVICE_SECONDS
         and selected["installation_schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and selected["funded_seconds"] == owner.WINDOW == SERVICE_SECONDS,
         "S25_EXACT_INSTALLED_AND_RECOVERY_SERVICE_TERMS")
    return INITIAL_SECONDS


def initial_installation(owner, selected, path):
    seconds = initial_action_seconds(owner, selected)
    value = read_json(path)
    origin, until = value["clock_seconds"], value["funded_until"]
    need(value["schema"] == owner.INITIAL_INSTALLATION_SCHEMA
         and value["initial_action_seconds"] == seconds
         and type(origin) is int and type(until) is int and until == origin + seconds,
         "S25_EXACT_SIGNED_ORIGINAL_INSTALLATION")
    return origin, until


def bind_recovery(binding, selected):
    binding["restored_owner_root"] = str(ROOT / "desktop/destination/recovered")
    binding["workers"]["current_discovery"] = {
        **selected["initial_receiver_worker"], "abi": "pndr-current-discovery-request-file-v1",
    }
    binding["recovery_workers"] = {
        "receiver_archive_opener": {
            **selected["qualification"]["receiver_archive_opener"], "abi": "pndr-s17-archive-request-file-v1",
        },
        "history_helper": {
            **selected["history_helper"], "abi": "cec-native-history-observer-stdio-v1",
        },
    }


def check_compiled_source(owner, source, *, role=None):
    head, tree = source["head"], source["tree"]
    need(owner.git("rev-parse", head + "^{tree}") == tree and owner.git("merge-base", head, "HEAD") == head,
         "S25_EXACT_COMPILED_SOURCE_ANCESTOR")
    changed = set(owner.git("diff", "--name-only", head, "HEAD").splitlines())
    setup_changes = changed & SETUP_ONLY
    need(role != "setup" or not setup_changes, "S25_RECOMPILED_CHANGED_SETUP_ROLE")
    touched = changed - CONTROLLER_ONLY - SETUP_ONLY
    need(touched <= TEST_ONLY_MARKERS.keys(), "S25_ONLY_REVIEWED_CONTROLLER_OR_TEST_SUCCESSORS")
    def outside_test(data, marker):
        prefix, test = data.split(marker, 1)
        following = marker[:len(marker) - len(marker.lstrip())] + b"#[test]"
        _, after = test.split(following, 1)
        return prefix, after

    for path in touched:
        old = subprocess.check_output(["git", "show", f"{head}:{path}"], cwd=owner.SOURCE)
        source_bytes = (owner.SOURCE / path).read_bytes()
        marker = TEST_ONLY_MARKERS[path]
        need(outside_test(old, marker) == outside_test(source_bytes, marker),
             "S25_ONLY_SELECTED_TEST_FUNCTION_CHANGED")
    exact_restored = {}
    for path in RESTORED_COMPILED_INPUTS:
        compiled_digest = owner.git_file_digest(head, path)
        need(owner.digest(owner.SOURCE / path) == compiled_digest, "S25_EXACT_RESTORED_COMPILED_INPUT")
        exact_restored[path] = compiled_digest
    return ({**exact_restored, **{path: owner.git_file_digest(head, path) for path in touched}}, setup_changes)


def check_selection(owner, selected, build):
    initial_action_seconds(owner, selected)
    purpose = selected["qualification"]
    backing = Path(purpose["backing"])
    source = build["provenance"]["source"]
    need(backing.resolve() == backing and backing.parent == owner.SOURCE / ".local"
         and BACKING.fullmatch(backing.name)
         and purpose["controller_sha256"] == owner.digest(Path(__file__))
         and purpose["retained_role_selection_sha256"] == RETAINED_ROLE_SELECTION
         and selected["source"] == source
         and build["provenance"]["resource_policy_sha256"] == owner.digest(owner.RESOURCE)
         and build["provenance"]["guard_candidate_sha256"] == owner.digest(owner.GUARD),
         "S25_EXACT_CONTROLLER_SOURCE_AND_BACKING")
    roles = build["provenance"]["frozen_roles"]
    for name, pin in (
        ("setup", selected["executable"]), ("wallet", selected["wallet"]),
        ("archive", selected["workers"]["archive"]), ("coordinator", selected["workers"]["coordinator"]),
        ("verifier", selected["workers"]["verifier"]), ("initial_receiver", selected["initial_receiver_worker"]),
        ("receiver_archive_opener", purpose["receiver_archive_opener"]),
    ):
        need(roles[name]["binary_sha256"] == pin["sha256_hex"], "S25_EXACT_EXECUTABLE_ROLE")
    need(selected["workers"]["provider"] == selected["workers"]["coordinator"]
         and len({roles[name]["binary_sha256"] for name in
                  ("archive", "verifier", "receiver_archive_opener", "coordinator", "initial_receiver")}) == 5,
         "S25_DISTINCT_ARCHIVE_AND_REDUCED_RECEIVER_EXECUTION")
    store = Store(selected["artifact_export"], create=False)
    for name, digest in RECOVERY_TOOLS.items():
        need(selected["qualification"]["recovery_tools"][name] ==
             {"path": str(store.verify(digest)), "sha256_hex": digest}, "S25_EXACT_RECOVERY_TOOL")
    need(store.verify(purpose["receiver_archive_opener"]["sha256_hex"])
         == Path(purpose["receiver_archive_opener"]["path"]), "S25_RECEIVER_ARCHIVE_OBJECT")
    app = purpose["ordinary_app"]
    app_path = Path(app["executable"]["path"])
    binding_path = Path(app["binding_path"])
    binding = read_json(binding_path)
    compiled_app = binding["source"]["cec"]
    _, setup_changes = check_compiled_source(owner, {"head": compiled_app["commit"], "tree": compiled_app["tree"]})
    ordinary_inputs = {path.removeprefix("cec/") for path in binding["tracked_input_inventory"] if path.startswith("cec/")}
    need(not (ordinary_inputs & setup_changes), "S25_SETUP_CHANGES_EXCLUDED_FROM_ORDINARY_BUILD")
    need(owner.digest(binding_path) == app["binding_sha256"]
         and owner.digest(app_path) == app["executable"]["sha256_hex"] == binding["artifact_sha256"]
         and app_path.stat().st_mode & 0o777 == 0o500
         and binding["app_artifact"]["features"] == []
         and compiled_app["root"] == str(owner.SOURCE), "S25_EXACT_ORDINARY_BUILD")
    compiled_gui = binding["source"]["gui"]
    gui = owner.SOURCE.parent / "cec-tauri"
    git = lambda *args: subprocess.check_output(["git", "-C", gui, *args], text=True).strip()
    head = compiled_gui["commit"]
    need(compiled_gui["root"] == str(gui) and git("rev-parse", head + "^{tree}") == compiled_gui["tree"]
         and git("merge-base", head, "HEAD") == head
         and set(git("diff", "--name-only", head, "HEAD").splitlines()) <=
             {"scripts/s25-desktop.py", "scripts/s25-prepare.py", "scripts/s25-visible.py", "docs/DEVELOPMENT.md"},
         "S25_EXACT_GUI_RUNTIME_AND_WITNESS_SUCCESSOR")


def seal(owner, args):
    need(owner.digest(args.retained_selection) == RETAINED_ROLE_SELECTION
         and not owner.git("status", "--porcelain", "--untracked-files=no")
         and not args.output.exists() and not args.backing.exists(), "S25_NEW_SEALED_SELECTION")
    previous = read_json(args.retained_selection)
    store = Store(previous["artifact_export"], create=False)
    _, base = store.select(previous["artifact_build"])
    inherited = {role: store.verify(base["roles"][role]["sha256"]) for role in ("engine", "engine_guard", "helper")}
    lab = owner.s13.load("gui_s25_seal_lab", owner.SOURCE / "scripts/cec-lab")
    lab.reviewed_guard_candidate(owner.GUARD, inherited["engine_guard"],
                                 owner.SOURCE / "artifacts/abci-engine-lock.json", dpos_s06=True)
    source = {"head": owner.git("rev-parse", "HEAD"), "tree": owner.git("rev-parse", "HEAD^{tree}"), "dirty_tree": []}
    slots = read_json(args.role_builds)
    need(set(slots) == set(NATIVE_ARTIFACTS), "S25_COMPLETE_NATIVE_BUILD_SET")
    frozen = {}
    for role, artifact in NATIVE_ARTIFACTS.items():
        directory = Path(slots[role])
        compiled_head, compiled_tree = (directory / "cec-source.txt").read_text().splitlines()
        compiled_source = {"head": compiled_head, "tree": compiled_tree}
        verified_test_changes, setup_changes = check_compiled_source(owner, compiled_source, role=role)
        frozen[role] = owner.build_roles(store, directory / "compiler.jsonl", directory,
                                         {artifact: role}, fixture=role == "setup",
                                         compiled_test_inputs=verified_test_changes)[role]
        need(not (setup_changes & frozen[role]["inputs"].keys()), "S25_SETUP_CHANGES_EXCLUDED_FROM_SELECTED_ROLE")
        frozen[role]["compiled_source"] = compiled_source
    def pin(role):
        sha = frozen[role]["binary_sha256"]
        return {"path": str(store.verify(sha)), "sha256_hex": sha}

    workers = {role: previous["workers"][role] for role in ("contact", "envelope", "seal")}
    for role, prior in workers.items():
        need(store.verify(prior["sha256_hex"]) == Path(prior["path"]), f"S25_INHERITED_{role.upper()}_OBJECT")
    workers.update({name: pin(name) for name in ("archive", "coordinator", "verifier")})
    workers["provider"] = workers["coordinator"]
    roles = {**inherited, **{role: Path(pin(role)["path"]) for role in ("node", "wallet", "generator")},
             "driver": owner.SOURCE / "scripts/cec-lab", "artifact_helper": owner.SOURCE / "scripts/cec_artifacts.py"}
    build_id = store.publish_build(roles, {
        "purpose": "Ordinary installed account financial recovery on the isolated S25 chain",
        "source": source, "frozen_roles": frozen, "inherited_build": previous["artifact_build"],
        "inherited_contact_envelope_roles": ["contact", "envelope", "seal"],
        "guard_candidate_sha256": owner.digest(owner.GUARD), "resource_policy_sha256": owner.digest(owner.RESOURCE),
    })
    binding = args.ordinary_app.with_name("artifact-binding.json")
    selected = {
        "schema": owner.SCHEMA, "fixture": str(ROOT), "funded_seconds": SERVICE_SECONDS,
        "source": source, "script_sha256": owner.digest(Path(owner.__file__)),
        "workers": workers, "history_helper": owner.file_pin(inherited["helper"]),
        "executable": pin("setup"), "wallet": pin("wallet"), "artifact_export": str(store.root),
        "artifact_build": build_id, "guard_candidate": str(owner.GUARD),
        "installation_schema": owner.INITIAL_INSTALLATION_SCHEMA, "initial_receiver_worker": pin("initial_receiver"),
        "qualification": {
            "schema": SELECTION, "backing": str(args.backing), "timing": TIMING,
            "initial_action_seconds": INITIAL_SECONDS, "payer_action_seconds": SERVICE_SECONDS,
            "retained_role_selection_sha256": RETAINED_ROLE_SELECTION,
            "controller_sha256": owner.digest(Path(__file__)), "receiver_archive_opener": pin("receiver_archive_opener"),
            "recovery_tools": {name: owner.file_pin(store.verify(digest)) for name, digest in RECOVERY_TOOLS.items()},
            "ordinary_app": {"executable": owner.file_pin(args.ordinary_app), "binding_path": str(binding),
                             "binding_sha256": owner.digest(binding)},
        },
    }
    _, build = store.select(build_id)
    check_selection(owner, selected, build)
    write_json(args.output, selected)
    print(owner.digest(args.output), flush=True)


def check_writer(account):
    with (account / "keyring/writer.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(not (account / "actor.sock").exists(), "S25_NATIVE_WRITER_JOINED")


def previous_setup_record(main, name):
    previous = int(name.rsplit("-", 1)[1]) - 1
    return main / f"s25-setup-reattach-{previous:02}" if previous else main


PAYER_STAGE_FILES = ("s22-initial-funding-mandate.body", "s22-initial-funding-mandate.json")
PAYER_PREPROOF_INPUTS = (
    "peer-incoming-original.json", "peer-incoming-receipt.json", "peer-incoming-review.json",
    "peer-receiving.json", "exchange/receiving-share.bin", "exchange/source-financial-ready.json",
)


def retained_payer_inputs(owner, main):
    need(all((main / name).is_file() for name in PAYER_PREPROOF_INPUTS)
         and not any((main / name).exists() for name in ("peer-incoming-settlement.json", "peer-incoming-continuation-intent.json",
                     "peer-incoming-continuation-receipt.json", "exchange/funded.json",
                     "exchange/source-audit-request.json", "exchange/stop")), "S25_EXACT_UNSETTLED_PAYER_ORIGINAL")
    original = read_json(main / "peer-incoming-original.json")
    receipt = read_json(main / "peer-incoming-receipt.json")
    proof_log = main / "peer-fund-source.log"
    log = owner.owner_file(proof_log, 1 << 20)
    need(re.fullmatch("[0-9a-f]{32}", original["original"])
         and re.fullmatch("[0-9a-f]{64}", original["request_sha256"])
         and original["recipient_package_sha256"] == owner.digest(main / "exchange/receiving-share.bin")
         and receipt["status"] == "accepted"
         and b"PREFLIGHT_BEFORE_DISPATCH event=END status=FAIL class=recovery_guarded" in log
         and b"stage=MARK_DISPATCH" not in log and b"stage=WORKER_HANDOFF_DEADLINE" not in log,
         "S25_RETAINED_ACCEPTED_PAYER_ORIGINAL_WITH_PREPROOF_REFUSAL")
    staged = [(main / name).is_file() for name in PAYER_STAGE_FILES]
    need(staged[0] == staged[1], "S25_COMPLETE_RETAINED_PAYER_STAGE")
    staged_pins = {name: owner.digest(main / name) for name in PAYER_STAGE_FILES} if all(staged) else {}
    return {**{name: owner.digest(main / name) for name in PAYER_PREPROOF_INPUTS}, **staged_pins,
            "prior_preproof_log_sha256": owner.digest(proof_log)}


FUNDED_SOURCE_FILES = (
    *PAYER_PREPROOF_INPUTS, "peer-incoming-continuation-intent.json", "peer-incoming-continuation-receipt.json",
    "peer-incoming-settlement.json", "s25-source-stopped-accounting.json", "exchange/funded.json",
    "exchange/source-funding-joined.json", "exchange/source-audit-request.json", "exchange/source-audited.json",
)


def funded_source_inputs(owner, main):
    exchange = main / "exchange"
    need(not any((exchange / name).exists() for name in (
        "source-backup-joined.json", "recovered-fence-joined.json", "onward-review-staged.json", "held-acknowledgement.json")),
        "S25_JOINED_ORIGINAL_SOURCE_BEFORE_NEW_RECOVERY_ACTIONS")
    original = read_json(main / "peer-incoming-original.json")
    continued = read_json(main / "peer-incoming-continuation-intent.json")
    settled = read_json(main / "peer-incoming-settlement.json")
    funded = read_json(exchange / "funded.json")
    audited = read_json(exchange / "source-audited.json")
    native = read_json(main / "s25-source-stopped-accounting.json")
    joined = read_json(exchange / "source-funding-joined.json")
    need(original["original"] == continued["original"] == settled["original"]
         and original["request_sha256"] == continued["request_sha256"] == settled["request_sha256"]
         and settled["candidate"] == funded["candidate"] == audited["candidate"] == native["funding_candidate"]
         == joined["funding"]["candidate"] and (settled["principal"], settled["fee"]) == (50, 1)
         and funded["audit_sha256"] == owner.digest(main / "peer-incoming-settlement.json")
         and audited["audit_sha256"] == owner.digest(main / "s25-source-stopped-accounting.json")
         and joined["actor_socket_absent"] is True and joined["writer_lock_released"] is True
         and native["retained_payment_approvals"] == native["reserved_atoms"] == 0
         and native["held_atoms"] == 50 and audited["complete_and_empty"] is True,
         "S25_SAME_SIGNED_FUNDED_ORIGINAL_AND_JOINED_SOURCE_AUDIT")
    return {name: owner.digest(main / name) for name in FUNDED_SOURCE_FILES}


def resume_setup(owner, args):
    backing = args.backing.resolve(strict=True)
    need(backing.parent == owner.SOURCE / ".local" and BACKING.fullmatch(backing.name)
         and is_reattach(args.name), "S25_EXACT_VERSIONED_SETUP_REATTACHMENT")
    mounted = read_json(backing / "backing.json")
    main = backing / "main"
    memory = Path("/dev/shm") / f"cec-{backing.name}"
    need(mounted["main"] == str(main) and mounted["memory"] == str(memory)
         and owner.digest(main / "selection.json") == mounted["selection_sha256"],
         "S25_ORIGINAL_BACKING_IDENTITIES")
    previous = previous_setup_record(main, args.name)
    owner.retired_namespace((backing if previous == main else previous) / "namespace.json")
    selected = read_json(main / "selection.json")
    need(is_selected(selected) and selected["qualification"]["backing"] == str(backing),
         "S25_EXACT_RETAINED_INSTALLER_SELECTION")
    stop = read_json(previous / "joined.json")
    effects = int(args.funded_source)
    need(stop["provider_exit"] == 0 and not stop["sockets_remaining"]
         and stop["native_stop_sha256"] == owner.digest(previous / "native-stop.log")
         and read_json(previous / "monetary-counters-after.json") == owner.s07.expected_counters(effects),
         "S25_EXACT_SIGNED_EFFECTS_AND_JOINED_REATTACHMENT")
    payer, funded, stop_sha = None, None, None
    if args.funded_source:
        check_writer(main / "custody/p/account")
        funded = funded_source_inputs(owner, main)
        stop_sha = owner.digest(main / "exchange/stop")
    elif args.retained_payer:
        check_writer(main / "custody/p/account")
        payer = retained_payer_inputs(owner, main)
    else:
        need(not any((main / name).exists() for name in (*PAYER_PREPROOF_INPUTS, "exchange/funded.json", "exchange/stop")),
             "S25_ONLY_UNADMITTED_SETUP_REATTACHMENT")
    check_writer(memory / "desktop/source/account")
    image = args.helper_build / "send_financial"
    store = Store(selected["artifact_export"], create=False)
    head, tree = (args.helper_build / "cec-source.txt").read_text().splitlines()
    need(owner.git("rev-parse", head + "^{tree}") == tree
         and owner.git("merge-base", head, "HEAD") == head
         and set(owner.git("diff", "--name-only", head, "HEAD").splitlines()) <=
             CONTROLLER_ONLY | {"docs/wallet-keys/GUI-HANDOFF.md"}
         and not owner.git("status", "--porcelain", "--untracked-files=no"), "S25_EXACT_REATTACHMENT_HELPER_SOURCE")
    role = owner.build_roles(store, args.helper_build / "compiler.jsonl", args.helper_build,
                             {"send_financial": "setup"}, fixture=True)["setup"]
    helper = owner.file_pin(store.verify(role["binary_sha256"]))
    history = main / "history"
    height = 0
    while (history / f"block-{height + 1}.json").is_file():
        height += 1
        need((history / f"commit-{height}.json").is_file(), "S25_EXACT_STOPPED_SIGNED_HISTORY")
    record = main / args.name
    record.mkdir(mode=0o700)
    install = main / "public-retained/installation.json"
    _, deadline = initial_installation(owner, selected, install)
    need(time.time() < deadline and height >= 11, "S25_ORIGINAL_UNEXPIRED_SETUP_TERM")
    current = read_json(history / f"block-{height}.json")
    receipt = {
        "schema": "cec-wallet-gui-s25-setup-reattach-selection-v1",
        "setup_selection_sha256": mounted["selection_sha256"], "installation_sha256": owner.digest(install),
        "original_setup_handoff_sha256": owner.setup_snapshot(memory),
        "provider_plan_sha256": owner.digest(main / "provider-setup-plan"),
        "original_service_sha256": owner.provider_snapshot(main, memory),
        "original_q_admission_sha256": owner.admission_snapshot(main, memory),
        "original_stopped_sha256": owner.digest(previous / "joined.json"),
        "prior_signed_height": height, "prior_signed_hash": current.get("result", current)["block_id"]["hash"].lower(),
        "native_run_id": read_json(main / "native/manifest.json")["run_id"],
        "peer_executable": helper, "compiled_source": {"head": head, "tree": tree}, "compiled_role": role,
        **({"retained_payer_inputs": payer} if payer is not None else {}),
        **({"funded_source_inputs": funded, "prior_stop_request_sha256": stop_sha} if funded is not None else {}),
    }
    need(owner.digest(image) == helper["sha256_hex"], "S25_EXACT_REATTACHMENT_FROZEN_HELPER")
    write_json(record / "selection.json", receipt)
    if funded is not None:
        (main / "exchange/stop").rename(record / "prior-stop-request.json")
    return owner.launch_namespace(backing, main, memory, selected, mounted["selection_sha256"], record=record)


def verify_reattach(owner, retained, expected, name):
    helper = Path(retained["peer_executable"]["path"])
    previous = previous_setup_record(ROOT, name)
    need(retained["schema"] == "cec-wallet-gui-s25-setup-reattach-selection-v1"
         and retained["setup_selection_sha256"] == expected
         and retained["original_stopped_sha256"] == owner.digest(previous / "joined.json")
         and retained["original_service_sha256"] == owner.provider_snapshot(ROOT, ROOT)
         and retained["original_q_admission_sha256"] == owner.admission_snapshot(ROOT, ROOT)
         and read_json(previous / "monetary-counters-after.json") == owner.s07.expected_counters(int("funded_source_inputs" in retained))
         and helper.is_file() and owner.digest(helper) == retained["peer_executable"]["sha256_hex"],
         "S25_REATTACHMENT_BINDS_ORIGINAL_STOPPED_WRITER_AND_PEERS")
    if "retained_payer_inputs" in retained:
        need(retained["retained_payer_inputs"] == retained_payer_inputs(owner, ROOT),
             "S25_SAME_PREPROOF_ORIGINAL_AND_RECEIVING_PACKAGE_AFTER_REATTACHMENT")
        check_writer(ROOT / "custody/p/account")
    if "funded_source_inputs" in retained:
        need(retained["funded_source_inputs"] == funded_source_inputs(owner, ROOT)
             and retained["prior_stop_request_sha256"] == owner.digest(ROOT / name / "prior-stop-request.json"),
             "S25_SAME_JOINED_FUNDED_SOURCE_AFTER_REATTACHMENT")
        check_writer(ROOT / "desktop/source/account")
        check_writer(ROOT / "custody/p/account")
    return helper


def record_headroom(owner, history, handover, name, action_until, action_seconds, chain_seconds):
    while not handover.tick():
        need(time.time() + action_seconds < action_until
             and not (ROOT / "exchange/stop").exists(), "S25_CURRENT_FINANCIAL_HANDOVER")
        time.sleep(0.25)
    now = int(time.time())
    height = history.last
    available = (TIMING["terminal_height"] - height - 1) * TIMING["block_seconds"]
    source_free = shutil.disk_usage(ROOT / "desktop").free
    destination_free = shutil.disk_usage(ROOT / "recovered-backing").free
    need(available >= chain_seconds and action_until - now >= action_seconds
         and min(source_free, destination_free) >= 17_933_074_432, "S25_SIGNED_TERM_AND_STORAGE_HEADROOM")
    owner.publish(ROOT / name, {
        "verified_height": height, "native_tip": history.checkpoint_hash(height), "sampled_unix": now,
        "terminal_height": TIMING["terminal_height"], "estimated_signed_seconds": available,
        "action_valid_until": action_until, "action_seconds_required": action_seconds,
        "signed_seconds_required": chain_seconds, "source_available_bytes": source_free,
        "destination_available_bytes": destination_free,
    })


def recovered_auditor(owner, selected, selection, peer_image):
    native, trust = ROOT / "native", ROOT / "trust"
    operational = read_json(trust / "operational-cold.json")
    live_authorization = ROOT / "admission/live-authorization.json"
    release = operational["runtime"]["release"]
    need(release["mode"] == "local" and release["authorization"] == owner.file_pin(live_authorization),
         "S25_EXACT_PUBLIC_RECOVERED_AUTHORIZATION_FOR_STOPPED_AUDIT")
    files = [
        ROOT / "selection.json", ROOT / "clock", ROOT / "history", ROOT / "funding-origin",
        ROOT / "s25-source-stopped-accounting.json",
        native / "profile", native / "engine-genesis.json",
        native / "bin/cec-engine-observer",
        trust / "operational-cold.json", trust / "source-financial-writer.json",
        trust / "source-catalog-current.json", trust / "recovered-audit-password", selection,
        *(ROOT / "q" / name for name in ("c.sock", "sa/m.sock", "sb/m.sock")),
    ]
    permit = read_json(live_authorization)
    files += [Path(node["engine_config_path"]) for node in permit["nodes"]]
    for path in tuple(files):
        if path.name == "config.toml":
            files.append(path.with_name("genesis.json"))
    scratch = trust / "recovered-audit-scratch"
    scratch.mkdir(mode=0o700)
    result = ROOT / "s25-recovered-stopped-accounting.json"
    output = trust / "recovered-audit-output"
    output.mkdir(mode=0o700)
    command = ["/usr/bin/bwrap", "--die-with-parent", "--clearenv", "--new-session",
               "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr",
               "--setenv", "PATH", "/usr/sbin:/usr/bin", "--setenv", "RAYON_NUM_THREADS", "4",
               "--perms", "0700", "--dir", str(ROOT)]
    for path in ("/bin", "/sbin", "/lib", "/lib64"):
        command += ["--symlink", os.readlink(path), path]
    for path in ("/etc/ld.so.cache", "/etc/passwd", "/etc/group", "/etc/localtime"):
        command += ["--ro-bind", path, path]
    worker_set = [owner.file_pin(peer_image), selected["history_helper"], *selected["workers"].values(),
                  selected["initial_receiver_worker"], selected["qualification"]["receiver_archive_opener"],
                  *selected["qualification"]["recovery_tools"].values()]
    files += sorted({Path(pin["path"]) for pin in worker_set})
    parents = {parent for path in [*files, ROOT / "desktop/destination", scratch, output]
               for parent in path.parents if parent != ROOT and parent.is_relative_to(ROOT)}
    for parent in sorted(parents, key=lambda path: (len(path.parts), path)):
        command += ["--perms", "0700", "--dir", str(parent)]
    for path in files:
        command += ["--ro-bind", str(path), str(path)]
    # The auditor gets the pinned public owner context without the source
    # admission directory, private state or the obsolete writer route.
    command += ["--ro-bind", str(live_authorization), str(native / "pndr-local-authorization.json")]
    for path in (scratch, output):
        command += ["--bind", str(path), str(path)]
    command += ["--bind", str(ROOT / "recovered-backing/destination"), str(ROOT / "desktop/destination")]
    # The helper writes its evidence in the isolated root. Bind a fresh output
    # directory at a separate path and move the one checked record out with a
    # local shell after the owning read completes.
    script = '[[ ! -e $6 && ! -e $7 && ! -e $8 ]] && "$1" "$2" --phase gui-s25-recovered-audit "$3" && /usr/bin/mv -- "$4" "$5"'
    backing = Path(selected["qualification"]["backing"])
    tmpfs = Path("/dev/shm") / f"cec-{backing.name}"
    with (ROOT / "recovered-audit.log").open("xb") as log:
        child = subprocess.Popen([*command, "--", "/usr/bin/bash", "-ec", script, "s25", str(peer_image),
                                  str(ROOT / "selection.json"), owner.digest(selection), str(result),
                                  str(output / result.name), str(backing), str(tmpfs), str(owner.PROJECTION)],
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    return child, output / result.name


def publish_operational(owner, selected, peer, setup, pin, phase):
    trust = ROOT / "trust"
    live_authorization = ROOT / "admission/live-authorization.json"
    permit = read_json(live_authorization)
    projection = read_json(trust / "source-recovery-public-projection.json")
    account = projection["account"]
    change = owner.file_pin(trust / "change-bundle")
    receiver = owner.file_pin(trust / "receiver-endpoint-evidence")
    need(projection["installation_sha256"] == owner.digest(ROOT / "public-retained/installation.json")
         and projection["change_bundle_sha256"] == change["sha256_hex"]
         and projection["receiver_endpoint_evidence_sha256"] == receiver["sha256_hex"]
         and account["receive_root_hex"] == setup[96:128].hex()
         and account["change_root_hex"] == setup[128:160].hex()
         and time.time() < account["required_until"],
         "S25_CHECKED_ORIGINAL_CARD_AND_RECOVERY_ADJUNCTS")
    destination = ROOT / "desktop/destination/recovered"
    inputs = destination / "original-inputs"
    def pre_restore(name):
        return {"path": str(inputs / name), "sha256_hex": "00" * 32}

    runtime = read_json(ROOT / "admission/runtime.json")
    endpoint = ROOT / "q"
    recipient_key = owner.file_pin(ROOT / "w/p/receive-key.cipher")
    runtime.update({
        "owner_root": str(destination), "wallet_directory": str(destination / "wallet"),
        "keyring_directory": str(destination / "keyring"), "socket": str(ROOT / "ipc/recovered-q.sock"),
        "history_blocks": str(destination / "history-cache"), "public_pages": str(destination / "public-pages"),
        "history_target": None,
    })
    runtime["services"].update({
        "current_local_plan": None, "original": pre_restore("original"),
        "receive_enrollment": pre_restore("enrollment"), "writer_context": pre_restore("writer-context"),
        "recovery_backend": pre_restore("software-backend"), "sender_key_cipher": pre_restore("change-key-cipher"),
        "discovery_original": pre_restore("receive-discovery"), "discovery_key_cipher": pre_restore("receive-key-cipher"),
        "required_until": account["required_until"],
        "recipients": {recipient_key["sha256_hex"]: {
            "enrollment": owner.file_pin(endpoint / "routes" / recipient_key["sha256_hex"] / "enrollment"),
            "key_cipher": recipient_key,
        }},
    })
    chain_trust = {"pin": owner.file_pin(pin), "guard": str(trust / "recovered-q-guard"),
                   "history": str(ROOT / "history")}
    if phase in ("resume", "cold"):
        manifest = read_json(trust / "operational-restore.json")
        manifest.update({"companion_opener": None, "receiver_endpoint_evidence": None,
                         "receiver_archive_opener": None, "chain_trust": chain_trust})
    else:
        manifest = {
            "schema": "peerlync-recovery-operational-v1",
            "catalog_endpoints": [str(endpoint / domain / "m.sock") for domain in ("sa", "sb")],
            "companion_opener": str(ROOT / "saved-material/opener/identity"),
            "account": account, "restore_operation_hex": secrets.token_hex(32),
            "restore_destination": str(destination), "coordinator": str(endpoint / "c.sock"), "clock": str(ROOT / "clock"),
            **{field: selected["workers"][role] for field, role in
               (("archive", "archive"), ("archive_verifier", "verifier"), ("envelope_worker", "envelope"),
                ("provider_worker", "provider"))},
            "history_helper": selected["history_helper"], "engine_genesis": runtime["engine_genesis"],
            "receiver_endpoint_evidence": receiver, "receiver_archive_opener": selected["qualification"]["receiver_archive_opener"],
            "runtime": runtime, "recipient_root_hex": peer["contact_root"],
            "recipient_bundle": owner.file_pin(trust / "recipient-bundle"), "change_bundle": change,
            "chain_trust": chain_trust,
        }
    path = trust / f"operational-{phase}.json"
    owner.publish(path, manifest, mode=0o400)
    context = [permit[name] for name in ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex")]
    owner.publish(ROOT / "exchange" / f"native-{phase}-ready.json", {
        "schema": "cec-wallet-gui-s25-operational-ready-v1", "operational": owner.file_pin(path),
        "chain_height": read_json(pin)["header_height"], "context": context, "valid_until": account["required_until"],
        "source_catalog_sha256": owner.digest(trust / "source-catalog-current.json"),
    })


def sign_payer_horizon(owner, history, expected, installation, issuer, setup, retained):
    staged = read_json(ROOT / "s22-initial-funding-mandate.json")
    plan = staged["mandate"]
    body = owner.owner_file(ROOT / "s22-initial-funding-mandate.body", 32768)
    permit = read_json(ROOT / "admission/live-authorization.json")
    p, q, _ = permit["pndr_binding"]["owners"]
    selected_install = read_json(installation)
    origin = selected_install["clock_seconds"]
    share = owner.digest(ROOT / "exchange/receiving-share.bin")
    need(staged["schema"] == "cec-wallet-gui-s22-staged-funding-v1"
         and staged["body_sha256"] == owner.digest(ROOT / "s22-initial-funding-mandate.body")
         and body.startswith(FUNDING_TAG) and json.loads(body[len(FUNDING_TAG):]) == plan
         and plan["schema"] == "cec-wallet-gui-s22-initial-funding-v1"
         and bytes(plan["selection"]).hex() == expected
         and bytes(plan["installation"]).hex() == owner.digest(installation)
         and bytes(plan["p_owner"]).hex() == p["owner_key_hex"]
         and bytes(plan["p_original"]).hex() == owner.digest(ROOT / "p/original") == owner.digest(ROOT / "w/p/original")
         and bytes(plan["q_destination"]).hex() == q["owner_key_hex"] == setup[32:64].hex()
         and bytes(plan["q_root"]).hex() == setup[96:128].hex()
         and bytes(plan["q_package"]).hex() == share
         and [bytes(value).hex() for value in plan["context"]] == [permit[name] for name in
             ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex")]
         and plan["origin"] == origin and plan["required_until"] == origin + INITIAL_SECONDS
         and plan["payer_until"] == origin + SERVICE_SECONDS
         and origin <= time.time() < plan["required_until"] < plan["payer_until"]
         and (plan["principal"], plan["fee"]) == (50, 1)
         and history.monetary_counts() == owner.s07.expected_counters(0), "S25_EXACT_SIGNED_PAYER_HORIZON")
    if retained:
        prior = read_json(ROOT / "peer-incoming-original.json")
        evidence = staged["retained"]
        need(staged["draft"] is None and staged["revision"] is None
             and evidence["original"] == prior["original"] == bytes(plan["original"]).hex()
             and evidence["request_sha256"] == prior["request_sha256"]
             and evidence["accepted_receipt_sha256"] == owner.digest(ROOT / "peer-incoming-receipt.json")
             and evidence["reserved_inputs"] == 1
             and all(evidence[name] is False for name in (
                 "proof_dispatched", "outbox_present", "receipt_present", "potential_external_exposure")),
             "S25_SIGN_ONLY_THE_GUARDED_PREPROOF_PAYER_ORIGINAL")
    else:
        need("retained" not in staged and not (ROOT / "peer-incoming-original.json").exists(),
             "S25_SIGN_ONLY_THE_FRESH_SELECTED_PAYER_DRAFT")
    signature = ROOT / "s22-initial-funding-mandate.signature"
    owner.stable_publish(signature, owner.sign(issuer, body))
    owner.verify_signature(issuer, body, signature)


def run_journey(owner, selected, expected, ctl, lab, runner, history, handover,
                provider, peer_job, installation, issuer, setup, tick, record, peer_image, continuation):
    exchange = ROOT / "exchange"
    stop = exchange / "stop"

    def pump():
        need(provider.poll() is None, "S25_LIVE_SELECTED_PROVIDER")
        tick()

    def wait_for(path):
        while not path.is_file():
            if stop.exists():
                return False
            pump()
            time.sleep(0.25)
        return True

    def join(name, *args, custody="peer"):
        child = peer_job(name, *args, custody=custody, output=record)
        try:
            owner.wait_join(child, name, pump)
        finally:
            if child.poll() is None:
                owner.s13_setup.shut_down(child, peer_image)

    retained_payer = continuation is not None and "retained_payer_inputs" in continuation
    continuing_funded = continuation is not None and "funded_source_inputs" in continuation
    origin, initial_until = initial_installation(owner, selected, installation)
    funding_file = ROOT / "peer-incoming-settlement.json"
    source_audit = ROOT / "s25-source-stopped-accounting.json"
    if continuing_funded:
        peer = read_json(ROOT / "peer-receiving.json")
        funding = read_json(funding_file)
        need(history.monetary_counts() == owner.s07.expected_counters(1), "S25_EXACT_RETAINED_SIGNED_FUNDING")
    else:
        if not retained_payer:
            join("protect-peers")
        peer = read_json(ROOT / "peer-receiving.json")
        owner.stable_publish(exchange / "source-financial-ready.json", owner.canonical({
            "schema": "cec-wallet-gui-s25-source-financial-ready-v1", "selection_sha256": expected,
            "peer_receiving_sha256": owner.digest(ROOT / "peer-receiving.json"),
            "original_term": initial_until, "recovery_provider_ceiling": origin + SERVICE_SECONDS,
        }))
        share = exchange / "receiving-share.bin"
        if not wait_for(share):
            return
        need((ROOT / "peer-incoming-original.json").exists() == retained_payer
             and history.monetary_counts() == owner.s07.expected_counters(0), "S25_ONE_ORIGINAL_FUNDING")
        reused_stage = retained_payer and all(name in continuation["retained_payer_inputs"] for name in PAYER_STAGE_FILES)
        if not reused_stage:
            join("stage-retained-funding" if retained_payer else "stage-original-funding")
        check_writer(ROOT / "custody/p/account")
        sign_payer_horizon(owner, history, expected, installation, issuer, setup, retained_payer)
        record_headroom(owner, history, handover, "s25-retained-funding-headroom.json" if retained_payer else "s25-funding-headroom.json",
                        initial_until, FUNDING_SECONDS, 2 * FUNDING_SECONDS + CLOSURE_SECONDS)
        join("resume-fund-source" if retained_payer else "fund-source")
        check_writer(ROOT / "custody/p/account")
        funding = read_json(funding_file)
        need(funding["principal"] == 50 and funding["fee"] == 1 and funding["signed_successor"] == funding["height"] + 1
             and history.monetary_counts() == owner.s07.expected_counters(1), "S25_AUTHENTICATED_SINGLE_FUNDING")
        owner.publish(exchange / "funded.json", {
            "schema": "cec-wallet-gui-s18-funded-v1", "candidate": funding["candidate"],
            "height": funding["height"], "output_index": funding["output_index"], "principal": "50", "fee": "1",
            "installed_initial_atoms": "0", "onward_principal": "10", "onward_fee": "1",
            "audit_sha256": owner.digest(funding_file), "peer_receiving": peer,
        })
        request = exchange / "source-audit-request.json"
        if not wait_for(request):
            return
        source_join = read_json(request)
        need(source_join["funding"]["candidate"] == funding["candidate"]
             and source_join["actor_socket_absent"] is True and source_join["writer_lock_released"] is True,
             "S25_ACTUAL_STOPPED_SOURCE")
        check_writer(ROOT / "desktop/source/account")
        while history.last <= source_join["funding"].get("verified_height", funding["signed_successor"]) + 2:
            if stop.exists():
                return
            pump()
            time.sleep(0.25)
        join("source-audit", history.last - 1, history.checkpoint_hash(history.last - 1), custody="installed")
        owner.publish(exchange / "source-audited.json", {
            "schema": "cec-wallet-gui-s25-source-audited-v1", "candidate": funding["candidate"],
            "complete_and_empty": True, "available_atoms": "50", "reserved_atoms": "0", "audit_sha256": owner.digest(source_audit),
        })
    backup_joined = exchange / "source-backup-joined.json"
    if not wait_for(backup_joined):
        return
    backup = read_json(backup_joined)
    need(backup["schema"] == "cec-wallet-gui-s25-source-backup-joined-v1" and backup["actor_socket_absent"] is True
         and backup["writer_lock_released"] is True, "S25_SAVED_RECOVERY_SET_AND_STOPPED_SOURCE")
    check_writer(ROOT / "desktop/source/account")
    join("source-catalog", custody="installed")

    def independent_pin(height=None):
        while history.last < (height or 1) or not history.fresh_successor(history.last):
            if stop.exists():
                return None
            pump()
            time.sleep(0.25)
        cutoff = height or history.last
        history.save_pin(cutoff)
        return ROOT / "native" / f"independent-pin-{cutoff}.json"

    restore_pin = independent_pin()
    if restore_pin is None:
        return
    publish_operational(owner, selected, peer, setup, restore_pin, "restore")
    fenced = exchange / "recovered-fence-joined.json"
    if not wait_for(fenced):
        return
    fence = read_json(fenced)
    need(fence["actor_socket_absent"] is True and fence["writer_lock_released"] is True
         and type(fence["verified_height"]) is int and fence["verified_height"] >= funding["signed_successor"],
         "S25_JOINED_ORIGINAL_FENCE_AT_VERIFIED_FUNDING_CUT")
    resume_height = fence["verified_height"] + 1
    resume_pin = independent_pin(resume_height)
    if resume_pin is None:
        return
    join("create-recovered-trust", resume_height, owner.digest(resume_pin), custody=None)
    publish_operational(owner, selected, peer, setup, resume_pin, "resume")
    staged = exchange / "onward-review-staged.json"
    if not wait_for(staged):
        return
    review = read_json(staged)
    pump()
    need(review["schema"] == "cec-wallet-gui-s25-onward-review-staged-v1"
         and review["incoming_transaction_id"] == funding["candidate"]
         and (review["amount_atoms"], review["fee_atoms"], review["change_atoms"]) == ("10", "1", "39")
         and review["quote_id"] and re.fullmatch("[0-9a-f]{64}", review["native_review_sha256"])
         and funding["signed_successor"] <= review["verified_height"] <= history.last
         and time.time() < review["review_valid_until"] <= origin + SERVICE_SECONDS
         and history.last + 2 < TIMING["terminal_height"]
         and history.monetary_counts() == owner.s07.expected_counters(1), "S25_EXACT_ONWARD_REVIEW_AND_HEADROOM")
    recovery = read_json(ROOT / "trust/operational-resume.json")
    action_seconds = FUNDING_SECONDS
    if continuing_funded:
        # Time the same local one-note proof and protection from the actual
        # continuation result through the independent signed successor audit.
        continued_at = (ROOT / "peer-incoming-continuation-receipt.json").stat().st_mtime_ns
        elapsed_ns = funding_file.stat().st_mtime_ns - continued_at
        need(elapsed_ns > 0, "S25_ACTUAL_SIGNED_ONE_NOTE_FUNDING_TIMING")
        action_seconds = (elapsed_ns + 999_999_999) // 1_000_000_000 + 2 * TIMING["block_seconds"]
    record_headroom(owner, history, handover, "s25-onward-headroom.json",
                    min(int(recovery["account"]["required_until"]), int(peer["valid_until"])),
                    action_seconds, action_seconds + CLOSURE_SECONDS)
    owner.publish(exchange / "onward-approval-enabled.json", {
        "schema": "cec-wallet-gui-s25-onward-approval-enabled-v1", "review_sha256": owner.digest(staged),
        "native_review_sha256": review["native_review_sha256"], "quote_id": review["quote_id"],
        "signed_height": history.last,
    })
    held = exchange / "held-acknowledgement.json"
    if not wait_for(held):
        return
    witness = read_json(held)
    original = witness["submission"]
    transaction = original["transaction_id"]
    need(witness["schema"] == "cec-wallet-gui-s25-held-acknowledgement-v1"
         and witness["approval_calls"] == 1 and witness["quote_id"] == review["quote_id"]
         and witness["native_review_sha256"] == review["native_review_sha256"]
         and re.fullmatch("[0-9a-f]{32}", original["original_id"])
         and re.fullmatch("[0-9a-f]{64}", transaction), "S25_EXACT_FIRST_ORIGINAL_ACKNOWLEDGEMENT")
    height = owner.included_height(history, transaction)
    while height is None or history.last <= height:
        if stop.exists():
            return
        pump()
        height = owner.included_height(history, transaction)
        time.sleep(0.25)
    join("audit", funding["candidate"], transaction, custody=None)
    signed = ROOT / "s25-signed-accounting.json"
    owner.publish(exchange / "onward-observed.json", {
        "schema": "cec-wallet-gui-s25-onward-observed-v1", "original_id": original["original_id"],
        "transaction_id": transaction, "height": height, "successor_height": height + 1,
        "audit_sha256": owner.digest(signed),
    })
    join("intake", transaction, height, custody="peer-intake")
    check_writer(ROOT / "custody/p/account")
    receipt = ROOT / "peer-onward-intake.json"
    owner.publish(exchange / "onward-peer-available.json", {
        "schema": "cec-wallet-gui-s25-onward-peer-available-v1", "transaction_id": transaction,
        "amount_atoms": "10", "audit_sha256": owner.digest(receipt),
    })
    warm = exchange / "recovered-warm-joined.json"
    if not wait_for(warm):
        return
    stopped = read_json(warm)
    need(stopped["actor_socket_absent"] is True and stopped["writer_lock_released"] is True
         and type(stopped["verified_height"]) is int and stopped["verified_height"] >= height,
         "S25_JOINED_WARM_WRITER_AT_EXACT_SIGNED_ORIGINAL")
    cold_pin = independent_pin(stopped["verified_height"] + 1)
    if cold_pin is None:
        return
    publish_operational(owner, selected, peer, setup, cold_pin, "cold")
    cold_joined = exchange / "recovered-cold-joined.json"
    if not wait_for(cold_joined):
        return
    cold = read_json(cold_joined)
    need(cold["actor_socket_absent"] is True and cold["writer_lock_released"] is True
         and cold["restore_operation"] == stopped["restore_operation"]
         and cold["writer_generation"] == stopped["writer_generation"]
         and cold["payment"]["original_id"] == original["original_id"]
         and cold["payment"]["transaction_id"] == transaction
         and history.monetary_counts() == owner.s07.expected_counters(2),
         "S25_EXACT_SETTLED_ORIGINAL_AFTER_DESTINATION_ONLY_COLD_JOIN")
    trust = ROOT / "trust"
    audit_selection = trust / "recovered-audit-selection.json"
    owner.publish(audit_selection, {
        "schema": "cec-wallet-gui-s25-recovered-audit-selection-v1",
        "operational_sha256": owner.digest(trust / "operational-cold.json"),
        "saved_package_sha256": backup["saved_package"],
        "source_audit_sha256": owner.digest(source_audit),
        "source_writer_sha256": owner.digest(trust / "source-financial-writer.json"),
        "source_catalog_sha256": owner.digest(trust / "source-catalog-current.json"),
        "original": original["original_id"], "candidate": transaction,
        **selected["qualification"]["recovery_tools"],
    })
    auditor, audited = recovered_auditor(owner, selected, audit_selection, peer_image)
    try:
        owner.wait_join(auditor, "recovered-audit", pump)
    finally:
        if auditor.poll() is None:
            auditor.terminate()
            auditor.wait()
    recovered_audit = ROOT / "s25-recovered-stopped-accounting.json"
    owner.publish(recovered_audit, owner.owner_file(audited, 1 << 20))
    owner.publish(ROOT / "s25-native-qualified.json", {
        "schema": "cec-wallet-gui-s25-native-qualification-v1",
        "selection_sha256": expected, "funding_original": funding["candidate"], "settled_original": original["original_id"],
        "settled_candidate": transaction, "settlement_height": height, "signed_accounting_sha256": owner.digest(signed),
        "native_recovered_audit_sha256": owner.digest(recovered_audit), "peer_available_sha256": owner.digest(receipt),
        "cold_join_sha256": owner.digest(cold_joined),
    })
    while not stop.exists():
        pump()
        time.sleep(0.25)


def finish_stopped(owner, ctl, lab, native, history):
    cut = history.last - 1
    path = ctl.invoke(lab, [native.binary("generator"), "__replay", owner.NATIVE, owner.HISTORY, cut],
                      "s25-final-stopped-replay", 300)
    report = read_json(path)
    qualification = read_json(ROOT / "s25-native-qualified.json")
    need(report["height"] == cut and report["native_tip_hex"] == history.checkpoint_hash(cut)
         and report["state_hash_hex"] == history.checkpoint_state(cut)
         and report["operation_count"] == 2 and report["monetary_records_complete"]
         and [row["transaction"] for row in report["monetary_records"]]
         == [qualification["funding_original"], qualification["settled_candidate"]],
         "S25_FINAL_STOPPED_INDEPENDENT_SIGNED_REPLAY")


COMMANDS = {"seal-s25": seal, "reattach-s25": resume_setup}


def add_commands(commands):
    sealing = commands.add_parser("seal-s25")
    for name in ("retained-selection", "role-builds", "ordinary-app", "backing", "output"):
        sealing.add_argument("--" + name, type=Path, required=True)
    reattach = commands.add_parser("reattach-s25")
    reattach.add_argument("backing", type=Path)
    reattach.add_argument("name")
    reattach.add_argument("--helper-build", type=Path, required=True)
    phase = reattach.add_mutually_exclusive_group()
    phase.add_argument("--retained-payer", action="store_true")
    phase.add_argument("--funded-source", action="store_true")
