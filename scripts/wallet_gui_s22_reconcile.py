"""Continue an exact stopped S22 qualification without replacing an original."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from cec_artifacts import need, read_json, write_json
import wallet_gui_s20 as s20


NAME = "s22-run01-reconcile-01"
RENEWED_NAME = "s22-run01-reconcile-02"
RECEIPT_NAME = "s22-run01-reconcile-03"
SETTLED_RECEIPT = "s22-settled-receipt-01"
SCHEMA = "cec-wallet-gui-s22-stopped-reconciliation-v1"
ASSERTION = "AssertionError: the native Copy contains the canonical signed original identified by the ordinary Receive owner"
KEYBOARD_ASSERTION = "AssertionError: a physical Tab reaches the named receiving renewal control with visible focus"
SCRIPT_PATHS = {
    "scripts/wallet-gui-s18-live.py",
    "scripts/wallet_gui_s22.py",
    "scripts/wallet_gui_s22_reconcile.py",
}
GUI_PATHS = {"scripts/s22-desktop.py", "scripts/s22-visible.py"}
RECEIPT_INPUTS = {
    "crates/cec-wallet/examples/send_financial.rs",
    "crates/cec-wallet/examples/send_financial/gui_s18_installed.rs",
    "crates/cec-wallet/examples/send_financial/gui_s22_payer.rs",
    "crates/cec-wallet/src/s03_financial_fixture.rs",
}


def latest(main):
    settled = main / SETTLED_RECEIPT
    if settled.exists():
        return settled
    receipt = main / RECEIPT_NAME
    if receipt.exists():
        return receipt
    renewed = main / RENEWED_NAME
    return renewed if renewed.exists() else main / NAME


def exact_controller(owner, continuation, expected):
    return (continuation["schema"] == SCHEMA
            and continuation["original_selection_sha256"] == expected
            and continuation["controller_sha256"] == {
                name: owner.digest(owner.SOURCE / name) for name in SCRIPT_PATHS})


def changed_paths(root, start):
    cmd = ["git", "-C", root]
    subprocess.run([*cmd, "merge-base", "--is-ancestor", start, "HEAD"], check=True)
    need(not subprocess.check_output([*cmd, "status", "--porcelain"]), "S22_RECONCILE_CLEAN_SOURCE")
    return set(subprocess.check_output([*cmd, "diff", "--name-only", start, "HEAD"], text=True).splitlines())


def ordinary_receipt(owner, selected, root, main, memory, funding):
    desktop = root / "desktop-initial"
    journey_path = desktop / "journey.json"
    cleanup_path = desktop / "cleanup.json"
    join_path = desktop / "native-owner-join.json"
    log_path = desktop / "desktop.log"
    journey, cleanup, join = (read_json(path) for path in (journey_path, cleanup_path, join_path))
    witnessed = journey["checks"]
    app = selected["qualification"]["ordinary_app"]
    app_sha = app["executable"]["sha256_hex"]
    install = main / "public-retained/installation.json"
    installation_sha = owner.digest(install)
    namespace_sha = owner.digest(root / "namespace.json")
    log = owner.owner_file(log_path, 2**20).decode(errors="strict")
    term = journey["bindings"]["initial_term"]
    runtime = memory / "admission/runtime.json"
    runtime_sha = owner.digest(runtime)
    observed = read_json(main / "peer-incoming-stopped-observation.json")
    audit = main / "s20-initial-audit.json"
    audit_sha = owner.digest(audit)
    need(journey["result"] == join["result"] == "FAIL"
         and journey["lane"] == "s22-initial"
         and journey["executable_sha256"] == app_sha
         and journey["bindings"]["selection_sha256"] == installation_sha
         and journey["bindings"]["namespace_sha256"] == namespace_sha
         and "original_receiving_policy" not in witnessed
         and ASSERTION in log and log.count("Traceback (most recent call last):") == 1
         and witnessed["incoming"]["row"]["transaction_id"] == funding["candidate"] == observed["candidate"]
         and witnessed["funding_handoff"]["audit_sha256"] == audit_sha
         and witnessed["checked_receiving"]["public_share_sha256"] == observed["recipient_package_sha256"]
         and join["journey_sha256"] == owner.digest(journey_path)
         and not cleanup["forced"] and cleanup["relay_socket_removed"]
         and join["writer"]["actor_socket_absent"] and join["writer"]["writer_lock_released"]
         and join["native_stops"] == 1
         and join["effect_totals"] == {"dispatch_attempts": 0, "dispatch_writes": 0,
                                      "proof_jobs_started": 0, "discovery_imported_payments": 1}
         and term["installer_sha256"] == installation_sha
         and term["authorized_seconds"] == term["observed_seconds"] == 1800
         and witnessed["initial_admission_sha256"]["runtime.json"] == runtime_sha
         and read_json(runtime)["services"]["required_until"] == term["valid_until"],
         "S22_EXACT_TERMINAL_WITNESS_FAILURE_AND_ALREADY_IMPORTED_ORIGINAL")
    gui = owner.SOURCE.parent / "cec-tauri"
    witness = gui / "scripts/s22-visible.py"
    sys.path.insert(0, str(witness.parent))
    try:
        spec = importlib.util.spec_from_file_location("s22_reconciliation_witness", witness)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        policy = module.read_original_policy(memory / "desktop/source/account/receive-bundle",
                                             desktop / "receiving-share.bin", witnessed["checked_receiving"])
    finally:
        sys.path.pop(0)
    need(owner.digest(main / "exchange/receiving-share.bin") == policy["public_share_sha256"]
         == observed["recipient_package_sha256"], "S22_SAME_EXACT_ORIGINAL_PAYER_CLIPBOARD")
    return {"schema": "cec-wallet-gui-s22-initial-reconciled-v1", "result": "PASS",
            "initial": {"journey_sha256": owner.digest(journey_path), "cleanup_sha256": owner.digest(cleanup_path),
                        "owner_join_sha256": owner.digest(join_path), "desktop_log_sha256": owner.digest(log_path),
                        "witness_sha256": owner.digest(witness), "namespace_sha256": namespace_sha,
                        "selection_sha256": installation_sha, "app_sha256": app_sha},
            "initial_policy": policy,
            "initial_signed_term": {**term, "signed_runtime_sha256": runtime_sha,
                                    "service_required_until": term["valid_until"]},
            "signed_funding": {"audit_sha256": audit_sha, "candidate": funding["candidate"],
                               "height": funding["height"], "successor_height": funding["signed_successor"],
                               "recipient_package_sha256": policy["public_share_sha256"]}}


def launch(owner, s22, root):
    s22.check_backing(owner, root)
    need(root.name == "gui-s22-r1-01", "S22_EXACT_RECONCILIATION_RUN")
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    record = main / NAME
    original = main / "selection.json"
    mappings = read_json(root / "backing.json")
    selected = read_json(original)
    expected = mappings["selection_sha256"]
    need(s22.is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and expected == owner.digest(original)
         and mappings["main"] == str(main) and mappings["memory"] == str(memory)
         and not os.path.lexists(record) and not os.path.lexists(main / "initial-joined.json")
         and not os.path.lexists(memory / "admission/managed-successor-01.json"),
         "S22_SINGLE_STOPPED_RECONCILIATION_OF_SETTLED_INITIAL_RUN")
    owner.retired_namespace(root / "namespace.json")
    app = selected["qualification"]["ordinary_app"]
    s22.immutable_role(owner, app["executable"])
    s22.immutable_role(owner, selected["executable"])
    binding_path = Path(app["binding_path"])
    need(s20.record_digest(owner, binding_path) == app["binding_sha256"], "S22_SAME_ORDINARY_BINDING")
    binding = read_json(binding_path)["source"]
    need(changed_paths(owner.SOURCE, binding["cec"]["commit"]) == SCRIPT_PATHS
         and changed_paths(owner.SOURCE.parent / "cec-tauri", binding["gui"]["commit"]) == GUI_PATHS,
         "S22_COMPATIBLE_CONTROLLER_AND_WITNESS_ONLY_AMENDMENT")
    closed = read_json(main / "joined.json")
    stopped = main / "native-stop.log"
    stop = read_json(stopped)
    installation = main / "public-retained/installation.json"
    origin, end = s22.initial_installation(owner, selected, installation)
    stopped_at = int(stopped.stat().st_mtime)
    counters = read_json(main / "monetary-counters-after.json")
    need(closed["provider_exit"] == 0 and closed["sockets_remaining"] == []
         and closed["native_stop_sha256"] == owner.digest(stopped)
         and stop["status"] == "STOPPED" and stop["history_preserved"]
         and (main / "exchange/stop").is_file() and origin <= stopped_at < end
         and counters == owner.s07.expected_counters(1),
         "S22_ORIGINAL_JOIN_AND_ONE_ADMISSION_BEFORE_REAL_EXPIRY")
    funding = read_json(main / "peer-incoming-settlement.json")
    audit = ordinary_receipt(owner, selected, root, main, memory, funding)
    record.mkdir(mode=0o700)
    (record / "exchange").mkdir(mode=0o700)
    owner.publish(record / "exchange/receiving-share.bin", owner.owner_file(main / "exchange/receiving-share.bin", 32768))
    write_json(record / "initial-reconciled.json", audit)
    con = {"schema": SCHEMA, "original_selection_sha256": expected,
           "controller_sha256": {name: owner.digest(owner.SOURCE / name) for name in SCRIPT_PATHS},
           "initial_reconciled_sha256": owner.digest(record / "initial-reconciled.json"),
           "original_stop_sha256": owner.digest(stopped), "original_join_sha256": owner.digest(main / "joined.json"),
           "original_counter_sha256": owner.digest(main / "monetary-counters-after.json"),
           "original_stopped_at": stopped_at,
           "native_run_id": stop["run_id"], "native_process_registry_sha256": owner.digest(main / "native/processes.json"),
           "original_admission": owner.admission_snapshot(main, memory),
           "original_provider": owner.provider_snapshot(main, memory)}
    write_json(record / "selection.json", con)
    print(f"S22 retained reconciliation {owner.digest(record / 'selection.json')}", flush=True)
    return owner.launch_namespace(root, main, memory, selected, expected, record=record)


def launch_renewed(owner, s22, root):
    s22.check_backing(owner, root)
    need(root.name == "gui-s22-r1-01", "S22_EXACT_RENEWED_RECONCILIATION_RUN")
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    prior = main / NAME
    record = main / RENEWED_NAME
    mappings = read_json(root / "backing.json")
    selected = read_json(main / "selection.json")
    expected = mappings["selection_sha256"]
    need(s22.is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and expected == owner.digest(main / "selection.json")
         and mappings["main"] == str(main) and mappings["memory"] == str(memory)
         and not os.path.lexists(record) and not os.path.lexists(main / "peer-renewed-original.json")
         and not any((prior / "exchange").glob("renewed-receiving-*"))
         and not (main / "s22-payer-renewed-approval.json").exists(),
         "S22_NO_SECOND_APPROVAL_OR_COPY_BEFORE_KEYBOARD_WITNESS_FAILURE")
    owner.retired_namespace(root / "namespace.json")
    owner.retired_namespace(prior / "namespace.json")
    app = selected["qualification"]["ordinary_app"]
    s22.immutable_role(owner, app["executable"])
    s22.immutable_role(owner, selected["executable"])
    binding_path = Path(app["binding_path"])
    need(s20.record_digest(owner, binding_path) == app["binding_sha256"], "S22_SAME_RENEWED_ORDINARY_BINDING")
    binding = read_json(binding_path)["source"]
    need(changed_paths(owner.SOURCE, binding["cec"]["commit"]) == SCRIPT_PATHS
         and changed_paths(owner.SOURCE.parent / "cec-tauri", binding["gui"]["commit"]) == GUI_PATHS,
         "S22_RENEWAL_RECONCILIATION_CHANGES_ONLY_QUALIFICATION_SCRIPTS")
    carry = read_json(prior / "selection.json")
    initial = prior / "initial-reconciled.json"
    closed = read_json(prior / "joined.json")
    stopped_path = prior / "native-stop.log"
    stopped = read_json(stopped_path)
    ready_path = main / s20.RENEWAL / "paid-renewal-ready.json"
    ready = read_json(ready_path)
    term_sha = owner.digest(memory / "admission/managed-successor-01.json")
    expired_path = root / "desktop-expired/journey.json"
    expired = read_json(expired_path)
    warm = root / "desktop-renewed"
    data = read_json(warm / "journey.json")
    cleanup = read_json(warm / "cleanup.json")
    native_join = read_json(warm / "native-owner-join.json")
    observed = owner.owner_file(warm / "desktop.log", 2**20).decode()
    origin, q_initial = s22.initial_installation(owner, selected, main / "public-retained/installation.json")
    current = int(time.time())
    need(carry["schema"] == SCHEMA and carry["original_selection_sha256"] == expected
         and carry["initial_reconciled_sha256"] == owner.digest(initial)
         and closed["provider_exit"] == 0 and closed["sockets_remaining"] == []
         and closed["native_stop_sha256"] == owner.digest(stopped_path)
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and stopped["run_id"] == carry["native_run_id"]
         and expired["result"] == "PASS"
         and data["result"] == native_join["result"] == "FAIL"
         and data["executable_sha256"] == app["executable"]["sha256_hex"]
         and data["bindings"]["namespace_sha256"] == owner.digest(prior / "namespace.json")
         and "eligible_receiving_renewal" in data["checks"]
         and "receiving_renewal_cancel" not in data["checks"] and "held_renewal" not in data["checks"]
         and KEYBOARD_ASSERTION in observed and observed.count("Traceback (most recent call last):") == 1
         and not cleanup["forced"] and cleanup["relay_socket_removed"]
         and native_join["writer"]["actor_socket_absent"] and native_join["writer"]["writer_lock_released"]
         and all(n == 0 for n in native_join["effect_totals"].values())
         and native_join["journey_sha256"] == owner.digest(warm / "journey.json")
         and data["bindings"]["renewal"]["authorization"]["proposal_sha256"] == ready["term_proposal_sha256"] == term_sha
         and q_initial <= ready["not_before"] <= current < origin + s22.PAYER_SECONDS <= ready["valid_until"],
         "S22_EXACT_STOPPED_RENEWED_AUTHORITY_AND_ZERO_WARM_EFFECTS")
    need(owner.admission_snapshot(main, memory) == carry["original_admission"]
         and owner.provider_snapshot(main, memory) == carry["original_provider"],
         "S22_RETAINED_INSTALLED_ADMISSION_AND_PROVIDER")
    record.mkdir(mode=0o700)
    (record / "exchange").mkdir(mode=0o700)
    original_share = owner.owner_file(prior / "exchange/receiving-share.bin", 32768)
    need(owner.digest(prior / "exchange/receiving-share.bin")
         == read_json(initial)["initial_policy"]["public_share_sha256"],
         "S22_RETAINED_ORIGINAL_NATIVE_CLIPBOARD")
    owner.publish(record / "exchange/receiving-share.bin", original_share)
    con = {**carry, "controller_sha256": {name: owner.digest(owner.SOURCE / name) for name in SCRIPT_PATHS},
           "original_stop_sha256": owner.digest(stopped_path), "original_join_sha256": owner.digest(prior / "joined.json"),
           "native_process_registry_sha256": owner.digest(main / "native/processes.json"),
           "expired_journey_sha256": owner.digest(expired_path),
           "warm_failed_sha256": owner.digest(warm / "journey.json"),
           "warm_failed_log_sha256": owner.digest(warm / "desktop.log"),
           "current_ready_sha256": owner.digest(ready_path), "exact_term_sha256": term_sha}
    write_json(record / "selection.json", con)
    print(f"S22 retained renewed reattachment {owner.digest(record / 'selection.json')}", flush=True)
    return owner.launch_namespace(root, main, memory, selected, expected, record=record)


def launch_receipt(owner, s22, args):
    root = args.backing
    s22.check_backing(owner, root)
    need(root.name == "gui-s22-r1-01", "S22_EXACT_RELEASED_ORIGINAL_RUN")
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    prior = main / RENEWED_NAME
    record = main / RECEIPT_NAME
    maps = read_json(root / "backing.json")
    selected = read_json(main / "selection.json")
    expected = maps["selection_sha256"]
    need(s22.is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and expected == owner.digest(main / "selection.json")
         and maps["main"] == str(main) and maps["memory"] == str(memory) and not record.exists()
         and not (main / "peer-renewed-settlement.json").exists()
         and not (prior / "exchange/renewed-observed.json").exists(),
         "S22_ONLY_STOPPED_RELEASED_ORIGINAL_WITHOUT_OBSERVATION")
    owner.retired_namespace(prior / "namespace.json")
    app = selected["qualification"]["ordinary_app"]
    s22.immutable_role(owner, app["executable"])
    s22.immutable_role(owner, selected["executable"])
    binding = read_json(Path(app["binding_path"]))["source"]
    need(changed_paths(owner.SOURCE, binding["cec"]["commit"]) <= SCRIPT_PATHS | RECEIPT_INPUTS
         and changed_paths(owner.SOURCE.parent / "cec-tauri", binding["gui"]["commit"]) == GUI_PATHS,
         "S22_ONLY_QUALIFICATION_AND_DETACHED_RECEIPT_INPUTS_CHANGED")
    image_dir = args.helper_build
    head, tree, compiler, revision, artifact = s20.compiler_build(owner, image_dir, s20.PEER_HELPER, args.helper_sha256)
    s20.check_peer_helper_artifact(owner, artifact)
    role = owner.build_roles(None, compiler, image_dir, {s20.PEER_HELPER: "setup"}, fixture=True)["setup"]
    s20.exact_compiler_inputs(owner, role, head, {name for name in RECEIPT_INPUTS
                                              if name.endswith("gui_s22_payer.rs")}, args.helper_sha256)
    helper = owner.file_pin(image_dir / s20.PEER_HELPER)
    s22.immutable_role(owner, helper)
    carry = read_json(prior / "selection.json")
    closed = read_json(prior / "joined.json")
    stopped_path = prior / "native-stop.log"
    stopped = read_json(stopped_path)
    logs = root / "desktop-renewed-retry"
    warm = read_json(logs / "journey.json")
    join = read_json(logs / "native-owner-join.json")
    observed = read_json(main / "peer-renewed-original.json")
    approval = read_json(main / "s22-payer-renewed-approval.json")
    custody = warm["checks"]["checked_renewed_receiving"]
    p_log = owner.owner_file(prior / "peer-pay-renewed.log", 2**20).decode()
    controller = owner.owner_file(prior / "controller.log", 2**20).decode()
    need(carry["schema"] == SCHEMA and carry["original_selection_sha256"] == expected
         and carry["native_run_id"] == stopped["run_id"]
         and closed["provider_exit"] == 0 and not closed["sockets_remaining"]
         and closed["native_stop_sha256"] == owner.digest(stopped_path)
         and stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and warm["result"] == join["result"] == "FAIL"
         and "held_renewal" in warm["checks"] and "held_renewal_readback" in warm["checks"]
         and join["writer"]["actor_socket_absent"] and join["writer"]["writer_lock_released"]
         and all(n == 0 for n in join["effect_totals"].values())
         and observed["original"] == approval["original"]
         and observed["recipient_package_sha256"] == approval["copied_package_sha256"] == custody["public_share_sha256"]
         and owner.digest(prior / "exchange/renewed-receiving-share.bin") == custody["public_share_sha256"]
         and "S22_PAYER_PHASE phase=released" in p_log and "RUNTIME_CLIENT_INTERACTIVE_AUTHORIZATION" in p_log
         and "S18_PAY_RENEWED_FAILED" in controller
         and owner.digest(memory / "admission/managed-successor-01.json") == carry["exact_term_sha256"]
         and time.time() < read_json(memory / "admission/managed-successor-01.json")["valid_until"],
         "S22_EXACT_RELEASE_BEFORE_POST_RELEASE_OBSERVATION_FAILURE")
    need(owner.admission_snapshot(main, memory) == carry["original_admission"]
         and owner.provider_snapshot(main, memory) == carry["original_provider"],
         "S22_SAME_INSTALLED_ADMISSION_AND_PROVIDER_IN_RECEIPT_CONTINUATION")
    record.mkdir(mode=0o700)
    exchange = record / "exchange"
    exchange.mkdir(mode=0o700)
    for name in ("receiving-share.bin", "renewed-receiving-share.bin"):
        owner.publish(exchange / name, owner.owner_file(prior / "exchange" / name, 32768))
    con = {**carry, "controller_sha256": {name: owner.digest(owner.SOURCE / name) for name in SCRIPT_PATHS},
           "original_stop_sha256": owner.digest(stopped_path), "original_join_sha256": owner.digest(prior / "joined.json"),
           "native_process_registry_sha256": owner.digest(main / "native/processes.json"),
           "released_original": observed, "failed_warm_sha256": owner.digest(logs / "journey.json"),
           "payer_release_log_sha256": owner.digest(prior / "peer-pay-renewed.log"),
           "receipt_helper": helper, "receipt_helper_build": {"head": head, "tree": tree,
                                                               "source_receipt_sha256": owner.digest(revision),
                                                               "compiler_sha256": owner.digest(compiler)}}
    write_json(record / "selection.json", con)
    print(f"S22 exact released original reattachment {owner.digest(record / 'selection.json')}", flush=True)
    return owner.launch_namespace(root, main, memory, selected, expected, record=record)


def launch_settled(owner, s22, root):
    s22.check_backing(owner, root)
    main = root / "main"
    memory = Path("/dev/shm") / f"cec-{root.name}"
    record = main / SETTLED_RECEIPT
    selected = read_json(main / "selection.json")
    maps = read_json(root / "backing.json")
    expected = maps["selection_sha256"]
    need(s22.is_selected(selected) and Path(selected["qualification"]["backing"]) == root
         and expected == owner.digest(main / "selection.json")
         and maps["main"] == str(main) and maps["memory"] == str(memory)
         and not any(os.path.lexists(main / name) for name in s22.RECONCILIATIONS)
         and not (main / s20.RENEWAL / "final-journey.json").exists(),
         "S22_ONE_CONTINUATION_OF_THE_SELECTED_SETTLED_RUN")
    owner.retired_namespace(root / "namespace.json")
    app = selected["qualification"]["ordinary_app"]
    s22.immutable_role(owner, app["executable"])
    s22.immutable_role(owner, selected["executable"])
    binding_path = Path(app["binding_path"])
    need(s20.record_digest(owner, binding_path) == app["binding_sha256"], "S22_SAME_ORDINARY_BINDING")
    binding = read_json(binding_path)["source"]
    need(changed_paths(owner.SOURCE, binding["cec"]["commit"]) <= SCRIPT_PATHS
         and changed_paths(owner.SOURCE.parent / "cec-tauri", binding["gui"]["commit"]) <= GUI_PATHS,
         "S22_SETTLED_CONTINUATION_CHANGES_ONLY_QUALIFICATION_SCRIPTS")
    initial = read_json(main / "initial-joined.json")
    stopped_path = main / "native-stop.log"
    stopped = read_json(stopped_path)
    joined = read_json(main / "joined.json")
    counters_path = main / "monetary-counters-after.json"
    counters = read_json(counters_path)
    ready_path = main / s20.RENEWAL / "paid-renewal-ready.json"
    ready = read_json(ready_path)
    term = memory / "admission/managed-successor-01.json"
    warm = root / "desktop-renewed"
    failed = read_json(warm / "journey.json")
    writer = read_json(warm / "native-owner-join.json")
    cleanup = read_json(warm / "cleanup.json")
    intake_log = owner.owner_file(warm / "desktop.log", 2**20).decode()
    webdriver_log = owner.owner_file(warm / "webdriver.log", 2**22).decode()
    observed_path = main / "exchange" / s22.FINAL
    observed = read_json(observed_path)
    release = read_json(main / "peer-renewed-released.json")
    accounting = read_json(main / "s22-payer-renewed-stopped-accounting.json")
    ledger_path = main / "s18-signed-accounting.json"
    first, second = read_json(ledger_path)["payments"]
    copied = failed["checks"]["checked_renewed_receiving"]
    need(stopped["status"] == "STOPPED" and stopped["history_preserved"]
         and stopped["run_id"] == initial["native_run_id"]
         and joined == {"provider_exit": 0, "sockets_remaining": [], "native_stop_sha256": owner.digest(stopped_path)}
         and initial["monetary_counters"] == counters == owner.s07.expected_counters(1)
         and (main / "exchange/stop").is_file(), "S22_EXACT_JOINED_SIGNERS_AND_TWO_OBSERVED_SUBMISSIONS")
    need(failed["result"] == writer["result"] == "FAIL"
         and failed["lane"] == "s22-renewed" and failed["failure_type"] == "NativeRefusal"
         and failed["native_refusal"] == "unavailable" and not failed.get("close_failure_type")
         and failed["executable_sha256"] == app["executable"]["sha256_hex"]
         and failed["bindings"]["namespace_sha256"] == owner.digest(root / "namespace.json")
         and failed["checks"]["independent_payment"] == observed | {"handoff_sha256": owner.digest(observed_path)}
         and "renewed_intake" not in failed["checks"]
         and "NativeRefusal: check_incoming refused with unavailable" in intake_log
         and "sync stage=trust_observe result=refused class=expired" in webdriver_log
         and writer["journey_sha256"] == owner.digest(warm / "journey.json")
         and writer["writer"]["actor_socket_absent"] and writer["writer"]["writer_lock_released"]
         and writer["native_stops"] == 1 and all(value == 0 for value in writer["effect_totals"].values())
         and cleanup["sandbox_exit_code"] == 1 and not cleanup["forced"] and cleanup["relay_socket_removed"],
         "S22_EXACT_EXPIRED_OBSERVATION_BEFORE_ANY_Q_IMPORT")
    need((observed["principal"], observed["fee"]) == (10, 1)
         and release["original"] == observed["original_id"] == accounting["original"]
         and release["request_sha256"] == observed["request_sha256"] == accounting["request_sha256"]
         and release["candidate"] == observed["candidate"] == accounting["candidate"] == second["candidate"]
         and release["recipient_package_sha256"] == observed["recipient_package_sha256"] == copied["public_share_sha256"]
         and (accounting["opening_atoms"], accounting["remainder_atoms"], accounting["reserved_atoms"]) == (1019, 1008, 0)
         and accounting["auditor_dispatch_counts"] == [0, 0]
         and observed["audit_sha256"] == owner.digest(ledger_path)
         and observed["stopped_observation_sha256"] == owner.digest(main / "peer-renewed-stopped-observation.json")
         and second["height"] == observed["height"] < observed["successor_height"] == second["signed_successor_height"]
         and observed["successor_height"] == observed["height"] + 1
         and owner.digest(main / "exchange" / s22.RENEWED_SHARE) == observed["recipient_package_sha256"]
         and first["candidate"] == ready["settled_candidate"] and first["height"] < second["height"]
         and not (main / "renewed-before-cold.json").exists(), "S22_ONLY_EXACT_ALREADY_SETTLED_PAYER_ORIGINAL")
    need(ready["term_proposal_sha256"] == owner.digest(term)
         == failed["bindings"]["renewal"]["authorization"]["proposal_sha256"]
         and ready["not_before"] <= time.time() < ready["valid_until"]
         and owner.admission_snapshot(main, memory) == initial["original_admission"]
         and owner.provider_snapshot(main, memory) == initial["same_provider_inputs"],
         "S22_SAME_CURRENT_TERM_ORIGINAL_ADMISSION_AND_PROVIDER")
    exchange = record / "exchange"
    record.mkdir(mode=0o700)
    exchange.mkdir(mode=0o700)
    owner.publish(exchange / s22.FINAL, owner.owner_file(observed_path, 65536))
    owner.publish(exchange / s22.RENEWED_SHARE, owner.owner_file(main / "exchange" / s22.RENEWED_SHARE, 32768))
    write_json(record / "selection.json", {
        "schema": SCHEMA, "original_selection_sha256": expected,
        "controller_sha256": {name: owner.digest(owner.SOURCE / name) for name in SCRIPT_PATHS},
        "original_stop_sha256": owner.digest(stopped_path), "original_join_sha256": owner.digest(main / "joined.json"),
        "native_process_registry_sha256": owner.digest(main / "native/processes.json"), "native_run_id": stopped["run_id"],
        "original_admission": initial["original_admission"], "original_provider": initial["same_provider_inputs"],
        "current_ready_sha256": owner.digest(ready_path), "exact_term_sha256": owner.digest(term),
        "original_counter_sha256": owner.digest(counters_path), "observation_sha256": owner.digest(observed_path),
        "failed_warm_sha256": owner.digest(warm / "journey.json"), "failed_warm_log_sha256": owner.digest(warm / "desktop.log"),
        "expired_observation_trace_sha256": owner.digest(warm / "webdriver.log"),
        "payer_accounting_sha256": owner.digest(main / "s22-payer-renewed-stopped-accounting.json"),
    })
    print(f"S22 exact settled receiving reattachment {owner.digest(record / 'selection.json')}", flush=True)
    return owner.launch_namespace(root, main, memory, selected, expected, record=record)


def reattach_renewed(owner, s22, journey, record, con, history, audit_path, funding, funded, setup):
    root = owner.ROOT
    ready_path = root / s20.RENEWAL / "paid-renewal-ready.json"
    ready = read_json(ready_path)
    raw_term = read_json(root / "admission/managed-successor-01.json")
    term = {name: value for name, value in raw_term.items() if name != "receiver_discovery_sha256"}
    fixed = {name: owner.digest(root / name) for name in
             ("funded-initial.json", "peer-incoming-settlement.json", "peer-incoming-stopped-observation.json")}
    need(con["current_ready_sha256"] == owner.digest(ready_path)
         and con["exact_term_sha256"] == ready["term_proposal_sha256"]
         and term["settled_candidate"] == funding["candidate"]
         and term["funding_audit_sha256"] == funded["audit_sha256"],
         "S22_REATTACH_EXACT_EXISTING_TERM_AND_SETTLED_ORIGINAL")
    journey.term_pin = owner.retained_paid_term(
        {"paid_ready": ready, "term_proposal": term, "receiver_worker": journey.selected["initial_receiver_worker"],
         "original_funding_files_sha256": fixed}, journey.key, setup)
    need(journey.term_pin.hex() == con["exact_term_sha256"]
         and term["not_before"] <= time.time() < term["valid_until"], "S22_CURRENT_EXISTING_RENEWAL")
    anchor = history.last
    journey.ctl.RECORD = record
    journey.ctl.start_retained(journey.lab, [sys.executable, "-B", journey.runner, "start", "--run", owner.NATIVE],
                               journey.handover)
    tick = journey.renewed_tick(term)
    while history.last <= anchor or not history.fresh_successor(history.last):
        tick()
        time.sleep(s20.SOCKET_WAIT)
    need(history.monetary_counts() == owner.s07.expected_counters(0)
         and history.checkpoint_hash(10) == read_json(journey.installation)["history_tip_hash"]
         and history.checkpoint_hash(funding["signed_successor"]) == funding["signed_successor_hash"],
         "S22_RENEWED_REATTACH_HAS_NO_NEW_ADMISSIONS_AND_SAME_SIGNED_FUNDING")
    cut = journey.cut(tick)
    receipt_only = record.name in (RECEIPT_NAME, SETTLED_RECEIPT)
    if receipt_only:
        now = int(time.time())
        need(now < term["valid_until"] and cut["maximum_consensus_seconds"] > 2 * s20.BLOCK_SECONDS,
             "S22_CURRENT_RECEIPT_ONLY_TERM_AND_SIGNED_SUCCESSOR_HEADROOM")
        write_json(record / "renewed-headroom.json", {**cut, "observed_at": now,
                   "action_valid_until": term["valid_until"], "remaining_wall_seconds": term["valid_until"] - now,
                   "provider_ceiling": journey.storage_ceiling})
    else:
        journey.check_budget(record / "renewed-headroom.json", journey.purpose["renewed_active_seconds"],
                             journey.origin + s22.PAYER_SECONDS, cut)
    horizon = journey.verify_provider_horizon(record, tick)
    original_horizon = read_json(root / "s20-provider-horizon.json")
    need(horizon["inputs_sha256"] == original_horizon["inputs_sha256"]
         and horizon["probe"] == original_horizon["probe"], "S22_RESUMED_SAME_PROVIDER_CEILINGS")
    write_json(record / "renewal-reattached.json", {"schema": "cec-wallet-gui-s22-renewal-reattached-v1",
        "term_proposal_sha256": journey.term_pin.hex(), "signed_through": history.last,
        "independent_stopped_replay_sha256": owner.digest(audit_path),
        "provider_horizon_sha256": owner.digest(record / "provider-horizon-probe.log"), "result": "PASS"})
    journey.ctl.RECORD = root
    if record.name == SETTLED_RECEIPT:
        receipt = journey.exchange / s22.FINAL
        need(owner.digest(receipt) == con["observation_sha256"]
             and owner.digest(journey.exchange / s22.RENEWED_SHARE) == read_json(receipt)["recipient_package_sha256"]
             and owner.digest(root / "s22-payer-renewed-stopped-accounting.json") == con["payer_accounting_sha256"],
             "S22_EXACT_STILL_SETTLED_PAYER_ORIGINAL_AND_ACCOUNTING")
        return journey.close_and_verify(read_json(root / "initial-joined.json"), funded, read_json(receipt), tick,
                                        active_admissions=0)
    if record.name == RECEIPT_NAME:
        helper = Path(con["receipt_helper"]["path"])
        exact = con["released_original"]
        process = owner.isolated_child([helper, root / "selection.json", "--phase", "gui-s22-reconcile-released",
                                        exact["original"], exact["request_sha256"]],
                                       "receipt-only-payer", custody="peer", record=record)
        journey.join_actor(process, "receipt-only-payer", helper, tick)
        journey.check_writer(root / "custody/p/account")
        payer = read_json(root / "peer-renewed-stopped-observation.json")
        signed = read_json(root / "peer-renewed-settlement.json")
        need(all(payer[name] == value for name, value in exact.items())
             and payer["candidate"] == signed["candidate"]
             and payer["initial_protection"] == "established"
             and journey.history.checkpoint_hash(signed["signed_successor"]) == signed["signed_successor_hash"]
             and (signed["principal"], signed["fee"]) == (10, 1)
             and journey.history.monetary_counts() == owner.s07.expected_counters(0),
             "S22_SIGNED_EXACT_RECONCILED_SECOND_EFFECT")
        journey.join_actor(journey.peer_job("audit", funding["candidate"], signed["candidate"], custody=None),
                           "audit", journey.peer, tick)
        audited = root / "s18-signed-accounting.json"
        receipt = {"schema": "cec-wallet-gui-s22-renewed-observed-v1",
                   "candidate": signed["candidate"], "height": signed["height"],
                   "successor_height": signed["signed_successor"], "original_id": exact["original"],
                   "request_sha256": exact["request_sha256"], "recipient_package_sha256": exact["recipient_package_sha256"],
                   "principal": signed["principal"], "fee": signed["fee"], "output_index": signed["output_index"],
                   "audit_sha256": owner.digest(audited),
                   "stopped_observation_sha256": owner.digest(root / "peer-renewed-stopped-observation.json")}
        write_json(root / "exchange/renewed-observed.json", receipt)
        accounting = owner.isolated_child([helper, root / "selection.json", "--phase", "gui-s22-reconcile-payer-history",
                                           exact["original"], exact["request_sha256"]],
                                          "receipt-only-payer-history", custody="peer", record=record)
        journey.join_actor(accounting, "receipt-only-payer-history", helper, tick)
        journey.check_writer(root / "custody/p/account")
        return journey.close_and_verify(read_json(root / "initial-joined.json"), funded, receipt, tick, active_admissions=0)
    observed = journey.pay_renewed(term, funded, tick)
    journey.close_and_verify(read_json(root / "initial-joined.json"), funded, observed, tick)


def inside(owner, s22, selected, expected, retained, record):
    con_path = record / "selection.json"
    con = read_json(con_path)
    root = owner.ROOT
    original = record if record.name == NAME else root / NAME
    stopped_record = (root if record.name in (NAME, SETTLED_RECEIPT)
                      else (root / RENEWED_NAME if record.name == RECEIPT_NAME else original))
    need(retained == owner.digest(con_path) and exact_controller(owner, con, expected)
         and con["original_stop_sha256"] == owner.digest(stopped_record / "native-stop.log")
         and con["original_join_sha256"] == owner.digest(stopped_record / "joined.json")
         and con["native_process_registry_sha256"] == owner.digest(owner.NATIVE / "processes.json")
         and con["original_admission"] == owner.admission_snapshot(root, root)
         and con["original_provider"] == owner.provider_snapshot(root, root),
         "S22_EXACT_RETAINED_RECONCILIATION")
    q = None
    if record.name != SETTLED_RECEIPT:
        q = read_json(original / "initial-reconciled.json")
        need(con["initial_reconciled_sha256"] == owner.digest(original / "initial-reconciled.json"),
             "S22_AUTHENTICATED_CORRECTION_RECEIPT")
    installation = root / "public-retained/installation.json"
    origin, cutoff = s22.initial_installation(owner, selected, installation)
    setup = owner.owner_file(root / "w/q/setup-admission", 160)
    key = root / "issuer/key.pem"
    need(setup[:32].hex() == owner.digest(installation)
         and owner.public_key(key).hex() == read_json(installation)["admission_public_key"],
         "S22_ORIGINAL_SETUP_AND_ISSUER")
    horizon = read_json(root / "s20-provider-horizon.json")
    ceiling = horizon["minimum_provider_ceiling"]
    ctl = owner.s07.load_controller()
    ctl.ROOT, ctl.NATIVE, ctl.HISTORY, ctl.RECORD, ctl.PRIOR_REPLAY = root, owner.NATIVE, owner.HISTORY, record, None
    ctl.FUNDED_SECONDS = owner.WINDOW
    runner = owner.NATIVE / "bin/cec-lab-driver.py"
    lab = ctl.load("gui_s22_reconciliation_frozen_lab", runner)
    native = lab.Run(owner.NATIVE)
    history = ctl.History(lab, native)
    plan = read_json(root / "installed-plan.json")
    need(native.manifest["run_id"] == con["native_run_id"]
         and native.manifest["resources"]["checkpoint_interval_ms"] == ctl.BLOCK_INTERVAL_MS
         and history.manifest["schema_version"] == owner.AUTHORIZATION
         and history.manifest["pndr_binding"] == plan["dpos_s06_binding"]
         and history.manifest["local_profile_hex"] == ctl.LOCAL_PROFILE
         and all(not native.check_process(process) for process in native.processes()),
         "S22_SAME_STOPPED_AUTHENTICATED_SIGNER_RUN")
    handover = ctl.FinancialAuthority(lab, native, history.manifest)
    peer = Path(selected["executable"]["path"])
    driver = Path(selected["workers"]["coordinator"]["path"])
    provider = None
    def storage_tick():
        if (root / "exchange/stop").exists():
            raise s20.StopRequested
        owner.clock_update(origin, ceiling)
    def peer_job(name, *arguments, custody="peer", output=record, renewal_approval=None):
        series = "s22" if name in s22.PEER_PHASES else "s18"
        return owner.isolated_child([peer, root / "selection.json", "--phase", f"gui-{series}-{name}", *arguments],
                                    f"peer-{name}", custody=custody, record=output, renewal_approval=renewal_approval)
    try:
        provider = owner.isolated_child([driver, "--local-current", root / "provider-setup-plan"], "provider", record=record)
        signals = [root / role / "c.sock" for role in owner.ROLES] + [root / "q" / name for name in owner.SOCKETS[1:]]
        while not all(path.exists() for path in signals):
            need(provider.poll() is None, "S22_RETAINED_PROVIDER_RESTART")
            storage_tick()
            time.sleep(s20.SOCKET_WAIT)
        owner.project_provider()
        need(con["original_provider"] == owner.provider_snapshot(root, root),
             "S22_NO_PROVIDER_REENROLLMENT_OR_CONFIG_REPLACEMENT")
        journey = s22.Journey(owner, selected, expected, ctl, lab, runner, history, handover, provider, peer,
                              peer_job, installation, key, setup, storage_tick, installation_term=(origin, cutoff))
        journey.storage_ceiling = ceiling
        journey.check_writer(root / "custody/p/account")
        journey.check_writer(root / "desktop/source/account")
        signed_height = history.last
        signed_hash = history.checkpoint_hash(signed_height)
        funding = read_json(root / "peer-incoming-settlement.json")
        stopped = read_json(root / "peer-incoming-stopped-observation.json")
        funded = read_json(root / "funded-initial.json")
        ctl.RECORD = root
        try:
            name = f"{record.name}-independent-stopped-replay" if record.name in (RECEIPT_NAME, SETTLED_RECEIPT) else (
                "s22-reconciled-stopped-replay" if record.name == NAME else "s22-renewed-reconciled-stopped-replay")
            audit_path, audit = journey.replay(signed_height - 1, name)
        finally:
            ctl.RECORD = record
        effects = audit["monetary_records"]
        count = 2 if record.name in (RECEIPT_NAME, SETTLED_RECEIPT) else 1
        effect = effects[0]
        need(audit["operation_count"] == len(effects) == count
             and effect["transaction"] == funding["candidate"] == stopped["candidate"]
             and effect["height"] == funding["height"] and effect["fee"] == funding["fee"]
             and effect["outputs"] == [funding["recipient_commitment"], funding["change_commitment"]]
             and history.checkpoint_hash(funding["signed_successor"]) == funding["signed_successor_hash"],
             "S22_INDEPENDENT_REPLAY_OF_THE_ONE_EXACT_RETAINED_FUNDING")
        if record.name == SETTLED_RECEIPT:
            exact = read_json(journey.exchange / s22.FINAL)
            second = effects[1]
            ledger_second = read_json(root / "s18-signed-accounting.json")["payments"][1]
            need(owner.digest(journey.exchange / s22.FINAL) == con["observation_sha256"]
                 and owner.digest(root / "monetary-counters-after.json") == con["original_counter_sha256"]
                 and second["transaction"] == exact["candidate"] and second["height"] == exact["height"]
                 and second["fee"] == exact["fee"]
                 and exact["successor_height"] <= history.last
                 and history.checkpoint_hash(exact["successor_height"]) == ledger_second["signed_successor_hash"],
                 "S22_REATTACHED_SIGNED_SECOND_EFFECT")
        if record.name in (RENEWED_NAME, RECEIPT_NAME, SETTLED_RECEIPT):
            return reattach_renewed(owner, s22, journey, record, con, history, audit_path, funding, funded, setup)
        final_handover = read_json(root / "results/handover-10.json")
        # Run01 retained this authenticated handover before shutting down.
        need(signed_height == 51 and final_handover.get("current_ready") is True
             and final_handover.get("pinned_release_success") is True,
             "S22_EXACT_STOPPED_RUN01_SIGNER_BUDGET")
        counter_path = root / "monetary-counters-after.json"
        prior_count = read_json(counter_path)
        need(con["original_counter_sha256"] == owner.digest(counter_path)
             and prior_count == owner.s07.expected_counters(1), "S22_SAME_ORIGINAL_ADMISSION_CENSUS")
        desktop = {key: q["initial"][key] for key in ("journey_sha256", "cleanup_sha256", "owner_join_sha256")}
        sidecars = {name: s20.record_digest(owner, root / "admission" / name, 131072)
                    for name in ("receiver-discovery-initial-v1.json", "receiver-endpoint-evidence-initial-v1")}
        joined = {"schema": "cec-wallet-gui-s22-reconciled-stopped-cutoff-v1", "desktop": desktop,
                  "amendment_sha256": retained, "installed_receipt_sha256": con["initial_reconciled_sha256"],
                  "independent_stopped_replay_sha256": owner.digest(audit_path), "installation_sha256": owner.digest(installation),
                  "observed_at": con["original_stopped_at"], "original_valid_until": cutoff, "initial_action_seconds": 1800,
                  "original_admission": con["original_admission"], "same_provider_inputs": con["original_provider"],
                  "original_receiver_sidecars": sidecars, "signed_through": signed_height, "signed_hash": signed_hash,
                  "native_run_id": con["native_run_id"], "native_stop_sha256": con["original_stop_sha256"],
                  "native_process_registry_sha256": con["native_process_registry_sha256"],
                  "completed_handovers": 10, "remaining_handovers": 40, "monetary_counters": prior_count}
        write_json(root / "initial-joined.json", joined)
        while int(time.time()) < cutoff:
            journey.tick_storage_only()
            time.sleep(min(1, max(0, cutoff - time.time())))
        journey.tick_storage_only()
        now = int(time.time())
        need(int.from_bytes(owner.owner_file(root / "clock", 8), "big") >= cutoff and cutoff <= now < ceiling,
             "S22_REAL_RECONCILED_SIGNED_EXPIRY")
        write_json(root / "initial-expired.json", {"schema": "cec-wallet-gui-s22-real-retained-expiry-v1",
            "initial_join_sha256": owner.digest(root / "initial-joined.json"), "observed_at": now,
            "original_valid_until": cutoff, "provider_ceiling": ceiling,
            "waited_since_join_seconds": now - con["original_stopped_at"],
            "signed_through": signed_height, "signed_hash": signed_hash, "initial_action_seconds": 1800})
        term, _ = journey.start_renewal(horizon, joined, stopped, funding, effect, funded)
        tick = journey.renewed_tick(term)
        observed = journey.pay_renewed(term, funded, tick)
        journey.close_and_verify(joined, funded, observed, tick)
    except s20.StopRequested:
        return
    finally:
        exit_code = None if provider is None else owner.s13_setup.shut_down(provider, driver)
        for name in owner.SOCKETS:
            alias = root / "public-view/q" / name
            if os.path.lexists(alias):
                owner.private_inode(alias, stat.S_ISSOCK)
                alias.unlink()
        try:
            handover.stop()
        finally:
            ctl.RECORD = record
            ctl.invoke(lab, [sys.executable, "-B", runner, "stop", "--run", owner.NATIVE], "native-stop", 90)
        sockets = [str(path.relative_to(root)) for role in owner.ROLES
                   for path in (root / role).rglob("*") if path.is_socket()]
        write_json(record / "joined.json", {"provider_exit": exit_code, "sockets_remaining": sockets,
                                             "native_stop_sha256": owner.digest(record / "native-stop.log")})
        need(exit_code in (None, 0) and not sockets, "S22_RECONCILED_PROVIDER_AND_SOCKET_CLEANUP")
