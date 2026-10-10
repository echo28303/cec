"""One retained M4 action, with explicit observation or original-byte delivery.

This module deliberately has a separate result contract from selected100. All
private projections remain in the retained run's owner-only evidence directory.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
from types import SimpleNamespace

PHASE = "observe_prior_action1"
MODE = "M4_ACTION1_OBSERVATION_ONLY_V1"
SCOPE = "M4_ACTION1_OBSERVATION_ONLY"
DELIVERY_PHASE = "deliver_prior_action1"
DELIVERY_MODE = "M4_ACTION1_ORIGINAL_DELIVERY_V1"
DELIVERY_SCOPE = "M4_ACTION1_ORIGINAL_DELIVERY"


def delivery(value):
    return value.get("execution_phase") == DELIVERY_PHASE


def mode(value):
    return DELIVERY_MODE if delivery(value) else MODE


def scope(value):
    return DELIVERY_SCOPE if delivery(value) else SCOPE


def trace_schema(value):
    return ("cec-llwr-runtime-m4-action1-delivery-trace-v1" if delivery(value)
            else "cec-llwr-runtime-m4-action1-observation-trace-v1")


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def selected(value):
    if "execution_phase" not in value:
        return False
    need(value["execution_phase"] in (PHASE, DELIVERY_PHASE), "M4_B_EXECUTION_PHASE")
    return True


def deadlines():
    return dict(whole_seconds=2500, workload_seconds=1500, startup_authentication_seconds=600,
                observation_seconds=900, final_verification_seconds=550, census_seconds=90,
                cleanup_seconds=150, final_publication_seconds=30)


def durations():
    return dict(runner_seconds=3600, workload_seconds=2600, finalization_seconds=650,
                cleanup_seconds=120, publication_seconds=30, controller_seconds=2500)


def driver_bounds():
    return dict(reopen_seconds=180, age_seconds=1, release_seconds=599,
                join_seconds=120, driver_max_seconds=900)


def prior_capture(C, contract):
    """The closed cont02 H518 is input evidence, never a monetary zero claim."""
    ledger = C.retained_document(contract["input"]["terminal_ledger"])
    rows = [r for r in ledger["attempts"] if r["attempt_id"] == contract["prior_stage"]["attempt_id"]]
    C.need(len(rows) == 1, "M4_B_PRIOR_ATTEMPT")
    row = rows[0]
    native = C.retained_document(row["controller_accounting"])
    root = Path(row["controller_accounting"]["path"]).parent
    index = C.retained_document(dict(path=str(root/"raw-evidence-sha256.json"),
                                     sha256=native["raw_evidence_index_sha256"]))
    capture = C.retained_document(dict(path=str(root/"signed-replay.json"), sha256=index["signed-replay.json"]))
    C.need(capture["height"] == 518 and capture["status"] == "PASS" and capture["validators"] == 9
           and all(capture[k] == v for k, v in native["signed_replay"].items()), "M4_B_H518_BINDING")
    return capture


def delivery_baseline(C, header, data, pins):
    """Authenticate the closed B handoff without changing its financial lineage."""
    binding = data.get("delivery_binding")
    C.need(type(binding) is dict and set(binding) == {
        "prior_checkpoint", "prior_final_command", "prior_signed_capture"}, "M4_B2_DELIVERY_BINDING")
    def document(pin):
        value = C.retained_document(pin); pins.append(pin); return value
    checkpoint = document(binding["prior_checkpoint"])
    C.need(checkpoint.get("schema") == "cec-m4-b-checkpoint-final-v1"
           and checkpoint.get("status") == "PARTIAL_M4_B_UNRESOLVED"
           and checkpoint.get("native_attempts_closed") is True
           and checkpoint.get("remaining") == dict(fresh=0, retained=19), "M4_B2_PRIOR_CHECKPOINT")
    evidence = {p["path"]:p["sha256"] for p in checkpoint["root_and_evidence_pins"]}
    ledger_pin = header["grant_terminal_ledger"]
    C.need(evidence.get(ledger_pin["path"]) == ledger_pin["sha256"], "M4_B2_CLOSED_LEDGER_PIN")
    ledger = document(ledger_pin)
    C.need(len(ledger.get("attempts", [])) == 42
           and all(r.get("end") is not None for r in ledger["attempts"]), "M4_B2_CLOSED42_REQUIRED")
    last = ledger["attempts"][-1]
    C.need(last.get("attempt_id") == "B1-N9-11-M4-B-ACTION1-cont02"
           and last.get("outcome") == "PARTIAL_M4_B_UNRESOLVED"
           and last.get("actual_native_debit") == dict(fresh=0, retained=1), "M4_B2_PRIOR_OUTCOME")
    old_header = document(dict(path=last["prospective_plan"]["path"],
                               sha256=last["prospective_plan"]["plan_sha256"]))
    old_data = document(old_header["retained_input"])
    C.need(old_header.get("execution_phase") == PHASE
           and header["grant_prior_admission_review"] == old_header["grant_prior_admission_review"]
           and all(data.get(k) == old_data.get(k) for k in (
               "terminal_ledger", "manifest", "original_trace", "original_events", "reference_plan",
               "concurrent_plan", "entries", "selected_action_indices", "original_socket_root")),
           "M4_B2_ORIGINAL_FINANCIAL_LINEAGE")
    previous_ledger = C.retained_grant_baseline(old_header, old_data, pins)
    C.retained_ledger_prefix(old_header, ledger, previous_ledger)
    independent = document(last["independent_accounting"])
    C.need(evidence.get(last["independent_accounting"]["path"]) == last["independent_accounting"]["sha256"],
           "M4_B2_PRIOR_INDEPENDENT_PIN")
    result_contract(independent, old_header)
    C.need(independent["signed_replay"]["height"] == 605
           and independent["monetary_census"]["unique_effects"] == 203
           and independent["authority"]["financial_submissions"] == 0,
           "M4_B2_H605_BASELINE")
    native = document(last["controller_accounting"])
    C.need(independent["native_result_sha256"] == last["controller_accounting"]["sha256"],
           "M4_B2_PRIOR_CONTROLLER_PIN")
    directory = Path(last["controller_accounting"]["path"]).parent
    raw = document(dict(path=str(directory/"raw-evidence-sha256.json"),
                        sha256=native["raw_evidence_index_sha256"]))
    C.need(binding["prior_signed_capture"] == dict(path=str(directory/"signed-replay.json"),
               sha256=raw["signed-replay.json"])
           and independent["private_input_pins"].get(binding["prior_final_command"]["path"])
               == binding["prior_final_command"]["sha256"], "M4_B2_PRIOR_PAYLOAD_CAPTURE_PINS")
    capture = document(binding["prior_signed_capture"])
    command = document(binding["prior_final_command"])
    C.need(capture.get("height") == 605 and capture.get("validators") == 9
           and capture.get("status") == "PASS" and command.get("coherent") is True
           and command.get("kind") == "prepare" and C.HEX.fullmatch(command.get("outbox_sha256", "")),
           "M4_B2_ORIGINAL_PAYLOAD_REQUIRED")
    root = document(last["root_episode"])
    C.need(evidence.get(last["root_episode"]["path"]) == last["root_episode"]["sha256"]
           and root.get("status") == "PASS" and root.get("resources_closed") is True
           and root.get("cleanup", {}).get("remaining_owned") == 0,
           "M4_B2_PRIOR_CLEANUP")
    return ledger


def validate_trace(C, contract, trace, executable_sha):
    data = contract["input"]
    C.need(selected(data), "M4_B_INPUT_PHASE")
    binding = trace.get("binding", {})
    rows = trace.get("observations")
    C.need(trace.get("schema") == trace_schema(data)
           and type(rows) is list and len(rows) == 1 and rows[0].get("index") == 1,
           "M4_B_TRACE_POPULATION")
    C.need(binding.get("execution_phase") == data["execution_phase"] and binding.get("measured_denominator") == 1
           and binding.get("observed_action_indices") == [1]
           and binding.get("selected_action_indices") == list(range(1, 101))
           and binding.get("new_offer_population") == 0
           and binding.get("prior_offer_observation_population") == 1
           and binding.get("active_actor_limit") == 2
           and binding.get("actual_sender_proof_jobs_bound") == 0,
           "M4_B_TRACE_SCOPE")
    C.need(binding.get("retained_input_sha256") == contract["header"]["retained_input"]["sha256"]
           and binding.get("manifest_sha256") == data["manifest"]["sha256"]
           and binding.get("reference_plan_sha256") == data["reference_plan"]["sha256"]
           and binding.get("concurrent_plan_sha256") == data["concurrent_plan"]["sha256"]
           and binding.get("adapter_sha256") == executable_sha,
           "M4_B_TRACE_SOURCE_BINDING")
    plan = C.retained_document(data["reference_plan"])
    configs = sorted({a[k] for a in plan["actions"] for k in ("sender_config","recipient_config")})
    expected_configs = [plan["actions"][1][k] for k in ("sender_config","recipient_config")]
    C.need(binding.get("observation_actor_slots") == [configs.index(p) for p in expected_configs]
           and binding.get("observation_actor_config_sha256") ==
               [data["entries"][0][k]["sha256"] for k in ("sender_config","recipient_config")],
           "M4_B_ORIGINAL_ACTOR_BINDING")
    row = rows[0]
    original = contract["old_rows"]["M4"][1]
    C.need(row.get("tx_id_hex") == row.get("original_retained_tx_id_hex") == original["tx_id_hex"]
           and row.get("prior_offer") == contract["prior_stage"]["prior_offers"][0]
           and row.get("offered") is False and row.get("started_ns") is None
           and row.get("deadline_ns") is None and row.get("new_proof_constructed") is False
           and all(row.get("offsets_ns", {}).get(k) is None for k in
                   ("user_action", "request_retained", "effective_action_deadline")), "M4_B_NO_NEW_OFFER")
    C.need(row.get("status") != "PASS" and trace.get("status") != "PASS", "M4_B_NOT_WORKLOAD_PASS")
    return rows


def effect_census(C, contract, before, final, before_capture, final_capture, run):
    """Account all signed effects, including unexpected activity, without offers."""
    C.need(set(before) <= set(final) and all(before[k] == final[k] for k in before), "M4_B_EFFECT_REWIND")
    old = contract["old_rows"]
    prior = {r["tx_id_hex"] for cell, rows in old.items() for r in (rows[:1] if cell == "M4" else rows)
             if r.get("tx_id_hex")}
    held = C.retained_held_ids(old["M4"])
    C.need(len(prior) == 203 and prior <= set(final)
           and all(final[t]["height"] <= 509 for t in prior), "M4_B_PRIOR203")
    tx = held[0]
    delta = set(final) - prior
    other = delta - {tx}
    generated = C.read(run/"generated-public.json")
    state = final_capture["verified"]
    effects = len(final)
    slots = int(generated["tree_size"]) + 2*effects
    C.need(int(state["issued_atomic"]) == int(generated["issued_atomic"]) == 120089
           and int(state["burned_atomic"]) == effects
           and int(state["spent_count"]) == int(state["tree_size"]) == slots,
           "M4_B_SIGNED_CONSERVATION")
    return dict(status="PASS", scope="COMPLETE_PUBLIC_DELTA_FROM_AUTHENTICATED_H509",
        prior_effects=203, before_height=before_capture["height"], final_height=final_capture["height"],
        before_effects=len(before), unique_effects=effects, total_delta_effects=len(delta),
        effects_first_observed_this_episode=len(set(final)-set(before)),
        action1_included=tx in final, action1_included_before_observation=tx in before,
        action1_newly_observed_inclusion=tx in final and tx not in before,
        action1_inclusion_height=final.get(tx, {}).get("height"), action1_fees_atomic=str(int(tx in final)),
        other_delta_effects=len(other), actions2_to100_effects=len(other & set(held[1:100])),
        unselected900_effects=len(other & set(held[100:])),
        unexplained_effects=len(other-set(held)), unexpected_effect_ids=sorted(other),
        issued_atomic="120089", burned_atomic=str(effects), conserved_unburned_atomic=str(120089-effects),
        spent_count=slots, tree_size=slots, new_authorized_payments=0, new_offered_payments=0)


def state_inventory(C, contract, selected_indices=(1,)):
    """File-only selector/authorization census, without opening any wallet.

    Immutable rooted object contents are authenticated by wallet opening and
    signed replay for the two selected wallets. Historical object bytes across
    unrelated wallets are deliberately not all read; leaf directory identities
    detect membership changes, not arbitrary edits to existing object bytes.
    """
    data = contract["input"]
    plan = C.retained_document(data["reference_plan"])
    configs = sorted({a[k] for a in plan["actions"] for k in ("sender_config","recipient_config")})
    chosen = {plan["actions"][i][k] for i in selected_indices for k in ("sender_config","recipient_config")}
    selected_slots = sorted(configs.index(name) for name in chosen)
    protected, selected_files, retained_heads, directories, clients = {}, {}, {}, {}, {}
    roots = set()
    def file(path, target):
        info=path.lstat()
        C.need(not path.is_symlink() and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
               and not info.st_mode & 0o022 and info.st_size <= 16*1024**2,"M4_B_STATE_FILE_METADATA")
        target[str(path)]=C.digest(path)
        C.need(len(protected)+len(selected_files) <= 65536,"M4_B_STATE_FILE_BOUND")
    def directory(path, mutable):
        info=path.lstat()
        C.need(not path.is_symlink() and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
               and not info.st_mode & 0o077,"M4_B_STATE_DIRECTORY_METADATA")
        if not mutable:
            directories[str(path)]={k:getattr(info,k) for k in ("st_dev","st_ino","st_mode","st_uid","st_mtime_ns","st_ctime_ns")}
    for name in configs:
        config=C.read(Path(name)); file(Path(name),protected)
        mutable=name in chosen
        wallet=C.private(config["wallet_dir"],True); keyring=C.private(config["keyring_dir"],True)
        C.need(wallet not in roots and keyring not in roots,"M4_B_SHARED_PRIVATE_STATE")
        roots.update((wallet,keyring))
        directory(wallet,mutable);directory(keyring,mutable)
        C.need({p.name for p in wallet.iterdir()} == {"wallet.age","indexed-objects-v2","public-pages-v2"},
               "M4_B_WALLET_LAYOUT")
        # Joint observation never rewrites the frozen legacy ciphertext.
        file(wallet/"wallet.age",protected)
        index=wallet/"indexed-objects-v2";directory(index,mutable)
        C.need({p.name for p in index.iterdir()} == {"objects"},"M4_B_PRIVATE_OBJECT_LAYOUT")
        directory(index/"objects",mutable)
        public=wallet/"public-pages-v2";directory(public,mutable)
        namespaces={"applied","block-evidence","commitments","controls","orchard","payments","root_history",
                    "root_membership","seal_payments","sealed","seals","spends","unresolved_seals","unresolved_seals_by_nf"}
        C.need({p.name for p in public.iterdir()} == namespaces,"M4_B_PUBLIC_OBJECT_LAYOUT")
        for namespace in sorted(namespaces):
            path=public/namespace;directory(path,mutable)
            if namespace != "orchard":
                C.need({p.name for p in path.iterdir()} == {"objects"},"M4_B_PUBLIC_NAMESPACE_LAYOUT")
                directory(path/"objects",mutable)
        for path in keyring.iterdir():
            head=mutable and (path.name == "current-head" or re.fullmatch(
                r"retained-head-[0-9a-f]{64}|\.(?:retained|selected)-head-[0-9]+-[0-9]+-[0-9]+",path.name))
            file(path,selected_files if head else protected)
            if head and path.name != "current-head":
                digest=selected_files[str(path)];retained_heads[str(path)]=digest
                if path.name.startswith("retained-head-"):
                    C.need(path.name == "retained-head-"+digest,"M4_B_RETAINED_HEAD_DIGEST")
    original_clients=Path(data["original_trace"]["path"]).parent/"clients"
    C.private(original_clients,True)
    for path in original_clients.iterdir():
        C.need(path.name.isdigit() and int(path.name) < len(configs),"M4_B_CLIENT_DIRECTORY")
        mutable=int(path.name) in selected_slots;directory(path,mutable)
        for child in path.iterdir():
            C.need(child.name == "context.json" or re.fullmatch(
                r"[0-9a-f]{32}\.(?:request\.json|receipt\.json|delivery\.lock)",child.name),"M4_B_CLIENT_FILE")
            file(child,selected_files if mutable else protected)
            if mutable:clients[str(child)]=selected_files[str(child)]
    C.need(len(selected_slots) == len(chosen) and len(selected_slots) >= 2,"M4_B_SELECTED_WALLET_COUNT")
    return dict(schema="cec-llwr-observation-protected-selectors-v1",protected=protected,selected=selected_files,
        selected_retained_heads=retained_heads,selected_slots=selected_slots,selected_clients=clients,
        protected_directories=directories,immutable_object_full_byte_census="NOT_RUN")


def authority_evidence(C, contract, trace, directory, before_state, after_state):
    C.need(before_state["protected"] == after_state["protected"],"M4_B_UNRELATED_WALLET_CHANGED")
    C.need(all(after_state["selected_retained_heads"].get(k) == v for k,v in before_state["selected_retained_heads"].items()),
           "M4_B_RETAINED_AUTHORIZATION_HISTORY_CHANGED")
    C.need(before_state.get("protected_directories") == after_state.get("protected_directories"),
           "M4_B_UNRELATED_DIRECTORY_CHANGED")
    C.need(all(after_state.get("selected_clients",{}).get(k) == v for k,v in before_state.get("selected_clients",{}).items()),
           "M4_B_ORIGINAL_CLIENT_HISTORY_CHANGED")
    slots = before_state["selected_slots"]
    C.need(len(slots) == 2 and slots == after_state["selected_slots"],"M4_B_TWO_ORIGINAL_WALLETS")
    events = []
    raw = (directory/"events.jsonl").read_bytes()
    C.need(raw.endswith(b"\n") and len(raw) <= 64*1024**2,"M4_B_EVENT_BOUND")
    for line in raw.splitlines():
        C.need(len(line) <= 256*1024,"M4_B_EVENT_FRAME_BOUND")
        events.append(json.loads(line,object_pairs_hook=C.b.pairs))
    financial = {"user_action","request_retained","prepare_request_retained","receive_address_allocated"}
    C.need(not any(e.get("stage") in financial for e in events),"M4_B_FINANCIAL_EVENT")
    opened = [e["detail"]["slot"] for e in events if e.get("stage") == "runtime_open_complete"]
    stopped = [e for e in events if e.get("stage") == "runtime_stopped"]
    C.need(sorted(opened) == slots and sorted(e["detail"]["slot"] for e in stopped) == slots,
           "M4_B_EXACT_RUNTIME_POPULATION")
    C.need(all(e["detail"]["actor"]["proof_jobs_started"] == 0 for e in stopped),
           "M4_B_PROOF_JOB_STARTED")
    reports = trace.get("actual_backend_report_files",[])
    C.need(type(reports) is list and reports,"M4_B_BACKEND_REPORTS_REQUIRED")
    report_slots=set()
    delivering=delivery(contract.get("input", {}))
    sender_slot=trace["binding"]["observation_actor_slots"][0] if delivering else None
    original=C.retained_document(contract["input"]["delivery_binding"]["prior_final_command"]) if delivering else None
    terminal_reports={}
    submissions=0
    for ref in reports:
        C.need(ref.get("slot") in slots and ref.get("index") == 1
               and type(ref.get("file")) is str and Path(ref["file"]).parts[0] == "reports"
               and ".." not in Path(ref["file"]).parts,"M4_B_BACKEND_REPORT_SCOPE")
        report=C.read(directory/ref["file"])
        actual=report["actual"]
        selected_sender=delivering and ref["slot"] == sender_slot
        C.need(report["slot"] == ref["slot"] and report["index"] == 1
               and (actual.get("released_delivery_only") is True and actual.get("observation_only") is False
                    if selected_sender else actual.get("observation_only") is True
                    and actual.get("released_delivery_only", False) is False)
               and all(type(actual.get(k)) is int and actual[k] == 0 for k in
                       (("financial_command_dispatches","address_allocation_invocations") if selected_sender else
                        ("financial_command_dispatches","address_allocation_invocations","financial_network_submissions"))),
               "M4_B_FINANCIAL_SIDE_EFFECT")
        if selected_sender:
            count=actual.get("financial_network_submissions")
            C.need(type(count) is int and submissions <= count <= 64
                   and actual.get("released_delivery_attempts") == count
                   and actual.get("released_delivery_submission_overflow") is False,
                   "M4_B2_SUBMISSION_CENSUS")
            records=actual.get("released_delivery_submissions")
            C.need(type(records) is list and len(records) == count
                   and [r.get("attempt") for r in records] == list(range(1,count+1))
                   and all(r.get("transaction_id_hex") == original["transaction_id_hex"]
                       and r.get("outbox_sha256") == original["outbox_sha256"] for r in records),
                   "M4_B2_EXACT_BYTE_DISPATCH")
            submissions=count
        if ref.get("post_shutdown") is True:
            C.need(ref["slot"] not in terminal_reports, "M4_B2_DUPLICATE_TERMINAL_REPORT")
            C.need(actual.get("terminal_after_shutdown") is True, "M4_B2_TERMINAL_REPORT_REQUIRED")
            terminal_reports[ref["slot"]]=actual
        report_slots.add(ref["slot"])
    C.need(report_slots == set(slots),"M4_B_BACKEND_REPORT_COVERAGE")
    if delivering:
        C.need(set(terminal_reports) == set(slots), "M4_B2_TERMINAL_REPORT_REQUIRED")
    requests=0
    for name in after_state["selected"].keys()-before_state["selected"].keys():
        if not name.endswith(".request.json"): continue
        retained=C.read(Path(name),128*1024)
        C.need(C.digest(Path(name)) == after_state["selected"][name],"M4_B_CLIENT_REQUEST_CHANGED")
        request=retained["request"]; command=request["command"]
        C.need(retained.get("schema") == "cec-wallet-runtime-client-request-v1"
               and retained["request_sha256_hex"] == hashlib.sha256(json.dumps(request,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
               and command.get("command") in ("status","sync","received_spendability","command_status","history","stop"),
               "M4_B_FORBIDDEN_RETAINED_REQUEST")
        requests+=1
    result=dict(status="PASS",wallet_runtime_opens=2,financial_commands=0,financial_submissions=submissions,
        address_allocations=0,proof_jobs=0,observed_new_client_requests=requests,
        protected_files=len(before_state["protected"]),protected_before_after_equal=True,
        selected_observation_files_changed=sum(before_state["selected"].get(k)!=v for k,v in after_state["selected"].items()),
        selected_observation_files_removed=len(before_state["selected"].keys()-after_state["selected"].keys()),
        selected_retained_heads_added=len(after_state["selected_retained_heads"].keys()-before_state["selected_retained_heads"].keys()),
        immutable_object_full_byte_census="NOT_RUN",
        scope="Actual runtime counters and two-actor census; protected selectors, authorization/client bytes and directory identities")
    if delivering:
        result.update(exact_original_bytes_only=True, recipient_observation_only=True,
            terminal_submission_report=True, submissions=terminal_reports[sender_slot]["released_delivery_submissions"],
            delivery_stop_reason=terminal_reports[sender_slot].get("released_delivery_stop_reason"))
    return result


def controller(C, value, run, store, auxiliary, args, S, contract):
    """No path to profile_controller or its 99-release producer exists here."""
    C.need(contract is not None and selected(contract["header"]), "M4_B_CONTROLLER_SCOPE")
    C.enforce_declared_cpu_envelope(value)
    output = Path(value["output_directory"])
    value = dict(value, _scenario_plan_sha256=C.digest(args.plan))
    started = time.monotonic()
    end = getattr(args, "absolute_deadline", None) or started+2320
    C.need(math.isfinite(end) and started < end <= started+2320, "M4_B_ABSOLUTE_EPISODE_BOUND")
    cleanup_end, census_end, verify_end = end-30, end-180, end-270
    observation_end, startup_end = end-820, end-1720
    C.need(startup_end > started, "M4_B_STARTUP_RESERVE")
    delivering = delivery(contract["input"])
    result = dict(schema="cec-llwr-runtime-healthy-result-v1", scope=scope(value), status="RUNNING",
        attempt_id=value["attempt_id"], manifest_sha256=run.manifest_hash,
        plan_sha256=C.digest(args.plan), retained_mode=mode(value), execution_phase=value["execution_phase"],
        planned=1, prior_offer_observation_population=1, new_authorized_payments=0,
        new_offer_population=0, full_m4_status="INCOMPLETE", selected100_status="NOT_RUN",
        automatic_continuation_allowed=False, original_status="FAIL", cleanup="PENDING",
        commands=[], cells=[], observation_start_monotonic_ns=None, observation_end_monotonic_ns=None,
        episode_start_monotonic_ns=time.monotonic_ns(), absolute_deadline_monotonic=end)
    C.atomic(output/"prepared.json", dict(status="PREPARED", execution_phase=value["execution_phase"],
        plan_sha256=C.digest(args.plan), manifest_sha256=run.manifest_hash))
    C.atomic(output/"result.json", result)
    images = output/"bin"; images.mkdir(mode=0o700)
    pin = auxiliary["roles"][C.ROLE]
    executable = images/C.ROLE
    store.materialize(pin["sha256"], executable, pin["bytes"])
    owner = None
    auth = None
    saved = {s: signal.getsignal(s) for s in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT)}
    def interrupted(_s, _f):
        raise C.Refused("M4_B_ABSOLUTE_PHASE_DEADLINE")
    def arm(deadline):
        C.need(time.monotonic() < deadline, "M4_B_PHASE_RESERVE_EXHAUSTED")
        signal.setitimer(signal.ITIMER_REAL, deadline-time.monotonic())
    for s in saved: signal.signal(s, interrupted)
    try:
        arm(startup_end)
        owner = S.Owner()
        C.atomic(output/"state-before.json",state_inventory(C,contract))
        result["timer_readbacks"] = C.load("scripts/cec-nsr.py", "m4_b_timers").check_timers(run, C.expected_manifest_resources(value))
        run.start(); result["native_started"] = True
        result["startup_elapsed_ns"] = int((time.monotonic()-started)*10**9)
        logs = output/"before-verification"; logs.mkdir(mode=0o700)
        before_live = C.LiveVerification(value, run, S, logs, startup_end)
        before = before_live.verified
        C.atomic(output/"before-signed-replay.json", before)
        result["before_signed_replay"] = before
        logs = output/"prefix-authentication"; logs.mkdir(mode=0o700)
        pilot = C.load("scripts/cec-llwr-two-payment-pilot.py", "llwr_m4_prefix")
        source_pins = {str(C.ROOT/n): C.digest(C.ROOT/n) for n in
                      ("scripts/cec_llwr_prefix.py", "scripts/cec-llwr-two-payment-pilot.py", "scripts/cec-llwr-owned-supervisor.py")}
        image = run.manifest["binaries"]["generator"]
        auth = pilot.prefix_session(run, dict(path=run.binary("generator"), sha256=image["sha256"]),
            S, logs, startup_end, source_pins, recorded_pins=C.retained_recorded_prefix(contract,run.path), overall_deadline=end)
        previous = prior_capture(C, contract)
        result["historical_h518_capture"] = previous
        result["h509_to_h518"] = pilot.retained_prefix(run,contract["old_capture"],previous,auth)
        result["h518_to_before"] = pilot.retained_prefix(run,previous,before,auth)
        if delivering:
            baseline = C.retained_document(contract["input"]["delivery_binding"]["prior_signed_capture"])
            result["h518_to_h605"] = pilot.retained_prefix(run,previous,baseline,auth)
            result["h605_to_before"] = pilot.retained_prefix(run,baseline,before,auth)
        arm(observation_end)
        directory = output/"M4"; directory.mkdir(mode=0o700)
        plans = directory/"plans"; plans.mkdir(mode=0o700)
        logs = directory/"logs"; logs.mkdir(mode=0o700)
        data = contract["input"]
        driver_end = min(observation_end,time.monotonic()+driver_bounds()["driver_max_seconds"])
        argv = [str(executable), "--cell", "M4", "--plan", data["reference_plan"]["path"],
            "--socket-root", data["original_socket_root"], "--concurrent-plan", data["concurrent_plan"]["path"],
            "--retained-m4-input", contract["header"]["retained_input"]["path"],
            "--retained-m4-input-sha256", contract["header"]["retained_input"]["sha256"],
            "--execution-deadline-monotonic-ns", str(int((driver_end-120)*10**9))]
        if delivering:
            argv.extend(["--delivery-authenticated-height", str(before["height"])])
        result["observation_start_monotonic_ns"] = time.monotonic_ns()
        code = C.isolated_command(S,argv,logs,"driver",driver_end-35,observation_end,result["commands"],allow_failure=True)
        result["observation_end_monotonic_ns"] = time.monotonic_ns()
        trace_path = plans/"trace/trace.json"
        trace = C.read(trace_path,128*1024**2)
        rows = validate_trace(C,contract,trace,pin["sha256"])
        if delivering:
            C.need(trace["binding"].get("delivery_authenticated_height") == before["height"],
                   "M4_B2_CURRENT_HISTORY_BINDING")
        C.atomic(directory/"private-observations.json",rows)
        result["cells"] = [dict(id="M4", trace_sha256=C.digest(trace_path), driver_exit_code=code)]
        C.need(trace.get("run_error") is None and trace.get("execution_status") == ("DELIVERY_FINISHED" if delivering else "OBSERVATION_FINISHED")
               and (code,trace.get("status")) in ((0,"OBSERVED_COMPLETE"),(1,"INCOMPLETE")), "M4_B_OBSERVATION_DRIVER_FAILED")
    except BaseException as error:
        result["failure_code"] = str(error) if C.SAFE.fullmatch(str(error)) else "M4_B_OBSERVATION_FAILURE"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        if result["observation_start_monotonic_ns"] is not None and result["observation_end_monotonic_ns"] is None:
            result["observation_end_monotonic_ns"] = time.monotonic_ns()
    try:
        arm(verify_end)
        logs = output/"final-verification"; logs.mkdir(mode=0o700)
        live = C.LiveVerification(value,run,S,logs,verify_end)
        final = live.verified
        C.atomic(output/"signed-replay.json",final)
        result["signed_replay"] = {k: final[k] for k in ("status","validators","height")}
        C.need(auth is not None and "before_signed_replay" in result, "M4_B_BEFORE_AUTHENTICATION_REQUIRED")
        auth.set_phase_deadline(verify_end)
        result["authenticated_retained_prefix"] = pilot.retained_prefix(run,contract["old_capture"],final,auth)
        result["before_to_final"] = pilot.retained_prefix(run,result["before_signed_replay"],final,auth)
        arm(census_end)
        result["monetary_census"] = effect_census(C,contract,pilot.payloads(run,result["before_signed_replay"]),
            pilot.payloads(run,final),result["before_signed_replay"],final,run.path)
        live.close(value,final,output)
    except BaseException as error:
        result["census_failure_code"] = str(error) if C.SAFE.fullmatch(str(error)) else "M4_B_SIGNED_CENSUS_FAILURE"
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        errors=[]
        try:
            arm(cleanup_end-5)
            errors.extend(C.stop_owned(run,C.load("scripts/cec-contention-recovery.py","m4_b_cleanup"),cleanup_end-5))
        except BaseException:
            errors.append("M4_B_NATIVE_CLEANUP_FAILED")
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
        if owner is not None:
            try:
                arm(cleanup_end)
                closure=S.cleanup(owner,None,cleanup_end); result["controller_cleanup"]=closure
                errors.extend(closure["errors"])
                C.need(closure["remaining_owned"] == 0 and closure["census_complete"] is True,"M4_B_CLEANUP_UNKNOWN")
            except BaseException:
                errors.append("M4_B_CONTROLLER_CLEANUP_FAILED")
            finally:
                signal.setitimer(signal.ITIMER_REAL,0)
                try:
                    owner.close()
                except BaseException:
                    errors.append("M4_B_OWNER_CLOSE_FAILED")
        result.update(cleanup_details=errors,cleanup="STOPPED_REAPED" if not errors else "FAILED")
        try:
            arm(end)
            C.atomic(output/"state-after.json",state_inventory(C,contract))
        except BaseException:
            result["preservation_failure_code"]="M4_B_STATE_PRESERVATION_UNKNOWN"
        result["status"]="PARTIAL" if not errors and not any(result.get(k) for k in ("failure_code","census_failure_code","preservation_failure_code")) else "FAIL"
        result["episode_end_monotonic_ns"]=time.monotonic_ns()
        if result["observation_start_monotonic_ns"] is not None:
            result["observation_duration_ns"]=result["observation_end_monotonic_ns"]-result["observation_start_monotonic_ns"]
        try:
            arm(end)
            C.atomic(output/"result.json",result,replace=True)
            C.atomic(output/"raw-evidence-sha256.json",C.k.raw_evidence_hashes(output,maximum_files=50000))
            result["raw_evidence_index_sha256"]=C.digest(output/"raw-evidence-sha256.json")
            C.atomic(output/"result.json",result,replace=True)
            C.atomic(output/"aggregate.json",export(result))
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            for s,h in saved.items(): signal.signal(s,h)
    return dict(status=result["status"],planned=1,cleanup=result["cleanup"],attempt_id=value["attempt_id"])


def export(result):
    return {k:result[k] for k in ("schema","scope","status","planned","prior_offer_observation_population",
        "new_authorized_payments","new_offer_population","full_m4_status","selected100_status",
        "automatic_continuation_allowed","cleanup")}


def private_payment(C, contract, trace, baseline, command, recipient, sender, before_recipient, public):
    """Pure predicates over genuine owner projections and authenticated bytes."""
    data=contract["input"]; entry=data["entries"][0]; row=trace["observations"][0]
    tx=contract["old_rows"]["M4"][1]["tx_id_hex"]
    stable=("command_id","kind","payload_sha256","outbox_sha256","transaction_id_hex",
        "input_origins_hex","input_nullifiers_hex","owned_input_value_atomic","internal_counter_digest",
        "external_counter_digest","payment_amount_atomic","change_amount_atomic","fee_atomic")
    C.need(all(baseline[k] == command[k] for k in stable)
           and baseline.get("coherent") is True and command.get("coherent") is True
           and baseline.get("kind") == "prepare" and command["transaction_id_hex"] == tx
           and hashlib.sha256(command["command_id"].encode()).hexdigest() == entry["command_sha256"],
           "M4_B_PRIVATE_AUTHORIZATION_CHANGED")
    request=C.retained_document(entry["original_action_request"])
    association=dict(schema="cec-wallet-runtime-backend-v1",local_id=list(bytes.fromhex(command["command_id"])),
                     kind="prepare",address=request["address"],amount=request["amount"],original=None)
    payload=hashlib.sha256(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0"+
        json.dumps(association,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
    C.need(command["payload_sha256"] == payload and command["payment_amount_atomic"] == request["amount"] == 100
           and command["owned_input_count"] == 1 and command["change_amount_atomic"] == 0
           and command["fee_atomic"] == 1 and int(command["owned_input_value_atomic"]) == 101,
           "M4_B_ORIGINAL_INTENT_CONSERVATION")
    C.need(recipient["next_receiver"] == before_recipient["next_receiver"], "M4_B_RECIPIENT_ALLOCATION_CHANGED")
    status=row.get("exact_sender_command_status")
    C.need(type(status) is dict and status.get("schema") == "cec-wallet-runtime-ipc-v1"
           and status.get("command_id") == command["command_id"]
           and status.get("transaction_id_hex") in (None,tx),"M4_B_EXACT_COMMAND_STATUS_REQUIRED")
    included=tx in public
    consumed=False
    if included:
        payment=public[tx]
        C.need(command["outbox_sha256"] == payment["payment_sha256"] and payment["fee_atomic"] == 1
               and set(command["input_nullifiers_hex"]) <= set(payment["nullifiers"]),"M4_B_EXACT_SIGNED_PAYMENT")
        consumed=command["authenticated_spent_count"] == 1 and command["input_spenders_hex"] == [tx]
    else:
        C.need(command["authenticated_spent_count"] == 0 and command["input_spenders_hex"] == [None]
               and command["reservation_owned_count"] == baseline["reservation_owned_count"] == 1,
               "M4_B_PENDING_INPUT_LOCK_CHANGED")
    C.need(command["verified_height"] == sender["verified_height"]
           and command["private_scan_height"] == sender["private_scan_height"],"M4_B_COMMAND_CURSOR_DISAGREEMENT")
    notes=[n for n in recipient["notes"] if n["origin_hex"] == tx and n["value_atomic"] > 0]
    C.need(len(notes) <= 1 and (included or not notes),"M4_B_FOREIGN_RECIPIENT_EVIDENCE")
    received=False
    if notes:
        n=notes[0]
        C.need(n["value_atomic"] == 100 and n["commitment_hex"] in public[tx]["commitments"],"M4_B_RECIPIENT_INTENT_MISMATCH")
        received=n["witness_verified"] is True and n["spent_by_hex"] is None and n["reserved"] is False and n["sealed"] is False
    status_agrees=(included and consumed and status.get("status") == "observed"
        and status.get("error_code") is None and status.get("transaction_id_hex") == tx
        and status.get("command_progress") in ("checkpoint_included","spendable"))
    # Old Release ACKs carry no queried transaction identity and never satisfy this.
    complete=included and consumed and received and status_agrees
    C.need(trace.get("completion_status") != "COMPLETE" or complete,"M4_B_FALSE_PRIVATE_COMPLETION")
    return dict(status="PASS" if complete else "PARTIAL",payment_completion=complete,
        exact_original_included=included,exact_input_consumption_verified=consumed,
        recipient_spendability=received,sender_status_agrees=status_agrees,
        sender_command_progress=status.get("command_progress"),sender_response_status=status.get("status"),
        original_intent_preserved=True,original_offer_clock_unchanged=True,
        input_reservation_owned_count=command["reservation_owned_count"],
        authenticated_spent_count=command["authenticated_spent_count"],
        pending_requires_separate_authority=not complete,
        terminal_non_success=False)


def cursor_verification(C,F,c,S,run,verified,output,deadline,inventories):
    states={}
    for row in inventories:
        height=row["verified_height"]
        C.need(type(height) is int and 1 <= height <= verified["height"]
               and row["private_scan_height"] == height,"M4_B_WALLET_CURSOR_SCOPE")
        states.setdefault(height,set()).add(row["state_hash_hex"])
    for height,expected in sorted(states.items()):
        if height == verified["height"]:
            summary=verified["verified"]
        else:
            logs=output/f"wallet-cursor-{height}"; logs.mkdir(mode=0o700)
            seconds=min(120,deadline-time.monotonic()-6)
            C.need(seconds > 0,"M4_B_CURSOR_RESERVE")
            result=S.isolated_supervise([c["immutable_roles"]["generator"]["path"],"__replay",str(run),
                str(run/verified["evidence"]/"v000"),str(height)],C.runtime_environment(),C.ROOT,logs,
                seconds,5,publication_seconds=1,whole_deadline=time.monotonic()+seconds,final_deadline=deadline)
            C.need(result["exit_code"] == 0 and result["failure"] is None and result["resources_closed"] is True
                   and result["cleanup"]["remaining_owned"] == 0 and result["cleanup"]["census_complete"] is True,
                   "M4_B_CURSOR_REPLAY")
            summary=json.loads(result["stdout"],object_pairs_hook=C.b.pairs)
            S.publish(output/f"wallet-cursor-{height}.json",summary)
        C.need(expected == {summary["state_hash_hex"]},"M4_B_SIGNED_CURSOR_DISAGREEMENT")
    return dict(status="PASS",distinct_heights=sorted(states),scope="Independent authenticated state at each retained private scan cursor")


def finalize(C,F,c,S,output,config_path):
    output=F.local(str(output)); C.need(not output.exists(),"M4_B_FINALIZATION_ONCE")
    output.mkdir(mode=0o700)
    started=time.monotonic(); end=started+c["replay_seconds"]
    C.need(c["replay_seconds"] == durations()["finalization_seconds"],"M4_B_FINALIZER_BUDGET")
    scenario=C.retained_document(c["scenario"]); contract=C.retained_closure(scenario)
    C.need(selected(scenario) and c["recipe"] == "healthy_b1","M4_B_FINALIZER_SCOPE")
    root=Path(c["controller_output_directory"]); run=Path(c["run_directory"])
    native,native_sha=S.read_json(root/"result.json",mode=0o600)
    C.need(native.get("scope") == scope(scenario) and native.get("attempt_id") == c["context"]
           and native.get("plan_sha256") == c["scenario"]["sha256"]
           and native.get("manifest_sha256") == S.observe(run/"manifest.json")[0]
           and native.get("cleanup") == "STOPPED_REAPED" and native.get("cleanup_details") == [],"M4_B_CLOSED_CONTROLLER_REQUIRED")
    manifest=C.read(run/"manifest.json")
    selected_run=SimpleNamespace(path=run,manifest=manifest,manifest_hash=C.digest(run/"manifest.json"),
        binary=lambda role:str(run/manifest["binaries"][role]["file"]))
    before=C.read(root/"before-signed-replay.json"); final=C.read(root/"signed-replay.json")
    C.need(before == native["before_signed_replay"] and all(final[k] == v for k,v in native["signed_replay"].items()),
           "M4_B_CAPTURE_BINDING")
    logs=output/"prefix-authentication"; logs.mkdir(mode=0o700)
    pilot=C.load("scripts/cec-llwr-two-payment-pilot.py","llwr_m4_prefix")
    auth=pilot.prefix_session(selected_run,c["immutable_roles"]["generator"],S,logs,end,
        {p["path"]:p["sha256"] for p in c["source_pins"]},
        recorded_pins=C.retained_recorded_prefix(contract,run),overall_deadline=end)
    previous=prior_capture(C,contract)
    comparisons={"h509_to_h518":pilot.retained_prefix(selected_run,contract["old_capture"],previous,auth),
        "h518_to_before":pilot.retained_prefix(selected_run,previous,before,auth),
        "before_to_final":pilot.retained_prefix(selected_run,before,final,auth),
        "authenticated_retained_prefix":pilot.retained_prefix(selected_run,contract["old_capture"],final,auth)}
    if delivery(scenario):
        baseline_capture=C.retained_document(contract["input"]["delivery_binding"]["prior_signed_capture"])
        comparisons.update(h518_to_h605=pilot.retained_prefix(selected_run,previous,baseline_capture,auth),
            h605_to_before=pilot.retained_prefix(selected_run,baseline_capture,before,auth))
    C.need(all(native.get(k) == v for k,v in comparisons.items()),"M4_B_PREFIX_DISAGREEMENT")
    replay=dict(status="PASS",kind="ACTUAL_SIGNED_OFFLINE",validators=9,height=final["height"],
        before_after_equal=True,captures=4,final_capture_present=True,capture_roles=["H509","H518","before","final"])
    if delivery(scenario):
        replay.update(captures=5,capture_roles=["H509","H518","H605","before","final"])
    S.publish(output/"signed-replay-complete.json",replay)
    directory=root/"M4/plans/trace"
    files=[directory/name for name in ("trace.json","events.jsonl","baseline-command.json","final-command.json",
        "baseline-recipient-inventory.json","final-recipient-inventory.json","final-sender-inventory.json")]
    files.extend([root/"state-before.json",root/"state-after.json"])
    if delivery(scenario):
        files.extend(directory/name for name in ("baseline-delivery.json", "final-delivery.json"))
    raw_index=C.retained_document(dict(path=str(root/"raw-evidence-sha256.json"),sha256=native["raw_evidence_index_sha256"]))
    pins={str(p):S.observe(p,bound=128*1024**2)[0] for p in files}
    C.need(all(raw_index.get(str(Path(p).relative_to(root))) == sha for p,sha in pins.items()),"M4_B_RAW_INPUT_CLOSURE")
    trace=C.read(directory/"trace.json",128*1024**2)
    for ref in trace.get("actual_backend_report_files",[]):
        path=directory/ref["file"]
        C.need(path.resolve(strict=True) == path and path.is_relative_to(directory/"reports"),"M4_B_REPORT_PATH")
        pins[str(path)]=S.observe(path,bound=128*1024**2)[0]
        C.need(raw_index.get(str(path.relative_to(root))) == pins[str(path)],"M4_B_REPORT_RAW_CLOSURE")
    rows=validate_trace(C,contract,trace,S.observe(root/"bin"/C.ROLE,bound=1024**3)[0])
    C.need(rows == C.read(root/"M4/private-observations.json") and len(native["cells"]) == 1
           and native["cells"][0]["trace_sha256"] == pins[str(directory/"trace.json")],"M4_B_TRACE_PROJECTION")
    authority=authority_evidence(C,contract,trace,directory,C.read(root/"state-before.json",128*1024**2),C.read(root/"state-after.json",128*1024**2))
    C.need(state_inventory(C,contract) == C.read(root/"state-after.json",128*1024**2),"M4_B_STATE_CHANGED_AFTER_CONTROLLER")
    public=pilot.payloads(selected_run,final)
    census=effect_census(C,contract,pilot.payloads(selected_run,before),public,before,final,run)
    C.need(census == native.get("monetary_census"),"M4_B_CENSUS_DISAGREEMENT")
    if delivery(scenario):
        C.need(trace["binding"].get("delivery_authenticated_height") == before["height"]
               and (not census["action1_included_before_observation"] or authority["financial_submissions"] == 0),
               "M4_B2_KNOWN_COMPLETION_RESUBMITTED")
    get=lambda name:C.read(directory/name)
    baseline,command=get("baseline-command.json"),get("final-command.json")
    recipient,sender=get("final-recipient-inventory.json"),get("final-sender-inventory.json")
    old_recipient=get("baseline-recipient-inventory.json")
    payment=private_payment(C,contract,trace,baseline,command,recipient,sender,old_recipient,public)
    if delivery(scenario):
        original=C.retained_document(contract["input"]["delivery_binding"]["prior_final_command"])
        C.need(all(original[k] == baseline[k] for k in ("command_id", "kind", "payload_sha256",
            "outbox_sha256", "transaction_id_hex", "input_origins_hex", "input_nullifiers_hex",
            "owned_input_value_atomic", "payment_amount_atomic", "change_amount_atomic", "fee_atomic",
            "internal_counter_digest", "external_counter_digest")), "M4_B2_ORIGINAL_BYTES_CHANGED")
    cursors=cursor_verification(C,F,c,S,run,final,output,end,[old_recipient,recipient,sender])
    C.need(pins == {p:S.observe(Path(p),bound=128*1024**2)[0] for p in pins},"M4_B_PRIVATE_EVIDENCE_CHANGED")
    F.configuration(config_path,S)
    C.need(time.monotonic() < end,"M4_B_FINALIZATION_DEADLINE")
    delivery_blocker=trace["observations"][0].get("delivery_blocker") if delivery(scenario) else None
    if delivery(scenario) and not payment["payment_completion"]:
        terminal_refusals=[r["response_class"] for r in authority["submissions"]
                           if r.get("response_class") in ("NODE_REFUSED", "NODE_RESPONSE_MISMATCH")]
        delivery_blocker=delivery_blocker or (terminal_refusals[-1] if terminal_refusals else None)
    blocked=any(native.get(k) for k in ("failure_code","census_failure_code","preservation_failure_code")) or bool(delivery_blocker)
    disposition=("BLOCKED_M4_B" if blocked else "PASS_M4_B_RECONCILED" if payment["payment_completion"]
                 and census["other_delta_effects"] == 0 else "PARTIAL_M4_B_UNRESOLVED")
    if delivery(scenario):
        disposition=("BLOCKED_M4_B2" if blocked else "PASS_M4_B2_DELIVERED" if payment["payment_completion"]
                     and census["other_delta_effects"] == 0 else "PARTIAL_M4_B2_UNRESOLVED")
    result=dict(schema="cec-llwr-complete-native-result-v1",status="FAIL" if blocked else "PASS",
        timing_policy=C.TIMING_POLICY,
        disposition=disposition,scope=scope(scenario),context=c["context"],recipe=c["recipe"],run_id=c["run_id"],
        native_result_sha256=native_sha,cleanup="STOPPED_REAPED",cleanup_errors=[],controller_status="PARTIAL",
        source_closure="MATCH",export_status="PASS",signed_replay=replay,monetary_census=census,
        action1=payment,authority=authority,wallet_cursors=cursors,private_input_pins=pins,
        new_authorized_payments=0,new_offered_payments=0,previously_offered_payments=1,
        full_m4_status="INCOMPLETE",selected100_status="NOT_RUN",automatic_continuation_allowed=False,
        observation_duration_ns=native.get("observation_duration_ns"),**comparisons)
    if delivery(scenario):
        result.update(delivery_blocker=delivery_blocker,
            original_delivery_state=get("baseline-delivery.json"),final_delivery_state=get("final-delivery.json"),
            timing_scope="Separate resume and backend transport clock offsets; original offer UNKNOWN unchanged")
    C.need(C.read(root/"aggregate.json") == export(native),"M4_B_EXPORT_DISAGREEMENT")
    S.publish(output/"result.json",result)
    return 1 if blocked else 0


def result_contract(result,scenario):
    need(selected(scenario) and result.get("scope") == scope(scenario) and result.get("status") == "PASS"
         and result.get("new_authorized_payments") == result.get("new_offered_payments") == 0
         and result.get("previously_offered_payments") == 1 and result.get("selected100_status") == "NOT_RUN"
         and result.get("full_m4_status") == "INCOMPLETE" and result.get("automatic_continuation_allowed") is False,
         "M4_B_RESULT_SCOPE")
    payment=result.get("action1",{}); authority=result.get("authority",{}); census=result.get("monetary_census",{})
    need(authority.get("status") == census.get("status") == "PASS" and authority.get("wallet_runtime_opens") == 2
         and all(type(authority.get(k)) is int and authority[k] == 0 for k in
                 (("financial_commands","address_allocations","proof_jobs") if delivery(scenario) else
                  ("financial_commands","financial_submissions","address_allocations","proof_jobs")))
         and census.get("prior_effects") == 203,"M4_B_RESULT_AUTHORITY")
    if delivery(scenario):
        need(type(authority.get("financial_submissions")) is int and authority["financial_submissions"] >= 0
             and authority.get("exact_original_bytes_only") is True, "M4_B2_RESULT_DELIVERY")
    disposition=result.get("disposition")
    need(disposition in (("PASS_M4_B2_DELIVERED","PARTIAL_M4_B2_UNRESOLVED") if delivery(scenario) else
                         ("PASS_M4_B_RECONCILED","PARTIAL_M4_B_UNRESOLVED")),"M4_B_RESULT_DISPOSITION")
    if disposition in ("PASS_M4_B_RECONCILED", "PASS_M4_B2_DELIVERED"):
        need(all(payment.get(k) is True for k in ("payment_completion","exact_original_included",
            "exact_input_consumption_verified","recipient_spendability","sender_status_agrees"))
            and census.get("other_delta_effects") == 0,"M4_B_FALSE_RECONCILIATION")
