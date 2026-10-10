"""Exact selected-100 continuation: one completed payment and 99 original holds.

Predicates shared by the maintained controller, runner and independent finalizer.
This module cannot initialize a network, construct a payment or submit one.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import sys

PHASE = "complete_prior1_release_remaining99"
MODE = "M4_COMPLETED1_REMAINING99_V1"
SCOPE = "M4_C_SELECTED100"


def selected(value):
    return value.get("execution_phase") == PHASE


def deadlines():
    return dict(whole_seconds=12680, workload_seconds=9500,
        startup_authentication_seconds=600, final_verification_seconds=1800,
        native_census_seconds=1200, cleanup_seconds=150, final_publication_seconds=30)


def durations():
    return dict(runner_seconds=18680, workload_seconds=12880,
        finalization_seconds=5400, cleanup_seconds=150, publication_seconds=30,
        controller_seconds=12680)


def driver_bounds():
    return dict(reopen_seconds=1200, age_seconds=120, release_seconds=7200,
        join_seconds=120, driver_max_seconds=8640)


def baseline(C, header, data, pins):
    """Bind B2's financial success and preserve its closed orchestration failure."""
    binding = data.get("completed_action1")
    C.need(type(binding) is dict and set(binding) == {
        "checkpoint", "independent_result", "payment_adjudication", "signed_capture",
        "final_command", "final_recipient_inventory", "final_sender_inventory", "trace"},
        "M4_C_COMPLETED_BINDING")
    def document(pin):
        value = C.retained_document(pin); pins.append(pin); return value
    docs = {name:document(pin) for name,pin in binding.items()}
    checkpoint, result = docs["checkpoint"], docs["independent_result"]
    C.need(checkpoint.get("schema") == "cec-llwr-m4-b2-final-checkpoint-v1"
        and checkpoint.get("disposition") == "PASS_M4_B2_DELIVERED"
        and checkpoint["episode"]["independent_result"] == binding["independent_result"]
        and checkpoint["payment_adjudication"] == binding["payment_adjudication"]
        and checkpoint["episode"]["original_orchestration_status"] == "FAIL"
        and checkpoint["episode"]["original_attempt_disposition"] == "BLOCKED_M4_B2"
        and checkpoint["episode"]["original_receipts_unchanged"] is True,
        "M4_C_B2_CHECKPOINT_REQUIRED")
    adjudication = docs["payment_adjudication"]
    C.need(adjudication.get("disposition") == "PASS_M4_B2_DELIVERED"
        and adjudication.get("independent_result") == binding["independent_result"]
        and adjudication.get("orchestration_status") == "FAIL"
        and adjudication.get("receipt_bytes_unchanged") is True,
        "M4_C_B2_ADJUDICATION_REQUIRED")
    C.observation_module().result_contract(result, {"execution_phase":"deliver_prior_action1"})
    C.need(result["disposition"] == "PASS_M4_B2_DELIVERED"
        and result["signed_replay"]["height"] == 656
        and result["monetary_census"]["unique_effects"] == 204
        and result["monetary_census"]["action1_inclusion_height"] == 655
        and result["monetary_census"]["actions2_to100_effects"] == 0
        and result["monetary_census"]["unselected900_effects"] == 0,
        "M4_C_B2_PAYMENT_REQUIRED")
    closed = document(checkpoint["allowance"]["closed_ledger"])
    C.need(len(closed["attempts"]) == 43 and all(r.get("end") is not None for r in closed["attempts"])
        and closed["supplemental_grant"]["retained_continuations_remaining"] == 18
        and closed["supplemental_grant"]["lifetime_retained_continuations_consumed"] == 23,
        "M4_C_CLOSED43_BASELINE")
    last = closed["attempts"][-1]
    C.need(last["independent_accounting"] == binding["independent_result"]
        and last["outcome"] == "BLOCKED_M4_B2", "M4_C_PRESERVED_B2_FAILURE")
    old_header = document(dict(path=last["prospective_plan"]["path"],
        sha256=last["prospective_plan"]["plan_sha256"]))
    old_data = document(old_header["retained_input"])
    C.need(all(data[k] == old_data[k] for k in (
        "terminal_ledger", "manifest", "original_trace", "original_events", "reference_plan",
        "concurrent_plan", "entries", "selected_action_indices", "original_socket_root")),
        "M4_C_ORIGINAL_FINANCIAL_LINEAGE")
    for name in ("final_command", "final_recipient_inventory", "final_sender_inventory", "trace"):
        pin = binding[name]
        C.need(result["private_input_pins"].get(pin["path"]) == pin["sha256"],
            "M4_C_B2_PRIVATE_PIN")
    native = document(last["controller_accounting"])
    directory = Path(last["controller_accounting"]["path"]).parent
    raw = document(dict(path=str(directory/"raw-evidence-sha256.json"),
        sha256=native["raw_evidence_index_sha256"]))
    C.need(binding["signed_capture"] == dict(path=str(directory/"signed-replay.json"),
        sha256=raw["signed-replay.json"]), "M4_C_B2_CAPTURE_PIN")
    capture = docs["signed_capture"]
    C.need(capture["height"] == 656 and capture["validators"] == 9 and capture["status"] == "PASS"
        and int(capture["verified"]["burned_atomic"]) == 204,
        "M4_C_AUTHENTICATED_BASELINE")
    old_rows = C.retained_document(data["original_trace"])["observations"]
    C.need(data.get("remaining_bindings") == [dict(action_index=i,
        original_transaction_id_hex=old_rows[i]["tx_id_hex"]) for i in range(2,101)],
        "M4_C_EXACT_REMAINING99")
    C.need(docs["final_command"]["transaction_id_hex"] == old_rows[1]["tx_id_hex"]
        and docs["final_command"]["reservation_owned_count"] == 0
        and docs["final_command"]["authenticated_spent_count"] == 1,
        "M4_C_COMPLETED_INPUT_CONSUMED")
    prior = data.get("prior_continuations")
    C.need(type(prior) is list and len(prior) <= 17, "M4_C_FINITE_CONTINUATIONS")
    for previous in prior:
        C.need(type(previous) is dict and set(previous) == {"ledger", "root", "controller", "trace", "independent_result"},
            "M4_C_CONTINUATION_BINDINGS")
        ledger = document(previous["ledger"])
        row = ledger["attempts"][-1]
        C.retained_ledger_prefix(dict(header,attempt_id=row["attempt_id"]),ledger,closed)
        C.need(row.get("end") is not None and row.get("execution_phase") == PHASE
            and row.get("outcome") in ("PARTIAL_M4_C", "BLOCKED_M4_C")
            and row.get("root_episode") == previous["root"], "M4_C_CLOSED_PRIOR_ATTEMPT")
        C.need(all(row.get(ledger_key) == previous[key] for key,ledger_key in (
            ("controller","controller_accounting"),("trace","driver_trace"),
            ("independent_result","independent_accounting"))), "M4_C_PRIOR_LEDGER_EVIDENCE")
        root = document(previous["root"])
        C.need(root.get("resources_closed") is True and root.get("cleanup",{}).get("remaining_owned") == 0
            and root["cleanup"].get("census_complete") is True, "M4_C_PRIOR_CLEANUP_REQUIRED")
        for key in ("controller", "trace", "independent_result"):
            if previous[key] is not None: document(previous[key])
        closed = ledger
    C.need(C.retained_document(header["grant_terminal_ledger"]) == closed,
        "M4_C_CURRENT_GRANT_BASELINE")
    pins.append(header["grant_terminal_ledger"])
    return closed


def prior_offers(C, data):
    """Keep the original offered row and its clock from pinned C attempts."""
    result={}
    for previous in data["prior_continuations"]:
        if previous["trace"] is None: continue
        trace=C.retained_document(previous["trace"])
        for row in trace["observations"]:
            index=row["index"]
            if index not in range(2,101): continue
            if row.get("offered") is True:
                result[index]=dict(row,trace=previous["trace"],clock=trace["binding"]["clock"])
            elif type(row.get("prior_offer")) is dict:
                result[index]=row["prior_offer"]
    return result


def validate_carry(C, contract, trace):
    data = contract["input"]; binding = trace["binding"]; row = trace["observations"][0]
    offered=prior_offers(C,data)
    C.need(binding.get("execution_phase") == PHASE and binding.get("completed_before_c_count") == 1
        and binding.get("eligible_action_indices") == list(range(2,101))
        and binding.get("completed_action1") == data["completed_action1"]
        and binding.get("new_offer_population") == 99
        and binding.get("prior_offer_observation_population") == 0,
        "M4_C_TRACE_COHORT")
    C.need(binding.get("prior_c_offered_count") == len(offered)
        and binding.get("current_planned_offer_count") == 99-len(offered)
        and binding.get("offered_interval_ms") == (99-len(offered))*250
        and all(r.get("prior_offer") == offered.get(r["index"]) for r in trace["observations"][1:]),
        "M4_C_PRIOR_OFFER_CLOCK_BINDING")
    C.need(row.get("completed_before_c") is True
        and row.get("completion_evidence") == data["completed_action1"]["independent_result"]
        and row.get("offered") is False and row.get("timely") is not True and row.get("status") == "LATE"
        and all(row.get(k) is True for k in ("authenticated_final","checkpointed","spendable"))
        and all(row.get(k) is None for k in ("started_ns","deadline_ns","finished_ns",
            "resumed_observation_started_ns","resumed_observation_finished_ns","resumed_observation_duration_ns"))
        and all(v is None for v in row.get("offsets_ns",{}).values()),
        "M4_C_COMPLETED_ACTION_REOFFERED")
    C.need(all(not r.get("completed_before_c") for r in trace["observations"][1:]),
        "M4_C_WRONG_COMPLETED_ACTION")
    C.need(all(r.get("offered") is False and r.get("started_ns") is None
        and r.get("deadline_ns") is None and r.get("timely") is not True
        and (r.get("spendable") is not True or r.get("status") == "LATE")
        for r in trace["observations"][1:] if r["index"] in offered), "M4_C_PRIOR_OFFER_RETIMED")


def controller_success(result):
    census = result.get("monetary_census",{})
    return (result.get("retained_mode") == MODE and result.get("status") == "PARTIAL"
        and result.get("retained_stage_status") == "PASS" and result.get("stage_payment_count") == 100
        and result.get("completed_before_c_count") == 1 and result.get("new_offer_population") == 99
        and result.get("cleanup") == "STOPPED_REAPED" and result.get("cleanup_details") == []
        and not any(result.get(k) for k in ("failure_code","census_failure_code","preservation_failure_code"))
        and census.get("status") == "PASS" and census.get("unique_effects") == 303
        and census.get("new_m4_effects") == 100 and census.get("unknown_monetary_outcomes") == 0
        and census.get("completed_before_c_effects") == 1 and census.get("remaining99_effects") == 99
        and census.get("unselected900_effects") == 0)


def authority(C, contract, trace, root, before, after, document):
    """Census actual command dispatch and submission records, not ACKs."""
    C.need(before["protected"] == after["protected"]
        and before["protected_directories"] == after["protected_directories"]
        and all(after["selected_retained_heads"].get(k) == v for k,v in before["selected_retained_heads"].items())
        and all(after["selected_clients"].get(k) == v for k,v in before["selected_clients"].items()),
        "M4_C_ORIGINAL_HISTORY_CHANGED")
    data = contract["input"]; plan = C.retained_document(data["reference_plan"])
    configs = sorted({a[k] for a in plan["actions"] for k in ("sender_config","recipient_config")})
    sender_slots = {configs.index(plan["actions"][i]["sender_config"]):i for i in range(2,101)}
    recipient_slots = {configs.index(plan["actions"][i]["recipient_config"]) for i in range(2,101)}
    C.need(not set(sender_slots) & recipient_slots
        and configs.index(plan["actions"][1]["sender_config"]) not in set(before["selected_slots"])
        and set(before["selected_slots"]) == set(after["selected_slots"]) == set(sender_slots)|recipient_slots,
        "M4_C_ACTOR_SCOPE")
    directory = root/"M4/plans/trace"
    raw = (directory/"events.jsonl").read_bytes()
    C.need(len(raw) <= 1024**3 and raw.endswith(b"\n"), "M4_C_EVENT_BOUND")
    events = []
    for line in raw.splitlines():
        C.need(len(line)+1 <= 256*1024, "M4_C_EVENT_FRAME_BOUND")
        event = json.loads(line,object_pairs_hook=C.b.pairs); events.append(event)
        C.need(event.get("stage") not in ("prepare_request_retained","receive_address_allocated"), "M4_C_NEW_PREPARE")
        if event.get("stage") in ("user_action","request_retained","released"):
            C.need(event.get("index") in range(2,101), "M4_C_EXCLUDED_FINANCIAL_EVENT")
    opened = [e["detail"]["slot"] for e in events if e.get("stage") == "runtime_open_complete"]
    stopped = [e for e in events if e.get("stage") == "runtime_stopped"]
    C.need(sorted(opened) == sorted(e["detail"]["slot"] for e in stopped)
        and set(opened) <= set(before["selected_slots"])
        and all(e["detail"]["actor"]["proof_jobs_started"] == 0 for e in stopped), "M4_C_RUNTIME_CENSUS")
    financial_commands = submissions = 0; terminals = []; paths=set(); command_rows={}; terminal_sessions=set()
    submitted_by_index={}; required_height=document(root/"before-signed-replay.json")["height"]
    for ref in trace.get("actual_backend_report_files",[]):
        path = directory/ref["file"]
        C.need(path.resolve(strict=True) == path and path.is_relative_to(directory/"reports")
            and path not in paths and ref.get("slot") in set(before["selected_slots"]), "M4_C_REPORT_SCOPE")
        paths.add(path)
        report = document(path); actual=report["actual"]; slot=ref["slot"]
        C.need(report["slot"] == slot and report["index"] == ref["index"]
            and actual.get("address_allocation_invocations") == 0, "M4_C_REPORT_IDENTITY")
        if slot in sender_slots:
            index=sender_slots[slot]
            C.need(ref["index"] == index and actual.get("selected_original_release_only") is True
                and actual.get("released_delivery_only") is True, "M4_C_SENDER_SCOPE")
            command_rows.setdefault(index,document(directory/f"actions/{index:04}/baseline-command.json"))
            command=command_rows[index]; records=actual.get("released_delivery_submissions")
            original=document(directory/f"actions/{index:04}/baseline-delivery.json")
            scope=actual.get("selected_original_scope")
            C.need(type(scope) is dict and all(scope.get(k) == original[k] for k in (
                "network_id_hex","profile_id_hex","wallet_id_hex","command_id","transaction_id_hex","outbox_sha256"))
                and scope.get("prepare_request_sha256") == data["entries"][index-1]["prepare_request_sha256"]
                and type(scope.get("required_verified_height")) is int
                and scope["required_verified_height"] >= max(656,required_height), "M4_C_SCOPE_BINDING")
            count=actual.get("financial_network_submissions")
            C.need(type(count) is int and 0 <= count <= 64 and type(records) is list and len(records) == count
                and actual.get("released_delivery_submission_overflow") is False
                and actual.get("released_delivery_attempts") == count
                and all(r["transaction_id_hex"] == command["transaction_id_hex"]
                    and r["outbox_sha256"] == command["outbox_sha256"] for r in records),
                "M4_C_EXACT_SUBMISSION_BYTES")
        else:
            C.need(actual.get("observation_only") is True and actual.get("financial_command_dispatches") == 0
                and actual.get("financial_network_submissions") == 0
                and actual.get("selected_recipient_observation_only") is True
                and actual.get("selected_recipient_transaction_count") == 99, "M4_C_RECIPIENT_FINANCIAL_WORK")
        if ref.get("post_shutdown") is True:
            C.need(actual.get("terminal_after_shutdown") is True, "M4_C_TERMINAL_SNAPSHOT")
            session=(slot,actual.get("clock_origin_id_hex"))
            C.need(type(session[1]) is str and len(session[1]) == 64 and session not in terminal_sessions,
                "M4_C_DUPLICATE_TERMINAL_SESSION")
            terminal_sessions.add(session)
            financial_commands += actual["financial_command_dispatches"]
            submissions += actual["financial_network_submissions"]
            if slot in sender_slots:
                submitted_by_index[index]=submitted_by_index.get(index,0)+actual["financial_network_submissions"]
            terminals.append(dict(slot=slot,index=ref["index"],file=ref["file"],
                submissions=actual.get("released_delivery_submissions",[])))
    C.need(len(terminals) == len(opened) and sorted(r["slot"] for r in terminals) == sorted(opened),
        "M4_C_TERMINAL_CENSUS_MISSING")
    releases=[]
    for name in after["selected"].keys()-before["selected"].keys():
        if not name.endswith(".request.json"): continue
        retained=C.read(Path(name),128*1024); request=retained["request"]; command=request["command"]
        C.need(retained.get("schema") == "cec-wallet-runtime-client-request-v1"
            and retained["request_sha256_hex"] == hashlib.sha256(json.dumps(request,separators=(",",":"),ensure_ascii=False).encode()).hexdigest(),
            "M4_C_RETAINED_REQUEST_BINDING")
        kind=command.get("command")
        C.need(kind in ("release","status","sync","received_spendability","command_status","history","stop"),
            "M4_C_NEW_FINANCIAL_AUTHORIZATION")
        if kind == "release":
            slot=int(Path(name).parent.name)
            C.need(slot in sender_slots and command == dict(command="release",
                command_id=command_rows[sender_slots[slot]]["command_id"]), "M4_C_UNSELECTED_RELEASE_REQUEST")
            releases.append(dict(path=name,sha256=after["selected"][name]))
    return dict(status="PASS",wallet_runtime_opens=len(opened),financial_command_dispatches=financial_commands,
        release_request_files=len(releases),release_requests=releases,financial_submissions=submissions,
        distinct_currently_submitted_payments=sum(n>0 for n in submitted_by_index.values()),
        same_transaction_extra_submissions_within_attempt=sum(max(n-1,0) for n in submitted_by_index.values()),
        terminal_reports=terminals,proof_jobs=0,new_prepare=0,address_allocations=0,
        exact_original_bytes_only=True,recipient_observation_only=True,protected_files=len(before["protected"]),
        protected_before_after_equal=True,selected_files_changed=sum(before["selected"].get(k)!=v for k,v in after["selected"].items()),
        selected_files_removed=len(before["selected"].keys()-after["selected"].keys()),
        immutable_object_full_byte_census="NOT_RUN")


def verify_payments(C,F,c,S,contract,native,run,verified,output,deadline,authentication):
    """Independent original-byte and witness accounting, reusing signed captures."""
    root=Path(c["controller_output_directory"]); directory=root/"M4/plans/trace"
    raw=C.retained_document(dict(path=str(root/"raw-evidence-sha256.json"),sha256=native["raw_evidence_index_sha256"]))
    pins={}
    def document(path):
        C.need(path.resolve(strict=True) == path and path.is_relative_to(root), "M4_C_PRIVATE_EVIDENCE_PATH")
        digest=S.observe(path,bound=128*1024**2)[0]
        C.need(raw.get(str(path.relative_to(root))) == digest,"M4_C_PRIVATE_EVIDENCE_PIN")
        pins[str(path)]=digest
        return C.read(path,128*1024**2)
    trace=document(directory/"trace.json"); rows=trace["observations"]
    validate_carry(C,contract,trace)
    before=document(root/"state-before.json"); after=document(root/"state-after.json")
    C.need(C.observation_module().state_inventory(C,contract,selected_indices=range(2,101)) == after,
        "M4_C_STATE_CHANGED_AFTER_CONTROLLER")
    actual=authority(C,contract,trace,root,before,after,document)
    C.need(raw.get("M4/plans/trace/events.jsonl") == C.digest(directory/"events.jsonl"),"M4_C_JOURNAL_PIN")
    public=sys.modules["llwr_m4_prefix"].payloads(run,verified)
    recipient=document(directory/"final-recipient-inventory.json")
    initial_recipient=document(directory/"baseline-recipient-inventory.json")
    inventories=[recipient,initial_recipient]; outcomes=[]
    binding=contract["input"]["completed_action1"]
    original_result=C.retained_document(binding["independent_result"])
    original_trace=C.retained_document(binding["trace"])
    original_command=C.retained_document(binding["final_command"])
    original_sender=C.retained_document(binding["final_sender_inventory"])
    original_recipient=C.retained_document(binding["final_recipient_inventory"])
    carry=C.observation_module().private_payment(C,contract,original_trace,original_command,original_command,
        recipient,original_sender,original_recipient,public)
    C.need(carry["payment_completion"] is True and original_result["action1"]["payment_completion"] is True,
        "M4_C_CARRY_COMPLETION_MISSING")
    outcomes.append(dict(index=1,completed_before_c=True,completion_evidence=binding["independent_result"],
        timing_status="ORIGINAL_OFFER_UNKNOWN_NO_NEW_CLOCK",**carry))
    for index,row in enumerate(rows[1:],2):
        folder=directory/f"actions/{index:04}"
        paths=[folder/n for n in ("baseline-command.json","final-command.json","final-sender-inventory.json")]
        if not all(path.exists() for path in paths):
            outcomes.append(dict(index=index,status="UNKNOWN",payment_completion=False,
                exact_original_included=contract["old_rows"]["M4"][index]["tx_id_hex"] in public,
                evidence_gap="MISSING_PRIVATE_COMMAND_OR_INVENTORY",timing_status=row["status"]))
            continue
        baseline,command,sender=map(document,paths)
        single=dict(contract,input=dict(contract["input"],entries=[contract["input"]["entries"][index-1]]),
            old_rows={"M4":{1:contract["old_rows"]["M4"][index]}})
        try:
            outcome=C.observation_module().private_payment(C,single,
                dict(observations=[row],completion_status="COMPLETE" if row.get("spendable") else "INCOMPLETE"),
                baseline,command,recipient,sender,initial_recipient,public)
        except Exception as error:
            code=str(error) if C.SAFE.fullmatch(str(error)) else "M4_C_PRIVATE_ACCOUNTING_FAILURE"
            outcome=dict(status="UNKNOWN",payment_completion=False,evidence_gap=code)
        outcomes.append(dict(index=index,completed_before_c=False,timing_status=row["status"],**outcome))
        inventories.append(sender)
    cursors=C.observation_module().cursor_verification(C,F,c,S,run.path,verified,output,deadline,inventories)
    C.need(all(S.observe(Path(p),bound=128*1024**2)[0] == sha for p,sha in pins.items()),"M4_C_PRIVATE_EVIDENCE_CHANGED")
    return dict(status="PASS" if all(r["payment_completion"] for r in outcomes) else "PARTIAL",planned=100,
        completed_before_c=1,current_population=99,complete=sum(r["payment_completion"] for r in outcomes),
        outcomes=outcomes,authority=actual,wallet_cursors=cursors,private_input_pins=pins,
        scope="B2 independently completed1 plus exact original remaining99; no new financial authorization or proofs")


def result_contract(C,result,scenario):
    account=result.get("selected100_accounting",{}); census=result.get("monetary_census",{})
    C.need(selected(scenario) and result.get("disposition") == "PASS_M4_C_SELECTED100"
        and account.get("status") == "PASS" and account.get("planned") == account.get("complete") == 100
        and account.get("completed_before_c") == 1 and account.get("current_population") == 99
        and result.get("selected100_status") == "COMPLETE"
        and census.get("remaining99_effects") == 99 and census.get("completed_before_c_effects") == 1
        and census.get("unselected900_effects") == 0, "M4_C_RESULT_SCOPE")
    outcomes=account.get("outcomes")
    C.need(type(outcomes) is list and [r.get("index") for r in outcomes] == list(range(1,101))
        and all(r.get("payment_completion") is True and r.get("recipient_spendability") is True for r in outcomes)
        and account.get("authority",{}).get("status") == "PASS"
        and all(account["authority"].get(k) == 0 for k in ("new_prepare","proof_jobs","address_allocations")),
        "M4_C_COMPLETE_PRIVATE_CENSUS_REQUIRED")
