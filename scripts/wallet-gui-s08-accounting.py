#!/usr/bin/env python3
"""Join ordinary S08 app originals to independent signed S01 accounting."""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import time

from cec_artifacts import HEX, NAME, Store, canonical, need, read_json, write_json

# Checked S01 statement classes and actions from cec-nam/dpos/claim.rs.
ACTIVE = 3
EXIT = 4
RESERVED = 7
PENDING_ENTRY = 12
ENTRY_RESIDUAL = 13
ACTIONS = {"delegate": 18, "realize_entry": 19, "exit": 8, "realize_exit": 9, "unstake_child": 8}
SOURCE = Path(__file__).resolve().parents[1]
SELECTOR = "protected_setup::dpos_b10_a7_native::live_owner_phase"
FEATURES = "pndr-local-network-candidate,wallet-accounts-candidate"
SEGMENT_TAG = b"CECRSG01"
SEGMENT_BODY_BYTES = 384
SEGMENT_BLOCKS = 20


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_selected_source(path):
    path = canonical(path)
    common = ["rev-parse", "--path-format=absolute", "--git-common-dir"]
    git = lambda directory: subprocess.check_output(["git", "-C", directory, *common])
    need(git(path) == git(SOURCE), "S08_AUDIT_SOURCE_REPOSITORY")
    spec = importlib.util.spec_from_file_location("s08_audit_role_builder", path / "scripts/dpos-s01-build.py")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    return source


def build_owner(args):
    source = load_selected_source(args.source)
    output = canonical(args.output)
    output.mkdir(mode=0o700)
    inputs = source.rust_inputs()
    write_json(output / "source-before.json", inputs)
    role = source.build_roles(output, "stopped-owner-audit", source.cargo_environment(canonical(args.target)),
                              {"owner": ("cec_wallet", True)},
                              ["test", "-p", "cec-wallet", "--lib", "--no-run", "--features", FEATURES],
                              Store(create=False))["owner"]
    need(source.rust_inputs() == inputs, "S08_STOPPED_AUDIT_SOURCE_CHANGED")
    write_json(output / "selected.json", {"source": inputs, "role": role})


def observe_owner(args):
    stage = canonical(args.stage)
    root = stage.parent
    need(stage.name == "s08-gui" and root.name.startswith("wallet-gui-s08-")
         and root.parent == SOURCE / ".local/dpos-s01"
         and all(path.stat().st_uid == os.getuid() and stat.S_IMODE(path.stat().st_mode) == 0o700
                 for path in (stage, root)), "S08_PRIVATE_STOPPED_AUDIT_ROOT")
    need(not (stage / "desktop.sock").exists(), "S08_DESKTOP_JOB_NOT_JOINED")
    source = load_selected_source(args.source)
    build_path = canonical(args.build)
    selection = read_json(build_path)
    role = selection["role"]
    artifact = role["artifact"]
    need(selection["source"] == source.rust_inputs() and artifact["target"]["name"] == "cec_wallet"
         and artifact["profile"]["test"] and set(FEATURES.split(",")) <= set(artifact["features"])
         and "local-fault-tests" not in artifact["features"], "S08_EXACT_STOPPED_AUDIT_ROLE")
    binary = Store(create=False).verify(role["binary_sha256"])
    need(NAME.fullmatch(args.label), "S08_AUDIT_PRIVATE_LABEL")
    evidence = stage / ("owner-audit-" + args.label)
    evidence.mkdir(mode=0o700)
    native = read_json(stage / "selection.json")
    need(native["schema"] == "cec-wallet-gui-s08-staking-fixture-v1" and native["root"] == str(root),
         "S08_EXACT_AUDIT_FIXTURE_SELECTION")
    permit = read_json(root / "authorization.json")
    request = evidence / "request.json"
    write_json(request, {
        "phase": "s08-gui-fixture-audit-owner", "root": str(root), "timeout_seconds": 600,
        "password_file": str(root / "owner-password.bin"), "engine_genesis": native["engine_genesis"]["path"],
        "engine_genesis_sha256_hex": native["engine_genesis"]["sha256_hex"], "config_hash_hex": permit["config_hash_hex"],
        "profile_directory": native["profile"]["directory"], "history_helper": native["history_helper"]["path"],
        "archive_worker": native["archive_worker"], "authorization": native["authorization"],
        "history_pin": native["cut"]["successor"], "history_height": native["cut"]["height"],
        "api_address": native["api_address"],
    })
    argv = ["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--unshare-pid", "--die-with-parent",
            "--ro-bind", "/", "/", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--bind", root, root, "--setenv", "RAYON_NUM_THREADS", "4", "--setenv", "PATH", "/usr/bin:/usr/sbin",
            "--setenv", "CEC_B10_A7_OWNER_REQUEST", request, "--", binary, "--exact", SELECTOR,
            "--ignored", "--nocapture", "--test-threads=1"]
    start = time.monotonic()
    stdout = evidence / "audit.stdout"
    with stdout.open("xb") as log, (evidence / "audit.stderr").open("xb") as errors:
        subprocess.run(argv, stdout=log, stderr=errors, check=True)
    text = stdout.read_text()
    results = [json.loads(line.split("A7_OWNER_RESULT ", 1)[1]) for line in text.splitlines()
               if "A7_OWNER_RESULT " in line]
    need(len(results) == 1 and "1 passed; 0 failed; 0 ignored" in text
         and results[0]["phase"] == "s08-gui-fixture-audit-owner", "S08_EXACT_STOPPED_AUDIT_RESULT")
    result = evidence / "result.json"
    write_json(result, {**results[0], "seconds": time.monotonic() - start,
                        "source": selection["source"]["head"], "role_sha256": role["binary_sha256"],
                        "build_receipt_sha256": sha(build_path), "audit_log_sha256": sha(stdout)})
    print(result, flush=True)


def selected_cut(stage, receipt):
    cut = receipt["cut"]
    height = cut["height"]
    successor = cut["successor"]
    path = stage / f"independent-header-{height + 1}.json"
    need(str(path) == successor["path"] and sha(path) == successor["sha256_hex"], "S08_EXACT_ACCOUNTING_SUCCESSOR")
    need(read_json(path)["header_height"] == height + 1 and receipt["accounting"]["height"] == height,
         "S08_EXACT_ACCOUNTING_HEIGHT")
    return cut


def submitted_at(history, height):
    block_path = history / f"block-{height}.json"
    successor_path = history / f"block-{height + 1}.json"
    commit_path = history / f"commit-{height + 1}.json"
    block = read_json(block_path)["result"]
    successor = read_json(successor_path)["result"]
    signed = read_json(commit_path)["result"]["signed_header"]
    need(successor["block"]["header"]["last_block_id"] == block["block_id"]
         and successor["block"]["last_commit"]["block_id"] == block["block_id"]
         and successor["block"]["header"] == signed["header"]
         and successor["block_id"] == signed["commit"]["block_id"], "S08_ORIGINAL_INCLUSION_SUCCESSOR_JOIN")
    return {"inclusion_block_sha256": sha(block_path), "successor_block_sha256": sha(successor_path),
            "successor_commit_sha256": sha(commit_path)}


def segment_body(raw):
    entry = base64.b64decode(raw, validate=True)
    need(len(entry) == 4 + SEGMENT_BODY_BYTES and struct.unpack_from("<I", entry)[0] == SEGMENT_BODY_BYTES
         and entry[4:12] == SEGMENT_TAG, "S08_SIGNED_TAIL_CONTAINS_OTHER_ENTRY")
    return entry[4:]


def segment_transition(history, block, tx, permit):
    body = segment_body(tx)
    height = int(block["header"]["height"])
    generation = struct.unpack_from("<Q", body, 200)[0]
    end, cut = struct.unpack_from("<QQ", body, 240)
    need(generation > 0 and end == generation * SEGMENT_BLOCKS == cut + 2 == height + 1,
         "S08_EXACT_SEGMENT_COORDINATE")
    fields = ("network_id_hex", "config_hash_hex", "proof_profile_id_hex", "genesis_hash_hex", "engine_genesis_sha256_hex")
    need(all(body[40 + index * 32:72 + index * 32].hex() == permit[field] for index, field in enumerate(fields))
         and body[256:288].hex() == block["header"]["app_hash"].lower()
         and body[288:320].hex() == block["header"]["last_block_id"]["hash"].lower()
         and body[320:352] != bytes(32) and body[352:384] != bytes(32), "S08_EXACT_SEGMENT_CONTEXT_AND_PREDECESSOR_CUT")
    if generation > 1:
        previous_height = height - SEGMENT_BLOCKS
        prior = read_json(history / f"block-{previous_height}.json")["result"]["block"]["data"]["txs"] or []
        bodies = [segment_body(raw) for raw in prior if base64.b64decode(raw, validate=True)[4:12] == SEGMENT_TAG]
        need(len(bodies) == 1 and bodies[0][:200] == body[:200], "S08_PRIOR_SIGNED_SEGMENT")
        domain = b"CEC/retained-history-segment-selection/v1"
        predecessor = hashlib.sha256(struct.pack("<Q", len(domain)) + domain
                                     + struct.pack("<Q", len(bodies[0])) + bodies[0]).digest()
    else:
        predecessor = bytes(32)
    need(body[208:240] == predecessor, "S08_EXACT_SEGMENT_PREDECESSOR")
    return {"height": height, "generation": generation, "sha256": hashlib.sha256(body).hexdigest()}


def verify_tail(stage, comparison, journey, privacy, output):
    need(all(path.is_relative_to(stage) for path in (comparison, journey, privacy)) and output.parent == stage,
         "S08_PRIVATE_TAIL_EVIDENCE_SCOPE")
    paid = read_json(comparison)
    privacy_result = read_json(privacy)
    need(paid["status"] == privacy_result["result"] == "PASS", "S08_SUCCESSFUL_PRIOR_ACCOUNTING_AND_PRIVACY")
    original_ids = sorted(item["original"] for item in paid["originals"].values())
    post = privacy_result["checks"]["zero_effect_roster"]
    need(post == privacy_result["checks"]["zero_effect_baseline"]
         and sorted(post["originals"]) == original_ids and post["liquid"] == paid["protected_owner"]["after"],
         "S08_UNCHANGED_PRIVACY_PROTECTED_ROSTER_AND_LIQUID")
    for transaction, verified in paid["originals"].items():
        row = post["originals"][verified["original"]]
        need(row["phase"] == "confirmed" and row["allowed_stages"] == [] and row["transaction"] == transaction
             and row["candidate_sha256"] == verified["signed_effect"]["candidate_sha256"]
             and int(row["confirmed_height"]) == verified["inclusion"], "S08_UNCHANGED_PRIVACY_SIGNED_ORIGINAL")
    need(sha(journey) == paid["journey_sha256"], "S08_EXACT_FINANCIAL_GROUP_RECEIPT")
    group = read_json(journey)["group"]
    need(set(post["groups"]) == {group["group"]}, "S08_UNCHANGED_PRIVACY_GROUP")
    checked_children = lambda value: [(row["original"], row["state"]) for row in value["positions"]]
    post_group = post["groups"][group["group"]]
    need(post_group["complete"] and checked_children(post_group) == checked_children(group["completed"]),
         "S08_UNCHANGED_PRIVACY_GROUP_LINKAGE")
    root = stage.parent
    floors = read_json(stage / "stopped-signers.json")
    cleanup_path = stage / "cleanup.json"
    cleanup = read_json(cleanup_path)
    need(set(floors) == {"0", "1", "2", "3"} and cleanup and all(
        row["group_empty"] and not row["forced"] for row in cleanup), "S08_JOINED_NATIVE_TAIL")
    sink = stage / "signed-cut.json"
    last = read_json(sink)
    signed_height = last["height"] + 1
    first = paid["after"]["height"] + 1
    need(first <= signed_height and all(int(item["floor_height"]) == signed_height for item in floors.values()),
         "S08_STOPPED_FLOORS_MATCH_LAST_ARCHIVED_SIGNED_HEADER")
    selection = read_json(stage / "selection.json")
    helper = Path(selection["history_helper"]["path"])
    prepared = read_json(root / "prepared.json")
    history = root / "history"
    genesis = root / "engine-genesis.json"
    need(helper == root / "bin/helper" and sha(helper) == selection["history_helper"]["sha256_hex"]
         and sha(genesis) == prepared["genesis_sha256"], "S08_TAIL_OBSERVER_GENESIS_PROVENANCE")
    for cut in (paid["after"], last):
        height = cut["height"] + 1
        successor = stage / f"independent-header-{height}.json"
        need(str(successor) == cut["successor"]["path"] and sha(successor) == cut["successor"]["sha256_hex"],
             "S08_EXACT_TAIL_SUCCESSOR")
        pinned = read_json(successor)
        accepted = read_json(history / f"block-{height}.json")["result"]["block_id"]["hash"].lower()
        need(pinned["header_height"] == height and pinned["header_hash"] == accepted,
             "S08_INDEPENDENT_TAIL_HEADER_BINDING")
    frame, errors = output.with_suffix(".verified.bin"), output.with_suffix(".stderr")
    with frame.open("xb") as log, errors.open("xb") as error_log:
        subprocess.run([helper, "--cec-dpos-s01-candidate", "--verify-evidence", "--genesis", genesis,
                        "--genesis-sha256", prepared["genesis_sha256"], "--height", str(signed_height),
                        "--blocks", history], stdin=subprocess.DEVNULL, stdout=log, stderr=error_log, check=True)
    permit = read_json(root / "authorization.json")
    for height in range(first - 1, signed_height):
        submitted_at(history, height)
    segments = []
    for height in range(first, signed_height + 1):
        block = read_json(history / f"block-{height}.json")["result"]["block"]
        for tx in block["data"]["txs"] or []:
            segments.append(segment_transition(history, block, tx, permit))
    write_json(output, {"status": "PASS", "last_paid_audit_cut": paid["after"], "stopped_final_cut": last,
                        "signed_blocks_checked": signed_height - first + 1,
                        "segment_rollovers": segments, "new_financial_entries": 0,
                        "paid_receipt_sha256": sha(comparison), "private_privacy_receipt_sha256": sha(privacy),
                        "signed_tail_proof_sha256": sha(frame), "stopped_signers_sha256": sha(stage / "stopped-signers.json"),
                        "shutdown_receipt_sha256": sha(cleanup_path)})
    print(output)


def checked_effect(observed, retained, quanta):
    need(observed["candidate_sha256"] == retained["candidate_sha256"]
         and observed["height"] == retained["inclusion"] and observed["fee"] == retained["fee"]
         and observed["principal"] == retained.get("principal", 0) and observed["payout"] == 0
         and observed["action"] == ACTIONS[retained["operation"]], "S08_ORIGINAL_CANDIDATE_AND_TERMS")
    need(observed["ordinary_inputs"] and all(HEX.fullmatch(item) for item in
         observed["ordinary_inputs"] + observed["ordinary_outputs"]), "S08_FEE_INPUT_AND_CHANGE_JOIN")
    inputs = [item["metadata"] for item in observed["claim_inputs"]]
    outputs = [item["metadata"] for item in observed["claim_outputs"]]
    review = retained["review"]
    need(all(item["pool"] == retained["pool"] for item in inputs + outputs), "S08_EXACT_OWNED_POOL")
    if "outputs" in retained:
        need(retained["outputs"] == [item["commitment"] for item in observed["claim_outputs"]], "S08_EXACT_CLAIM_OUTPUTS")
    if "fee_change" in retained:
        change = [retained["fee_change"]] if retained["fee_change"] else []
        need(observed["ordinary_outputs"] == change, "S08_EXACT_FEE_CHANGE")
    operation = retained["operation"]
    if operation == "delegate":
        need(not inputs and len(outputs) == 1 and outputs[0]["class"] == PENDING_ENTRY
             and int(outputs[0]["units"]) == retained["principal"] * quanta, "S08_SIGNED_DEPOSIT_AND_PENDING_ENTRY")
    elif operation == "realize_entry":
        realization = review["entry_realization"]
        dimensions = {"active": (ACTIVE, "share_units"), "entry_residual": (ENTRY_RESIDUAL, "asset_quanta")}
        reviewed = [(dimensions[item["class"]][0], item[dimensions[item["class"]][1]],
                     int(realization["effective_height"])) for item in realization["outputs"]]
        signed = [(entry["class"], entry["units"], entry["effective_height"]) for entry in outputs]
        need([entry["class"] for entry in inputs] == [PENDING_ENTRY]
             and realization["decision"] == "accepted" and any(entry["class"] == ACTIVE for entry in outputs)
             and signed == reviewed, "S08_SIGNED_ENTRY_ACTIVATION")
    elif operation in {"exit", "unstake_child"}:
        expected_classes = [RESERVED] if operation == "unstake_child" else [ACTIVE, RESERVED]
        need([entry["class"] for entry in inputs] == [ACTIVE]
             and sorted(entry["class"] for entry in outputs) == expected_classes, "S08_SIGNED_EXIT_REQUEST")
        by_class = {entry["class"]: int(entry["units"]) for entry in outputs}
        remainder = int(review["remainder_units"])
        units = int(review["protocol_units"])
        need(int(inputs[0]["units"]) == units + remainder
             and by_class[RESERVED] == units and by_class.get(ACTIVE, 0) == remainder,
             "S08_EXIT_REVIEW_EXACT_SOURCE_UNITS")
        if operation == "unstake_child":
            need(remainder == 0, "S08_GROUP_CHILD_ALL_UNITS")
        else:
            value = int(review["estimated_quanta"])
            need(remainder > 0 and value > 0 and value == int(retained["target_atoms"]) * quanta,
                 "S08_REPRESENTABLE_PARTIAL_EXIT")
    else:
        need([entry["class"] for entry in inputs] == [RESERVED]
             and [entry["class"] for entry in outputs] == [EXIT] and int(outputs[0]["maturity_seconds"]) > 0
             and int(outputs[0]["units"]) == int(review["estimated_quanta"]), "S08_SIGNED_PARTIAL_EXIT_REALIZATION")


def audit_projection(path):
    result = read_json(path)
    need(result["phase"] == "s08-gui-fixture-audit-owner" and HEX.fullmatch(result["role_sha256"])
         and HEX.fullmatch(result["build_receipt_sha256"]), "S08_PRIVATE_OWNER_AUDIT_RECEIPT")
    return result["audit"]


def checked_inventory(before, after, readiness, journey, debit):
    opening = readiness["opening_inventory"]
    final = journey["final_inventory"]
    before_inventory = before["owner"]["inventory"]
    after_inventory = after["owner"]["inventory"]
    final_positions = [{key: value for key, value in row.items() if key != "handle"}
                       for row in final["positions"]]
    need(before["wallet"] == after["wallet"] and before["public"]["cut"] == opening["cut"]
         and before["public"]["pools"] == opening["pools"]
         and before["public"]["evidence_coverage"] == opening["evidence_coverage"]
         and before["public"]["reward"] == opening["reward"], "S08_VISIBLE_OVERVIEW_SAME_SIGNED_OWNER_CUT")
    need(before["owner"]["originals"] == {} and before["owner"]["groups"] == {}
         and before_inventory["positions"] == opening["private_positions"] == []
         and before_inventory["liquid_cec"] == opening["liquid"], "S08_EMPTY_OPENING_OWNER_AT_SIGNED_CUT")
    need(after["public"]["cut"] == final["cut"] and after_inventory["positions"] == final_positions
         and after_inventory["liquid_cec"] == final["liquid"] and after_inventory["pending_operations"] == 0
         and after_inventory["included_unconfirmed"] == 0, "S08_VISIBLE_FINAL_EXACT_STOPPED_OWNER_CUT")
    before_liquid, after_liquid = before_inventory["liquid_cec"], after_inventory["liquid_cec"]
    need(int(before_liquid["held_atoms"]) == int(before_liquid["available_atoms"]) == 1000
         and int(before_liquid["reserved_atoms"]) == int(after_liquid["reserved_atoms"]) == 0
         and int(after_liquid["held_atoms"]) == int(after_liquid["available_atoms"]) == 1000 - debit,
         "S08_PROTECTED_OWNER_LIQUID_FUNDING_AND_FEES")
    return {"before": before_liquid, "after": after_liquid,
            "restricted_claims": after["owner"]["claim_commitments"]}


def checked_owner_original(retained, observed, owned):
    review = retained["review"]
    need(owned["transaction"] == retained["transaction"] and owned["candidate_sha256"] == observed["candidate_sha256"]
         and owned["height"] == observed["height"] and owned["index"] == observed["index"]
         and owned["fee"] == observed["fee"] and owned["principal"] == observed["principal"],
         "S08_STOPPED_OWNER_EXACT_ORIGINAL")
    # The frozen signed report's historical field name denotes the body
    # nullifiers. That body contains both ordinary funding and claim inputs.
    claim_inputs = [item["nullifier"] for item in observed["claim_inputs"]]
    funding_inputs = [item["nullifier"] for item in owned["funding"]]
    need(sorted(funding_inputs + claim_inputs) == observed["ordinary_inputs"]
         and len(set(funding_inputs + claim_inputs)) == len(observed["ordinary_inputs"])
         and int(review["funding_atoms"]) == sum(int(item["atoms"]) for item in owned["funding"]),
         "S08_STOPPED_OWNER_EXACT_REVIEWED_FUNDING")
    change = owned["change"]
    need(observed["ordinary_outputs"] == ([change["commitment"]] if change else [])
         and int(review["funding_atoms"]) == observed["fee"] + observed["principal"]
         + (int(change["atoms"]) if change else 0), "S08_STOPPED_OWNER_EXACT_ADOPTED_CHANGE")
    need([item["nullifier"] for item in owned["claim_inputs"]] == claim_inputs
         and [item["commitment"] for item in owned["claim_outputs"]] ==
         [item["commitment"] for item in observed["claim_outputs"]], "S08_STOPPED_OWNER_EXACT_CLAIM_BACKLINKS")


def checked_group(record, records, protected):
    group = record["group"]
    need(set(protected["groups"]) == {group}, "S08_STOPPED_EXACT_GROUP_CENSUS")
    children = protected["groups"][group]["children"]
    visible = record["completed"]["positions"]
    need(record["completed"]["complete"] and len(children) == len(visible)
         and {child["original"] for child in children} ==
         {item["original"] for item in records if item["operation"] == "unstake_child"}, "S08_EXACT_CONFIRMED_GROUP_CHILDREN")
    for child, presented in zip(children, visible):
        original = child["original"]
        owned = protected["originals"][original]
        need(presented["original"] == original and presented["state"] == "confirmed"
             and owned["claim_inputs"][0]["commitment"] == child["claim"], "S08_EXACT_OWNER_GROUP_BACKLINK")


def compare(stage, journey_path, readiness_path, before_path, after_path, output):
    need(journey_path.is_relative_to(stage) and output.parent == stage, "S08_PRIVATE_COMPARISON_PATHS")
    need(all(path.is_relative_to(stage) for path in (readiness_path, before_path, after_path)), "S08_OWNER_AUDIT_EVIDENCE_SCOPE")
    baseline_path = stage / "accounting-before.json"
    final_path = stage / "accounting-after.json"
    baseline_receipt, final_receipt = read_json(baseline_path), read_json(final_path)
    initial_cut, final_cut = selected_cut(stage, baseline_receipt), selected_cut(stage, final_receipt)
    baseline, final = baseline_receipt["accounting"], final_receipt["accounting"]
    journey = read_json(journey_path)
    readiness = read_json(readiness_path)
    before_owner, after_owner = audit_projection(before_path), audit_projection(after_path)
    originals = journey["originals"]
    records = list(originals.values()) if isinstance(originals, dict) else originals
    signed = final["originals"]
    need(baseline["originals"] == {} and baseline["total_fee_atoms"] == "0"
         and len(records) == len(signed) == len({row["original"] for row in records})
         and set(signed) == {row["transaction"] for row in records}
         and set(after_owner["owner"]["originals"]) == {row["original"] for row in records}, "S08_SIGNED_ORIGINAL_CENSUS")
    quanta_values = {int(row["review"]["quanta_per_atom"]) for row in records}
    need(len(quanta_values) == 1, "S08_EXACT_PROFILE_QUANTA")
    quanta = quanta_values.pop()
    joins = {}
    for retained in records:
        tx = retained["transaction"]
        row = signed[tx]
        need(HEX.fullmatch(tx) and HEX.fullmatch(retained["candidate_sha256"])
             and initial_cut["height"] < row["height"] <= final_cut["height"], "S08_ORIGINAL_IN_ADMITTED_RANGE")
        checked_effect(row, retained, quanta)
        stopped = after_owner["owner"]["originals"][retained["original"]]
        checked_owner_original(retained, row, stopped)
        joins[tx] = {"original": retained["original"], "inclusion": row["height"],
                     **submitted_at(stage.parent / "history", row["height"]), "signed_effect": row,
                     "stopped_owner": stopped}

    def delta(key):
        return int(final[key]) - int(baseline[key])

    fees = sum(row["fee"] for row in records)
    principal = sum(row.get("principal", 0) for row in records)
    subsidy = delta("funded_subsidy_atoms")
    need(delta("principal_atoms") == principal and delta("total_fee_atoms") == fees and delta("locked_atoms") == 0
         and delta("payout_atoms") == 0 and -delta("liquid_atoms") == principal + fees
         and delta("fee_holding_atoms") + delta("funded_fee_atoms") == fees
         and delta("issued_quanta") == delta("current_quanta") == (subsidy - delta("burned_atoms")) * quanta,
         "S08_SIGNED_FEE_LIQUID_SUBSIDY_AND_CONSERVATION")
    private = checked_inventory(before_owner, after_owner, readiness, journey, principal + fees)
    checked_group(journey["group"], records, after_owner["owner"])
    write_json(output, {"status": "PASS", "before": initial_cut, "after": final_cut,
                        "before_receipt_sha256": sha(baseline_path), "after_receipt_sha256": sha(final_path),
                        "before_owner_receipt_sha256": sha(before_path), "after_owner_receipt_sha256": sha(after_path),
                        "readiness_sha256": sha(readiness_path), "protected_owner": private,
                        "journey_sha256": sha(journey_path), "principal_atoms": principal, "fee_atoms": fees,
                        "subsidy_atoms": subsidy, "liquid_delta_atoms": delta("liquid_atoms"),
                        "quanta_per_atom": quanta, "originals": joins})
    print(output)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    phases = parser.add_subparsers(dest="phase", required=True)
    build = phases.add_parser("build-owner")
    for name in ("source", "output", "target"):
        build.add_argument(f"--{name}", type=Path, required=True)
    observe = phases.add_parser("observe-owner")
    for name in ("source", "stage", "build"):
        observe.add_argument(f"--{name}", type=Path, required=True)
    observe.add_argument("--label", required=True)
    comparison = phases.add_parser("compare")
    for name in ("stage", "journey", "readiness", "before-owner", "after-owner", "output"):
        comparison.add_argument(f"--{name}", type=Path, required=True)
    tail = phases.add_parser("verify-tail")
    for name in ("stage", "comparison", "journey", "privacy", "output"):
        tail.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if args.phase == "build-owner":
        build_owner(args)
    elif args.phase == "observe-owner":
        observe_owner(args)
    elif args.phase == "compare":
        compare(canonical(args.stage), canonical(args.journey), canonical(args.readiness),
                canonical(args.before_owner), canonical(args.after_owner), canonical(args.output))
    else:
        verify_tail(canonical(args.stage), canonical(args.comparison), canonical(args.journey),
                    canonical(args.privacy), canonical(args.output))


if __name__ == "__main__":
    main()
