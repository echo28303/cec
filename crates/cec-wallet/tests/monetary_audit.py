#!/usr/bin/env python3
"""Bounded genuine signed-history monetary audit integration.

Uses an already stopped CEC finite-load pilot: one warmup and twelve measured
payments. It copies only public receipts/blocks into new test staging; no
wallet, validator database, signing operation or network service is opened.
Historical pending counts are relative to selected checkpoints, not a claim
that these later-checkpointed receipts remain pending in the stopped network.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]


def need(value, code):
    if not value:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(path, maximum=4*1024*1024):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum, "PUBLIC_INPUT_BOUND")
    return json.loads(path.read_bytes())


def new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)


def json_new(path, value):
    new(path, (json.dumps(value, indent=2, sort_keys=True)+"\n").encode())


def absent(row):
    if row["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return True
    try:
        return Path(f"/proc/{row['pid']}/stat").read_text().rsplit(")", 1)[1].split()[19] != row["start_ticks"]
    except FileNotFoundError:
        return True


def private_metadata(run):
    result = {}
    for name in ("validators", "wallets", "keyrings"):
        base = run/name
        for directory, dirs, files in os.walk(base, followlinks=False):
            for entry in dirs+files:
                path = Path(directory)/entry
                info = path.lstat()
                need(not path.is_symlink(), "PRIVATE_TREE_SYMLINK")
                result[str(path.relative_to(run))] = (info.st_dev, info.st_ino, info.st_mode,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                need(len(result) <= 20000, "PRIVATE_METADATA_BOUND")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "blocks", "trace", "auditor", "output"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    need(args.label.isascii() and args.label.replace("-", "").isalnum(), "LABEL")
    run, blocks, trace_path, binary = (getattr(args, key).resolve(strict=True)
                                      for key in ("run", "blocks", "trace", "auditor"))
    need(run.is_relative_to((ROOT/".local").resolve()) and blocks.is_relative_to(run)
         and trace_path.is_relative_to(run), "RETAINED_PRIVATE_RUN_REQUIRED")
    output = args.output.resolve()
    need(output.is_relative_to((ROOT.parent/"cec-support/evidence").resolve()), "SUPPORT_OUTPUT_REQUIRED")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    stage = run/"evidence"/("monetary-audit-"+args.label)
    stage.mkdir(mode=0o700, exist_ok=False)
    manifest = read_json(run/"manifest.json")
    rows = read_json(run/"processes.json")["processes"]
    need(1 <= len(rows) <= 128 and all(absent(row) for row in rows), "RUN_MUST_BE_STOPPED")
    before = private_metadata(run)
    trace = read_json(trace_path)
    need(manifest["mode"] == "cec" and trace["run_id"] == manifest["run_id"]
         and trace["run_manifest_sha256"] == sha((run/"manifest.json").read_bytes())
         and len(trace["actions"]) == 13 and all(a["outcome"] == "PASS" for a in trace["actions"]),
         "COMPLETED_TWELVE_PAYMENT_PILOT_REQUIRED")
    warmup = trace["actions"][0]["checkpoint"]["height"]
    final = max(int(p.stem.split("-")[1]) for p in blocks.glob("commit-*.json"))
    heights = sorted({a["checkpoint"]["height"] for a in trace["actions"][1:]})
    need(0 < warmup < heights[0] < heights[-1] <= final <= 64, "MIXED_SIGNED_HISTORY_REQUIRED")
    receipts, provenance = [], []
    public_inputs = [run/"manifest.json", run/"RUN-SENTINEL.json", run/"generated-public.json",
                     run/"engine-genesis.json", run/"bin/cec-engine-observer", trace_path, binary]
    public_inputs += list((run/"profile").iterdir())
    for h in range(1, final+1):
        public_inputs += [blocks/f"block-{h}.json", blocks/f"commit-{h}.json"]
    input_hashes = {str(path):sha(path.read_bytes()) for path in public_inputs}
    for index, action in enumerate(trace["actions"]):
        location = action["checkpoint"]
        block = read_json(blocks/f"block-{location['height']}.json")
        entry = base64.b64decode(block["result"]["block"]["data"]["txs"][location["entry_index"]], validate=True)
        need(struct.unpack("<I", entry[:4])[0] == len(entry)-4, "ENTRY_FRAME")
        receipt = entry[4:]
        payment_length = struct.unpack("<I", receipt[:4])[0]
        payment = receipt[4:4+payment_length]
        need(len(receipt) < 16384 and sha(receipt) == action["artifact_sha256"]["receipt"]
             and sha(payment) == action["artifact_sha256"]["payment"], "EXACT_RETAINED_RECEIPT")
        expected_id = sha(b"CEC\0"+struct.pack("<H", 5)+b"TX-ID"+struct.pack("<H",1)
                          +struct.pack("<Q",len(payment))+payment)
        need(expected_id == action["tx_id_hex"], "TRANSACTION_ID")
        if index:
            path = stage/f"receipt-{index:02}.bin"
            new(path, receipt)
            receipts.append(str(path.relative_to(run)))
            provenance.append({"tx_id_hex":expected_id, "sha256":sha(receipt), **location})
    def listing(name, paths, **extra):
        path = stage/(name+".json")
        json_new(path, {"schema":"cec-audit-receipt-list-v0", "receipts":paths, **extra})
        return path
    all_list = listing("all", receipts)
    duplicate_list = listing("duplicate", receipts+[receipts[0]])
    empty_list = listing("empty", [])
    bad = bytearray((run/receipts[0]).read_bytes()); bad[-1] ^= 1
    new(stage/"bad-certificate.bin", bad)
    invalid_duplicate = listing("invalid-duplicate", [receipts[0], str((stage/"bad-certificate.bin").relative_to(run))])
    new(stage/"trailing.bin", (run/receipts[0]).read_bytes()+b"\0")
    trailing = listing("trailing", [str((stage/"trailing.bin").relative_to(run))])
    (stage/"link.bin").symlink_to(run/receipts[0])
    link = listing("link", [str((stage/"link.bin").relative_to(run))])
    (stage/"linked-directory").symlink_to(stage, target_is_directory=True)
    ancestor = listing("ancestor", [str((stage/"linked-directory"/"receipt-01.bin").relative_to(run))])
    os.mkfifo(stage/"pipe", 0o600)
    fifo = listing("fifo", [str((stage/"pipe").relative_to(run))])
    traversal = listing("traversal", ["../outside.bin"])
    too_many = listing("too-many", [receipts[0]]*4097)
    unknown_field = listing("unknown-field", [], unexpected=True)
    bad_blocks = stage/"bad-blocks"; bad_blocks.mkdir(mode=0o700)
    for height in range(1, final+1):
        for kind in ("block", "commit"):
            path = blocks/f"{kind}-{height}.json"
            new(bad_blocks/path.name, path.read_bytes())
    path = bad_blocks/f"commit-{final}.json"
    commit = read_json(path)
    signatures = commit["result"]["signed_header"]["commit"]["signatures"]
    signature = next(row for row in signatures if row.get("signature"))
    raw = bytearray(base64.b64decode(signature["signature"],validate=True)); raw[0] ^= 1
    signature["signature"] = base64.b64encode(raw).decode()
    path.write_text(json.dumps(commit)+"\n")
    result = {"schema":"cec-monetary-audit-native-tests-v0", "status":"RUNNING",
              "run_id":manifest["run_id"], "source_sha256":sha(Path(__file__).read_bytes()),
              "input_sha256":input_hashes, "receipt_provenance":provenance, "cases":[],
              "scope":"Historical selected checkpoints plus explicitly supplied actual final receipts; no global final-receipt census or hidden-inflation proof."}
    active = None
    def terminate(number, _frame):
        raise ValueError("AUDIT_TEST_INTERRUPTED")
    def stop_child():
        nonlocal active
        if active is not None:
            try:
                os.killpg(active.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try: active.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(active.pid, signal.SIGKILL); active.wait(timeout=3)
            active = None
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(number, terminate)
    signal.alarm(360)
    def invoke(name, height, receipt_list, accepted, history=blocks):
        nonlocal active
        command = [str(binary), str(run), str(history), str(height), str(receipt_list)]
        started = time.monotonic()
        active = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = active.communicate(timeout=40)
            code = active.returncode
            pid = active.pid
        finally:
            stop_child()
        need(len(stdout) <= 262144 and len(stderr) <= 65536, "AUDIT_OUTPUT_BOUND")
        new(output/(name+".stdout"),stdout); new(output/(name+".stderr"),stderr)
        row = {"name":name,"command":command,"pid":pid,"exit_code":code,
               "duration_seconds":time.monotonic()-started,"stdout_sha256":sha(stdout),"stderr_sha256":sha(stderr),"status":"FAIL"}
        result["cases"].append(row)
        if accepted:
            need(code == 0 and not stderr,"EXPECTED_AUDIT_ACCEPTANCE")
            report = json.loads(stdout)["report"]
            need(report["global_final_receipt_census"].startswith("NOT_ESTABLISHED")
                 and report["checkpoint_height"] == height,"AUDIT_SCOPE")
        else:
            need(code == 1 and not stdout and stderr == b"CEC_MONETARY_AUDIT_REJECTED\n","EXPECTED_FIXED_REJECTION")
            report = None
        row["status"] = "PASS"
        return report
    try:
        for name, height in (("pending",warmup),("mixed",heights[0]),("checkpointed",final)):
            report = invoke(name,height,all_list,True)
            included = sum(p["height"] <= height for p in provenance)
            pending = 12-included
            need(report["issued_atomic"] == "1300" and report["checkpoint_burned_atomic"] == str(1+included)
                 and report["supplied_already_checkpointed_receipts"] == included
                 and report["known_uncheckpointed_final_receipts"] == pending
                 and report["known_pending_fee_atomic"] == str(pending)
                 and report["conditional_value_at_checkpoint_atomic"] == str(1299-included)
                 and report["conditional_value_after_known_pending_atomic"] == "1287"
                 and report["unique_supplied_final_receipts"] == report["supplied_receipt_artifacts"] == 12,
                 "CHECKPOINT_AND_PENDING_ACCOUNTING")
            expected = {p["tx_id_hex"]:(p["height"] if p["height"] <= height else None) for p in provenance}
            need({p["tx_id_hex"]:p["checkpointed_height"] for p in report["receipts"]} == expected,
                 "EXACT_RECEIPT_CLASSIFICATION")
        report=invoke("duplicate",warmup,duplicate_list,True)
        need(report["supplied_receipt_artifacts"] == 13 and report["unique_supplied_final_receipts"] == 12
             and report["known_pending_fee_atomic"] == "12"
             and sum(p["supplied_artifacts"] == 2 for p in report["receipts"]) == 1,"DEDUPLICATION")
        report=invoke("empty",warmup,empty_list,True)
        need(report["known_uncheckpointed_final_receipts"] == 0 and report["known_pending_fee_atomic"] == "0"
             and report["conditional_value_after_known_pending_atomic"] == "1299","EMPTY_IS_NOT_GLOBAL_CENSUS")
        invoke("future-anchor",1,all_list,False)
        for name, data in (("invalid-duplicate",invalid_duplicate),("trailing",trailing),("symlink",link),
                           ("symlink-ancestor",ancestor),("fifo",fifo),("traversal",traversal),
                           ("too-many",too_many),("unknown-field",unknown_field)):
            invoke(name,warmup,data,False)
        invoke("invalid-native-commit",final,all_list,False,bad_blocks)
        need(before == private_metadata(run) and all(absent(row) for row in rows),"PRIVATE_RUNTIME_UNCHANGED_AND_STOPPED")
        need(input_hashes == {str(path):sha(path.read_bytes()) for path in public_inputs},"PUBLIC_INPUTS_UNCHANGED")
        result["unchanged_private_metadata_entries"] = len(before)
        result["status"] = "PASS"
    except BaseException:
        result["status"] = "FAIL"
        if result["cases"]:
            result["cases"][-1]["status"] = "FAIL"
        raise
    finally:
        stop_child(); signal.alarm(0)
        json_new(output/"result.json",result)
    print(json.dumps({"status":result["status"],"cases":len(result["cases"]),
                      "result_sha256":sha((output/"result.json").read_bytes())}))


if __name__ == "__main__":
    main()
