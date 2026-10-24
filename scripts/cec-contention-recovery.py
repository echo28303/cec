#!/usr/bin/env python3
"""One fresh, bounded genuine n4 recovery demonstration; private state retained.

Run after source qualification with exact immutable runtime and auxiliary build
IDs. No automatic initializer retry, signing-history repair or artifact fallback.
"""
from __future__ import annotations
import argparse
import base64
import ctypes
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import tomllib
import urllib.request

ROOT = Path(os.environ.get("CEC_LAB_REPOSITORY", Path(__file__).resolve().parents[1])).resolve()
STORE = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store")
HEX = re.compile(r"[0-9a-f]{64}\Z")
AUX_ROLES = {"contention_fixture", "contention_delivery", "contention_controller"}
SOURCES = ("scripts/cec-contention-recovery.py", "scripts/cec-lab", "scripts/cec_checkpoints.py", "scripts/cec-net-exec.py",
           "crates/cec-lab/examples/contention_recovery_fixture.rs",
           "crates/cec-network/examples/contention_recovery_delivery.rs",
           "crates/cec-lab/examples/contention-recovery-plan.json")
INIT_SECONDS = 1800
SCENARIO_SECONDS = 900
WHOLE_SECONDS = INIT_SECONDS + 3*SCENARIO_SECONDS + 600
MAX_JSON = 64*1024*1024
MAX_HTTP_RESPONSE = 1024*1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

class Refused(RuntimeError):
    pass

def need(value, code):
    if not value:
        raise Refused(code)

def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()

def private(path, directory=False):
    path = Path(path)
    m = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and m.st_uid == os.getuid()
         and m.st_mode & 0o077 == 0 and (stat.S_ISDIR(m.st_mode) if directory else
             stat.S_ISREG(m.st_mode) and m.st_nlink == 1), "PRIVATE_PATH")
    return path

def read(path, maximum=MAX_JSON):
    path = private(path)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(before.st_size <= maximum, "INPUT_BOUND")
        raw = stream.read(maximum+1)
        after = os.fstat(stream.fileno())
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size and all(getattr(before,k) == getattr(after,k) for k in fields)
             and os.path.samestat(after, path.lstat()), "INPUT_CHANGED")
    return raw

def document(path, maximum=MAX_JSON):
    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, "DUPLICATE_JSON")
            out[key] = value
        return out
    return json.loads(read(path, maximum), object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, "NONFINITE_JSON"))

def new(path, value):
    path = Path(path)
    private(path.parent, True)
    raw = value if isinstance(value, bytes) else encoded(value)
    need(len(raw) <= MAX_JSON, "OUTPUT_BOUND")
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def directory(path):
    Path(path).mkdir(mode=0o700)
    return private(path, True)

def module(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value; loader.exec_module(value)
    return value

def checked_sources(provenance):
    census = provenance.get("source_files_sha256")
    need(type(census) is dict and set(SOURCES) <= census.keys() and len(census) <= 1024,
         "AUXILIARY_SOURCE_CENSUS")
    for relative, expected in census.items():
        path = Path(relative)
        need(type(relative) is str and not path.is_absolute() and ".." not in path.parts
             and HEX.fullmatch(expected or "") and digest(ROOT/path) == expected,
             "SOURCE_CHANGED")

def select_builds(runtime, auxiliary):
    need(HEX.fullmatch(runtime or "") and HEX.fullmatch(auxiliary or ""), "EXACT_BUILD_IDS")
    helper = module(ROOT/"scripts/cec_artifacts.py", "contention_artifacts")
    store = helper.Store(STORE)
    _, selected = store.select(runtime)
    need(set(selected["roles"]) == {"engine", "helper", "node", "wallet", "generator",
             "engine_guard", "driver", "scenario", "artifact_helper"}, "RUNTIME_ROLES")
    _, extra = store.select(auxiliary)
    need(set(extra["roles"]) == AUX_ROLES, "AUXILIARY_ROLES")
    checked_sources(extra["provenance"])
    need(extra["roles"]["contention_controller"]["sha256"] == digest(__file__), "CONTROLLER_PIN")
    for bundle in (selected, extra):
        for row in bundle["roles"].values():
            store.verify(row["sha256"], row["bytes"])
    return store, selected, extra

def timers(run):
    need(len(run.manifest["validators"]) == 4 and run.manifest["mode"] == "cec"
         and run.manifest["resources"]["checkpoint_interval_ms"] == 15000
         and run.manifest.get("guarded_engine") is not None, "N4_FIXED_TIMER_RUN")
    for row in run.manifest["validators"]:
        config = tomllib.loads((run.path/row["engine_home"]/"config/config.toml").read_text())
        need(config["consensus"]["timeout_commit"] == "15000ms"
             and config["consensus"]["create_empty_blocks_interval"] == "15000ms", "NATIVE_TIMER_CHANGED")
        need(config["rpc"]["laddr"] == "tcp://"+row["engine_rpc"]
             and row["engine_rpc"].startswith("127.0.0.1:")
             and row["api_address"].startswith("127.0.0.1:"), "LOOPBACK_REQUIRED")

def stop_group(child, grace_seconds=10):
    if child.poll() is None:
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL); child.wait(timeout=10)
    else:
        child.wait()
        # A successful or failed helper may have left a descendant in its
        # explicitly owned process group. Terminate that group as well.
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    # Escalation also covers descendants whose parent already exited. Every
    # command creates its own session; this group is exclusively owned here.
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    deadline=time.monotonic()+10
    while True:
        try:
            waited,_=os.waitpid(-child.pid,os.WNOHANG)
        except ChildProcessError:
            break
        if waited:
            continue
        need(time.monotonic() < deadline,"OWNED_DESCENDANT_NOT_REAPED")
        time.sleep(0.01)

def host_preflight():
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":",1)
        if key in {"MemAvailable","MemTotal","SwapTotal","SwapFree"}:
            memory[key] = int(value.split()[0])*1024
    need(memory.get("MemAvailable",0) >= 16*1024**3, "HOST_HEADROOM")
    disk = os.statvfs(STORE)
    need(disk.f_bavail*disk.f_frsize >= 2*1024**3, "DISK_HEADROOM")
    competing=[]
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name=(entry/"comm").read_text().strip()
            if name in {"cec-node","cometbft","cec-engine-guar","contention_reco"}:
                competing.append(int(entry.name))
        except (FileNotFoundError,PermissionError,ProcessLookupError):
            pass
    need(not competing, "COMPETING_NATIVE_PROCESSES")
    limits={}
    for name in ("cpu.max","memory.max","memory.current"):
        path=Path("/sys/fs/cgroup")/name
        limits[name]=path.read_text().strip() if path.exists() else None
    return {"memory_bytes":memory,"available_cpu_count":len(os.sched_getaffinity(0)),
            "effective_cgroup_readback":limits,"available_disk_bytes":disk.f_bavail*disk.f_frsize}

def reap_daemons(run):
    records=run.processes()
    for record in records:
        need(not run.check_process(record), "OWNED_PROCESS_REMAINS")
        if record.get("controller_reaped"):
            continue
        try:
            waited,status=os.waitpid(record["pid"],os.WNOHANG)
        except ChildProcessError:
            waited,status=record["pid"],None
        need(waited == record["pid"],"OWNED_CHILD_NOT_REAPED")
        record["controller_reaped"]=True
        record["controller_observed_exit_code"] = os.waitstatus_to_exitcode(status) if status is not None else None
    run.save_processes(records)

def command(argv, logs, label, seconds, commands, *, allow_failure=False, cleanup_grace=10):
    need(0 < seconds <= WHOLE_SECONDS and label.replace("-", "").isalnum(), "COMMAND_BOUND")
    stdout, stderr = logs/(label+".stdout"), logs/(label+".stderr")
    started = time.monotonic()
    env = {key:value for key,value in os.environ.items() if key in
           {"PATH","HOME","USER","LOGNAME","LANG","LC_ALL","TMPDIR","LD_LIBRARY_PATH"}}
    env.update({"RAYON_NUM_THREADS":"2", "CEC_LAB_REPOSITORY":str(ROOT),
           "CEC_ARTIFACT_STORE":str(STORE)})
    with stdout.open("xb") as out, stderr.open("xb") as err:
        os.chmod(stdout, 0o600); os.chmod(stderr, 0o600)
        child = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=err, start_new_session=True)
        record = {"label":label, "pid":child.pid, "exit_code":None, "reaped":False}
        commands.append(record)
        try:
            try:
                code = child.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                raise Refused("COMMAND_DEADLINE") from None
            record["exit_code"] = code
            need(allow_failure or code == 0, "COMMAND_FAILED")
        finally:
            stop_group(child,cleanup_grace)
            record.update(exit_code=child.returncode, reaped=True,
                          elapsed_seconds=time.monotonic()-started,
                          stdout_sha256=digest(stdout), stderr_sha256=digest(stderr))
    need(stdout.stat().st_size <= MAX_JSON and stderr.stat().st_size <= MAX_JSON, "COMMAND_OUTPUT_BOUND")
    return document(stdout) if code == 0 else None

def checkpoint_helper():
    # Use the driver's exact adjacent-file pin, including frozen invocations.
    return module(Path(__file__).resolve().with_name("cec-lab"), "cec_checkpoint_driver").checkpoints


def post(address, value, *, timeout=20):
    need(re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address) is not None, "HTTP_LOOPBACK")
    need(0 < int(address.rsplit(":",1)[1]) < 65536 and 0 < timeout <= 20,"HTTP_BOUND")
    request = urllib.request.Request("http://"+address+"/v0", data=encoded(value),
                                     headers={"Content-Type":"application/json"})
    with OPENER.open(request, timeout=timeout) as response:
        raw = response.read(MAX_HTTP_RESPONSE+1)
        need(len(raw) <= MAX_HTTP_RESPONSE, "HTTP_RESPONSE_BOUND")
        if value.get("operation") in ("get_checkpoint", "stream_checkpoints"):
            return checkpoint_helper().decode(raw, value, response.headers)
    result = json.loads(raw)
    need(type(result) is dict, "HTTP_SHAPE")
    return result

def result_value(result):
    if hasattr(result, "require_page"):
        page = result.require_page()
        return page.checkpoints[0] if page.next_height == 0 else page
    need(type(result) is dict and set(result) == {"ok", "code", "data"}, "HTTP_ENVELOPE")
    if result["ok"] is True:
        need(result["code"] is None and isinstance(result["data"], dict), "HTTP_SUCCESS_ENVELOPE")
        return result["data"]
    need(result["ok"] is False and type(result["code"]) is str
         and re.fullmatch(r"[A-Z][A-Z_0-9]{0,63}",result["code"]) and result["data"] is None,
         "HTTP_REFUSAL_ENVELOPE")
    return result

class Experiment:
    def __init__(self, run, lab, extra, store):
        self.run, self.lab, self.extra, self.store = run, lab, extra, store
        self.directory = directory(run.path/"evidence/contention-recovery")
        self.logs = directory(self.directory/"logs")
        self.commands, self.scenarios, self.sequence = [], {}, 0
        self.images = {}
        for role in ("contention_fixture", "contention_delivery"):
            row = extra["roles"][role]
            path = run.path/"bin"/role
            store.materialize(row["sha256"], path, row["bytes"])
            self.images[role] = path
        new(self.directory/"artifact-binding.json", {"auxiliary":extra, "manifest_sha256":run.manifest_hash})
        self.deadline = time.monotonic()+SCENARIO_SECONDS

    def remaining(self, cap=300):
        value = min(cap, self.deadline-time.monotonic())
        need(value > 0, "SCENARIO_DEADLINE")
        return value

    def check(self):
        checked_sources(self.extra["provenance"]); timers(self.run)
        need(digest(self.run.path/"manifest.json") == self.run.manifest_hash, "MANIFEST_CHANGED")

    def label(self, name):
        self.sequence += 1
        return f"s{self.sequence:03d}-{name}"

    def fixture(self, action, **fields):
        self.check()
        label = self.label(action)
        output = self.directory/(label+".json")
        job = dict(schema="cec-contention-recovery-fixture-v1", action=action,
                   run=str(self.run.path), manifest_sha256=self.run.manifest_hash,
                   output=str(output), **fields)
        path = self.directory/(label+"-job.json"); new(path, job)
        value = command([str(self.images["contention_fixture"]), "--input", str(path)],
                        self.logs, label, self.remaining(), self.commands)
        need(value == document(output) and value.get("status") == "PASS", "FIXTURE_READBACK")
        return value, output

    def delivery(self, phase, payment, tx, targets=(1,2,3), certificate=None, *, collect=False):
        self.check()
        label = self.label("delivery")
        output = directory(self.directory/label)
        own = next(v for i,v in enumerate(self.run.manifest["validators"]) if i not in targets)
        argv = [str(self.images["contention_delivery"]), str(self.run.path), own["operator_id"],
                self.run.manifest["network_id_hex"], self.run.manifest["config_hash_hex"],
                self.run.manifest["profile_id_hex"], str(payment), tx, str(output), str(phase),
                str(certificate) if certificate is not None else "-"]
        generated = self.lab.read_json(self.run.path/"generated-public.json")["validators"]
        for index in targets:
            row = generated[index]
            argv += [row["libp2p_peer_id"], row["listen_multiaddress"], str(index)]
        value = command(argv, self.logs, label, self.remaining(90), self.commands)
        need(value.get("network_shutdown") is True, "DELIVERY_SHUTDOWN")
        verified, oracle = self.fixture("collect" if collect else "verify-votes", phase=phase,
            tx_id_hex=tx, frames=[str(output/f"response-{i}.bin") for i in range(len(targets))])
        need(value["votes"] == verified["votes"] and value["refused"] == verified["refused"], "DELIVERY_ORACLE_JOIN")
        return verified, oracle.with_suffix(".certificate.bin")

    def cli(self, wallet, operation, *, tx=None):
        label = self.label("wallet-"+operation)
        argv = [self.run.binary("wallet"), operation, "--config",
                str(self.run.path/"wallet-configs"/(wallet+".json"))]
        if tx is not None:
            argv += ["--tx-id", tx]
        return command(argv, self.logs, label, self.remaining(), self.commands)

    def history(self):
        self.check()
        verified = self.run.verify()
        need(verified.get("status") == "PASS" and verified.get("validators") == 4, "FOUR_SIGNED_REPLAYS")
        return dict(history=str(self.run.path/verified["evidence"]/"v000"), height=verified["height"])

    def wait_checkpoint(self, tx):
        endpoint = self.run.manifest["validators"][0]["api_address"]
        until = time.monotonic()+self.remaining(240)
        while time.monotonic() < until:
            envelope=post(endpoint, {"operation":"get_payment_status", "tx_id_hex":tx},
                          timeout=min(20,max(0.001,until-time.monotonic())))
            value=result_value(envelope)
            if envelope["ok"] is False:
                need(envelope["code"] == "NOT_FOUND","CHECKPOINT_API_REFUSED")
            else:
                need(set(value) == {"tx_id_hex","status","receipt_b64","checkpoint_height","last_error"}
                     and value["tx_id_hex"] == tx and value["status"] in
                     {"CHECKPOINTED","FINAL_NOT_YET_SPENDABLE","PENDING_UNKNOWN","UNKNOWN"}
                     and (value["receipt_b64"] is None or type(value["receipt_b64"]) is str)
                     and (value["last_error"] is None or type(value["last_error"]) is str),"CHECKPOINT_RESPONSE_SHAPE")
                height=value["checkpoint_height"]
                need(height is None or type(height) is int and height > 0,"CHECKPOINT_RESPONSE_HEIGHT")
                need((height is not None) == (value["status"] == "CHECKPOINTED"),"CHECKPOINT_RESPONSE_STATUS")
                if height is not None:
                    return self.history()
            time.sleep(0.5)
        raise Refused("CHECKPOINT_DEADLINE")

    def receipt(self, tx, *, history=None):
        endpoint = self.run.manifest["validators"][0]["api_address"]
        until = time.monotonic()+self.remaining(180)
        while time.monotonic() < until:
            envelope=post(endpoint, {"operation":"get_artifact", "kind":"receipt", "tx_id_hex":tx},
                          timeout=min(20,max(0.001,until-time.monotonic())))
            value=result_value(envelope)
            if envelope["ok"] is False:
                need(envelope["code"] == "NOT_FOUND","RECEIPT_API_REFUSED")
            else:
                need(set(value) == {"tx_id_hex","kind","artifact_b64"} and value["tx_id_hex"] == tx
                     and value["kind"] == "receipt","RECEIPT_RESPONSE_SHAPE")
                encoded_receipt=value["artifact_b64"]
                need(type(encoded_receipt) is str and len(encoded_receipt) <= 4*((65536+2)//3),"RECEIPT_BOUND")
                try:
                    raw=base64.b64decode(encoded_receipt,validate=True)
                except (ValueError,TypeError):
                    raise Refused("RECEIPT_ENCODING") from None
                need(0 < len(raw) <= 65536 and base64.b64encode(raw).decode("ascii") == encoded_receipt,"RECEIPT_ENCODING")
                path = self.directory/(self.label("receipt")+".bin"); new(path, raw)
                verified, oracle = self.fixture("receipt", tx_id_hex=tx, receipt=str(path),
                                                **(history or self.history()))
                return verified, oracle.with_suffix(".payment.bin")
            time.sleep(0.5)
        self.deadline_diagnostics(tx)
        raise Refused("RECEIPT_DEADLINE")

    def deadline_diagnostics(self, tx):
        # Node reads only: no wallet sync/scan, admission, retry or signing.
        # Evidence cannot change the original failure or confer unlock authority.
        started=time.monotonic();until=started+10;rows=[]
        fixed=re.compile(r"[A-Z][A-Z_0-9]{0,63}\Z")
        def scalar(value):
            return value if type(value) is int and 0 <= value <= (1<<64)-1 else None
        def code(value):
            return value if type(value) is str and fixed.fullmatch(value) else None
        for validator in self.run.manifest["validators"]:
            row={"validator":validator["operator_id"],"payment_status":"UNAVAILABLE","metrics":"UNAVAILABLE"}
            if time.monotonic() >= until:
                row["reason"]="DIAGNOSTIC_DEADLINE";rows.append(row);continue
            try:
                value=self.lab.request(validator["api_address"],
                    {"operation":"get_payment_status","tx_id_hex":tx},timeout=1)
                need(value.get("tx_id_hex") == tx,"DIAGNOSTIC_STATUS_ID")
                row["payment_status"]=code(value.get("status")) or "UNAVAILABLE"
                row["receipt_present"]=bool(value.get("receipt_b64"))
                row["checkpoint_height"]=scalar(value.get("checkpoint_height"))
                row["last_error"]=code(value.get("last_error"))
            except Exception:
                row["payment_status_reason"]="NODE_STATUS_UNAVAILABLE"
            if time.monotonic() < until:
                try:
                    token=read(self.run.path/"validators"/validator["operator_id"]/"metrics-token",64).decode("ascii")
                    need(HEX.fullmatch(token),"DIAGNOSTIC_TOKEN_ENCODING")
                    value=self.lab.request(validator["api_address"],{"operation":"get_metrics"},token=token,timeout=1)
                    row["metrics"]="AVAILABLE"
                    row["collector_counts"]={key:scalar(value.get(key)) for key in
                        ("submitted","rejected","collector_completed","collector_unresolved")}
                    events=value.get("diagnostics",{}).get("events",[])
                    need(type(events) is list and len(events) <= 4096,"DIAGNOSTIC_EVENT_BOUND")
                    row["matching_events"]=[
                        {**{key:code(event.get(key)) for key in ("stage","origin","outcome","code")},
                         **{key:scalar(event.get(key)) for key in ("attempt","peer_index","verified_votes","quorum")}}
                        for event in events if type(event) is dict and event.get("tx_id_hex") == tx]
                    transport=value.get("transport",{})
                    row["transport"]={key:scalar(transport.get(key)) for key in
                        ("logical_frame_bytes_sent","logical_frame_bytes_received","rejected")}
                except Exception:
                    row["metrics"]="UNAVAILABLE";row["metrics_reason"]="NODE_METRICS_UNAVAILABLE"
            else:
                row["metrics_reason"]="DIAGNOSTIC_DEADLINE"
            rows.append(row)
        result={"schema":"cec-contention-recovery-deadline-diagnostic-v1","failure":"RECEIPT_DEADLINE",
                "validators":rows,"elapsed_seconds":time.monotonic()-started,"deadline_seconds":10,
                "node_read_only":True,"absence_establishes_unlock_authority":False}
        try:
            new(self.directory/(self.label("receipt-deadline-diagnostic")+".json"),result)
        except Exception:
            pass

    def submit(self, payment, recovery=False):
        body = {"operation":"submit_recovery" if recovery else "submit_payment",
                "payment_b64":base64.b64encode(read(payment,10000)).decode()}
        raw = post(self.run.manifest["validators"][0]["api_address"], body)
        path = self.directory/(self.label("submission")+".json"); new(path, raw)
        value = result_value(raw)
        need(isinstance(value, dict) and HEX.fullmatch(value.get("tx_id_hex", "")), "SUBMISSION_ADMISSION")
        return value

    def restart(self):
        self.check()
        before = {row["operator_id"]:self.run.native_state(row) for row in self.run.manifest["validators"]}
        self.run.stop()
        reap_daemons(self.run)
        stopped = {row["operator_id"]:self.run.native_state(row) for row in self.run.manifest["validators"]}
        need(all(stopped[name]["height"] >= before[name]["height"] for name in stopped), "SIGNING_REWIND")
        need(self.run.start()["ready"], "RESTART_NOT_READY")
        self.check()

    def scenario_a(self):
        prepared, original = self.fixture("prepare", wallet="a", recipient="a-recipient", amount=70)
        tx = prepared["tx_id_hex"]; payment = original.with_suffix(".payment.bin")
        reserve, old_certificate = self.delivery(1, payment, tx, collect=True)
        need(reserve["votes"] == 3, "A_RESERVE_QUORUM")
        # The reserve-only driver terminates without publishing. Its durable
        # original journal and votes are retained; the next process resolves it.
        self.fixture("assert", wallet="a", tx_id_hex=tx, expected_pending=101,
                     expected_spendable=0, expected_state="Pending", expected_retry=True)
        resolved = self.cli("a", "resolve")
        operations = resolved.get("operations", [])
        matches = [v for v in operations if v.get("tx_id_hex") == tx]
        need(len(matches) == 1 and HEX.fullmatch(matches[0].get("recovery_tx_id_hex", "")), "A_AUTOMATIC_RESOLUTION")
        recovery = matches[0]["recovery_tx_id_hex"]
        receipt, recovery_payment = self.receipt(recovery)
        need(receipt["recovery_receipt"] is True, "A_RECOVERY_CERTIFICATE")
        # Wrong ordinary submission kind must refuse the genuine recovery bytes.
        wrong = post(self.run.manifest["validators"][0]["api_address"],
            {"operation":"submit_payment", "payment_b64":base64.b64encode(read(recovery_payment,10000)).decode()})
        result_value(wrong)
        need(wrong["ok"] is False and wrong["code"] == "MALFORMED", "A_RECOVERY_KIND_CONFUSION")
        history = self.wait_checkpoint(recovery)
        self.cli("a", "resolve")
        self.fixture("scan", wallet="a", tx_id_hex=tx, expected_state="Recovered", expected_retry=False,
                     expected_spendable=100, expected_pending=0,
                     required_transactions=[recovery], forbidden_transactions=[tx], **history)
        rejection, _ = self.delivery(1, payment, tx)
        need(rejection["votes"] == 0 and rejection["refused"] == 3, "A_DELAYED_ORIGINAL_REJECTED")
        delayed_publish, _ = self.delivery(2,payment,tx,certificate=old_certificate)
        need(delayed_publish["votes"] == 0 and delayed_publish["refused"] == 3,
             "A_DELAYED_AUTHENTIC_RC_PUBLISH_REJECTED")
        next_payment, next_path = self.fixture("prepare", wallet="a", recipient="a-recipient", amount=99, **history)
        self.submit(next_path.with_suffix(".payment.bin"))
        final = self.wait_checkpoint(next_payment["tx_id_hex"])
        self.fixture("scan", wallet="a", expected_spendable=0, expected_pending=0,
                     required_transactions=[recovery,next_payment["tx_id_hex"]], forbidden_transactions=[tx], **final)
        self.fixture("scan", wallet="a-recipient", expected_spendable=99, expected_pending=0, **final)
        self.scenarios["A"] = {"status":"PASS", "genuine_reserve_quorum":True,
            "automatic_recovery":True, "recovery_checkpointed":True, "successor_respent":True,
            "delayed_original_refused":True}

    def scenario_b(self):
        self.fixture("fork", wallet="b")
        loser, loser_path = self.fixture("prepare", wallet="b", recipient="b-loser-recipient", amount=70)
        winner, winner_path = self.fixture("prepare", wallet="b-fork", recipient="b-winner-recipient", amount=39)
        self.fixture("conflict-check",payments=[str(loser_path.with_suffix(".payment.bin")),
                                                 str(winner_path.with_suffix(".payment.bin"))])
        original_files = (loser_path.with_suffix(".payment.bin"), loser_path.with_suffix(".request.json"))
        original_bindings = {path:digest(path) for path in original_files}
        # One minority loser reservation cannot block the honest winner quorum.
        minority, _ = self.delivery(1, loser_path.with_suffix(".payment.bin"), loser["tx_id_hex"], targets=(1,))
        need(minority["votes"] == 1, "B_LOSER_RESERVED")
        self.submit(winner_path.with_suffix(".payment.bin"))
        history = self.wait_checkpoint(winner["tx_id_hex"])
        self.fixture("scan", wallet="b", tx_id_hex=loser["tx_id_hex"], expected_state="Conflicted",
                     expected_retry=False, expected_spendable=0, expected_pending=60,
                     required_transactions=[winner["tx_id_hex"]], forbidden_transactions=[loser["tx_id_hex"]], **history)
        self.fixture("refuse-spend", wallet="b", recipient="b-survivor-recipient",
                     tx_id_hex=loser["tx_id_hex"], expected_state="Conflicted", expected_retry=False,
                     expected_spendable=0, expected_pending=60, **history)
        self.fixture("scan", wallet="b-winner-recipient", expected_spendable=39, expected_pending=0, **history)
        refused, _ = self.delivery(1, loser_path.with_suffix(".payment.bin"), loser["tx_id_hex"])
        need(refused["votes"] == 0 and refused["refused"] == 3, "B_DELAYED_LOSER_REJECTED")
        self.restart()
        history = self.history()
        self.fixture("scan", wallet="b", tx_id_hex=loser["tx_id_hex"], expected_state="Conflicted",
                     expected_spendable=0, expected_pending=60, expected_retry=False, **history)
        self.fixture("refuse-spend", wallet="b", recipient="b-survivor-recipient",
                     tx_id_hex=loser["tx_id_hex"], expected_state="Conflicted", expected_retry=False,
                     expected_spendable=0, expected_pending=60, **history)
        resolved = self.cli("b", "resolve")
        matches = [v for v in resolved.get("operations", []) if v.get("tx_id_hex") == loser["tx_id_hex"]]
        need(len(matches) == 1 and HEX.fullmatch(matches[0].get("recovery_tx_id_hex", "")),
             "B_SUBSET_RECOVERY_RESOLUTION")
        recovery = matches[0]["recovery_tx_id_hex"]
        receipt, _ = self.receipt(recovery, history=history)
        need(receipt["recovery_receipt"] is True, "B_SUBSET_RECOVERY_CERTIFICATE")
        history = self.wait_checkpoint(recovery)
        self.cli("b", "resolve")
        self.fixture("scan", wallet="b", tx_id_hex=loser["tx_id_hex"], expected_state="Recovered",
                     expected_spendable=59, expected_pending=0, expected_retry=False,
                     required_transactions=[winner["tx_id_hex"],recovery],
                     forbidden_transactions=[loser["tx_id_hex"]], **history)
        recovered_rejection, _ = self.delivery(1, loser_path.with_suffix(".payment.bin"), loser["tx_id_hex"])
        need(recovered_rejection["votes"] == 0 and recovered_rejection["refused"] == 3,
             "B_RECOVERED_LOSER_REJECTED")
        survivor, survivor_path = self.fixture("prepare", wallet="b", recipient="b-survivor-recipient", amount=58, **history)
        self.submit(survivor_path.with_suffix(".payment.bin"))
        final = self.wait_checkpoint(survivor["tx_id_hex"])
        self.fixture("scan", wallet="b", expected_spendable=0, expected_pending=0,
                     required_transactions=[winner["tx_id_hex"],recovery,survivor["tx_id_hex"]],
                     forbidden_transactions=[loser["tx_id_hex"]], **final)
        self.fixture("scan", wallet="b-survivor-recipient", expected_spendable=58, expected_pending=0, **final)
        self.fixture("scan", wallet="b-winner-recipient", expected_spendable=39, expected_pending=0, **final)
        self.fixture("scan", wallet="b-loser-recipient", expected_spendable=0, expected_pending=0, **final)
        need(all(digest(path) == expected for path,expected in original_bindings.items()),
             "B_ORIGINAL_BYTES_OR_REQUEST_CHANGED")
        self.scenarios["B"] = {"status":"PASS", "genuine_competing_payments":True,
            "winner_checkpointed":True, "loser_conflicted":True, "delayed_loser_refused":True,
            "unspent_survivor_guarded_before_recovery":True, "subset_recovery_checkpointed":True,
            "recovery_successor_respent":True, "original_bytes_and_request_retained":True,
            "state_before_recovery":"Conflicted", "survivor_before_recovery":"Pending",
            "state_after_recovery":"Recovered", "restart_preserved":True}

    def scenario_c(self):
        original, original_path = self.fixture("prepare", wallet="c", recipient="c-recipient", amount=70)
        tx = original["tx_id_hex"]; payment = original_path.with_suffix(".payment.bin")
        _, certificate = self.delivery(1, payment, tx, collect=True)
        published, _ = self.delivery(2, payment, tx, targets=(1,2), certificate=certificate)
        need(published["votes"] == 2, "C_TWO_DURABLE_PUBLISH_VOTES")
        resolved = self.cli("c", "resolve")
        matches = [v for v in resolved.get("operations", []) if v.get("tx_id_hex") == tx]
        need(len(matches) == 1 and HEX.fullmatch(matches[0].get("recovery_tx_id_hex", "")), "C_DURABLE_RECOVERY_CANDIDATE")
        recovery = matches[0]["recovery_tx_id_hex"]
        history = self.history()
        candidate, candidate_path = self.fixture("recovery", wallet="c", tx_id_hex=tx, **history)
        need(candidate["tx_id_hex"] == recovery, "C_EXACT_RECOVERY_RETRY")
        vote_result, _ = self.delivery(3, candidate_path.with_suffix(".payment.bin"), recovery)
        need(vote_result["votes"] <= 1 and vote_result["refused"] >= 2
             and vote_result["refusal_codes"].count(23) >= 2, "C_NO_RECOVERY_QUORUM")
        until = time.monotonic()+31
        need(until < self.deadline, "C_TIMER_WINDOW_BUDGET")
        while time.monotonic() < until:
            self.check(); time.sleep(min(0.5, until-time.monotonic()))
        history = self.history()
        self.fixture("scan", wallet="c", tx_id_hex=tx, expected_state="Resolving", expected_spendable=0,
                     expected_pending=101, expected_retry=False, forbidden_transactions=[tx,recovery], **history)
        self.fixture("refuse-spend",wallet="c",recipient="c-recipient",expected_spendable=0,
                     expected_pending=101,**history)
        self.restart()
        history = self.history()
        self.cli("c", "resolve")
        self.fixture("scan", wallet="c", tx_id_hex=tx, expected_state="Resolving", expected_spendable=0,
                     expected_pending=101, expected_retry=False, forbidden_transactions=[tx,recovery], **history)
        self.fixture("refuse-spend",wallet="c",recipient="c-recipient",expected_spendable=0,
                     expected_pending=101,**history)
        repeated, repeat_path = self.fixture("recovery", wallet="c", tx_id_hex=tx, **history)
        need(repeated["tx_id_hex"] == recovery and digest(candidate_path.with_suffix(".payment.bin"))
             == digest(repeat_path.with_suffix(".payment.bin")), "C_RESTART_EXACT_BYTES")
        self.scenarios["C"] = {"status":"PASS", "resolution":"GUARDED_NO_RECOVERY_QUORUM",
            "two_durable_publish_votes":True, "fixed_timer_windows":2, "restart_preserved":True,
            "inputs_remain_locked":True, "exact_recovery_bytes_retained":True}

    def execute(self):
        for name in ("A","B","C"):
            self.scenarios.setdefault(name,{"status":"NOT_RUN"})
        result = {"schema":"cec-contention-recovery-native-v1", "status":"FAIL", "scenarios":self.scenarios,
                  "run_id":self.run.manifest["run_id"], "manifest_sha256":self.run.manifest_hash,
                  "source_commit":self.run.manifest["code_commit"],
                  "commands":self.commands, "fixed_checkpoint_interval_ms":15000,
                  "native_initializers":1, "historical_campaign_reopened":False,
                  "scope":"genuine same-host n4 process lifecycle; no physical power-loss claim"}
        try:
            self.fixture("context")
            need(self.run.start()["ready"], "INITIAL_NOT_READY")
            for name in ("a", "b", "c"):
                self.deadline = time.monotonic()+SCENARIO_SECONDS
                self.scenarios[name.upper()]={"status":"RUNNING"}
                new(self.directory/("scenario-"+name+"-start.json"),
                    {"status":"RUNNING","deadline_seconds":SCENARIO_SECONDS,"started_monotonic":time.monotonic()})
                getattr(self,"scenario_"+name)()
                need(self.scenarios[name.upper()]["status"] == "PASS","SCENARIO_ORACLE_MISSING")
                new(self.directory/("scenario-"+name+"-finished.json"),self.scenarios[name.upper()])
            result["status"] = "PASS"
        except BaseException as error:
            result["error"] = str(error) if isinstance(error,Refused) else "NATIVE_DEMONSTRATION_FAILED"
            for name in self.scenarios:
                if self.scenarios[name]["status"] == "RUNNING":
                    self.scenarios[name] = {"status":"FAIL","error":result["error"]}
        finally:
            try:
                self.run.stop()
                reap_daemons(self.run)
                result["owned_cleanup"] = not any(self.run.check_process(r) for r in self.run.processes())
                need(result["owned_cleanup"], "OWNED_PROCESS_REMAINS")
            except BaseException:
                result["status"] = "FAIL";result["cleanup_error"] = "OWNED_CLEANUP_INCOMPLETE"
            result["state_retained"] = True
            new(self.directory/"result.json", result)
        return result

def namespace_setup(parent):
    current = os.stat("/proc/self/ns/net")
    need(parent != f"{current.st_dev}:{current.st_ino}", "ISOLATED_NAMESPACE_REQUIRED")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        flags = struct.unpack("16sH14s",fcntl.ioctl(sock,0x8913,struct.pack("16sH14s",b"lo",0,b"")))[1]
        fcntl.ioctl(sock,0x8914,struct.pack("16sH14s",b"lo",flags|1,b""))
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(36,1,0,0,0) == 0,"OWNED_CHILD_SUBREAPER")
    need(libc.prctl(38,1,0,0,0) == 0,"NO_NEW_PRIVILEGES")
    module(ROOT/"scripts/cec-net-exec.py","contention_net_exec").drop_namespace_capabilities(libc)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-build", required=True)
    parser.add_argument("--auxiliary-build", required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--inner-parent-netns")
    args = parser.parse_args()
    os.umask(0o077)
    run_path = args.run.absolute()
    need(run_path.resolve().is_relative_to(ROOT/".local") and not run_path.exists(), "NEW_PRIVATE_RUN_REQUIRED")
    store, _, extra = select_builds(args.runtime_build,args.auxiliary_build)
    if args.inner_parent_netns is None:
        host = host_preflight()
        need(ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0) == 0,"OUTER_CHILD_SUBREAPER")
        parent = os.stat("/proc/self/ns/net")
        logs = run_path.parent
        logs.mkdir(mode=0o700,parents=True,exist_ok=True);private(logs,True)
        records=[]
        try:
            command(["unshare","--user","--map-current-user","--keep-caps","--net",sys.executable,"-B",str(Path(__file__).resolve()),
                     "--runtime-build",args.runtime_build,"--auxiliary-build",args.auxiliary_build,"--run",str(run_path),
                     "--inner-parent-netns",f"{parent.st_dev}:{parent.st_ino}"],logs,run_path.name+"-launcher",WHOLE_SECONDS,records,
                    cleanup_grace=120)
        finally:
            # The namespace child normally stops every daemon itself. If it
            # was forcibly terminated, the outer owner retains the exact run
            # records and can signal those verified PIDs across namespaces.
            cleanup=True
            try:
                if (run_path/"manifest.json").exists():
                    fallback=module(ROOT/"scripts/cec-lab","contention_outer_cleanup").Run(run_path)
                    if any(fallback.check_process(row) for row in fallback.processes()):
                        fallback.stop()
                    reap_daemons(fallback)
            except BaseException:
                cleanup=False
            new(logs/(run_path.name+"-launcher-receipt.json"),{"commands":records,"host_preflight":host,
                "runtime_build":args.runtime_build,"auxiliary_build":args.auxiliary_build,
                "owned_cleanup":cleanup,"state_retained":True})
            need(cleanup,"OUTER_OWNED_CLEANUP_INCOMPLETE")
        return 0
    namespace_setup(args.inner_parent_netns)
    lab = module(ROOT/"scripts/cec-lab", "contention_lab")
    initialization_logs = run_path.parent
    records=[]
    try:
        try:
            command([sys.executable,"-B",str(ROOT/"scripts/cec-lab"),"init","--artifact-build",args.runtime_build,
                     "--input",str(ROOT/"crates/cec-lab/examples/contention-recovery-plan.json"),"--run",str(run_path)],
                    initialization_logs,run_path.name+"-initializer",INIT_SECONDS,records)
        finally:
            new(initialization_logs/(run_path.name+"-initialization-receipt.json"),
                {"native_initializer_attempts":1,"commands":records,"state_retained":True})
        run = lab.Run(run_path)
        experiment = Experiment(run,lab,extra,store)
        experiment.commands.extend(records)
        def interrupted(_signum,_frame):
            raise Refused("SUPERVISOR_INTERRUPTED")
        signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
        result = experiment.execute()
        # Public terminal summary omits private command paths and wallets.
        print(json.dumps({"schema":result["schema"],"status":result["status"],"scenarios":result["scenarios"],
                          "owned_cleanup":result.get("owned_cleanup",False),"state_retained":True}))
        return 0 if result["status"] == "PASS" else 1
    except BaseException:
        if (run_path/"manifest.json").exists():
            try:
                lab.Run(run_path).stop()
            except BaseException:
                pass
        raise

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as error:
        print(str(error),file=sys.stderr);sys.exit(1)
    except Exception:
        print("RECOVERY_DEMONSTRATION_FAILED",file=sys.stderr);sys.exit(1)
