#!/usr/bin/env python3
"""Real LLWR runner process fixtures; no validators, wallets or signing state."""
from __future__ import annotations

import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import time
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
S_PATH = ROOT / "scripts/cec-llwr-owned-supervisor.py"
RUNNER = ROOT / "scripts/cec-llwr-runner.py"
EVIDENCE = ROOT / ".local/llwr-runner-tests"
PYTHON = Path(sys.executable).resolve()

WORKLOAD = r'''
import argparse,json,os,signal,time
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('command',choices=['workload'])
p.add_argument('--config',required=True);p.add_argument('--output-dir',required=True)
a=p.parse_args();c=json.loads(Path(a.config).read_text());out=Path(a.output_dir)
out.mkdir(mode=0o700);(out/'original-evidence').write_bytes(b'fixture-original-evidence\n')
mode=c['mode']
if mode in ('descendants','interrupt','abrupt'):
 child=os.fork()
 if child==0:
  os.setsid();signal.signal(signal.SIGTERM,signal.SIG_IGN)
  grand=os.fork()
  if grand==0:
   signal.signal(signal.SIGTERM,signal.SIG_IGN)
   Path(out/'grandchild.json').write_text(json.dumps({'pid':os.getpid(),'start':Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]}))
  else:
   Path(out/'descendant.json').write_text(json.dumps({'pid':os.getpid(),'start':Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]}))
  while True:time.sleep(1)
 limit=time.monotonic()+2
 while not (out/'grandchild.json').exists() and time.monotonic()<limit:time.sleep(.005)
 (out/'ready').write_bytes(b'R')
if mode in ('hang','interrupt','abrupt'):
 signal.signal(signal.SIGTERM,signal.SIG_IGN)
 while True:time.sleep(1)
if mode=='startup_exit':raise SystemExit(23)
if mode=='output_bound':print('x'*8192,flush=True);time.sleep(60)
(out/'workload.json').write_text(json.dumps({'status':'PASS','planned':1,'complete':1}))
os.chmod(out/'workload.json',0o600)
'''

ADAPTER_ORACLE = r'''
import json,os,signal,sys,time
mode=sys.argv[2]
if mode=='adapter_exit':raise SystemExit(31)
if mode=='adapter_hang':
 signal.signal(signal.SIGTERM,signal.SIG_IGN)
 while True:time.sleep(1)
if mode=='adapter_descendants':
 child=os.fork()
 if child==0:
  os.setsid();signal.signal(signal.SIGTERM,signal.SIG_IGN)
  while True:time.sleep(1)
if mode=='adapter_duplicate':print('{"complete":1,"complete":1,"kind":"PROCESS_FIXTURE"}');raise SystemExit(0)
if mode=='adapter_malformed':print('not JSON');raise SystemExit(0)
print(json.dumps({'kind':'PROCESS_FIXTURE','complete':0 if mode=='adapter_disagree' else 1}))
'''

FINALIZER = r'''
import argparse,json,os,time
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('command',choices=['finalize'])
p.add_argument('--config',required=True);p.add_argument('--output-dir',required=True)
a=p.parse_args();c=json.loads(Path(a.config).read_text());out=Path(a.output_dir);mode=c['mode']
out.mkdir(mode=0o700,exist_ok=True);(out/'finalization-entered').write_bytes(b'R')
if mode=='finalizer_hang':time.sleep(60)
if mode=='finalizer_exit':raise SystemExit(27)
if mode=='missing_result':raise SystemExit(0)
if mode in ('malformed_result','partial_result'):
 (out/'result.json').write_bytes(b'{"status":' if mode=='partial_result' else b'not JSON');os.chmod(out/'result.json',0o600);raise SystemExit(0)
complete=(out/'workload.json').exists()
r={'schema':'cec-llwr-process-fixture-result-v1','status':'PASS' if complete else 'FAIL',
   'context':c['context'],'cleanup':'STOPPED_REAPED','workload_status':'PASS' if complete else 'UNKNOWN',
   'signed_replay':{'status':'PASS','kind':'PROCESS_FIXTURE','validators':0},
   'monetary_census':{'status':'PASS','planned':1,'complete':int(complete),'failed':0,'unknown':int(not complete),'undispatched':0},
   'export_status':'PASS'}
if mode=='replay_fail':r['signed_replay']['status']='FAIL'
if mode=='accounting_fail':r['monetary_census']['status']='FAIL'
if mode=='export_fail':r['export_status']='FAIL';r['private_fixture_canary']='fixture-private-export-canary'
if mode=='missing_replay':del r['signed_replay']
if mode=='missing_accounting':del r['monetary_census']
if mode=='partial_accounting':r['monetary_census']['unknown']=None
if mode=='contradictory_result':r['monetary_census']['complete']=2
if mode=='unknown_success':r['monetary_census'].update(complete=0,unknown=1)
if mode=='foreign_result':r['context']='FOREIGN'
if mode=='running_result':r['status']='RUNNING';r['cleanup']='PENDING'
raw=json.dumps(r).encode()
if mode=='duplicate_result':raw=b'{"status":"PASS","status":"FAIL"}'
(out/'result.json').write_bytes(raw);os.chmod(out/'result.json',0o600)
if mode=='publication_conflict':(out.parent/'receipt.json').mkdir(mode=0o700)
'''


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pin(path):
    return {"path": str(path), "sha256": sha(path)}


def put(path, value, mode=0o600):
    if isinstance(value, dict):
        value = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(value)
    path.chmod(mode)


def make_case(base, case):
    base.mkdir(mode=0o700)
    output = base / "runner-output"
    output.mkdir(mode=0o700)
    work, final = base / "workload.py", base / "finalizer.py"
    put(work, WORKLOAD.encode(), 0o400)
    put(final, FINALIZER.encode(), 0o400)
    config = base / "config.json"
    put(config, dict(schema="cec-llwr-process-fixture-config-v1", profile="CEC-IRONWOOD-V3",
                     validators=0, output_directory=str(output / "consumer"), context=case.replace("_", "-"), mode=case))
    value = dict(schema="cec-llwr-native-watchdog-plan-v2", id=case.replace("_", "-"), attempt_kind="component_fixture",
                 run_directory=None, run_id=None,
                 argv=[str(PYTHON), "-B", str(work), "workload", "--config", str(config), "--output-dir", str(output / "consumer")],
                 finalization_argv=[str(PYTHON), "-B", str(final), "finalize", "--config", str(config), "--output-dir", str(output / "consumer")],
                 whole_seconds=7, workload_seconds=.35, finalization_seconds=.35,
                 cleanup_seconds=1.2, publication_seconds=.25, max_log_bytes=4096,
                 output_directory=str(output), required_result=dict(path=str(output / "consumer/result.json"),
                    schema="cec-llwr-process-fixture-result-v1", status="PASS"),
                 helper_pins={"owned_supervisor": pin(S_PATH)}, pins=[pin(PYTHON), pin(work), pin(final), pin(config)],
                 artifact_roles={"interpreter": pin(PYTHON), "workload": pin(work), "finalizer": pin(final)},
                 configuration=pin(config), command_schema="cec-llwr-process-fixture-command-v1")
    if case.startswith("adapter_"):
        final = ROOT / "scripts/cec-llwr-native-finalizer.py"
        oracle = base / "fixture-oracle.py"
        put(oracle, ADAPTER_ORACLE.encode(), 0o400)
        c = json.loads(config.read_bytes())
        c.update(schema="cec-llwr-finalizer-process-fixture-config-v1",
                 fixture_pins=[pin(oracle)], fixture_argv=[str(PYTHON), "-B", str(oracle), "replay", case])
        put(config, c)
        value["configuration"] = pin(config)
        value["artifact_roles"]["finalizer"] = pin(final)
        value["finalization_argv"][2] = str(final)
        value["finalization_seconds"] = 1
        value["pins"] = [pin(PYTHON), pin(work), pin(final), pin(config), pin(oracle)]
    if case.startswith("preflight_"):
        issue = case.removeprefix("preflight_")
        if issue == "role":
            value["artifact_roles"].pop("finalizer")
        elif issue == "swapped_role":
            value["artifact_roles"]["workload"] = pin(final)
        elif issue == "command":
            value["argv"][3] = "execute"
        elif issue == "path":
            value["required_result"]["path"] = str(output / "wrong.json")
        elif issue == "reserves":
            value["whole_seconds"] = .3
        elif issue == "configuration":
            c = json.loads(config.read_bytes());c["profile"] = "FOREIGN";put(config, c)
            value["configuration"] = pin(config);value["pins"][-1] = pin(config)
        elif issue == "missing_pin":
            work.rename(base / "retained-workload.py")
        elif issue == "stale_output":
            put(output / "original-output", b"retain-original-output")
        elif issue == "native":
            value["attempt_kind"] = "retained_continuation"
    plan = base / "plan.json"
    put(plan, value)
    return plan, output


def child_signal(S, child, number, ready, deadline):
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(.005)
    if not ready.exists():
        raise AssertionError("FIXTURE_READY_MISSING")
    before = S.proc(child.pid)
    if before is None or before["ppid"] != os.getpid():
        raise AssertionError("DIRECT_OWNER_MISSING")
    fd = os.pidfd_open(child.pid)
    try:
        after = S.proc(child.pid)
        if after is None or before["start"] != after["start"] or after["ppid"] != os.getpid() or S.Owner.exited(fd):
            raise AssertionError("DIRECT_OWNER_CHANGED")
        signal.pidfd_send_signal(fd, number)
    finally:
        os.close(fd)


def worker(case):
    parent = int(os.environ["CEC_LLWR_EXPECTED_PARENT"])
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise AssertionError("WORKER_PARENT_GUARD")
    S = load(S_PATH, "runner_fixture_supervisor")
    batch = Path(os.environ["CEC_LLWR_RUNNER_BATCH"])
    base = batch / case
    plan, output = make_case(base, case)
    original_plan = sha(plan)
    outer = base / "outer-owner"
    outer.mkdir(mode=0o700)
    callback = None
    if case in ("interrupt", "abrupt"):
        callback = lambda child: child_signal(S, child, signal.SIGTERM if case == "interrupt" else signal.SIGKILL,
                                             output / "consumer/ready", time.monotonic() + 3)
    command = [str(PYTHON), "-B", str(RUNNER), "execute", "--plan", str(plan)]
    if case in ("phase_mkdir_timeout", "post_validation_timeout", "supervisor_publication_timeout", "receipt_publication_timeout"):
        # Inject only the external operation that blocks. The actual W.execute,
        # S.supervise, timers and descendant cleanup paths still run unchanged.
        injection = r'''
import importlib.util,sys,time
from pathlib import Path
spec=importlib.util.spec_from_file_location('blocked_runner',sys.argv[1]);w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
mode=sys.argv[3]
if mode=='phase_mkdir_timeout':
 original=Path.mkdir
 def mkdir(self,*a,**k):
  if self.name=='workload':time.sleep(60)
  return original(self,*a,**k)
 Path.mkdir=mkdir
elif mode=='post_validation_timeout':
 original=w.result_contract
 def result(*a,**k):time.sleep(60);return original(*a,**k)
 w.result_contract=result
else:
 factory=w.supervisor
 def supervisor():
  s=factory()
  if mode=='receipt_publication_timeout':
   original=s.publish
   def publish(path,value):
    original(path,value)
    if path.name=='receipt.json':time.sleep(60)
   s.publish=publish
  else:
   original=s.supervise
   def supervise(*a,**k):
    fsync=s.os.fsync
    def blocked(fd):time.sleep(60)
    s.os.fsync=blocked
    try:return original(*a,**k)
    finally:s.os.fsync=fsync
   s.supervise=supervise
  return s
 w.supervisor=supervisor
raise SystemExit(w.execute(Path(sys.argv[2])))
'''
        command = [str(PYTHON), "-B", "-c", injection, str(RUNNER), str(plan), case]
    observed = S.supervise(command, dict(os.environ), ROOT, outer, 9, 2, publication_seconds=.3,
                           after_spawn=callback)
    put(base / "external-owner.json", {k: v for k, v in observed.items() if k not in ("stdout", "stderr")})
    if observed["failure"] is not None or observed["cleanup"]["remaining_owned"] != 0 or not observed["cleanup"]["census_complete"]:
        raise AssertionError("OUTER_OWNER_NOT_CLOSED")
    receipt_file = output / "receipt.json"
    receipt = json.loads(receipt_file.read_bytes()) if receipt_file.is_file() else None
    passed = (observed["exit_code"] == 0 and receipt is not None
              and receipt["status"] == "PENDING_EXIT_CONFIRMATION"
              and receipt.get("observed_evidence_status") == "PASS"
              and receipt.get("post_pins") == "MATCH"
              and receipt.get("required_result") == "POSITIVE_OBSERVED")
    if case in ("normal", "descendants", "adapter_normal", "adapter_descendants"):
        if not passed or receipt["owned_remaining"] != 0 or not receipt["census_complete"]:
            raise AssertionError("EXPECTED_COMPLETE_RUN")
        if set(receipt["phases"]) != {"workload", "finalization"}:
            raise AssertionError("EXPECTED_BOTH_PHASES")
    else:
        if passed or observed["exit_code"] == 0:
            raise AssertionError("FALSE_PASS")
    if case == "abrupt":
        if receipt is not None or observed["exit_code"] != -signal.SIGKILL or not (output / "launch.json").exists():
            raise AssertionError("ABRUPT_OUTCOME_NOT_UNKNOWN")
        if observed["cleanup"]["adopted_reaped_count"] < 1:
            raise AssertionError("ABRUPT_DESCENDANTS_NOT_REAPED")
    elif case in ("adapter_disagree", "adapter_duplicate", "adapter_exit"):
        expected = dict(adapter_disagree="NATIVE_OFFLINE_REPLAY_DISAGREEMENT",
                        adapter_duplicate="NATIVE_REPLAY_DUPLICATE", adapter_exit="NATIVE_OFFLINE_REPLAY_FAILED")
        disposition = json.loads((output / "consumer/result.json").read_bytes())
        if disposition.get("failure_code") != expected[case]:
            raise AssertionError("FINALIZER_STAGE_CLASS_LOST")
    elif case == "preflight_stale_output":
        if sorted(p.name for p in output.iterdir()) != ["original-output"]:
            raise AssertionError("STALE_EVIDENCE_CHANGED")
    elif case == "publication_conflict":
        if receipt is not None or not receipt_file.is_dir():
            raise AssertionError("PUBLICATION_CONFLICT_HIDDEN")
    elif case in ("post_validation_timeout", "supervisor_publication_timeout", "receipt_publication_timeout"):
        if observed["elapsed_seconds"] >= 3:
            raise AssertionError("CALLER_EXTENDED_PUBLICATION_DEADLINE")
        if case == "receipt_publication_timeout":
            if receipt is None or receipt["status"] != "PENDING_EXIT_CONFIRMATION":
                raise AssertionError("PUBLICATION_LEFT_AUTHORITATIVE_PASS")
        elif receipt is not None:
            raise AssertionError("POST_EXPIRY_PUBLICATION_STARTED")
    else:
        if receipt is None:
            raise AssertionError("FAILURE_RECEIPT_MISSING")
        if case.startswith("preflight_") and (output / "launch.json").exists():
            raise AssertionError("PREFLIGHT_LAUNCHED")
        expected = {"replay_fail": "FINAL_REPLAY_REQUIRED", "accounting_fail": "FINAL_ACCOUNTING_REQUIRED",
                    "export_fail": "EXPORT_REQUIRED", "missing_result": "FINAL_RESULT_MISSING",
                    "malformed_result": "FINAL_RESULT_MALFORMED", "partial_result": "FINAL_RESULT_MALFORMED",
                    "duplicate_result": "FINAL_RESULT_MALFORMED", "missing_replay": "FINAL_REPLAY_REQUIRED",
                    "missing_accounting": "FINAL_ACCOUNTING_REQUIRED", "partial_accounting": "ACCOUNTING_PARTITION",
                    "contradictory_result": "ACCOUNTING_PARTITION", "unknown_success": "CONTRADICTORY_SUCCESS",
                    "foreign_result": "RESULT_CONTEXT", "running_result": "FINAL_RESULT_REQUIRED",
                    "phase_mkdir_timeout": "WORKLOAD_TIMEOUT"}
        if case in expected and receipt["failure_code"] != expected[case]:
            raise AssertionError("WRONG_FAILURE_STAGE")
        if case in ("hang", "interrupt", "startup_exit", "output_bound"):
            if receipt["primary_failure"] is None or "finalization" not in receipt["phases"]:
                raise AssertionError("FINAL_ACCOUNTING_RESERVE_LOST")
        if case == "missing_result" and not all(r["exit_code"] == 0 for r in receipt["phases"].values()):
            raise AssertionError("ZERO_EXIT_CASE_NOT_EXERCISED")
        if "fixture-private-export-canary" in json.dumps(receipt):
            raise AssertionError("PRIVATE_EXPORT_LEAKED")
    consumer = output / "consumer"
    if consumer.exists():
        if (consumer / "original-evidence").read_bytes() != b"fixture-original-evidence\n":
            raise AssertionError("ORIGINAL_EVIDENCE_CHANGED")
        for path in (consumer / "descendant.json", consumer / "grandchild.json"):
            if path.exists():
                old = json.loads(path.read_bytes());current = S.proc(old["pid"])
                if current and str(current["start"]) == old["start"]:
                    raise AssertionError("OWNED_DESCENDANT_REMAINS")
    if sha(plan) != original_plan or S.direct_children(os.getpid()):
        raise AssertionError("PINS_OR_PROCESSES_CHANGED")
    result = dict(case=case, status="PASS", tested_runner_outcome="PASS" if passed else "FAIL_OR_UNKNOWN",
                  runner_exit=observed["exit_code"], runner_failure=None if receipt is None else receipt["failure_code"],
                  cleanup_remaining=0, fresh_initializations=0, retained_continuations=0)
    put(base / "fixture-result.json", result)
    print(json.dumps(result))


CASES = ("normal", "descendants", "startup_exit", "hang", "interrupt", "abrupt", "output_bound",
         "finalizer_exit", "finalizer_hang", "replay_fail", "accounting_fail", "export_fail",
         "missing_result", "malformed_result", "partial_result", "duplicate_result", "missing_replay",
         "missing_accounting", "partial_accounting", "contradictory_result", "unknown_success", "foreign_result",
         "running_result", "publication_conflict", "preflight_role", "preflight_swapped_role",
         "preflight_command", "preflight_path", "preflight_reserves", "preflight_configuration",
         "preflight_missing_pin", "preflight_stale_output", "preflight_native", "phase_mkdir_timeout",
         "post_validation_timeout", "supervisor_publication_timeout", "receipt_publication_timeout",
         "adapter_normal", "adapter_descendants", "adapter_exit", "adapter_hang", "adapter_disagree",
         "adapter_duplicate", "adapter_malformed")


class RunnerFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        EVIDENCE.mkdir(mode=0o700, exist_ok=True)
        batch = EVIDENCE / ("fixtures-" + str(time.time_ns()))
        batch.mkdir(mode=0o700)
        os.environ["CEC_LLWR_RUNNER_BATCH"] = str(batch)
        cls.batch = batch
        cls.results = []

    @classmethod
    def tearDownClass(cls):
        put(cls.batch / "results.json", dict(schema="cec-llwr-runner-process-fixtures-v1",
            cases=cls.results, expected=len(CASES), actual=len(cls.results),
            passed=sum(r["status"] == "PASS" for r in cls.results),
            failed=sum(r["status"] != "PASS" for r in cls.results), native_status="NOT_RUN"))

    def case(self, name):
        S = load(S_PATH, "runner_fixture_test_owner")
        owner_out = self.batch / (name + "-worker-owner")
        owner_out.mkdir(mode=0o700)
        env = dict(os.environ, CEC_LLWR_EXPECTED_PARENT=str(os.getpid()))
        got = S.supervise([str(PYTHON), "-B", str(Path(__file__).resolve()), "--worker", name],
                          env, ROOT, owner_out, 12, 2, publication_seconds=.3)
        try:
            self.assertIsNone(got["failure"])
            self.assertEqual(got["exit_code"], 0, got["stderr"].decode(errors="replace"))
            self.assertEqual(got["cleanup"]["remaining_owned"], 0)
            result = json.loads(got["stdout"])
            self.assertEqual((result["case"], result["status"]), (name, "PASS"))
            self.results.append(result)
        except BaseException:
            self.results.append(dict(case=name, status="FAIL", cleanup=got["cleanup"], exit_code=got["exit_code"]))
            raise


class NativeResultContracts(unittest.TestCase):
    """Structural validation only; these documents are not native evidence."""
    def check(self, mutate=None, expected=None):
        base = EVIDENCE / ("native-contract-" + str(time.time_ns()))
        base.mkdir(mode=0o700, parents=True)
        config = base / "configuration.json"
        put(config, dict(expected_validators=4, recipe="recovery_b1"))
        result_path = base / "result.json"
        result = dict(schema="cec-llwr-complete-native-result-v1", status="PASS", context="fixture", run_id="fixture-run",
            recipe="recovery_b1", cleanup="STOPPED_REAPED", cleanup_errors=[], controller_status="PASS",
            source_closure="MATCH", export_status="PASS", native_result_sha256="0"*64,
            signed_replay=dict(status="PASS", kind="ACTUAL_SIGNED_OFFLINE", validators=4, height=1, before_after_equal=True,
                               final_capture_present=True,capture_roles=["final"]),
            monetary_census=dict(status="PASS", actual_unique_monetary_effects=2, fees_atomic="2", four_signed_replays=True))
        if mutate is not None:
            mutate(result)
        put(result_path, result)
        plan = dict(required_result=dict(path=str(result_path),schema=result["schema"],status="PASS"),
                    attempt_kind="retained_continuation",id="fixture",run_id="fixture-run",configuration=pin(config))
        W = load(RUNNER, "llwr_structural_result_contract")
        S = load(S_PATH, "llwr_structural_result_supervisor")
        if expected is None:
            self.assertEqual(W.result_contract(S, plan), result)
        else:
            with self.assertRaisesRegex(W.Refused, "^" + expected + "$"):
                W.result_contract(S, plan)

    def test_positive_shape_only(self):
        self.check()

    def test_synthetic_replay_refused(self):
        self.check(lambda r:r["signed_replay"].update(kind="PROCESS_FIXTURE",validators=0), "NATIVE_RESULT_CONTEXT")

    def test_wrong_roster_refused(self):
        self.check(lambda r:r["signed_replay"].update(validators=9), "NATIVE_RESULT_CONTEXT")

    def test_before_only_closure_refused(self):
        self.check(lambda r:r["signed_replay"].update(final_capture_present=False,capture_roles=["before"]),
                   "NATIVE_RESULT_CONTEXT")

    def test_missing_replay_refused(self):
        self.check(lambda r:r.pop("signed_replay"), "FINAL_REPLAY_REQUIRED")

    def test_missing_accounting_refused(self):
        self.check(lambda r:r.pop("monetary_census"), "FINAL_ACCOUNTING_REQUIRED")

    def test_unknown_population_refused(self):
        self.check(lambda r:r["monetary_census"].update(actual_unique_monetary_effects=None), "NATIVE_ACCOUNTING_POPULATION")

    def test_cleanup_error_refused(self):
        self.check(lambda r:r.update(cleanup_errors=["REAP_UNKNOWN"]), "NATIVE_FINAL_EVIDENCE")

    def test_foreign_context_refused(self):
        self.check(lambda r:r.update(context="foreign"), "NATIVE_RESULT_CONTEXT")


class ReplayApplicabilityContracts(unittest.TestCase):
    """Historical/current source DATA fixtures, never executable provenance."""
    def check(self, kind):
        base = EVIDENCE / ("applicability-contract-" + str(time.time_ns()))
        base.mkdir(mode=0o700, parents=True)
        A = load(ROOT / "scripts/cec-llwr-native-finalizer.py", "llwr_applicability_contract")
        S = load(S_PATH, "llwr_applicability_supervisor")
        source = "crates/cec-ledger/src/lib.rs" if kind == "consensus_change" else "crates/cec-wallet/src/lib.rs"
        old = "1"*64
        roles = {name:dict(sha256="2"*64,bytes=1) for name in ("generator","helper")}
        runtime = dict(roles=roles,provenance=dict(source_manifest={source:old}))
        historical = base / "historical.json"
        put(historical,runtime,0o400)
        receipt = dict(schema="cec-llwr-offline-replay-applicability-v1",status="ROLE_CLOSURE_MATCH",
            runtime_build="3"*64,historical_runtime_sha256=sha(historical),run_manifest_sha256="4"*64,
            roles=roles,unchanged_source_sha256={},
            changed_source_sha256={source:dict(historical=old,current=sha(ROOT/source))})
        if kind == "missing_source":receipt["changed_source_sha256"]={}
        if kind == "wrong_role":receipt["roles"]={}
        applicability = base / "receipt.json"
        put(applicability,receipt,0o400)
        c = dict(runtime_build="3"*64,historical_runtime=pin(historical),replay_applicability=pin(applicability))
        if kind == "wallet_change":
            with self.assertRaisesRegex(A.Refused, "^NATIVE_REPLAY_ROLE_SOURCE_CHANGED$"):
                A.replay_applicability(c,S,runtime,runtime["provenance"]["source_manifest"],"4"*64)
        else:
            codes = dict(consensus_change="NATIVE_REPLAY_ROLE_SOURCE_CHANGED",
                         missing_source="NATIVE_HISTORICAL_SOURCE_PARTITION",wrong_role="NATIVE_APPLICABILITY_ROLES")
            with self.assertRaisesRegex(A.Refused,"^"+codes[kind]+"$"):
                A.replay_applicability(c,S,runtime,runtime["provenance"]["source_manifest"],"4"*64)

    def test_exact_current_role_sources_accepted_and_replacement_refused(self):
        base = EVIDENCE / ("current-source-contract-" + str(time.time_ns()))
        base.mkdir(mode=0o700, parents=True)
        A = load(ROOT / "scripts/cec-llwr-native-finalizer.py", "llwr_current_applicability_contract")
        S = load(S_PATH, "llwr_current_applicability_supervisor")
        sources = {name: sha(ROOT / name) for name in
                   ("crates/cec-wallet/src/lib.rs", "scripts/cec-lab")}
        roles = {name: dict(sha256="2"*64, bytes=1) for name in ("generator", "helper")}
        runtime = dict(roles=roles, provenance=dict(source_manifest=sources))
        runtime_path = base / "runtime.json"; put(runtime_path, runtime, 0o400)
        receipt = dict(schema="cec-llwr-offline-replay-applicability-v1", status="ROLE_CLOSURE_MATCH",
            runtime_build="3"*64, historical_runtime_sha256=sha(runtime_path), run_manifest_sha256="4"*64,
            roles=roles, unchanged_source_sha256=dict(sources), changed_source_sha256={})
        receipt_path = base / "receipt.json"; put(receipt_path, receipt, 0o400)
        config = dict(runtime_build="3"*64, historical_runtime=pin(runtime_path), replay_applicability=pin(receipt_path))
        A.replay_applicability(config, S, runtime, sources, "4"*64)
        receipt["unchanged_source_sha256"]["scripts/cec-lab"] = "5"*64
        receipt_path.unlink()
        put(receipt_path, receipt, 0o400); config["replay_applicability"] = pin(receipt_path)
        with self.assertRaisesRegex(A.Refused, "^NATIVE_HISTORICAL_SOURCE_BINDING$"):
            A.replay_applicability(config, S, runtime, sources, "4"*64)

    def check_controls(self, kind):
        base = EVIDENCE / ("control-applicability-" + str(time.time_ns()))
        base.mkdir(mode=0o700, parents=True)
        A = load(ROOT / "scripts/cec-llwr-native-finalizer.py", "llwr_control_applicability_contract")
        S = load(S_PATH, "llwr_control_applicability_supervisor")
        sources = ["scripts/cec-llwr-benchmark-candidate.py", "scripts/cec-llwr-native-finalizer.py"]
        alternate = dict(arbitrary_script="scripts/cec-dev.py", compiled_source="crates/cec-lab/src/lib.rs",
                         consensus_source="crates/cec-ledger/src/lib.rs", cargo_source="crates/cec-wallet/Cargo.toml",wallet_build="crates/cec-wallet/build.rs")
        if kind in alternate: sources = [alternate[kind]]
        old = "1"*64
        roles = {name:dict(sha256="2"*64,bytes=1) for name in ("generator","helper")}
        runtime = dict(roles=roles,provenance=dict(source_manifest={source:old for source in sources}))
        historical = base / "historical.json";put(historical,runtime,0o400)
        changes = {source:dict(historical=old,current=sha(ROOT/source) if (ROOT/source).exists() else "6"*64) for source in sources}
        if kind == "missing_partition": changes.pop(sources[0])
        if kind == "historical_hash": changes[sources[0]]["historical"]="5"*64
        if kind == "current_hash": changes[sources[0]]["current"]="6"*64
        receipt = dict(schema="cec-llwr-offline-replay-applicability-v1",status="ROLE_CLOSURE_MATCH",
            runtime_build="3"*64,historical_runtime_sha256=sha(historical),run_manifest_sha256="4"*64,
            roles=roles,unchanged_source_sha256={},changed_source_sha256=changes)
        applicability = base / "receipt.json";put(applicability,receipt,0o400)
        c = dict(recipe="healthy_b1",runtime_build="3"*64,historical_runtime=pin(historical),replay_applicability=pin(applicability))
        if kind == "wrong_recipe": c["recipe"]="two_payment_pilot"
        if kind == "no_recipe": c.pop("recipe")
        code = "NATIVE_HISTORICAL_SOURCE_PARTITION" if kind=="missing_partition" else "NATIVE_REPLAY_ROLE_SOURCE_CHANGED"
        with self.assertRaisesRegex((A.Refused,S.Refused),"^"+code+"$"):
            A.replay_applicability(c,S,runtime,runtime["provenance"]["source_manifest"],"4"*64)

    def test_changed_healthy_accounting_controls_refused(self):self.check_controls("valid")
    def test_accounting_controls_wrong_recipe_refused(self):self.check_controls("wrong_recipe")
    def test_accounting_controls_missing_recipe_refused(self):self.check_controls("no_recipe")
    def test_arbitrary_control_script_refused(self):self.check_controls("arbitrary_script")
    def test_compiled_nonwallet_source_refused(self):self.check_controls("compiled_source")
    def test_control_consensus_source_refused(self):self.check_controls("consensus_source")
    def test_control_cargo_source_refused(self):self.check_controls("cargo_source")
    def test_wallet_build_source_refused(self):self.check_controls("wallet_build")
    def test_control_missing_source_partition_refused(self):self.check_controls("missing_partition")
    def test_control_historical_hash_mutation_refused(self):self.check_controls("historical_hash")
    def test_control_current_hash_mutation_refused(self):self.check_controls("current_hash")

    def test_changed_wallet_source_refused(self):self.check("wallet_change")
    def test_consensus_change_refused(self):self.check("consensus_change")
    def test_missing_historical_source_refused(self):self.check("missing_source")
    def test_wrong_historical_role_refused(self):self.check("wrong_role")


R = load(RUNNER, "llwr_current_deadline_runner")


class RunnerDeadlineContracts(unittest.TestCase):
    def test_retired_observation_modes_refuse_before_any_document_read(self):
        for mode in ("M4_RELEASE_ONLY_V1", "M4_ACTION1_OBSERVATION_ONLY_V1",
                     "M4_ACTION1_ORIGINAL_DELIVERY_V1", "M4_COMPLETED1_REMAINING99_V1"):
            value = dict(schema=R.OBSERVATION_SCHEMA, timing_policy=R.TIMING_POLICY,
                         attempt_kind="retained_continuation", retained_mode=mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(R.Refused, "WATCHDOG_OBSERVATION_SCOPE"):
                R.observation_plan(value)

    def test_nonfinite_or_expired_deadline_refuses_before_io(self):
        for deadline in (float('nan'),float('inf'),float('-inf'),True,time.monotonic()-1):
            with self.subTest(deadline=deadline),self.assertRaisesRegex(R.Refused,'ABSOLUTE_DEADLINE'):
                R.execute(Path('/unused'),deadline)

    def test_real_preflight_timer_is_clamped_to_parent_deadline(self):
        code='''import importlib.util,pathlib,time,json,sys
s=importlib.util.spec_from_file_location('runner',sys.argv[1]);r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
def slow(*a):time.sleep(5)
r.document=slow
start=time.monotonic();exit=r.execute(pathlib.Path('/unused'),start+.25)
print(json.dumps(dict(exit=exit,elapsed=time.monotonic()-start)))
'''
        got=subprocess.run([sys.executable,'-B','-c',code,str(ROOT/'scripts/cec-llwr-runner.py')],capture_output=True,timeout=3,check=True)
        result=json.loads(got.stdout);self.assertEqual(result['exit'],1);self.assertLess(result['elapsed'],1.0)

    def test_real_runner_preserves_parent_absolute_cap(self):
        fixture=SimpleNamespace(make_case=make_case)
        with tempfile.TemporaryDirectory(prefix='current-runner-',dir=ROOT/'.local') as tmp:
            plan,out=fixture.make_case(Path(tmp)/'normal','normal')
            cap=time.monotonic()+4
            got=subprocess.run([sys.executable,'-B',str(ROOT/'scripts/cec-llwr-runner.py'),'execute','--plan',str(plan),
                '--absolute-deadline',str(cap)],capture_output=True,timeout=5)
            self.assertEqual(got.returncode,0,got.stderr.decode())
            receipt=json.loads((out/'receipt.json').read_bytes())
            self.assertEqual(receipt['overall_deadline_monotonic'],cap)
            self.assertEqual(receipt['owned_remaining'],0);self.assertTrue(receipt['census_complete'])
            self.assertLess(time.monotonic(),cap)



for _case in CASES:
    setattr(RunnerFixtures, "test_" + _case, lambda self, case=_case: self.case(case))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        unittest.main()
