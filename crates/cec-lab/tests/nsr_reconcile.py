#!/usr/bin/env python3
"""Pure post-cutoff contracts; no wallets, proofs, native children or services."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("nsr_reconcile", ROOT/"scripts/cec-nsr-reconcile.py")
M = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(M)
HASH = "a"*64


def population():
    return dict(planned=2, completed_unique=0, actions=[dict(index=i, tx_id_hex=str(i+1)*64,
        original_outcome="TIMED_OUT", clocks=dict(effective_cutoff_ns=100)) for i in range(2)])


def query(index, row, deadline):
    return {"receipt":M.stage("PRESENT", 200, HASH),
            "checkpoint":M.stage("PRESENT", 201, HASH, height=3),
            "spendability":M.stage("PRESENT", 202, HASH)}


def collect(p=None, q=query, mode="cec", **kwargs):
    moments = iter((150, 250))
    return M.collect(p or population(), mode=mode, original_trace_sha256=HASH,
        run_manifest_sha256=HASH, plan_sha256=HASH, safety_evidence_sha256=HASH,
        query=q, clock=lambda:next(moments), **kwargs)


def validate_batch(output, targets, **kwargs):
    options = dict(minimum_height=2, deadline_seconds=210, command_started_ns=160, command_finished_ns=260)
    options.update(kwargs)
    return M.validate_batch(output, targets, HASH, 150, "cec", **options)


class Reconciliation(unittest.TestCase):
    def test_late_positive_observations_preserve_timed_failure_and_denominator(self):
        original = population(); before = copy.deepcopy(original)
        result = collect(original)
        self.assertEqual(original, before)
        self.assertEqual(original["completed_unique"], 0)
        self.assertEqual([row["original_outcome"] for row in result["observations"]], ["TIMED_OUT"]*2)
        self.assertEqual([row["effective_cutoff_ns"] for row in result["observations"]], [100]*2)
        self.assertEqual(result["planned"], 2)

    def test_missing_id_cannot_be_reported_as_known_present_or_absent(self):
        p = population(); p["actions"][0]["tx_id_hex"] = None
        with self.assertRaisesRegex(M.Refused, "ID_UNAVAILABLE"):
            collect(p)
        def unavailable(index, row, deadline):
            return {kind:M.stage("UNKNOWN", 200, HASH, reason="PAYMENT_ID_UNAVAILABLE") for kind in M.STAGES}
        result = collect(p, unavailable)
        self.assertEqual(len(result["observations"]), 2)

    def test_no_missing_stages_unknown_defaults_or_eligibility_aliases(self):
        for change in (lambda v:v.pop("receipt"), lambda v:v["receipt"].pop("evidence_sha256"),
                       lambda v:v["spendability"].update(state="UNKNOWN", reason=None),
                       lambda v:v["checkpoint"].update(height=0),
                       lambda v:v["receipt"].update(observed_ns=True),
                       lambda v:v["receipt"].update(observed_ns=100)):
            def changed(index, row, deadline):
                value = query(index,row,deadline); change(value); return value
            with self.subTest(change=change), self.assertRaises(M.Refused):
                collect(q=changed)

    def test_bft_receipt_is_explicitly_not_applicable_and_witness_false_stays_absent(self):
        def control(index,row,deadline):
            value = query(index,row,deadline)
            value["receipt"] = M.stage("NOT_APPLICABLE", 200, HASH, reason="BFT_CONTROL_NO_CEC_RECEIPT")
            value["spendability"] = M.stage("ABSENT", 202, HASH)
            return value
        result = collect(q=control, mode="bft-control")
        self.assertEqual(result["observations"][0]["spendability"]["state"], "ABSENT")
        with self.assertRaises(M.Refused):
            collect(mode="bft-control")

    def test_deadline_count_and_binding_bounds(self):
        for seconds in (0, 901, True):
            with self.subTest(seconds=seconds), self.assertRaises(M.Refused):
                collect(deadline_seconds=seconds)
        for p in (dict(planned=0,actions=[]), dict(planned=3,actions=population()["actions"])):
            with self.assertRaises(M.Refused):
                collect(p)
        p = population(); p["actions"][1]["index"] = 0
        with self.assertRaises(M.Refused):
            collect(p)

    def test_completed_header_cannot_outlive_deadline_or_precede_actual_query(self):
        for finished in (199, 10**12):
            moments = iter((150, finished))
            with self.subTest(finished=finished), self.assertRaisesRegex(M.Refused,"COMPLETION_BOUND"):
                M.collect(population(), mode="cec", original_trace_sha256=HASH,
                    run_manifest_sha256=HASH, plan_sha256=HASH, safety_evidence_sha256=HASH,
                    query=query, clock=lambda:next(moments), deadline_seconds=1)

    def test_batch_refuses_stale_snapshot_target_omission_substitution_and_witness_without_cp(self):
        targets = [dict(index=0, tx_id_hex="1"*64, address="synthetic", amount=100)]
        def output():
            stages = {kind:{key:value for key,value in record.items() if key != "evidence_sha256"}
                      for kind,record in query(0,{},300).items()}
            return dict(schema="cec-wallet-observe-payments-result-v1", completed=True, job_sha256=HASH,
                clock="CLOCK_MONOTONIC", started_ns=170, finished_ns=250, deadline_seconds=210,
                snapshot=dict(height=3,state_hash_hex=HASH,native_tip_hex=HASH),
                targets=[dict(index=0,tx_id_hex="1"*64,**stages)])
        self.assertEqual(len(validate_batch(output(),targets)),1)
        for change in (lambda v:v["snapshot"].update(height=1), lambda v:v.update(targets=[]),
                       lambda v:v["targets"][0].update(tx_id_hex="2"*64),
                       lambda v:v["targets"][0]["checkpoint"].update(height=4),
                       lambda v:v["targets"][0]["receipt"].update(observed_ns=149)):
            v=output();change(v)
            with self.subTest(change=change), self.assertRaises(M.Refused):
                validate_batch(v,targets)
        v=output();v["targets"][0]["checkpoint"] = dict(state="ABSENT",observed_ns=201,reason=None)
        with self.assertRaisesRegex(M.Refused,"WITNESS_WITHOUT_CHECKPOINT"):
            validate_batch(v,targets)

    def test_batch_header_clock_order_budget_and_observation_brackets_fail_closed(self):
        targets=[dict(index=0,tx_id_hex="1"*64,address="synthetic",amount=100)]
        def output():
            stages={kind:{k:v for k,v in record.items() if k != "evidence_sha256"}
                    for kind,record in query(0,{},300).items()}
            return dict(schema="cec-wallet-observe-payments-result-v1",completed=True,job_sha256=HASH,
                clock="CLOCK_MONOTONIC",started_ns=170,finished_ns=250,deadline_seconds=210,
                snapshot=dict(height=3,state_hash_hex=HASH,native_tip_hex=HASH),
                targets=[dict(index=0,tx_id_hex="1"*64,**stages)])
        for change in (lambda v:v.update(clock="single-process-Instant-origin-nanoseconds"),
                       lambda v:v.pop("clock"),lambda v:v.pop("started_ns"),lambda v:v.pop("finished_ns"),
                       lambda v:v.pop("deadline_seconds"),lambda v:v.update(deadline_seconds=240),
                       lambda v:v.update(deadline_seconds=True),lambda v:v.update(started_ns=251),
                       lambda v:v.update(started_ns=159),lambda v:v.update(started_ns=0),
                       lambda v:v.update(finished_ns=261),lambda v:v.update(finished_ns=False),
                       lambda v:v["targets"][0]["receipt"].update(observed_ns=169),
                       lambda v:v["targets"][0]["spendability"].update(observed_ns=251)):
            v=output();change(v)
            with self.subTest(change=change),self.assertRaises(M.Refused):
                validate_batch(v,targets)
        v=output();v["finished_ns"]=170+211*M.NS
        with self.assertRaisesRegex(M.Refused,"TIME_BOUND"):
            validate_batch(v,targets,command_finished_ns=v["finished_ns"]+1)
        for options in (dict(command_started_ns=None),dict(command_finished_ns=None),
                        dict(command_started_ns=171),dict(command_finished_ns=249)):
            with self.subTest(options=options),self.assertRaises(M.Refused):
                validate_batch(output(),targets,**options)

    def test_supervised_batch_adapter_preserves_failed_query_and_actual_record_hashes(self):
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); (root/"evidence").mkdir(mode=0o700)
                replay = root/"evidence/replay"; replay.mkdir(mode=0o700)
                config = root/"config.json"; config_hash=M.write(config,dict(schema="synthetic-config"))
                request = root/"request.json";M.write(request,dict(address="synthetic-address",amount=100))
                verified=dict(status="PASS",validators=9,height=2,evidence="evidence/replay")
                M.write(replay/"result.json",verified)
                manifest=dict(mode="cec",run_id="synthetic-run",validators=[{}]*9,
                    immutable_files_sha256={"config.json":config_hash},binaries={"wallet":{"sha256":HASH}})
                wallet=root/"wallet-never-executed";M.write(wallet,dict(test="not executable"))
                manifest["binaries"]["wallet"]["sha256"] = M.hashlib.sha256(wallet.read_bytes()).hexdigest()
                run=SimpleNamespace(path=root,manifest=manifest,manifest_hash=HASH,binary=lambda name:str(wallet))
                reference=dict(run_manifest_sha256=HASH,run_id="synthetic-run",actions=[dict(sample="measured",
                    recipient_config=str(config),request_file=str(request))]*2)
                seen=[]
                class Commands:
                    def run(self,label,argv,timeout,environment):
                        command_started=time.monotonic_ns()
                        seen.append((argv,timeout,environment))
                        if failed:
                            return dict(exit_code=1,timed_out=True,value=None)
                        job_path=Path(argv[argv.index("--job")+1]);job=M.read(job_path)
                        batch_started=time.monotonic_ns()
                        targets=[]
                        for row in job["targets"]:
                            at=time.monotonic_ns()
                            targets.append(dict(index=row["index"],tx_id_hex=row["tx_id_hex"],
                                receipt=dict(state="PRESENT",observed_ns=at,reason=None),
                                checkpoint=dict(state="PRESENT",observed_ns=at,reason=None,height=3),
                                spendability=dict(state="PRESENT",observed_ns=at,reason=None)))
                        output=dict(schema="cec-wallet-observe-payments-result-v1",completed=True,
                            clock="CLOCK_MONOTONIC",started_ns=batch_started,finished_ns=time.monotonic_ns(),
                            deadline_seconds=job["deadline_seconds"],
                            job_sha256=argv[argv.index("--job-sha256")+1],
                            snapshot=dict(height=3,state_hash_hex=HASH,native_tip_hex=HASH),targets=targets)
                        M.write(Path(argv[argv.index("--output")+1]),output)
                        return dict(exit_code=0,timed_out=False,value={"state":"SYNTHETIC_TEST_ONLY"},
                            started_ns=command_started,finished_ns=time.monotonic_ns())
                p=population();before=copy.deepcopy(p)
                result=M.reconcile(run,plan=dict(population="PP",mode="cec",post_query_deadline_seconds=240),
                    population=p,trace_sha256=HASH,plan_sha256=HASH,reference=reference,verified=verified,
                    commands=Commands(),evidence=root/"evidence/reconciled")
                self.assertEqual(p,before)
                self.assertEqual(len(seen),1)
                self.assertEqual(seen[0][1],210)
                self.assertEqual(seen[0][2]["CEC_BENCH_SAMPLE"],"001")
                self.assertEqual(seen[0][2]["CEC_BENCH_ROLE"],"receiver")
                state="UNKNOWN" if failed else "PRESENT"
                self.assertEqual(result["observations"][0]["spendability"]["state"],state)
                records=M.read(root/"evidence/reconciled/queries.json")["records"]
                self.assertEqual(len(records),6)
                self.assertEqual(M.digest(records[0]),result["observations"][0]["receipt"]["evidence_sha256"])


if __name__ == "__main__":
    unittest.main()
