#!/usr/bin/env python3
"""Pure adapter regression checks: disposable public bytes and mocked owners."""
import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[3]/"scripts/cec-nsr-recovery.py"
spec = importlib.util.spec_from_file_location("nsr_recovery_candidate", SOURCE)
R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)


class BaseRun:
    def __init__(self, path):
        self.path = path
        self._context = None
        self.manifest_hash = R.sha(path/"manifest.json")
        self.acquired = 0
        self.held = False

    @contextlib.contextmanager
    def lock(self, exclusive=True):
        assert not self.held
        self.acquired += 1; self.held = True
        try: yield
        finally: self.held = False


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve(); self.root.chmod(0o700)
        R.write(self.root/"manifest.json", {"public_test": True})

    def tearDown(self):
        self.temp.cleanup()

    def test_real_lease_retained_for_nested_lifecycle_and_released_on_failure(self):
        run = R.continuation_run_type(types.SimpleNamespace(Run=BaseRun))(self.root)
        with self.assertRaisesRegex(RuntimeError, "injected"):
            with run.continuation():
                with run.lock(): self.assertTrue(run.held)
                with run.lock(): self.assertEqual(run.acquired, 1)
                raise RuntimeError("injected")
        self.assertFalse(run.held); self.assertIsNone(run._continuation_owner)
        with run.lock(): self.assertTrue(run.held)
        self.assertEqual(run.acquired, 2)

    def test_nested_lease_rejects_changed_manifest_and_shared_lock(self):
        run = R.continuation_run_type(types.SimpleNamespace(Run=BaseRun))(self.root)
        with run.continuation():
            with self.assertRaisesRegex(R.Refused, "OWNER_CHANGED"):
                with run.lock(exclusive=False): pass
            (self.root/"manifest.json").write_bytes(b'{"different":true}')
            with self.assertRaisesRegex(R.Refused, "MANIFEST_CHANGED"):
                with run.lock(): pass
        self.assertFalse(run.held)

    def test_context_guard_never_cleared(self):
        run = R.continuation_run_type(types.SimpleNamespace(Run=BaseRun))(self.root)
        marker = object(); run._context = marker
        with self.assertRaisesRegex(R.Refused, "LEASE_CONTEXT"):
            with run.continuation(): pass
        self.assertIs(run._context, marker); self.assertEqual(run.acquired, 0)

    def test_private_inputs_reject_symlink_and_public_mode(self):
        good = self.root/"manifest.json"
        link = self.root/"alias.json"; link.symlink_to(good)
        with self.assertRaisesRegex(R.Refused, "PRIVATE_PATH"): R.read(link)
        good.chmod(0o644)
        with self.assertRaisesRegex(R.Refused, "PRIVATE_PATH"): R.read(good)

    def test_input_limits_duplicate_and_nonfinite_json_fail_closed(self):
        path = self.root/"input.json"
        for raw, code in ((b'{"a":1,"a":2}', "DUPLICATE"), (b'{"a":NaN}', "NONFINITE")):
            path.write_bytes(raw); path.chmod(0o600)
            with self.assertRaisesRegex(R.Refused, code): R.read(path)
        with self.assertRaisesRegex(R.Refused, "INPUT_BOUND"): R.raw_read(path, 1)

    def test_evidence_never_overwrites_failure_and_is_owner_only(self):
        path = self.root/"retained.json"; R.write(path, {"status":"FAIL_RETAINED"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError): R.write(path, {"status":"PASS"})
        self.assertEqual(R.read(path)["status"], "FAIL_RETAINED")

    def test_source_mismatch_refuses_before_import_or_lifecycle(self):
        source = self.root/"unit.py"; source.write_bytes(b'# reviewed public fixture\n')
        R.source_match(self.root, {"unit.py":R.sha(source)}, ("unit.py",))
        with self.assertRaisesRegex(R.Refused, "SOURCE_CHANGED"):
            R.source_match(self.root, {"unit.py":"0"*64}, ("unit.py",))

    def test_exact_helper_job_shapes_and_backup_height(self):
        folder = self.root/"job"
        send = R.job("sender_send_wait", self.root/"config.json", folder, self.root/"request.json")
        self.assertEqual(set(send), R.JOB_KEYS); self.assertEqual(send["disconnect_timeout_seconds"], 300)
        backup = R.job("backup_rescan", self.root/"config.json", folder, self.root/"request.json",
                       "a"*64, self.root/"prefix", 4096)
        self.assertEqual(backup["height"], 4096); self.assertIsNone(backup["disconnect_timeout_seconds"])
        for height in (0, 4097, True):
            with self.assertRaisesRegex(R.Refused, "JOB_SHAPE"):
                R.job("backup_rescan", self.root/"config.json", folder, self.root/"request.json",
                      "a"*64, self.root/"prefix", height)
        with self.assertRaisesRegex(R.Refused, "ACTION"):
            R.job("initialize", self.root/"config.json", folder)

    def test_damaged_or_live_original_run_is_never_restarted(self):
        run = types.SimpleNamespace(path=self.root, processes=lambda:[{"pid":1}], check_process=lambda _:True)
        with self.assertRaisesRegex(R.Refused, "REQUIRES_STOPPED"): R.stopped(run)
        run.check_process = lambda _:False
        R.write(self.root/"NSR-DAMAGED-LINEAGE.json", {"policy":"NEVER_RESUME"})
        with self.assertRaisesRegex(R.Refused, "DAMAGED_LINEAGE"): R.stopped(run)

    def test_runtime_pin_refuses_without_touching_private_history(self):
        run = types.SimpleNamespace(manifest={"mode":"cec", "validators":[{}]*9,
            "native_signing_guard_version":1, "binaries":{"wallet":{"sha256":"a"*64}}}, native_preflight=Mock())
        with self.assertRaisesRegex(R.Refused, "ROLE_PIN"):
            R.validate_run(run, {"role_producers":{"runtime":{"wallet":{"sha256":"b"*64}}}})
        run.native_preflight.assert_not_called()

    def original_fixture(self, root):
        evidence = root/"evidence"
        if not evidence.exists(): R.directory(evidence)
        prior_dir = evidence/"nsr"
        if not prior_dir.exists(): R.directory(prior_dir)
        original_plan = dict(count=2,population="E2E",mode="cec",faults=[])
        plan_path = prior_dir/"run-plan.json"; R.write(plan_path,original_plan)
        value = dict(schema="cec-nsr-native-result-v1",attempt_id="NSR-fresh-small",status="PASS",
            planned=2,completed_unique=2,cleanup="STOPPED",owned_survivors=0,verified_replay="PASS",
            endpoints_complete=True,counter_status="PASS",privacy_status="PASS",private_history_unchanged="PASS",
            plan_sha256=R.sha(plan_path),value_checks=dict(status="PASS",committed_unique_entries=3))
        prior = prior_dir/"result.json"; R.write(prior,value)
        if not (root/"manifest.sha256").exists(): R.write(root/"manifest.sha256", {"public_manifest_pin":"fixture"})
        request = root/"request.json"
        if not request.exists(): R.write(request,dict(address="public-fixture-address",amount=40))
        plan = dict(schema="cec-nsr-recovery-plan-v1",original_result=dict(path=str(prior),sha256=R.sha(prior)),
            original_plan=dict(path=str(plan_path),sha256=R.sha(plan_path)),
            original_manifest_sha256=R.sha(root/"manifest.json"),expected_planned=2,expected_completed=2,
            expected_warmup=1,sender_wallet="measured-r",recipient_wallet="s0000",request_sha256=R.sha(request),
            request_amount_atomic=40,expected_balances_atomic=dict(sender_before="200",sender_after="159",
            recipient_before="0",recipient_after="40"),receipt_wait_seconds=120)
        path = root/"continuation-plan.json"; R.write(path,plan)
        return path, plan, value, original_plan

    def test_generic_original_counts_and_acceptance_never_relabelled(self):
        _,plan,value,original_plan=self.original_fixture(self.root)
        R.require_prior_result(value,plan,original_plan)
        for key,replacement in (("completed_unique",1),("status","FAIL"),("owned_survivors",1),
                ("privacy_status","NOT_RUN"),("verified_replay","NOT_RUN"),("endpoints_complete",False),
                ("private_history_unchanged","NOT_RUN"),("plan_sha256","0"*64)):
            with self.assertRaisesRegex(R.Refused,"COMPLETED_ORIGINAL"):
                R.require_prior_result({**value,key:replacement},plan,original_plan)
        # Attempt labels are retained context rather than an authorization surrogate.
        R.require_prior_result({**value,"attempt_id":"any-original-label"},plan,original_plan)

    def test_original_hash_and_count_mismatch_refuses_without_start(self):
        path,plan,_,_=self.original_fixture(self.root)
        run=types.SimpleNamespace(path=self.root,manifest_hash=R.sha(self.root/"manifest.json"),start=Mock())
        request=self.root/"request.json"
        R.bind_original(run,path,"measured-r","s0000",request)
        for mutate,code in ((lambda p:p.update(expected_completed=1),"COMPLETE_COUNTS"),
            (lambda p:p["original_result"].update(sha256="0"*64),"ORIGINAL_FILE_PIN"),
            (lambda p:p["original_plan"].update(sha256="0"*64),"ORIGINAL_FILE_PIN"),
            (lambda p:p.update(original_manifest_sha256="0"*64),"ORIGINAL_MANIFEST_PIN")):
            changed=json.loads(json.dumps(plan));mutate(changed);path.write_bytes(R.encoded(changed))
            with self.assertRaisesRegex(R.Refused,code):R.bind_original(run,path,"measured-r","s0000",request)
        run.start.assert_not_called()


    def adapter(self, run):
        commands = types.SimpleNamespace(directory=self.root, repository=self.root, active=[])
        return R.Adapter(None, types.SimpleNamespace(MAX_BLOCK_JSON=1024, MAX_CHECKPOINT_JSON=2048,
                        MAX_FULL_HISTORY=4096), None, None, run, commands, "/unexecuted-helper", self.root, 60)

    def test_capture_nine_complete_prefixes_and_exact_file_census(self):
        operators = [{"operator_id":"v%03d" % i,"api_address":"unused"} for i in range(9)]
        block = base64.b64encode(b'{"public_block":1}').decode()
        commit = base64.b64encode(b'{"public_commit":1}').decode()
        run = types.SimpleNamespace(manifest_hash="a"*64, manifest={"validators":operators},
            status=lambda:dict(ready=True,nodes=[dict(health=dict(height=1))]*9),
            public_request=Mock(return_value=dict(height=1,block_json_b64=block,commit_json_b64=commit)))
        adapter = self.adapter(run); captured = adapter.capture("capture")
        self.assertEqual(captured["validators"], 9); self.assertEqual(run.public_request.call_count, 9)
        for row in captured["rows"]:
            self.assertEqual(set(row["pins"]), {"block-1.json","commit-1.json"})
            self.assertTrue(all(R.sha(Path(row["directory"])/n) == h for n,h in row["pins"].items()))

    def test_capture_refuses_lower_head_before_any_prefix_read(self):
        query = Mock()
        run = types.SimpleNamespace(manifest_hash="a"*64, manifest={"validators":[{}]*9},
            status=lambda:dict(ready=True,nodes=[dict(health=dict(height=2))]*9), public_request=query)
        with self.assertRaisesRegex(R.Refused, "COMPATIBLE_HEIGHT"): self.adapter(run).capture("capture", 3)
        query.assert_not_called(); self.assertFalse((self.root/"capture").exists())

    def test_capture_waits_for_authenticated_wallet_floor_without_rewind(self):
        operators=[dict(operator_id="v%03d"%i,api_address="unused") for i in range(9)]
        payload=dict(block_json_b64=base64.b64encode(b'{"public":1}').decode(),
                     commit_json_b64=base64.b64encode(b'{"public":2}').decode())
        run=types.SimpleNamespace(manifest_hash="a"*64,manifest={"validators":operators},
            status=Mock(side_effect=[dict(ready=True,nodes=[dict(health=dict(height=h))]*9) for h in (2,3)]),
            public_request=Mock(side_effect=lambda _,body,**kwargs:{**payload,"height":body["height"]}))
        adapter=self.adapter(run);adapter.wallet_height=3
        with patch.object(R.time,"sleep"):
            capture=adapter.capture("catchup",minimum=adapter.wallet_height,wait_seconds=120)
        self.assertEqual(capture["height"],3);self.assertEqual(run.status.call_count,2)
        self.assertEqual(run.public_request.call_count,27)

    def test_unresolved_scopes_not_zero_or_native_pass(self):
        run = types.SimpleNamespace(manifest_hash="a"*64)
        result = self.adapter(run).result
        self.assertEqual(result["native_initializers"], 0)
        self.assertEqual(result["privacy_status"], "NOT_RUN")
        self.assertTrue(result["rc_only_takeover"].startswith("NOT_RUN"))
        self.assertFalse(result["original_measurement_relabelled"])

    def test_failure_reaps_children_stops_original_and_preserves_old_result(self):
        path,plan,_,_=self.original_fixture(self.root)
        prior=Path(plan["original_result"]["path"])
        original_hash = R.sha(prior)
        run = types.SimpleNamespace(path=self.root, manifest_hash=R.sha(self.root/"manifest.json"),
            manifest={"validators":[{}]*9}, processes=lambda:[], check_process=lambda _:False,
            start=Mock(return_value={"ready":True}), stop=Mock(), native_preflight=Mock())
        adapter = self.adapter(run);adapter.plan_path=path
        adapter.faults = types.SimpleNamespace(fingerprint=Mock(return_value={"public_fingerprint":"fixture"}))
        adapter.nsr = types.SimpleNamespace(replay_subreaper=Mock(return_value=0))
        handle = object(); adapter.commands.active = [handle]
        adapter.commands.finish = Mock(side_effect=lambda h:adapter.commands.active.remove(h))
        adapter.capture = Mock(side_effect=R.Refused("injected_capture_failure"))
        with self.assertRaisesRegex(R.Refused, "injected_capture_failure"):
            adapter.execute("measured-r", "s0000", self.root/"request.json")
        self.assertEqual(R.sha(prior), original_hash)
        adapter.commands.finish.assert_called_once_with(handle)
        run.stop.assert_called_once()
        self.assertEqual(run.native_preflight.call_count, 9)
        result = R.read(self.root/"continuation-result.json")
        self.assertEqual(result["status"], "FAIL_RETAINED")
        self.assertEqual(result["cleanup"], "STOPPED_OWNED_CHILDREN_REAPED")
        self.assertTrue(result["original_measurement_and_manifest_unchanged"])

    def test_helper_birth_failure_retains_handle_and_restores_subreaper(self):
        staging = self.root/"immutable-public-helper"
        staging.write_bytes(b'public nonexecutable test fixture')
        image = self.root/R.sha(staging); staging.rename(image); image.chmod(0o500)
        observer = self.root/"observer-fixture"; observer.write_bytes(b'public observer fixture'); observer.chmod(0o500)
        run = types.SimpleNamespace(manifest_hash="a"*64,
            manifest={"binaries":{"helper":{"sha256":R.sha(observer)}}},
            binary=lambda role:str(observer) if role=="helper" else "/unexecuted-wallet")
        adapter = self.adapter(run); adapter.helper = str(image)
        adapter.nsr = types.SimpleNamespace(replay_subreaper=Mock(return_value=0),
            replay_kernel_anchor=Mock(side_effect=R.Refused("injected_birth_identity")))
        def settle(handle, **_):
            self.assertIs(adapter.commands.active[0], handle)
            self.assertEqual(handle[0].pid, 31337)
            handle[2].close(); handle[3].close(); adapter.commands.active.remove(handle)
        adapter.commands.finish_replay = Mock(side_effect=settle)
        with patch.object(R.subprocess, "Popen", return_value=types.SimpleNamespace(pid=31337)) as launch:
            with self.assertRaisesRegex(R.Refused, "injected_birth_identity"):
                adapter.helper_command("mock-backup", [str(image),"--input",str(self.root/"unread-job")], str(image))
        launch.assert_called_once(); adapter.commands.finish_replay.assert_called_once()
        self.assertEqual(adapter.commands.active, [])
        self.assertEqual(adapter.nsr.replay_subreaper.call_args_list[-1].args, (0,))

    def wait_adapter(self, statuses):
        tx="a"*64
        run=types.SimpleNamespace(manifest_hash="b"*64,
            manifest={"validators":[dict(api_address="127.0.0.1:1234")]*9},
            public_request=Mock(side_effect=statuses))
        adapter=self.adapter(run);adapter.sender_alive_alone=Mock()
        return adapter,tx

    def test_bounded_receipt_race_waits_pending_notfound_then_verifies(self):
        tx="a"*64
        statuses=[dict(tx_id_hex=tx,status=x,last_error=None,receipt_b64=None,checkpoint_height=None) for x in
                  ("PENDING_UNKNOWN","FINAL_NOT_YET_SPENDABLE","CHECKPOINTED")]
        adapter,tx=self.wait_adapter(statuses)
        adapter.receipt_probe=Mock(side_effect=[False,True]);adapter.receive=Mock(return_value="verified")
        with patch.object(R.time,"sleep"):
            adapter.wait_receipt(1,tx,120,"held",held=True)
        self.assertEqual(adapter.sender_alive_alone.call_count,4)
        self.assertEqual(adapter.run.public_request.call_count,3);self.assertEqual(adapter.receipt_probe.call_count,2)
        adapter.receive.assert_not_called()
        self.assertEqual(adapter.receive("config","request",tx),"verified")
        stage=R.read(self.root/"held-availability.json")
        self.assertEqual((stage["pending"],stage["not_found"]),(1,1))

    def test_alternate_unknown_waits_only_explicit_notfound_and_keeps_count(self):
        tx="a"*64
        adapter,_=self.wait_adapter([dict(tx_id_hex=tx,status="UNKNOWN",last_error=None,receipt_b64=None,checkpoint_height=None)]*2)
        adapter.receipt_probe=Mock(side_effect=[False,True]);adapter.receive=Mock()
        with patch.object(R.time,"sleep"):
            adapter.wait_receipt(2,tx,120,"alternate-unknown")
        adapter.sender_alive_alone.assert_not_called();adapter.receive.assert_not_called()
        stage=R.read(self.root/"alternate-unknown-availability.json")
        self.assertEqual((stage["unknown"],stage["not_found"]),(2,1))
        self.assertEqual(stage["status"],"AVAILABLE_FOR_STRICT_RECEIVE")

    def test_execute_orders_held_and_alternate_waits_around_disconnect(self):
        path,_,_,_=self.original_fixture(self.root);events=[]
        run=types.SimpleNamespace(path=self.root,manifest_hash=R.sha(self.root/"manifest.json"),
            manifest={"validators":[{}]*9},processes=lambda:[],check_process=lambda _:False,
            start=Mock(return_value={"ready":True}),stop=Mock(),native_preflight=Mock())
        adapter=self.adapter(run);adapter.plan_path=path
        adapter.nsr=types.SimpleNamespace(replay_subreaper=Mock(return_value=0))
        adapter.faults=types.SimpleNamespace(fingerprint=Mock(return_value={"public":"mock"}),
            wallet_config=Mock(return_value=self.root/"unread-config"),fetch_receipt=Mock(return_value=(b'public-r',b'public-p')))
        adapter.capture=Mock(return_value={"height":1});adapter.balance=Mock()
        adapter.sender_launch=Mock();tx="a"*64
        adapter.await_admitted=Mock(return_value=dict(tx_id_hex=tx))
        adapter.sender_alive_alone=Mock()
        def wait(index,*_,**kwargs):
            events.append(("wait",index,kwargs.get("held",False)))
            if index==2: raise R.Refused("injected_after_alternate_wait")
        adapter.wait_receipt=Mock(side_effect=wait)
        adapter.receive=Mock(side_effect=lambda *_:events.append(("receive",)) or {"state":"CHECKPOINTED"})
        adapter.disconnect=Mock(side_effect=lambda _:events.append(("disconnect",)))
        with self.assertRaisesRegex(R.Refused,"injected_after_alternate_wait"):
            adapter.execute("measured-r","s0000",self.root/"request.json")
        self.assertEqual(events,[("wait",1,True),("receive",),("disconnect",),("wait",2,False)])
        run.stop.assert_called_once()
        self.assertEqual(R.read(self.root/"continuation-result.json")["status"],"FAIL_RETAINED")

    def test_wait_refuses_remote_safety_errors_without_retry(self):
        tx="a"*64
        adapter,_=self.wait_adapter([dict(tx_id_hex=tx,status="PENDING_UNKNOWN",last_error="SAFETY_HALT",receipt_b64=None,checkpoint_height=None)])
        adapter.receipt_probe=Mock()
        with self.assertRaisesRegex(R.Refused,"PAYMENT_STATUS_ERROR"):
            adapter.wait_receipt(2,tx,120,"alternate")
        self.assertEqual(adapter.run.public_request.call_count,1);adapter.receipt_probe.assert_not_called()
        self.assertEqual(R.read(self.root/"alternate-availability.json")["status"],"FAIL_RETAINED")

    def test_wait_rejects_incomplete_status_and_wrong_transaction(self):
        tx="a"*64
        adapter,_=self.wait_adapter([dict(tx_id_hex=tx,status="PENDING_UNKNOWN",last_error=None)])
        with self.assertRaisesRegex(R.Refused,"PAYMENT_STATUS_ERROR"):
            adapter.wait_receipt(1,tx,120,"incomplete")
        adapter,_=self.wait_adapter([dict(tx_id_hex="b"*64,status="PENDING_UNKNOWN",last_error=None,
                                        receipt_b64=None,checkpoint_height=None)])
        with self.assertRaisesRegex(R.Refused,"PAYMENT_STATUS_ERROR"):
            adapter.wait_receipt(1,tx,120,"wrong-tx")

    def test_wait_deadline_retains_failure_and_does_not_extend(self):
        tx="a"*64
        adapter,_=self.wait_adapter([dict(tx_id_hex=tx,status="PENDING_UNKNOWN",last_error=None,receipt_b64=None,checkpoint_height=None)])
        adapter.deadline=10000
        with patch.object(R.time,"monotonic",side_effect=[10,10,11.1,11.1]),patch.object(R.time,"sleep"):
            with self.assertRaisesRegex(R.Refused,"AVAILABILITY_DEADLINE"):
                adapter.wait_receipt(1,tx,1,"expired",held=True)
        self.assertEqual(adapter.deadline,10000)
        self.assertEqual(R.read(self.root/"expired-availability.json")["status"],"FAIL_RETAINED")

    def test_receipt_probe_retries_only_exact_notfound_envelope(self):
        adapter,tx=self.wait_adapter([])
        adapter.lab=types.SimpleNamespace(encoded=R.encoded,MAX_RESPONSE=4096,
            pairs=lambda rows:dict(rows),OPENER=types.SimpleNamespace(open=Mock()))
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        adapter.lab.OPENER.open.return_value=response
        response.read.return_value=R.encoded(dict(ok=False,code="NOT_FOUND",data=None))
        self.assertFalse(adapter.receipt_probe(2,tx,1))
        for code in ("SAFETY_HALT","INVALID_PROOF","UNAVAILABLE","BUSY"):
            response.read.return_value=R.encoded(dict(ok=False,code=code,data=None))
            with self.assertRaisesRegex(R.Refused,"RECEIPT_API_ERROR"):adapter.receipt_probe(2,tx,1)
        response.read.return_value=R.encoded(dict(ok=True,code=None,data=dict(tx_id_hex=tx,kind="receipt",
            artifact_b64=base64.b64encode(b'public authentic framing fixture').decode())))
        self.assertTrue(adapter.receipt_probe(2,tx,1))

    def test_exact_balances_refuse_pending_or_unexpected_value(self):
        adapter,_=self.wait_adapter([]);adapter.run.binary=lambda _:"/unexecuted-wallet"
        value=dict(height=3,balances_atomic={"SPENDABLE":"200","FINAL_NOT_YET_SPENDABLE":"0","PENDING":"0",
                                   "GUARDED_SEED_RECOVERY":"0"},pending_tx_ids=[])
        adapter.helper_command=Mock(return_value=dict(exit_code=0,timed_out=False,value=value))
        self.assertEqual(adapter.balance("unread-config","200","balance-before"),3)
        self.assertEqual(adapter.wallet_height,3)
        value["balances_atomic"]["PENDING"]="1"
        with self.assertRaisesRegex(R.Refused,"EXACT_WALLET_BALANCE"):
            adapter.balance("unread-config","200","balance-invalid")


    def worker_fixture(self, events):
        repository = R.directory(self.root/"repository")
        manifest = {}
        for name in set(R.SOURCES+R.HELPER_SOURCES):
            path = repository/name; path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            path.write_bytes(("# disposable public source: "+name+"\n").encode()); path.chmod(0o600)
            manifest[name] = R.sha(path)
        objects = R.directory(self.root/"objects")
        p1_digest = manifest["scripts/cec-p1-native.py"]
        p1_image = objects/p1_digest
        p1_image.write_bytes((repository/"scripts/cec-p1-native.py").read_bytes()); p1_image.chmod(0o400)
        helper_image = objects/"recovery-public-fixture"
        helper_image.write_bytes(b"disposable public recovery image"); helper_digest=R.sha(helper_image)
        helper_image.rename(objects/helper_digest); helper_image=objects/helper_digest; helper_image.chmod(0o500)
        provenance = dict(schema="cec-nsr-qualified-build-v1",source_manifest=manifest,
            role_producers=dict(runtime={"wallet":{"sha256":"a"*64}},auxiliary={"p1_harness":dict(
                sha256=p1_digest,bytes=p1_image.stat().st_size,compiled_input=False,producer="CURRENT_MAINTAINED_SCRIPT")}))
        provenance_path = self.root/"provenance.json"; R.write(provenance_path,provenance)
        run_dir = R.directory(repository/".local"); run_dir = R.directory(run_dir/"run")
        R.write(run_dir/"manifest.json", {"public_original_run":True})
        evidence = R.directory(run_dir/"evidence")
        request = run_dir/"request.json"; R.write(request,dict(address="public-fixture-address",amount=40))
        continuation_plan,_,_,_=self.original_fixture(run_dir)
        class WorkerRun(BaseRun):
            def __init__(self,path):
                events.append("run-constructor"); super().__init__(path)
                self.manifest=dict(mode="cec",validators=[{}]*9,native_signing_guard_version=1,
                                   binaries={"wallet":{"sha256":"a"*64}})
            def processes(self): return []
            def check_process(self,_): return False
            def native_preflight(self,_): events.append("original-preflight")
            def start(self):
                with self.lock(): events.append("start")
                return {"ready":True}
        bundle = dict(roles={"nsr_recovery":dict(sha256=helper_digest,bytes=helper_image.stat().st_size)},
                      provenance=dict(qualification={"status":"PASS"},source_manifest=manifest))
        def verify(digest, size):
            path = objects/digest; self.assertEqual(path.stat().st_size,size); events.append("verify-"+digest)
            return path
        store = types.SimpleNamespace(select=Mock(return_value=("b"*64,bundle)),verify=Mock(side_effect=verify))
        namespace_helper = types.SimpleNamespace(namespace_setup=Mock(side_effect=lambda _:events.append("namespace-setup")))
        modules = {"nsr_recovery_runtime":types.SimpleNamespace(Commands=Mock(return_value=object())),
            "nsr_recovery_lab":types.SimpleNamespace(Run=WorkerRun),
            "nsr_recovery_faults":object(),"nsr_recovery_reliability":object(),
            "nsr_recovery_artifacts":types.SimpleNamespace(Store=Mock(return_value=store)),
            "nsr_recovery_namespace_helpers":namespace_helper}
        loaded = []
        def load(path,name):
            loaded.append((Path(path),name))
            if name=="nsr_recovery_namespace_helpers": self.assertEqual(Path(path),p1_image)
            return modules[name]
        class FakeAdapter:
            def __init__(self,*args): self.run=args[4]
            def execute(self,*_):
                self.run.start()
                return dict(status="CAPTURED_RECOVERY_PRIVACY_NOT_RUN",cleanup="MOCK_STOPPED",
                            native_initializers=0,privacy_status="NOT_RUN")
        args = types.SimpleNamespace(repository=str(repository),runtime_provenance=str(provenance_path),
            run_dir=str(run_dir),helper_bundle="b"*64,sender_wallet="measured-r",recipient_wallet="s0000",
            request=str(request),continuation_plan=str(continuation_plan),output_dir=str(evidence/"continuation"),whole_seconds=600)
        return args,provenance,store,namespace_helper,load,FakeAdapter,loaded

    def test_actual_worker_prepares_qualified_immutable_namespace_before_start(self):
        events=[];args,provenance,store,helper,loader,adapter,loaded=self.worker_fixture(events)
        namespace=os.stat("/proc/self/ns/net")
        with patch.dict(os.environ,{"CEC_NSR_RECOVERY_PARENT_NETNS":f"{namespace.st_dev}:different"}),\
             patch.object(R,"load",side_effect=loader),patch.object(R,"Adapter",adapter),\
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(R.worker(args),0)
        helper.namespace_setup.assert_called_once_with(Path(args.repository))
        role=provenance["role_producers"]["auxiliary"]["p1_harness"]
        self.assertIn(((role["sha256"],role["bytes"]),{}),[(x.args,x.kwargs) for x in store.verify.call_args_list])
        self.assertLess(events.index("namespace-setup"),events.index("run-constructor"))
        self.assertLess(events.index("namespace-setup"),events.index("start"))
        binding=R.read(Path(args.output_dir)/"binding.json")
        self.assertEqual(binding["namespace_setup"]["sha256"],role["sha256"])

    def test_actual_worker_bad_original_pin_refuses_before_start_or_new_evidence(self):
        events=[];args,_,_,_,loader,adapter,_=self.worker_fixture(events)
        value=R.read(args.continuation_plan);value["original_result"]["sha256"]="0"*64
        Path(args.continuation_plan).write_bytes(R.encoded(value))
        with patch.dict(os.environ,{"CEC_NSR_RECOVERY_PARENT_NETNS":"different-owned-namespace"}),\
             patch.object(R,"load",side_effect=loader),patch.object(R,"Adapter",adapter):
            with self.assertRaisesRegex(R.Refused,"ORIGINAL_FILE_PIN"):R.worker(args)
        self.assertNotIn("start",events);self.assertFalse(Path(args.output_dir).exists())

    def test_actual_worker_refuses_wrong_namespace_role_before_start(self):
        events=[];args,provenance,store,helper,loader,adapter,loaded=self.worker_fixture(events)
        provenance["role_producers"]["auxiliary"]["p1_harness"]["sha256"]="0"*64
        Path(args.runtime_provenance).write_bytes(R.encoded(provenance))
        with patch.dict(os.environ,{"CEC_NSR_RECOVERY_PARENT_NETNS":"different-owned-namespace"}),\
             patch.object(R,"load",side_effect=loader),patch.object(R,"Adapter",adapter):
            with self.assertRaisesRegex(R.Refused,"NAMESPACE_ROLE_PIN"):R.worker(args)
        helper.namespace_setup.assert_not_called();self.assertNotIn("start",events)
        self.assertNotIn("run-constructor",events)
        self.assertFalse(Path(args.output_dir).exists())

    def test_actual_worker_refuses_namespace_source_mismatch_before_loading_helpers(self):
        events=[];args,provenance,store,helper,loader,adapter,loaded=self.worker_fixture(events)
        provenance["source_manifest"]["scripts/cec-p1-native.py"]="0"*64
        Path(args.runtime_provenance).write_bytes(R.encoded(provenance))
        with patch.object(R,"load",side_effect=loader),patch.object(R,"Adapter",adapter):
            with self.assertRaisesRegex(R.Refused,"SOURCE_CHANGED"):R.worker(args)
        self.assertEqual(loaded,[]);helper.namespace_setup.assert_not_called();self.assertNotIn("start",events)

    def test_actual_worker_refuses_host_namespace_without_loopback_mutation(self):
        events=[];args,provenance,store,helper,loader,adapter,loaded=self.worker_fixture(events)
        namespace=os.stat("/proc/self/ns/net")
        with patch.dict(os.environ,{"CEC_NSR_RECOVERY_PARENT_NETNS":f"{namespace.st_dev}:{namespace.st_ino}"}),\
             patch.object(R,"load",side_effect=loader),patch.object(R,"Adapter",adapter):
            with self.assertRaisesRegex(R.Refused,"ISOLATED_NETNS"):R.worker(args)
        helper.namespace_setup.assert_not_called();self.assertNotIn("start",events)


    def prefix_fixture(self, baseline_height=2, final_height=3):
        """RPC-shaped synthetic bytes; signatures are never claimed authentic."""
        operators = [dict(operator_id=f"v{i:03}") for i in range(9)]
        run = types.SimpleNamespace(path=self.root, manifest_hash=R.sha(self.root/"manifest.json"),
            manifest=dict(validators=operators, engine_genesis_sha256="a"*64, binaries={role:dict(sha256="a"*64)
                          for role in ("generator", "helper")}),
            processes=lambda:[], check_process=lambda _:False,
            binary=lambda role:str(self.root/("unexecuted-"+role)))
        adapter = self.adapter(run)
        adapter.lab = types.SimpleNamespace(MAX_BLOCK_JSON=65536, MAX_FULL_HISTORY=1024**2)
        def capture(label, height):
            parent = R.directory(self.root/label); rows=[]
            for operator in operators:
                folder=R.directory(parent/operator["operator_id"])
                for current in range(1,height+1):
                    header=dict(height=str(current), chain_id="synthetic-public-chain", validators_hash="A"*64)
                    blockid=dict(hash="B"*64,parts=dict(total=1,hash="C"*64))
                    block=dict(jsonrpc="2.0",id=1,result=dict(block_id=blockid,
                        block=dict(header=header,data=dict(txs=[]))))
                    canonical=not(label=="baseline" and current==baseline_height)
                    signatures=[dict(block_id_flag=2,validator_address=str(index),
                        timestamp="2026-01-01T00:00:00Z",signature="synthetic-"+str(canonical)+str(index))
                        for index in range(9)]
                    commit=dict(jsonrpc="2.0",id=1,result=dict(canonical=canonical,
                        signed_header=dict(header=header,commit=dict(height=str(current),round=0,
                            block_id=blockid,signatures=signatures))))
                    R.write(folder/f"block-{current}.json",block)
                    R.write(folder/f"commit-{current}.json",commit)
                pins={path.name:R.sha(path) for path in folder.iterdir()}
                rows.append(dict(operator=operator["operator_id"],directory=str(folder),pins=pins,
                                 bytes=sum(path.stat().st_size for path in folder.iterdir())))
            return dict(height=height,validators=9,rows=rows)
        baseline=capture("baseline",baseline_height); final=capture("final",final_height)
        def replay(_label, argv, _seconds, _images):
            height=int(argv[-1])
            return dict(exit_code=0,timed_out=False,cleanup="REAPED_COMPLETE_OWNED_SESSION",
                        failure_code=None,value=dict(status="VERIFIED_SIGNED_FULL_REPLAY",height=height,
                            verified_blocks=height, engine_genesis_sha256="a"*64, issued_atomic="200",burned_atomic=str(height)))
        adapter.commands.run_replay=Mock(side_effect=replay)
        return adapter,baseline,final

    def renew_prefix_file(self, capture, name, mutate, operator=0):
        row=capture["rows"][operator]; path=Path(row["directory"])/name
        value=R.read(path); mutate(value); path.write_bytes(R.encoded(value))
        row["pins"][name]=R.sha(path)
        row["bytes"]=sum((Path(row["directory"])/filename).stat().st_size for filename in row["pins"])

    def joined_prefix_replays(self, adapter, baseline, final):
        adapter.replay(baseline,"baseline-replay")
        adapter.replay(final,"final-replay")

    def test_seen_to_canonical_tail_requires_both_complete_pinned_replays(self):
        adapter,baseline,final=self.prefix_fixture()
        with self.assertRaisesRegex(R.Refused,"REPLAY_REQUIRED"):
            adapter.reconcile_signed_prefix(baseline,final)
        adapter.replay(baseline,"baseline-replay")
        self.assertEqual(adapter.commands.run_replay.call_count,9)
        with self.assertRaisesRegex(R.Refused,"REPLAY_REQUIRED"):
            adapter.reconcile_signed_prefix(baseline,final)
        adapter.replay(final,"final-replay")
        self.assertEqual(adapter.commands.run_replay.call_count,18)
        result=adapter.reconcile_signed_prefix(baseline,final)
        self.assertEqual(len(result["changed_tail_proofs"]),9)
        self.assertTrue(result["original_block_bytes_unchanged"])
        self.assertTrue(result["earlier_commit_bytes_unchanged"])
        self.assertEqual(result["baseline_capture_sha256"],adapter.capture_identity(baseline))

    def test_strict_replay_failure_never_leaves_binding_or_prefix_pass(self):
        adapter,baseline,final=self.prefix_fixture()
        adapter.replay(baseline,"baseline-replay")
        def failed(*args):
            return dict(exit_code=1,timed_out=False,cleanup="REAPED_COMPLETE_OWNED_SESSION",failure_code=None)
        adapter.commands.run_replay.side_effect=failed
        with self.assertRaisesRegex(R.Refused,"STRICT_REPLAY"):
            adapter.replay(final,"final-replay")
        self.assertNotIn("final-replay",adapter.replay_bindings)
        with self.assertRaisesRegex(R.Refused,"REPLAY_REQUIRED"):
            adapter.reconcile_signed_prefix(baseline,final)
        self.assertFalse((self.root/"signed-prefix-reconciliation.json").exists())

    def test_prefix_rejects_changed_block_bytes_even_after_mocked_replays(self):
        adapter,baseline,final=self.prefix_fixture()
        self.renew_prefix_file(final,"block-2.json",lambda value:value["result"]["block"]["data"].update(txs=["altered"]))
        self.joined_prefix_replays(adapter,baseline,final)
        with self.assertRaisesRegex(R.Refused,"SIGNED_PREFIX_REWIND"):
            adapter.reconcile_signed_prefix(baseline,final)

    def test_prefix_rejects_earlier_commit_change_even_if_routing_transition(self):
        adapter,baseline,final=self.prefix_fixture()
        self.renew_prefix_file(final,"commit-1.json",lambda value:value["result"]["signed_header"]["commit"].update(round=1))
        self.joined_prefix_replays(adapter,baseline,final)
        with self.assertRaisesRegex(R.Refused,"SIGNED_PREFIX_REWIND"):
            adapter.reconcile_signed_prefix(baseline,final)

    def test_prefix_rejects_false_to_false_or_true_to_true_changed_proof(self):
        for canonical in (False,True):
            with self.subTest(canonical=canonical):
                with tempfile.TemporaryDirectory() as scoped:
                    original=self.root; self.root=Path(scoped).resolve();self.root.chmod(0o700)
                    R.write(self.root/"manifest.json",{"synthetic":True})
                    try:
                        adapter,baseline,final=self.prefix_fixture()
                        for capture in (baseline,final):
                            self.renew_prefix_file(capture,"commit-2.json",lambda value:value["result"].update(canonical=canonical))
                        self.joined_prefix_replays(adapter,baseline,final)
                        with self.assertRaisesRegex(R.Refused,"CANONICAL_TRANSITION"):
                            adapter.reconcile_signed_prefix(baseline,final)
                    finally: self.root=original

    def test_prefix_rejects_same_height_changed_tail_and_height_rewind(self):
        adapter,baseline,final=self.prefix_fixture(final_height=2)
        self.joined_prefix_replays(adapter,baseline,final)
        with self.assertRaisesRegex(R.Refused,"SIGNED_PREFIX_REWIND"):
            adapter.reconcile_signed_prefix(baseline,final)

    def test_prefix_rejects_header_height_blockid_round_and_envelope_changes(self):
        changes = [lambda v:v["result"]["signed_header"]["header"].update(chain_id="other"),
                   lambda v:v["result"]["signed_header"]["header"].update(height="3"),
                   lambda v:v["result"]["signed_header"]["commit"].update(height="3"),
                   lambda v:v["result"]["signed_header"]["commit"]["block_id"].update(hash="D"*64),
                   lambda v:v["result"]["signed_header"]["commit"].update(round=1),
                   lambda v:v.update(id=2)]
        for index,change in enumerate(changes):
            with self.subTest(change=index),tempfile.TemporaryDirectory() as scoped:
                original=self.root;self.root=Path(scoped).resolve();self.root.chmod(0o700)
                R.write(self.root/"manifest.json",{"synthetic":True})
                try:
                    adapter,baseline,final=self.prefix_fixture()
                    self.renew_prefix_file(final,"commit-2.json",change)
                    self.joined_prefix_replays(adapter,baseline,final)
                    with self.assertRaises(R.Refused):adapter.reconcile_signed_prefix(baseline,final)
                finally:self.root=original

    def test_prefix_rejects_post_replay_file_mutation_context_and_incomplete_receipt(self):
        adapter,baseline,final=self.prefix_fixture()
        self.joined_prefix_replays(adapter,baseline,final)
        binding=adapter.replay_bindings["final-replay"]
        for field,value in (("validators",1),("capture_sha256","0"*64),
                            ("original_manifest_sha256","0"*64),("images",{}),
                            ("adapter_source_sha256","0"*64)):
            saved=binding[field];binding[field]=value
            with self.assertRaisesRegex(R.Refused,"REPLAY_REQUIRED"):
                adapter.reconcile_signed_prefix(baseline,final)
            binding[field]=saved
        path=Path(final["rows"][0]["directory"])/"commit-2.json"
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaisesRegex(R.Refused,"PREFIX_CHANGED"):
            adapter.reconcile_signed_prefix(baseline,final)

    def test_prefix_rejects_operator_reorder_and_extra_unpinned_file(self):
        adapter,baseline,final=self.prefix_fixture()
        final["rows"][0],final["rows"][1]=final["rows"][1],final["rows"][0]
        with self.assertRaisesRegex(R.Refused,"PREFIX_CENSUS"):adapter.replay(final,"final-replay")
        final["rows"][0],final["rows"][1]=final["rows"][1],final["rows"][0]
        R.write(Path(final["rows"][0]["directory"])/"extra.json",{})
        with self.assertRaisesRegex(R.Refused,"PREFIX_CENSUS"):adapter.replay(final,"final-replay")

    def test_execute_stops_then_replays_both_nine_before_prefix_oracle(self):
        path,_,_,_=self.original_fixture(self.root);events=[]
        run=types.SimpleNamespace(path=self.root,manifest_hash=R.sha(self.root/"manifest.json"),
            manifest={"validators":[{}]*9},processes=lambda:[],check_process=lambda _:False,
            start=Mock(return_value={"ready":True}),stop=Mock(side_effect=lambda:events.append("stop")),
            native_preflight=Mock())
        adapter=self.adapter(run);adapter.plan_path=path
        adapter.nsr=types.SimpleNamespace(replay_subreaper=Mock(return_value=0))
        adapter.faults=types.SimpleNamespace(fingerprint=Mock(return_value={}),
            wallet_config=Mock(return_value=self.root/"unread-config"),fetch_receipt=Mock(return_value=(b'r',b'p')))
        adapter.capture=Mock(side_effect=[{"height":2},{"height":3}]);adapter.balance=Mock()
        adapter.sender_launch=Mock();adapter.sender_alive_alone=Mock();adapter.disconnect=Mock()
        adapter.await_admitted=Mock(return_value=dict(tx_id_hex="a"*64));adapter.wait_receipt=Mock()
        adapter.receive=Mock(return_value=dict(state="CHECKPOINTED",checkpoint_height_verified=3))
        def replay(capture,label):events.append(label);return {"issued_atomic":"200","burned_atomic":"0"}
        adapter.replay=Mock(side_effect=replay)
        def prefix(*args):
            events.append("prefix");raise R.Refused("RECOVERY_PREFIX_SIGNED_CONTEXT")
        adapter.reconcile_signed_prefix=Mock(side_effect=prefix)
        with self.assertRaisesRegex(R.Refused,"PREFIX_SIGNED_CONTEXT"):
            adapter.execute("measured-r","s0000",self.root/"request.json")
        self.assertEqual(events,["stop","baseline-replay","final-replay","prefix","stop"])
        result=R.read(self.root/"continuation-result.json")
        self.assertEqual(result["failure_code"],"RECOVERY_PREFIX_SIGNED_CONTEXT")
        self.assertEqual(result["failure_stage"],"SIGNED_PREFIX_RECONCILIATION")
        self.assertNotIn("nine-signed-replays",result["stages"])

    def test_prefix_rejects_lower_final_height_after_mocked_replays(self):
        adapter,baseline,final=self.prefix_fixture(final_height=1)
        self.joined_prefix_replays(adapter,baseline,final)
        with self.assertRaisesRegex(R.Refused,"SIGNED_PREFIX_REWIND"):
            adapter.reconcile_signed_prefix(baseline,final)

    def test_replay_rejects_wrong_genesis_or_missing_verified_block_count(self):
        for field,value in (("engine_genesis_sha256","b"*64),("verified_blocks",None)):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as scoped:
                original=self.root;self.root=Path(scoped).resolve();self.root.chmod(0o700)
                R.write(self.root/"manifest.json",{"synthetic":True})
                try:
                    adapter,baseline,_=self.prefix_fixture()
                    real_mock=adapter.commands.run_replay.side_effect
                    def bad(*args):
                        result=real_mock(*args);result["value"][field]=value;return result
                    adapter.commands.run_replay.side_effect=bad
                    with self.assertRaisesRegex(R.Refused,"STRICT_REPLAY"):
                        adapter.replay(baseline,"baseline-replay")
                    self.assertNotIn("baseline-replay",adapter.replay_bindings)
                finally:self.root=original

    def test_unchanged_signed_prefix_is_accepted_with_both_full_replays(self):
        adapter,baseline,final=self.prefix_fixture()
        for row in baseline["rows"]:
            self.renew_prefix_file(baseline,"commit-2.json",lambda value:value["result"].update(canonical=True),
                                   operator=baseline["rows"].index(row))
            # Restore the same signature representation in the baseline.
            name="commit-2.json"; newer=final["rows"][baseline["rows"].index(row)]
            path=Path(row["directory"])/name;path.write_bytes((Path(newer["directory"])/name).read_bytes())
            row["pins"][name]=R.sha(path)
            row["bytes"]=sum((Path(row["directory"])/filename).stat().st_size for filename in row["pins"])
        self.joined_prefix_replays(adapter,baseline,final)
        result=adapter.reconcile_signed_prefix(baseline,final)
        self.assertEqual(result["changed_tail_proofs"],[])

    def test_safe_failure_codes_preserve_fixed_refusals_without_exception_text(self):
        self.assertEqual(R.safe_failure_code(R.Refused("RECOVERY_STRICT_REPLAY")),"RECOVERY_STRICT_REPLAY")
        for error in (R.Refused("RECOVERY_SECRET_NOT_A_LITERAL"),R.Refused("private arbitrary value"),
                      RuntimeError("secret"),KeyboardInterrupt()):
            self.assertEqual(R.safe_failure_code(error),"RECOVERY_CONTINUATION_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
