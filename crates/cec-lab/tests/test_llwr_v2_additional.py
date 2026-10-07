#!/usr/bin/env python3
"""Structural controller regressions; no native process or wallet authority."""
import importlib.util
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[3]
SCRIPT=ROOT/"scripts/cec-llwr-v2-additional.py"
spec=importlib.util.spec_from_file_location("llwr_v2_additional_test_subject",SCRIPT)
T=importlib.util.module_from_spec(spec);spec.loader.exec_module(T)

class PhaseProtocol(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.run=Path(self.temp.name);self.run.chmod(0o700)
        self.role="hidden";self.phase=self.run/"phase";self.phase.mkdir(mode=0o700)
        self.transport=self.run/"evidence/recovery-convergence/llwr-v2-hidden-transport-v1"
        self.transport.mkdir(mode=0o700,parents=True)
        self.payment=self.transport/"payment.bin";self.payment.write_bytes(b"STRUCTURAL_NOT_A_PAYMENT");self.payment.chmod(0o600)
        self.cert=self.transport/"reserve.bin";self.cert.write_bytes(b"STRUCTURAL_NOT_A_CERTIFICATE");self.cert.chmod(0o600)
        self.binding=dict(attempt_id="B1-N4-01-T13-cont01",plan_sha256="0"*64,manifest_sha256="1"*64,
            network_id_hex="2"*64,config_hash_hex="3"*64,profile_id_hex="4"*64)
        self.request=dict(schema="cec-llwr-v2-phase-request-v1",continuation_label=self.binding["attempt_id"],role=self.role,
            sequence=1,action="hold_checkpoint_quorum",**{key:self.binding[key] for key in ("plan_sha256","manifest_sha256","network_id_hex","config_hash_hex","profile_id_hex")})
    def validate(self,value):return T.phase_request(value,self.binding,self.role,1,self.phase,self.run)
    def test_control_data_has_no_authority_fields(self):
        self.assertEqual(self.validate(self.request),self.request)
        for field in ("wallet","checkpoint_valid","valid_proof","spendable"):
            with self.subTest(field=field),self.assertRaises(T.C.Refused):self.validate(dict(self.request,**{field:True}))
    def test_order_role_and_context_refused(self):
        for field,value in (("sequence",True),("sequence",0),("sequence",17),("sequence",2),("role","extension"),("network_id_hex","5"*64),("plan_sha256","6"*64),("continuation_label","foreign"),("action","__fork")):
            with self.subTest(field=field,value=value),self.assertRaises(T.C.Refused):self.validate(dict(self.request,**{field:value}))
    def test_reserve_exact_file_pin(self):
        request=dict(self.request,action="deliver_reserve",payment=T.pin(self.payment),tx_id_hex="7"*64)
        self.assertEqual(self.validate(request),request)
        self.payment.write_bytes(b"CHANGED_DATA")
        with self.assertRaises(T.C.Refused):self.validate(request)
    def test_publish_requires_exact_reserve(self):
        request=dict(self.request,action="deliver_publish",payment=T.pin(self.payment),tx_id_hex="7"*64)
        with self.assertRaises(T.C.Refused):self.validate(request)
        request["reserve"]=T.pin(self.cert);self.validate(request)
    def test_no_certificate_during_reserve(self):
        with self.assertRaises(T.C.Refused):self.validate(dict(self.request,action="deliver_reserve",payment=T.pin(self.payment),reserve=T.pin(self.cert),tx_id_hex="7"*64))
    def test_foreign_transport_file_refused(self):
        foreign=self.run/"payment.bin";foreign.write_bytes(b"DATA");foreign.chmod(0o600)
        with self.assertRaises(T.C.Refused):self.validate(dict(self.request,action="deliver_reserve",payment=T.pin(foreign),tx_id_hex="7"*64))
    def test_symlink_transport_file_refused(self):
        link=self.transport/"link.bin";link.symlink_to(self.payment)
        with self.assertRaises(T.C.Refused):self.validate(dict(self.request,action="deliver_reserve",payment=dict(path=str(link),sha256=T.C.digest(self.payment)),tx_id_hex="7"*64))
    def test_seal_action_only_observation(self):
        self.validate(dict(self.request,action="heal_to_committed_seal_then_hold",seal_id_hex="8"*64))
        with self.assertRaises(T.C.Refused):self.validate(dict(self.request,action="heal_to_committed_seal_then_hold",seal_id_hex="8"*64,payment=T.pin(self.payment)))
    def test_fault_cannot_carry_tx(self):
        with self.assertRaises(T.C.Refused):self.validate(dict(self.request,tx_id_hex="7"*64))
    def test_duplicate_json_is_refused(self):
        path=self.phase/"duplicate.json";path.write_text('{"sequence":1,"sequence":2}');path.chmod(0o600)
        with self.assertRaises(T.C.Refused):T.document(path)
    def test_atomic_response_never_overwrites(self):
        path=self.phase/"response.json";T.atomic_new(path,{"sequence":1})
        with self.assertRaises(T.C.Refused):T.atomic_new(path,{"sequence":2})
        self.assertEqual(T.document(path),{"sequence":1})
        self.assertEqual(path.stat().st_mode&0o777,0o600)

class NativeDataProjection(unittest.TestCase):
    """Codec DATA only; these fake bodies must never enter native verification."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        (self.root/"evidence/v000").mkdir(mode=0o700,parents=True)
        self.run=Mock(path=self.root,manifest={key:"0"*64 for key in ("network_id_hex","config_hash_hex","profile_id_hex")})
        self.verified=dict(height=1,evidence="evidence")
    def projected(self,body):
        raw=len(body).to_bytes(4,"little")+body
        path=self.root/"evidence/v000/block-1.json"
        path.write_text(json.dumps({"block":{"header":{"height":"1"},"data":{"txs":[base64.b64encode(raw).decode()]}}}));path.chmod(0o600)
        return T.native_population(self.run,self.verified,0)
    def control(self,epoch=bytes(16)):
        prefix=b"CEC-RCV2-ENTRY-v1\0"+bytes([2])+epoch+bytes(96)+bytes([1])*32
        report=(369).to_bytes(4,"little")+bytes(369)
        return prefix+(3).to_bytes(4,"little")+report*3+bytes(4)+(1).to_bytes(4,"little")+bytes([2])*32+bytes([2])
    def test_zero_epoch_and_selection_codec(self):
        result=self.projected(self.control())
        self.assertEqual(result["selected_ids_hex"],["02"*32])
        self.assertEqual(result["controls"],[dict(seal_id_hex="01"*32,disposition=2,selected_ids_hex=["02"*32])])
    def test_wrong_epoch_refused(self):
        with self.assertRaises(T.C.Refused):self.projected(self.control(bytes([1])*16))
    def test_truncated_resolve_refused(self):
        with self.assertRaises(T.C.Refused):self.projected(self.control()[:-1])
    def test_nonmonetary_resolve_cannot_select(self):
        with self.assertRaises(T.C.Refused):self.projected(self.control()[:-1]+bytes([3]))

class LedgerAndCleanup(unittest.TestCase):
    def test_reviewed_lifecycle_import_matches_current_helper(self):
        self.assertEqual(T.COMMON_SHA,"5d5d5d3b33bc4fafd6825d13ccca5af0de70183656be4796d8dde2c105769903")
        self.assertEqual(T.COMMON_SHA,T.C.digest(T.COMMON))
    def test_complete_inventory_binds_shared_fixture_trust_support(self):
        name="crates/cec-wallet/examples/llwr_fixture_support/trust_inputs.rs"
        inventory=T.sources(ROOT/"crates/cec-wallet/src/runtime_v2_additional_tests.rs")
        self.assertEqual(inventory[name],T.C.digest(ROOT/name))
        self.assertEqual(inventory[str(T.COMMON.relative_to(ROOT))],T.COMMON_SHA)
    def setUp(self):
        self.value=dict(attempt_id="B1-N4-01-T13-cont01",previous_attempt_id="B1-N4-01",run_directory="/same-original-run")
        self.ledger=dict(goal="CEC-LLWR-v1.0",current_phase="G5",budget=dict(max_fresh_network_initializations=12,max_retained_network_continuations=16),attempts=[
            dict(attempt_id="B1-N4-01",kind="fresh_initialization",end="terminal",processes_reaped=True,state_identity=dict(run_directory="/same-original-run")),
            dict(attempt_id=self.value["attempt_id"],kind="retained_continuation",end=None,outcome="NOT_RUN",prospective_plan=dict(plan_sha256="0"*64),state_identity=dict(run_directory="/same-original-run"))])
    def test_preflight_is_not_authorization_to_execute(self):
        T.ledger_check(self.value,self.ledger,"0"*64)
        with self.assertRaises(T.C.Refused):T.ledger_check(self.value,self.ledger,"0"*64,True)
        self.ledger["attempts"][1]["outcome"]="CONTINUATION_INVOKED"
        T.ledger_check(self.value,self.ledger,"0"*64,True)
    def test_consumer_image_accepts_exact_one_gib(self):
        self.assertEqual(T.MAX_TEST_IMAGE_BYTES,1024**3)
        self.assertEqual(T.checked_test_image_size(1024**3),1024**3)
        self.assertEqual(T.checked_test_image_size(551*1024**2),551*1024**2)
    def test_consumer_image_refuses_one_byte_over_bound(self):
        with self.assertRaisesRegex(T.C.Refused,"T13_ACTUAL_CONSUMER_PIN_BYTE_BOUND"):
            T.checked_test_image_size(1024**3+1)
    def test_consumer_image_requires_positive_integer_byte_size(self):
        for value in (0,-1,True,1024.0,"1024",None):
            with self.subTest(value=value),self.assertRaises(T.C.Refused):T.checked_test_image_size(value)
    def test_native_budgets_are_separate(self):
        for kind,count in (("fresh_initialization",12),("retained_continuation",16)):
            old=list(self.ledger["attempts"])
            self.ledger["attempts"]=old+[dict(attempt_id=f"extra{i}",kind=kind) for i in range(count)]
            with self.assertRaises(T.C.Refused):T.ledger_check(self.value,self.ledger,"0"*64)
            self.ledger["attempts"]=old
    def test_duplicate_ids_and_unreaped_prior_refused(self):
        self.ledger["attempts"].append(dict(self.ledger["attempts"][0]))
        with self.assertRaises(T.C.Refused):T.ledger_check(self.value,self.ledger,"0"*64)
        self.ledger["attempts"].pop();self.ledger["attempts"][0]["processes_reaped"]=False
        with self.assertRaises(T.C.Refused):T.ledger_check(self.value,self.ledger,"0"*64)
    def test_wrong_prospective_plan_refused(self):
        with self.assertRaises(T.C.Refused):T.ledger_check(self.value,self.ledger,"9"*64)
    def test_proxy_closes_after_all_cleanup_errors(self):
        run=Mock();run.stop.side_effect=RuntimeError("structural");run.processes.return_value=[{"pid":1}]
        run.terminate.side_effect=RuntimeError("structural");run.check_process.return_value=True
        bridge=Mock()
        with patch.object(T.C,"reap_daemons",side_effect=RuntimeError("structural")):
            failures=T.owned_cleanup(run,bridge,[])
        self.assertIn("native_stop",failures);self.assertIn("native_0_terminate",failures)
        bridge.proxies.close.assert_called_once()
    def test_hash_failure_does_not_skip_native_cleanup(self):
        run=Mock();run.processes.return_value=[];bridge=Mock();child=Mock()
        with patch.object(T,"command_receipt",side_effect=RuntimeError("structural")),patch.object(T.C,"stop_group"),patch.object(T.C,"reap_daemons"):
            failures=T.owned_cleanup(run,bridge,[(child,(),{})])
        self.assertIn("consumer_0_receipt",failures);run.stop.assert_called_once();bridge.proxies.close.assert_called_once()
    def test_acquisition_failure_reaps_immediately_registered_consumer(self):
        for error in (OSError("structural"),T.C.Refused("T13_SUPERVISOR_INTERRUPTED_UNKNOWN")):
            with self.subTest(error=type(error).__name__),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);root.chmod(0o700)
                paths=tuple(root/name for name in ("stdout","stderr","resources"))
                for path in paths:path.write_bytes(b"STRUCTURAL_LOG");path.chmod(0o600)
                image=root/"image";services=[];record={};child=Mock(returncode=-15)
                bridge=Mock(run=Mock(path=root,manifest_hash="0"*64,
                    manifest={key:"1"*64 for key in ("network_id_hex","config_hash_hex","profile_id_hex")}))
                original_digest=T.C.digest
                def digest(path):
                    if path==image:
                        self.assertEqual(services,[(child,paths,record)])
                        raise error
                    return original_digest(path)
                with patch.object(T,"spawn",return_value=(child,paths,record)),patch.object(T.C,"digest",side_effect=digest),patch.object(T.C,"stop_group") as stop:
                    with self.assertRaises(type(error)):
                        T.episode(bridge,dict(attempt_id="B1-N4-01-T13-cont01"),dict(path="/private/plan",sha256="2"*64),"hidden",image,root,[],services,T.time.monotonic()+60)
                    stop.assert_called_once_with(child,10)
                self.assertTrue(record["reaped"])
                self.assertEqual(record["status"],"FAIL")
                self.assertTrue(record["unknown_monetary_outcome"])
                self.assertEqual(record["action_count"],0)
    def test_test_filters_are_exact_and_three(self):
        self.assertEqual(tuple(T.TESTS),T.ROLES)
        self.assertEqual(len(set(T.TESTS.values())),3)
        self.assertTrue(all(value.startswith("retained_") for value in T.TESTS.values()))
    def test_client_environment_retains_no_unlisted_secret(self):
        with patch.dict(T.os.environ,{"UNRELATED_TEST_SECRET":"structural"}):
            result=T.environment("/private/plan600.json")
        self.assertNotIn("UNRELATED_TEST_SECRET",result)
        self.assertEqual(result["CEC_LLWR_B1_V2_DISPOSITION_PLAN600"],"/private/plan600.json")

if __name__=="__main__":unittest.main()
