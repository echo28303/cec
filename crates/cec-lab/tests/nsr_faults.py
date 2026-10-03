#!/usr/bin/env python3
"""Finite NSR fault contracts; owned synthetic subprocesses, no native runs."""
import importlib.machinery
import importlib.util
import copy
import json
import sys
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/("scripts/"+name.replace("_", "-")+".py"))
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result); return result
F, R = module("cec_nsr_faults"), module("cec_nsr_reliability")


class PreparedCommandNamespaces(unittest.TestCase):
    observed_owned_subprocesses = 0
    def fixture(self, root):
        run=types.SimpleNamespace(path=root,manifest=dict(mode="cec",network_id_hex="1"*64,
            config_hash_hex="2"*64,profile_id_hex="3"*64,immutable_files_sha256={},
            validators=[dict(api_address="synthetic-no-network") for _ in range(9)]))
        def pinned(name,value):
            path=root/name;path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
            F.write(path,value);run.manifest["immutable_files_sha256"][name]=F.digest(path)
        pinned("network-descriptor.json",dict(roster=[dict(cec_public_key_hex=format(i,"064x")) for i in range(9)]))
        pinned("engine-genesis.json",dict(validators=[dict(power="1") for _ in range(9)]))
        pinned("wallet-configs/synthetic-r.json",dict(schema="cec-wallet-cli-v1",
            wallet_dir=str(root/"wallets/synthetic-r"),keyring_dir=str(root/"keyrings/synthetic-r")))
        raw=bytearray(193);raw[2:34]=bytes.fromhex("1"*64);raw[34:66]=bytes.fromhex("2"*64)
        raw[66:98]=bytes.fromhex("3"*64);raw[106:114]=(1).to_bytes(8,"little")
        payment=bytes(raw)
        # This executable only returns synthetic JSON and never reads wallet/config/request state.
        wallet=root/"synthetic-wallet-fixture"
        wallet.write_text("#!"+sys.executable+"\nimport json,sys\n"
            "print(json.dumps({'receipt_independently_verified':True} if sys.argv[1]=='receive' "
            "else {'state':'INDEPENDENT_SCAN_COMPLETE'}))\n")
        wallet.chmod(0o500);run.binary=lambda _:wallet
        return run,payment

    def pipeline(self, root, name, payment, *, fault=None):
        directory=root/"evidence/nsr"/name;directory.mkdir(parents=True,mode=0o700)
        request=directory/"original-request.json";F.write(request,dict(address="synthetic-public-address",amount=99))
        reference=dict(path=str(request),sha256=F.digest(request));tx=R.transaction_id(payment)
        states=iter([dict(status="UNKNOWN"),dict(status="FINAL_NOT_YET_SPENDABLE"),
                     dict(status="CHECKPOINTED",checkpoint_height=3)])
        def request_api(_address,body,**_):
            if body["operation"]=="submit_payment":
                if fault is not None:raise fault
                return dict(tx_id_hex=tx,status="PENDING_UNKNOWN")
            return next(states)
        return directory,reference,types.SimpleNamespace(request=Mock(side_effect=request_api))

    def test_real_commands_two_contexts_preserve_original_history_and_refuse_reuse(self):
        nsr=module("cec_nsr")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);run,payment=self.fixture(root)
            (root/"evidence").mkdir(mode=0o700)
            (root/"evidence/nsr").mkdir(mode=0o700)
            commands=nsr.Commands(root/"evidence/nsr/commands",ROOT)
            # Historical fixed-label artifacts must survive without relabeling or replacement.
            legacy={}
            for label in ("prepared-receive","prepared-signed-scan"):
                path=commands.directory/label;path.mkdir(mode=0o700)
                (path/"stdout").write_bytes(b"historical synthetic evidence\n")
                legacy[path/"stdout"]=(path/"stdout").read_bytes()
            first=None;first_files={}
            for name in ("conflict-winner","duplicate-completion"):
                directory,request,lab=self.pipeline(root,name,payment)
                with patch.object(F,"fetch_receipt",return_value=(b"synthetic-receipt",payment)):
                    result=F.complete_prepared_payment(lab,run,directory,commands=commands,reliability=R,
                        payment=payment,recipient_wallet="synthetic-r",amount_atomic=99,original_request=request)
                type(self).observed_owned_subprocesses = len(commands.records)
                self.assertEqual(result["phase"],"COMPLETE")
                self.assertEqual(result["status"],"PASS_PREPARED_AUXILIARY_FULL_PIPELINE")
                self.assertIsNone(result["error_class"])
                if first is None:
                    first=result["command_namespace"]
                    first_files={path:path.read_bytes() for path in commands.directory.rglob("*") if path.is_file()}
                else:self.assertNotEqual(first,result["command_namespace"])
            self.assertEqual(len(commands.records),4);self.assertEqual(commands.active,[])
            self.assertTrue(all(row["exit_code"]==0 and row["timed_out"] is False for row in commands.records))
            labels=[row["label"] for row in commands.records];self.assertEqual(len(set(labels)),4)
            self.assertIn("prepared-conflict-winner-receive",labels)
            self.assertIn("prepared-duplicate-completion-signed-scan",labels)
            for path,raw in {**legacy,**first_files}.items():self.assertEqual(path.read_bytes(),raw)
            with self.assertRaises(FileExistsError):
                commands.run(first+"-receive",[str(run.binary("wallet")),"receive"],120)
            self.assertEqual(len(commands.records),4);self.assertEqual(commands.active,[])
            for path,raw in {**legacy,**first_files}.items():self.assertEqual(path.read_bytes(),raw)

    def test_unknown_same_basename_context_refuses_before_api_or_wallet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);run,payment=self.fixture(root)
            directory,request,lab=self.pipeline(root,"other/conflict-winner",payment)
            commands=Mock()
            with self.assertRaisesRegex(F.Failure,"^NSR_FAULT_PREPARED_COMMAND_CONTEXT$"):
                F.complete_prepared_payment(lab,run,directory,commands=commands,reliability=R,
                    payment=payment,recipient_wallet="synthetic-r",amount_atomic=99,original_request=request)
            lab.request.assert_not_called();commands.run.assert_not_called()
            result=F.read_json(directory/"prepared-auxiliary-pipeline.json")
            self.assertEqual((result["failure_phase"],result["error_class"]),("COMMAND_NAMESPACE","NSR_FAILURE"))

    def test_real_commands_collision_records_receive_phase_and_preserves_existing_files(self):
        nsr=module("cec_nsr")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);run,payment=self.fixture(root)
            directory,request,lab=self.pipeline(root,"duplicate-completion",payment)
            commands=nsr.Commands(root/"evidence/nsr/commands",ROOT)
            previous=commands.directory/"prepared-duplicate-completion-receive"
            previous.mkdir(mode=0o700);(previous/"stdout").write_bytes(b"retained partial command evidence\n")
            saved=(previous/"stdout").read_bytes()
            with patch.object(F,"fetch_receipt",return_value=(b"synthetic-receipt",payment)):
                with self.assertRaisesRegex(F.Failure,"^NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE$"):
                    F.complete_prepared_payment(lab,run,directory,commands=commands,reliability=R,
                        payment=payment,recipient_wallet="synthetic-r",amount_atomic=99,original_request=request)
            result=F.read_json(directory/"prepared-auxiliary-pipeline.json")
            self.assertEqual((result["failure_phase"],result["error_class"]),("RECIPIENT_RECEIVE","FILE_EXISTS"))
            self.assertEqual((previous/"stdout").read_bytes(),saved)
            self.assertEqual(commands.records,[]);self.assertEqual(commands.active,[])

    def test_namespace_is_exact_canonical_deterministic_and_run_relative(self):
        with tempfile.TemporaryDirectory() as left,tempfile.TemporaryDirectory() as right:
            prefixes=[]
            for tmp in (left,right):
                root=Path(tmp);run,payment=self.fixture(root)
                directory,_,_=self.pipeline(root,"conflict-winner",payment)
                prefixes.append(F.prepared_command_namespace(run,directory))
                alias=root/"evidence/nsr/alias";alias.symlink_to(directory,target_is_directory=True)
                for bad in (alias,directory/"../conflict-winner",root):
                    with self.assertRaises(F.Failure):F.prepared_command_namespace(run,bad)
            self.assertEqual(prefixes,["prepared-conflict-winner"]*2)

    def test_failure_phase_and_class_never_dump_exception_text(self):
        secret="synthetic-sensitive-sentinel"  # injected only; never a real credential
        for error,expected in [(FileExistsError(secret),"FILE_EXISTS"),(TimeoutError(secret),"TIMEOUT"),
                               (RuntimeError(secret),"UNKNOWN"),(F.Failure("NSR_FAULT_PRIVATE_"+secret),"UNKNOWN")]:
            with self.subTest(expected=expected),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);run,payment=self.fixture(root)
                directory,request,lab=self.pipeline(root,"conflict-winner",payment,fault=error)
                with self.assertRaisesRegex(F.Failure,"^NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE$"):
                    F.complete_prepared_payment(lab,run,directory,commands=Mock(),reliability=R,
                        payment=payment,recipient_wallet="synthetic-r",amount_atomic=99,original_request=request)
                result=F.read_json(directory/"prepared-auxiliary-pipeline.json")
                self.assertEqual((result["failure_phase"],result["error_class"]),("SUBMIT_PAYMENT",expected))
                self.assertNotIn(secret,(directory/"prepared-auxiliary-pipeline.json").read_text())

    def test_known_nsr_failure_code_is_retained_without_payload(self):
        self.assertEqual(F.prepared_failure_diagnostic(F.Failure("NSR_FAULT_PREPARED_PIPELINE_NOT_ADMITTED")),
            ("NSR_FAILURE","NSR_FAULT_PREPARED_PIPELINE_NOT_ADMITTED"))
        self.assertEqual(F.prepared_failure_diagnostic(F.Failure("unexpected private message")),
            ("UNKNOWN","NSR_FAULT_PREPARED_PIPELINE_INCOMPLETE"))


class Contracts(unittest.TestCase):
    def test_default_targets_measured_admission_with_finite_high_duty_http(self):
        p = F.default_plan(R)
        self.assertEqual((p["target_index"], p["sender_index"]), (0, 8))
        h = p["http"]
        self.assertIn(p["target_index"], h["target_indices"])
        self.assertEqual((h["workers"], h["rounds"], h["cases"]), (2, 40, list(R.CASES)))
        self.assertEqual((h["wave_interval_ms"], h["slow_hold_ms"], h["request_timeout_ms"]),
                         (0, 1000, 1250))
        self.assertEqual((h["phase_seconds"], p["finish_seconds"], p["peer_deadline_ms"],
                          p["generator_seconds"]), (600, 610, 180000, 180))
        # This is the validator's nominal bound, not actual socket lifetime.
        nominal_ms = h["rounds"]*((len(h["cases"])+h["workers"]-1)//h["workers"]
                                  *h["request_timeout_ms"]+h["wave_interval_ms"])
        self.assertEqual(nominal_ms, 200000)
        self.assertLessEqual(nominal_ms, h["phase_seconds"]*1000)
        F.validate_plan(p, R)
        for changes in (dict(phase_seconds=199), dict(slow_hold_ms=1250)):
            with self.assertRaises(R.Failure):
                F.validate_plan(dict(p, http=dict(h, **changes)), R)
        with self.assertRaises(F.Failure):
            F.validate_plan(dict(p, finish_seconds=600), R)

    def test_http_finish_budget_accepts_610_and_refuses_cap_overflow_or_no_margin(self):
        p = F.default_plan(R)
        self.assertEqual(p["http"]["phase_seconds"], 600)
        self.assertEqual(p["finish_seconds"], 610)
        self.assertEqual(F.validate_plan(p, R)["max_attack_connections"], 4)
        with self.assertRaisesRegex(F.Failure, "^NSR_FAULT_PLAN_BOUND$"):
            F.validate_plan(dict(p, finish_seconds=611), R)
        for finish in (600, 599):
            with self.assertRaisesRegex(F.Failure, "^NSR_FAULT_PHASE_BOUND$"):
                F.validate_plan(dict(p, finish_seconds=finish), R)
        # A larger finite outer budget never extends the peer or HTTP cap.
        with self.assertRaises(R.Failure):
            F.validate_plan(dict(p, http=dict(p["http"], phase_seconds=601)), R)
        with self.assertRaisesRegex(F.Failure, "^NSR_FAULT_PLAN_BOUND$"):
            F.validate_plan(dict(p, peer_deadline_ms=180001), R)

    def test_high_duty_slow_header_requires_actual_write_and_keeps_socket_cleanup(self):
        p = F.default_plan(R)
        clock = [1000]
        sock = Mock()
        def send(data):
            clock[0] += 10
            return len(data)
        def recv(count):
            clock[0] += 20
            return b""
        def sleep(seconds):
            clock[0] += int(seconds*F.NS)
        sock.send.side_effect = send
        sock.recv.side_effect = recv
        active = dict(lock=F.threading.Lock(), current=0, peak=0)
        transport = Mock(return_value=sock)
        started = F.threading.Event()
        with patch.object(R.time, "monotonic_ns", side_effect=lambda:clock[0]), \
             patch.object(R.time, "sleep", side_effect=sleep):
            row = R.inject(("127.0.0.1", 1000), "slow_header", {}, p["http"],
                           p["http"]["phase_seconds"]*F.NS, started, active, transport=transport)
        transport.assert_called_once_with(("127.0.0.1", 1000), timeout=1.25)
        self.assertTrue(started.is_set())
        self.assertGreater(row["sent_bytes"], 0)
        self.assertEqual(row["finish_ns"]-row["first_written_ns"], F.NS+30)
        self.assertEqual((active["current"], active["peak"]), (0, 1))
        sock.close.assert_called_once_with()
        peer = self.peer()
        peer["outcomes"][-1].update(sender_terminal_elapsed_ns=2*F.NS)
        result = dict(peer=peer, peer_launch_before_ns=0, peer_launch_after_ns=0,
                      peer_markers=[dict(elapsed_ns=20, observed_ns=20)],
                      plan=p, http=dict(attempts=[row]))
        F.assess_overlap(result, [dict(lower_ns=500000000, upper_ns=520000000)])
        # A zero planned wave gap cannot bridge a real post-close gap or
        # prove an entire cold interval that crosses the actual close.
        for lower, upper in ((row["finish_ns"]-1, row["finish_ns"]+1),
                             (row["finish_ns"]+1, row["finish_ns"]+20000000)):
            with self.assertRaises(F.Failure):
                F.assess_overlap(result, [dict(lower_ns=lower, upper_ns=upper)])
        row["sent_bytes"] = 0
        with self.assertRaises(F.Failure):
            F.assess_overlap(result, [500000000])

    def test_default_has_four_aggregate_attack_connections(self):
        p = F.default_plan(R)
        b = F.validate_plan(p, R)
        self.assertEqual(b["max_attack_connections"], 4)
        self.assertEqual(b["peer_planned"], 155)
        for key, value in (("peer_streams", 3), ("sender_index", 0), ("finish_seconds", 180)):
            with self.assertRaises(F.Failure): F.validate_plan({**p, key: value}, R)

    def test_warmup_bytes_bind_actual_network_profile_config_fee(self):
        payment = bytearray(9257)
        for a, b, c in ((2, 34, b"a"), (34, 66, b"b"), (66, 98, b"c")):
            payment[a:b] = c*(b-a)
        payment[106:114] = (1).to_bytes(8, "little")
        run = types.SimpleNamespace(manifest=dict(mode="cec", validators=[{}]*9, network_id_hex=(b"a"*32).hex(),
                                                config_hash_hex=(b"b"*32).hex(), profile_id_hex=(b"c"*32).hex()))
        self.assertEqual(F.context(run, bytes(payment))["fee"], 1)
        payment[2] ^= 1
        with self.assertRaises(F.Failure): F.context(run, bytes(payment))

    def test_peer_allowlist_uses_pinned_generated_roster_not_missing_manifest_peer_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); roster, public = [], []
            for index in range(9):
                name = "v%03d" % index
                roster.append(dict(operator_id=name, api_address="127.0.0.1:%d" % (1000+index),
                                   node_config=name+".json"))
                public.append(dict(operator_id=name, api_listen_address=roster[-1]["api_address"],
                    libp2p_peer_id="1"*40+str(index+1), listen_multiaddress="/ip4/127.0.0.1/tcp/%d" % (2000+index)))
            config = dict(routes=[dict(peer_id=v["libp2p_peer_id"], address=v["listen_multiaddress"]) for v in public])
            files = {"generated-public.json": dict(validators=public),
                     "network-descriptor.json": dict(consensus_limits=dict(max_frame_bytes=65536)),
                     "v000.json": config}
            pins = {}
            for name, value in files.items():
                F.write(root/name, value); pins[name] = F.digest(root/name)
            key = root/"validators/v008/transport-key.bin"; key.parent.mkdir(parents=True)
            key.write_bytes(b"disposable-test-only-key-placeholder"); key.chmod(0o600)
            run = types.SimpleNamespace(path=root, manifest=dict(validators=roster, run_id="b"*32,
                                        immutable_files_sha256=pins))
            binding = dict(network_hex="a"*64, config_hex="b"*64, profile_hex="c"*64, anchor_hex="d"*64, fee=1)
            proof = root/"proof-private.bin"; proof.write_bytes(b"public malformed fixture"); proof.chmod(0o600)
            honest = root/"honest-private.bin"; honest.write_bytes(b"public honest fixture"); honest.chmod(0o600)
            inputs = dict(invalid_proof=dict(path=str(proof), sha256=F.digest(proof), accepted_root_hex="d"*64,
                                            fee_atomic=1, attempts=16, max_inflight=4),
                          semantic_inputs=dict(honest_payment=dict(path=str(honest), sha256=F.digest(honest))))
            plan, _ = F.peer_plan(run, F.default_plan(R), binding, **inputs)
            self.assertEqual(plan["sender_peer_id"], public[8]["libp2p_peer_id"])
            self.assertEqual(plan["target_peer_id"], public[0]["libp2p_peer_id"])
            self.assertEqual(plan["target"]["address"], public[0]["listen_multiaddress"])
            self.assertEqual(plan["schema"], "cec-nsr-peer-pressure-plan-v1")
            self.assertEqual(plan["invalid_proof"]["attempts"], 16)
            with self.assertRaises(F.Failure): F.peer_plan(run, F.default_plan(R), binding)
            (root/"v000.json").write_bytes(F.encoded(dict(routes=[])))
            with self.assertRaises(F.Failure): F.peer_plan(run, F.default_plan(R), binding, **inputs)

    def peer(self):
        rows = [dict(request_identity=str(i), case=case, offered=True, written=True,
                     terminal="refused") for i, case in enumerate(F.PEER_CASES)]
        rows.append(dict(request_identity="10", case="incomplete_prefix", offered=True, written=True,
                         terminal="timed_out", local_write_flush_elapsed_ns=20,
                         sender_terminal_elapsed_ns=200))
        return dict(schema="cec-n02-malformed-pressure-result-v3", plan_sha256="a"*64,
                    run_id="b"*32, role="n02-test-only-raw-transport", status="completed", error_code=None,
                    outcomes=rows, counts=dict(planned=11, offered=11, written=11,
                                              completed=0, refused=10, timed_out=1, cancelled=0))

    def test_peer_census_rejects_missing_written_and_wrong_join(self):
        p = self.peer(); F.assess_peer(p, "a"*64, "b"*32, 11)
        p["outcomes"][0]["written"] = False
        with self.assertRaises(F.Failure): F.assess_peer(p, "a"*64, "b"*32, 11)
        with self.assertRaises(F.Failure): F.assess_peer(self.peer(), "c"*64, "b"*32, 11)

    def semantic_peer(self):
        peer = self.peer(); peer["schema"] = "cec-nsr-peer-pressure-result-v1"
        for case, count, code in (("invalid_proof", 16, 5), ("invalid_authorization", 1, 6)):
            peer["outcomes"] += [dict(request_identity=case+str(index), case=case, offered=True, written=True,
                terminal="completed", sender_offer_elapsed_ns=10, local_write_flush_elapsed_ns=20,
                sender_terminal_elapsed_ns=200, response_observation=dict(response_type=10, error_code=code,
                    semantic_rejected=True, admission_outcome=False)) for index in range(count)]
        peer["counts"].update(planned=28, offered=28, written=28, completed=17)
        def census(count):
            return dict(planned=count, offered=count, flushed=count, processed_decoded=count,
                        semantic_rejected=count, admission_outcomes=0, processing_unknown=0)
        peer["semantic_counts"] = census(17)
        peer["semantic_cases"] = [dict(case=case, **census(count)) for case, count in
                                  (("invalid_proof", 16), ("invalid_authorization", 1))]
        return peer

    def test_semantic_peer_requires_exact_decoded_rejection_and_joins_unknowns(self):
        peer = self.semantic_peer()
        result = F.assess_peer(peer, "a"*64, "b"*32, 28, require_semantic=True)
        self.assertEqual(result["semantic_counts"]["processed_decoded"], 17)
        unknown = peer["outcomes"][11]
        unknown.pop("response_observation"); unknown["terminal"] = "timed_out"
        peer["counts"]["completed"] -= 1; peer["counts"]["timed_out"] += 1
        for census in (peer["semantic_counts"], peer["semantic_cases"][0]):
            census["processed_decoded"] -= 1; census["semantic_rejected"] -= 1; census["processing_unknown"] += 1
        result = F.assess_peer(peer, "a"*64, "b"*32, 28, require_semantic=True)
        self.assertEqual(result["semantic_counts"]["processing_unknown"], 1)
        peer["semantic_counts"]["processing_unknown"] = 0
        with self.assertRaises(F.Failure): F.assess_peer(peer, "a"*64, "b"*32, 28, require_semantic=True)

    def test_busy_cannot_replace_peer_invalid_proof_or_auth_rejection(self):
        peer = self.semantic_peer()
        row = peer["outcomes"][-1]
        row["response_observation"] = dict(response_type=10, error_code=13, semantic_rejected=False, admission_outcome=True)
        for census in (peer["semantic_counts"], peer["semantic_cases"][1]):
            census["semantic_rejected"] -= 1; census["admission_outcomes"] += 1
        with self.assertRaises(F.Failure): F.assess_peer(peer, "a"*64, "b"*32, 28, require_semantic=True)
        peer = self.semantic_peer(); peer["outcomes"][-1]["response_observation"]["error_code"] = 5
        with self.assertRaises(F.Failure): F.assess_peer(peer, "a"*64, "b"*32, 28, require_semantic=True)

    def configured_contract(self, root, profile="production", *, pending=1024, per_peer=32, workers=4):
        roster = [dict(operator_id="v%03d" % index, node_config="v%03d.json" % index) for index in range(9)]
        config = dict(schema="cec-node-config-v1", config_hash_hex="b"*64,
                      max_pending=pending, max_per_peer=per_peer, verification_workers=workers,
                      routes=[dict(peer_id=str(index)) for index in range(8)])
        files = {row["node_config"]:config for row in roster}
        files["network-descriptor.json"] = dict(consensus_limits=dict(max_frame_bytes=65536))
        pins = {}
        for name, value in files.items():
            F.write(root/name, value); pins[name] = F.digest(root/name)
        run = types.SimpleNamespace(path=root, manifest_hash="e"*64, manifest=dict(validators=roster,
            run_id="b"*32, immutable_files_sha256=pins, config_hash_hex="b"*64,
            network_id_hex="a"*64, profile_id_hex="c"*64))
        return run, F.pressure_contract(run, profile=profile)

    def test_actual_pinned_production_and_prospectively_small_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, contract = self.configured_contract(Path(tmp))
            self.assertEqual(contract["nodes"][0]["read_streams_limit"], 256)
            self.assertEqual(contract["nodes"][0]["max_pending"], 1024)
            self.assertEqual(contract["nodes"][0]["cache_items_limit"], 2048)
            self.assertEqual(contract["nodes"][0]["cache_bytes_limit"], 64*1024**2)
            self.assertEqual(contract["nodes"][0]["retained_limit"], 64*1024**2+4*65536+128*(65536+128))
            with self.assertRaises(F.Failure): F.pressure_contract(run, profile="small")
            (Path(tmp)/"v000.json").write_bytes(b"changed")
            with self.assertRaises(F.Failure): F.pressure_contract(run)
        with tempfile.TemporaryDirectory() as tmp:
            run, contract = self.configured_contract(Path(tmp), "small", pending=8, per_peer=2, workers=1)
            self.assertEqual(contract["nodes"][0]["read_streams_limit"], 8)
            self.assertEqual(contract["max_frame_bytes"], 65536)
            self.assertEqual(contract["nodes"][0]["cache_items_limit"], 2048)
            self.assertEqual(contract["nodes"][0]["cache_bytes_limit"], 64*1024**2)
            self.assertEqual(contract["nodes"][0]["retained_limit"], 64*1024**2+65536+128*(65536+128))
            with self.assertRaises(F.Failure): F.pressure_contract(run, profile="production")

    def endpoints(self, contract):
        nodes = []
        for bound in contract["nodes"]:
            network = dict(schema="cec-network-admission-v1", queued_bytes=1, queued_bytes_peak=1,
                queued_bytes_limit=bound["queued_bytes_limit"], active_read_streams=1, read_streams_peak=1,
                read_streams_limit=bound["read_streams_limit"], admitted_requests=1, admitted_requests_peak=1,
                admitted_requests_limit=bound["max_pending"], per_peer_requests_peak=1,
                per_peer_requests_limit=bound["max_per_peer"])
            work = dict(schema="cec-node-verification-work-pool-v1", active=1, active_peak=1,
                        available=0, limit=bound["verification_workers"])
            verification = dict(active=1, queued=0, consensus_waiting=0, max_concurrency=1, waiters=0,
                waiter_bytes=0, cache_items=0, cache_bytes=0, inflight=0, retained_bytes=0,
                retained_limit=bound["retained_limit"], proof_checks=1, authorization_checks=1, misses=1, cold_reparses=0)
            context = {key:contract[key] for key in ("run_id", "network_id_hex", "config_hash_hex", "profile_id_hex")}
            nodes.append(dict(operator_index=bound["operator_index"], generation=dict(boot_id="public-test", pid=1, start_ticks=1),
                started_ns=100, finished_ns=110, errors=[],
                metrics=dict(network_admission=network, verification_work_pool=work, verification=verification,
                             storage=dict(context=context)), health=dict(ready=True, signing_halted=False, height=1,
                    durable_sequence=1,state_hash_hex="1"*64,config_hash_hex=contract["config_hash_hex"],
                    profile_id_hex=contract["profile_id_hex"])))
        before = dict(phase="preoffer_before_attack",started_ns=100, finished_ns=110, complete=True, nodes=nodes)
        after = copy.deepcopy(before); after.update(phase="final",started_ns=200, finished_ns=210)
        for row in after["nodes"]:
            row.update(started_ns=200,finished_ns=210)
            row["health"].update(height=2,durable_sequence=2,state_hash_hex="2"*64)
            for key in ("proof_checks", "authorization_checks", "misses"):
                row["metrics"]["verification"][key] += 1
        result = dict(schema="cec-nsr-native-pressure-v1", status="PRESSURE_EXECUTED_ROOT_SAFETY_AND_PROGRESS_REQUIRED",
                      peer=dict(run_id=contract["run_id"]),plan=F.default_plan(R),http=dict(started_ns=111))
        return result, before, after

    def readiness_case(self, contract):
        pressure,before,after=self.endpoints(contract)
        origin=263387861581893
        def capture(template,phase,start,end,height,sequence,ready=True):
            value=copy.deepcopy(template)
            value.update(phase=phase,started_ns=start,finished_ns=end)
            for row in value["nodes"]:
                row.update(started_ns=start,finished_ns=end)
                row["health"].update(height=height,durable_sequence=sequence,state_hash_hex=str(height%10)*64)
            value["nodes"][7]["health"]["ready"]=ready
            return value
        before=capture(before,"preoffer_before_attack",origin,263388117912501,3,21)
        pressure["http"]["started_ns"]=263389000000000  # Disposable test phase origin.
        bad=capture(before,"periodic",263474175153002,263474449928801,9,61,False)
        bad["nodes"][7].update(started_ns=263474362779297,finished_ns=263474429416750)
        recovered=capture(before,"periodic",263476451685738,263476719414870,9,61)
        recovered["nodes"][7].update(started_ns=263476632455831,finished_ns=263476697889488)
        after=capture(after,"final",263507457805949,263507724808183,11,65)
        return pressure,before,after,[bad,recovered]

    def test_observed_periodic_false_ready_preserves_unknown_cause_and_finite_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,contract=self.configured_contract(Path(tmp))
            pressure,before,after,samples=self.readiness_case(contract)
            original=copy.deepcopy(samples)
            actual=F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=samples)
            self.assertEqual(samples,original)
            readiness=actual["readiness"];self.assertEqual(readiness["phase_seconds"],600)
            self.assertIn("NOT_CONTINUOUS",readiness["scope"])
            rows=readiness["unready_observations"];self.assertEqual(len(rows),1)
            row=rows[0];self.assertEqual((row["operator_index"],row["ready"],row["signing_halted"],row["cause"]),(7,False,False,"UNKNOWN"))
            self.assertEqual(row["node_row_sha256"],F.hashlib.sha256(F.encoded(samples[0]["nodes"][7])).hexdigest())
            self.assertEqual(row["recovery_node_row_sha256"],F.hashlib.sha256(F.encoded(samples[1]["nodes"][7])).hexdigest())
            self.assertEqual(row["recovery_elapsed_upper_ns"],263476697889488-263474362779297)

    def test_consecutive_false_samples_each_require_the_later_actual_ready_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,contract=self.configured_contract(Path(tmp))
            pressure,before,after,samples=self.readiness_case(contract)
            second=copy.deepcopy(samples[1]);second["nodes"][7]["health"]["ready"]=False
            samples=[samples[0],second]
            actual=F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=samples)
            self.assertEqual(len(actual["readiness"]["unready_observations"]),2)
            self.assertTrue(all(row["recovery_finished_ns"]==after["nodes"][7]["finished_ns"]
                                for row in actual["readiness"]["unready_observations"]))

    def test_readiness_absolute_phase_deadline_includes_boundary_and_refuses_one_ns_late(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,contract=self.configured_contract(Path(tmp))
            pressure,before,after,samples=self.readiness_case(contract)
            deadline=pressure["http"]["started_ns"]+600*F.NS
            recovered=samples[1];recovered.update(started_ns=deadline-100,finished_ns=deadline)
            for row in recovered["nodes"]:row.update(started_ns=deadline-100,finished_ns=deadline)
            after.update(started_ns=deadline+100,finished_ns=deadline+200)
            for row in after["nodes"]:row.update(started_ns=deadline+100,finished_ns=deadline+200)
            F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=samples)
            late=copy.deepcopy(recovered);late["finished_ns"]+=1;late["nodes"][7]["finished_ns"]+=1
            with self.assertRaisesRegex(F.Failure,"^NSR_FAULT_BOUND_READINESS_RECOVERY_DEADLINE$"):
                F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=[samples[0],late])

    def test_periodic_readiness_never_waives_endpoint_halt_unknown_or_generation_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,contract=self.configured_contract(Path(tmp))
            pressure,before,after,samples=self.readiness_case(contract)
            for mutate in (lambda row:row["health"].update(signing_halted=True),
                           lambda row:row["health"].pop("signing_halted"),
                           lambda row:row["health"].update(signing_halted=0),
                           lambda row:row["health"].pop("ready"),
                           lambda row:row["health"].update(ready=0),
                           lambda row:row["generation"].update(start_ticks=2),
                           lambda row:row["health"].update(config_hash_hex="0"*64),
                           lambda row:row["health"].update(height=2),
                           lambda row:row["health"].update(durable_sequence=20),
                           lambda row:row["metrics"]["verification"].pop("queued"),
                           lambda row:row.update(errors=["METRIC_ENDPOINT_UNAVAILABLE"])):
                bad=copy.deepcopy(samples);mutate(bad[0]["nodes"][7])
                with self.assertRaises(F.Failure):
                    F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=bad)
            for endpoint in (before,after):
                bad=copy.deepcopy(endpoint);bad["nodes"][7]["health"]["ready"]=False
                with self.assertRaises(F.Failure):
                    F.assess_native_pressure(pressure,contract=contract,baseline=bad if endpoint is before else before,
                                            final=bad if endpoint is after else after,samples=samples)
            incomplete=copy.deepcopy(samples);incomplete[1]["complete"]=False
            with self.assertRaises(F.Failure):
                F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=incomplete)

    def test_readiness_missing_budget_bad_clocks_unrecovered_and_unknown_gap_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,contract=self.configured_contract(Path(tmp))
            pressure,before,after,samples=self.readiness_case(contract)
            for mutate in (lambda result:result.pop("plan"),lambda result:result["plan"]["http"].update(phase_seconds=True),
                           lambda result:result["plan"]["http"].update(phase_seconds=601),
                           lambda result:result["http"].update(started_ns=False)):
                bad=copy.deepcopy(pressure);mutate(bad)
                with self.assertRaises(F.Failure):
                    F.assess_native_pressure(bad,contract=contract,baseline=before,final=after,samples=samples)
            for mutate in (lambda value:value.pop("started_ns"),lambda value:value.update(started_ns=True),
                           lambda value:value["nodes"][7].update(finished_ns=value["finished_ns"]+1),
                           lambda value:value["nodes"][7].update(started_ns=value["started_ns"]-1),
                           lambda value:value.update(phase="before_attack")):
                bad=copy.deepcopy(samples);mutate(bad[0])
                with self.assertRaises(F.Failure):
                    F.assess_native_pressure(pressure,contract=contract,baseline=before,final=after,samples=bad)
            late=copy.deepcopy(after);deadline=pressure["http"]["started_ns"]+600*F.NS
            late.update(started_ns=deadline+100,finished_ns=deadline+200)
            for row in late["nodes"]:row.update(started_ns=deadline+100,finished_ns=deadline+200)
            with self.assertRaises(F.Failure):
                F.assess_native_pressure(pressure,contract=contract,baseline=before,final=late,samples=[samples[0]])
            gap=copy.deepcopy(after);gap.update(started_ns=before["finished_ns"]+600*F.NS+1,
                                               finished_ns=before["finished_ns"]+600*F.NS+2)
            for row in gap["nodes"]:row.update(started_ns=gap["started_ns"],finished_ns=gap["finished_ns"])
            with self.assertRaisesRegex(F.Failure,"^NSR_FAULT_BOUND_SAMPLE_CLOCK_ORDER$"):
                F.assess_native_pressure(pressure,contract=contract,baseline=before,final=gap,samples=[])

    def test_current_cache_and_retained_caps_accept_inclusive_boundary_in_both_profiles(self):
        for profile, settings in (("production", {}), ("small", dict(pending=8, per_peer=2, workers=1))):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                _, contract = self.configured_contract(Path(tmp), profile, **settings)
                pressure, before, after = self.endpoints(contract)
                bound = contract["nodes"][0]
                verification = after["nodes"][0]["metrics"]["verification"]
                verification.update(cache_items=2048, cache_bytes=64*1024**2,
                    inflight=64, waiters=128, waiter_bytes=128*(65536+128),
                    retained_bytes=64*1024**2+bound["verification_workers"]*65536+128*(65536+128))
                actual = F.assess_native_pressure(pressure, contract=contract, baseline=before, final=after, samples=[])
                self.assertEqual(actual["observed_maxima"]["verification.cache_items"], 2048)
                self.assertEqual(actual["observed_maxima"]["verification.cache_bytes"], 64*1024**2)
                self.assertEqual(actual["observed_maxima"]["verification.retained_bytes"], bound["retained_limit"])
                self.assertEqual(actual["queue_waiter_between_samples"], "UNKNOWN_NO_EXPORTED_HIGHWATER")

    def test_current_cache_caps_reject_overflow_stale_runtime_limit_and_missing_gauges(self):
        for profile, settings in (("production", {}), ("small", dict(pending=8, per_peer=2, workers=1))):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                _, contract = self.configured_contract(Path(tmp), profile, **settings)
                pressure, before, after = self.endpoints(contract)
                bound = contract["nodes"][0]
                mutations = [dict(cache_items=2049), dict(cache_bytes=64*1024**2+1),
                    dict(retained_bytes=bound["retained_limit"]+1), dict(inflight=65),
                    dict(waiters=129), dict(waiter_bytes=128*(65536+128)+1),
                    dict(retained_limit=16*1024**2+bound["verification_workers"]*65536+128*(65536+128))]
                for mutation in mutations:
                    with self.subTest(mutation=mutation):
                        bad = copy.deepcopy(after)
                        bad["nodes"][0]["metrics"]["verification"].update(mutation)
                        with self.assertRaises(F.Failure):
                            F.assess_native_pressure(pressure, contract=contract, baseline=before, final=bad, samples=[])
                for missing in ("cache_items", "cache_bytes", "retained_bytes", "retained_limit"):
                    with self.subTest(missing=missing):
                        bad = copy.deepcopy(after)
                        bad["nodes"][0]["metrics"]["verification"].pop(missing)
                        with self.assertRaises(F.Failure):
                            F.assess_native_pressure(pressure, contract=contract, baseline=before, final=bad, samples=[])

    def test_native_bounds_require_config_agreement_health_generations_and_cold_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, contract = self.configured_contract(Path(tmp))
            pressure, before, after = self.endpoints(contract)
            actual = F.assess_native_pressure(pressure, contract=contract, baseline=before, final=after, samples=[])
            self.assertEqual(actual["verifier_counter_deltas"]["proof_checks"], 9)
            self.assertEqual(actual["queue_waiter_between_samples"], "UNKNOWN_NO_EXPORTED_HIGHWATER")
            mutations = [lambda row:row["metrics"]["network_admission"].update(queued_bytes_peak=512*1024**2+1),
                lambda row:row["metrics"]["network_admission"].update(per_peer_requests_peak=33),
                lambda row:row["metrics"]["network_admission"].update(admitted_requests_limit=1),
                lambda row:row["metrics"]["verification_work_pool"].update(active_peak=5),
                lambda row:row["metrics"]["verification"].update(waiters=129),
                lambda row:row["metrics"]["verification"].pop("queued"),
                lambda row:row["health"].update(signing_halted=True),
                lambda row:row["health"].update(height=1),
                lambda row:row["generation"].update(start_ticks=2)]
            for mutate in mutations:
                bad = copy.deepcopy(after); mutate(bad["nodes"][0])
                with self.assertRaises(F.Failure):
                    F.assess_native_pressure(pressure, contract=contract, baseline=before, final=bad, samples=[])
            zero = copy.deepcopy(after)
            for row in zero["nodes"]: row["metrics"]["verification"]["proof_checks"] = 1
            with self.assertRaises(F.Failure):
                F.assess_native_pressure(pressure, contract=contract, baseline=before, final=zero, samples=[])

    def test_native_bound_unknown_partial_sample_or_peak_rewind_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, contract = self.configured_contract(Path(tmp))
            pressure, before, after = self.endpoints(contract)
            bad = copy.deepcopy(before); bad.update(started_ns=150, finished_ns=160, complete=False)
            with self.assertRaises(F.Failure):
                F.assess_native_pressure(pressure, contract=contract, baseline=before, final=after, samples=[bad])
            after["nodes"][0]["metrics"]["network_admission"]["read_streams_peak"] = 0
            with self.assertRaises(F.Failure):
                F.assess_native_pressure(pressure, contract=contract, baseline=before, final=after, samples=[])

    def honest_trace(self):
        trace = dict(schema="cec-concurrent-load-trace-v5", mode="cec", kind="real_wallet", state="PASS",
            clock_bridge=dict(clock_name="CLOCK_MONOTONIC", monotonic_before_ns=1000, monotonic_after_ns=1000,
                rust_relative_marker_ns=0, bracket_width_ns=0,
                boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                time_namespace_inode=F.os.stat("/proc/self/ns/time").st_ino),
            actions=[dict(index=1, tx_id_hex="a"*64, outcome="PASS", deadline_ns=300,
                http={"0":dict(attempt=0, started_ns=45)},
                marks=dict(pc_strictly_verified=50, native_recipient_verified=60,
                           checkpoint_inclusion_verified=200, target_notes_spendable=250),
                phases=[dict(kind="native_receipt_verify_and_encrypted_sync", code="VERIFIED", started_ns=50, finished_ns=60)])])
        pressure = dict(peer=self.semantic_peer(), peer_launch_before_ns=1000, peer_launch_after_ns=1010,
            peer_markers=[dict(elapsed_ns=20, observed_ns=1040)],
            http=dict(attempts=[dict(sent_bytes=1, first_written_ns=1040, finish_ns=1100)]))
        return pressure, trace

    def test_honest_native_receipt_verification_and_bounded_drain_census(self):
        pressure, trace = self.honest_trace()
        result = F.assess_honest_progress(pressure, trace, expected_honest=1, drain_deadline_ns=1300)
        self.assertEqual(result["genuine_receipt_verifier_phases_under_prefix_and_proof_schedule"], 1)
        self.assertEqual(result["milestone_populations"]["target_notes_spendable"]["bounded_drain"], 1)
        self.assertEqual(result["dependent_respend_under_attack"], "NOT_RUN")

    def test_honest_dispatch_alone_cannot_replace_native_phase_or_deadline(self):
        pressure, trace = self.honest_trace()
        for mutate in (lambda value:value["actions"][0].update(phases=[]),
                       lambda value:value["actions"][0]["phases"][0].update(started_ns=210, finished_ns=220),
                       lambda value:value["actions"][0]["marks"].update(checkpoint_inclusion_verified=220),
                       lambda value:value["actions"][0]["marks"].update(target_notes_spendable=301),
                       lambda value:value.update(kind="consensus_only")):
            bad = copy.deepcopy(trace); mutate(bad)
            with self.assertRaises(F.Failure):
                F.assess_honest_progress(pressure, bad, expected_honest=1, drain_deadline_ns=1300)
        with self.assertRaises(F.Failure):
            F.assess_honest_progress(pressure, trace, expected_honest=1, drain_deadline_ns=1249)

    def test_honest_dispatch_and_native_verification_must_join_the_same_action(self):
        pressure, trace = self.honest_trace()
        second = copy.deepcopy(trace["actions"][0]); second.update(index=2, tx_id_hex="b"*64)
        trace["actions"].append(second)
        trace["actions"][0]["http"]["0"]["started_ns"] = 15
        second["phases"][0].update(started_ns=210, finished_ns=220)
        with self.assertRaises(F.Failure):
            F.assess_honest_progress(pressure, trace, expected_honest=2, drain_deadline_ns=1300)

    def test_overlap_uses_actual_writes_and_inner_exec_brackets(self):
        r = dict(peer=self.peer(), peer_launch_before_ns=1000, peer_launch_after_ns=1010,
                 peer_markers=[dict(elapsed_ns=20, observed_ns=1040)],
                 http=dict(attempts=[dict(sent_bytes=1, first_written_ns=1040, finish_ns=1100)]))
        F.assess_overlap(r, [1050])
        F.assess_overlap(r, [dict(lower_ns=1045, upper_ns=1095)])
        # A midpoint inside the window cannot prove the entire uncertain
        # driver-origin bracket overlaps an actual pressure interval.
        with self.assertRaises(F.Failure):
            F.assess_overlap(r, [dict(lower_ns=1035, upper_ns=1065)])
        with self.assertRaises(F.Failure):
            F.assess_overlap(r, [dict(lower_ns=1095, upper_ns=1105)])
        # Offered-before-write or merely between process launches is insufficient.
        for clock in (1015, 1110, 1210):
            with self.assertRaises(F.Failure): F.assess_overlap(r, [clock])

    def test_delayed_helper_origin_cannot_use_early_popen_return(self):
        # Popen returns early, but helper loads its plan/key and only later
        # begins its elapsed clock. Old launch-after math invented overlap.
        r = dict(peer=self.peer(), peer_launch_before_ns=1000, peer_launch_after_ns=1010,
                 peer_markers=[dict(elapsed_ns=20, observed_ns=2000)],
                 http=dict(attempts=[dict(sent_bytes=1, first_written_ns=1040, finish_ns=1100)]))
        with self.assertRaises(F.Failure): F.assess_overlap(r, [1050])
        # Even a plausible marker must join the actual final flushed outcome.
        r["peer_markers"][0]["elapsed_ns"] = 19
        with self.assertRaises(F.Failure): F.assess_overlap(r, [1050])

    def test_empty_new_heads_preserve_economics_but_same_head_hash_must_match(self):
        before = dict(status="PASS", validators=9, height=2, verified=dict(
            root_hex="a", tree_size=2, spent_count=1, issued_atomic="10", burned_atomic="1", state_hash_hex="old"))
        after = {**before, "height": 3, "verified": {**before["verified"], "state_hash_hex": "new"}}
        self.assertEqual(F.compare_replay(before, after, [b"a"]*9, [b"a"]*9)["additional_empty_heads"], 1)
        after["verified"]["spent_count"] = 2
        with self.assertRaises(F.Failure): F.compare_replay(before, after, [b"a"]*9, [b"a"]*9)
        with self.assertRaises(F.Failure): F.compare_replay(before, before, [b"a"]*9, [b"b"]*9)
        same = {**before, "verified": {**before["verified"], "state_hash_hex": "wrong"}}
        with self.assertRaises(F.Failure): F.compare_replay(before, same, [b"a"]*9, [b"a"]*9)

    def test_fingerprint_requires_stopped_complete_state_and_detects_changed_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(9):
                for kind in ("cec-data", "native-guard", "identity"):
                    path = root/"validators"/("v%03d" % index)/kind
                    path.mkdir(parents=True); (path/"state").write_bytes(b"old")
            run = types.SimpleNamespace(path=root, manifest={"run_id": "b"*32,
                "validators": [dict(operator_id="v%03d" % i) for i in range(9)]}, manifest_hash="a"*64,
                                        processes=lambda: [], check_process=lambda _: False)
            first = F.fingerprint(run)
            (root/"validators/v000/cec-data/state").write_bytes(b"new")
            self.assertNotEqual(first, F.fingerprint(run))
            (root/"validators/v000/cec-data/link").symlink_to(root/"validators/v000/cec-data/state")
            with self.assertRaises(F.Failure): F.fingerprint(run)

    def test_unavailable_fault_is_explicit_not_success(self):
        for name in ("collector_loss", "retained_conflict", "missing_signing_history"):
            self.assertEqual(F.unimplemented_lifecycle(name)["status"], "NOT_RUN")

    def test_restart_stopped_callback_precedes_fingerprint_and_new_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); evidence=root/"restart"; evidence.mkdir()
            calls=[]
            before=dict(status="PASS",validators=9,height=1,verified=dict(
                root_hex="a",tree_size=1,spent_count=0,issued_atomic="1",burned_atomic="0",state_hash_hex="x"))
            run=Mock(path=root);run.verify.side_effect=[before,before]
            run.stop.side_effect=lambda: calls.append("stop") or dict(status="STOPPED")
            run.start.side_effect=lambda: calls.append("start") or dict(ready=True)
            helper=Mock();helper.recheck_prefix.return_value=[b"a"]*9
            with patch.object(F,"fingerprint",side_effect=lambda _:calls.append("fingerprint") or dict(fingerprint_sha256="a"*64)):
                F.restart_original_state(None,run,evidence,helpers=helper,end_stopped=False,
                    stopped_before_restart=lambda _:calls.append("private-audit"),
                    generation_started=lambda:calls.append("baseline"),
                    generation_finished=lambda:calls.append("final"))
            self.assertEqual(calls,["stop","private-audit","fingerprint","fingerprint","start","baseline","final"])

    def test_new_private_evidence_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"result.json"
            F.write(path, {"status": "FAIL_RETAINED"})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError): F.write(path, {})

    def test_receipt_framing_extracts_only_exact_context_and_never_certifies_crypto(self):
        p = bytearray(b"a"*9257)
        p[106:114] = (1).to_bytes(8, "little")
        run = types.SimpleNamespace(manifest=dict(mode="cec", validators=[{}]*9,
            network_id_hex=bytes(p[2:34]).hex(), config_hash_hex=bytes(p[34:66]).hex(),
            profile_id_hex=bytes(p[66:98]).hex()))
        p = bytes(p); tx = R.transaction_id(p)
        raw = b"".join(F.struct.pack("<I", len(part))+part for part in (p, b"test-reserve", b"test-publish"))
        self.assertEqual(F.receipt_payment(raw, run, R, tx), p)
        for bad in (raw+b"x", raw[:-1], b"\xff\xff\xff\xff"+raw[4:]):
            with self.assertRaises(F.Failure): F.receipt_payment(bad, run, R, tx)
        with self.assertRaises(F.Failure): F.receipt_payment(raw, run, R, "b"*64)

    def test_held_read_bounds_and_private_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); p = root/"private"; p.write_bytes(b"abc"); p.chmod(0o600)
            self.assertEqual(F.read_bytes(p, 3, private=True), b"abc")
            with self.assertRaises(F.Failure): F.read_bytes(p, 2, private=True)
            p.chmod(0o644)
            with self.assertRaises(F.Failure): F.read_bytes(p, 3, private=True)
            link = root/"link"; link.symlink_to(p)
            with self.assertRaises(F.Failure): F.read_bytes(link, 3)

    def outage_run(self, root):
        rows = [dict(operator="v%03d" % index, kind=kind, pid=100+index*2+j,
                     start_ticks="1", boot_id="disposable-test-boot", terminal=None)
                for index in range(9) for j, kind in enumerate(("engine", "node"))]
        def terminate(row): row["terminal"] = "STOPPED"
        return types.SimpleNamespace(path=root, manifest=dict(mode="cec", run_id="b"*32,
            validators=[dict(operator_id="v%03d" % i, api_address="127.0.0.1:%d" % (1000+i)) for i in range(9)]),
            manifest_hash="a"*64, processes=lambda: rows,
            latest=lambda rs, operator, kind: next(row for row in rs if row["operator"] == operator and row["kind"] == kind),
            check_process=lambda row: row["terminal"] is None, terminate=Mock(side_effect=terminate),
            guard_stopped=Mock(), save_processes=Mock(), start=Mock(return_value=dict(ready=True)),
            binary=lambda _: "/synthetic/no-execution-wallet")

    def test_outage_stops_engine_before_node_preserves_q7_and_records_failures(self):
        run = self.outage_run(Path("/unused"))
        result = F.stop_exact_validators(run, [0, 8])
        self.assertEqual(result["survivors"], 7); self.assertEqual(result["quorum"], 7)
        self.assertEqual([call.args[0]["kind"] for call in run.terminate.call_args_list],
                         ["engine", "engine", "node", "node"])
        for bad in ([0, 0], [True], [0, 1, 2], [8, 0]):
            with self.assertRaises(F.Failure): F.stop_exact_validators(run, bad)
        run = self.outage_run(Path("/unused")); run.terminate.side_effect = RuntimeError("private sentinel")
        with self.assertRaises(RuntimeError): F.stop_exact_validators(run, [0])
        run.save_processes.assert_called_once()

    def test_collector_loss_requires_actual_precheckpoint_receipt_and_exact_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); run = self.outage_run(root)
            statuses = iter([dict(status="FINAL_NOT_YET_SPENDABLE"),
                             dict(status="FINAL_NOT_YET_SPENDABLE"),
                             dict(status="CHECKPOINTED", checkpoint_height=3)])
            heights = iter([1, 2])
            lab = types.SimpleNamespace(request=lambda _address, body, **_: (
                dict(height=next(heights)) if body["operation"] == "get_health" else next(statuses)))
            tx = "c"*64
            values = [dict(address="private-disposable-address"),
                dict(tx_id_hex=tx, admission_reported=True, retry_exact_bytes=True),
                dict(receipt_independently_verified=True, state="FINAL_NOT_YET_SPENDABLE"),
                dict(receipt_independently_verified=True),
                dict(tx_id_hex=tx, admission_reported=True, retry_exact_bytes=True),
                dict(state="INDEPENDENT_SCAN_COMPLETE")]
            with patch.object(F, "lifecycle_directory", return_value=root), \
                 patch.object(F, "wallet_config", return_value=root/"mock-config"), \
                 patch.object(F, "wallet_command", side_effect=values), \
                 patch.object(F, "fetch_receipt", return_value=(b"opaque-synthetic", b"exact-private-payment")), \
                 patch.object(F, "observe_loss_survivor_prefixes", return_value=dict(status="CAPTURED_REQUIRES_QUALIFIED_SUPERVISED_STRICT_REPLAY")):
                result = F.collector_loss(lab, run, root, commands=None, reliability=R, helpers=Mock(),
                    sender_wallet="loss-s", recipient_wallet="loss-r", amount_atomic=30)
            self.assertEqual(result["status"], "CAPTURED_COLLECTOR_LOSS_RETRIEVAL_POSTCHECKPOINT_RETRY_REQUIRES_PREFIX_REPLAY")
            run.start.assert_called_once()
            self.assertEqual(result["exact_once"], "ROOT_SIGNED_REPLAY_ORACLE_REQUIRED")

    def test_collector_loss_never_relabels_already_checkpointed_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); run = self.outage_run(root); heights = iter([1, 2]); tx = "c"*64
            lab = types.SimpleNamespace(request=lambda _address, body, **_: (
                dict(height=next(heights)) if body["operation"] == "get_health" else dict(status="CHECKPOINTED")))
            with patch.object(F, "lifecycle_directory", return_value=root), \
                 patch.object(F, "wallet_config", return_value=root/"mock-config"), \
                 patch.object(F, "wallet_command", side_effect=[dict(address="private"),
                      dict(tx_id_hex=tx, admission_reported=True, retry_exact_bytes=True)]), \
                 self.assertRaisesRegex(F.Failure, "NSR_FAULT_LOSS_ALREADY_CHECKPOINTED"):
                F.collector_loss(lab, run, root, commands=None, reliability=R, helpers=Mock(),
                    sender_wallet="loss-s", recipient_wallet="loss-r", amount_atomic=30)
            run.terminate.assert_not_called(); run.start.assert_not_called()
            self.assertEqual(F.read_json(root/"collector-loss.json")["status"], "FAIL_RETAINED")

    def test_missing_history_is_terminal_preserved_quarantine_and_direct_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); evidence = root/"evidence"; evidence.mkdir()
            target = root/"validators/v008/native-guard/journal.bin"; target.parent.mkdir(parents=True)
            target.write_bytes(b"original-unique-private-history"); target.chmod(0o600)
            relative = str(target.relative_to(root)); original = dict(files={relative:dict(sha256=F.digest(target)),
                      "other-private-state":dict(sha256="b"*64)}, fingerprint_sha256="a"*64)
            damaged = dict(files={"other-private-state":dict(sha256="b"*64)})
            run = self.outage_run(root)
            for row in run.processes(): row["terminal"] = "STOPPED"
            run.manifest["validators"][8]["native_guard_directory"] = "validators/v008/native-guard"
            run.native_preflight = Mock(side_effect=[dict(height=2), FileNotFoundError()])
            run.launch_arguments = lambda *_: ["/synthetic/pinned-guard", "start"]
            command_dir = root/"commands"; label = command_dir/"missing-native-history-refusal"; label.mkdir(parents=True)
            for name, raw in (("stdout", b""), ("stderr", b"native guard failed closed: guarded native provider failed\n")):
                p = label/name; p.write_bytes(raw); p.chmod(0o600)
            commands = types.SimpleNamespace(directory=command_dir,
                run=Mock(return_value=dict(exit_code=1, timed_out=False)))
            with patch.object(F, "lifecycle_directory", return_value=evidence), \
                 patch.object(F, "fingerprint", side_effect=[original, damaged, damaged]):
                result = F.missing_native_history_refusal(types.SimpleNamespace(LabError=RuntimeError),
                    run, evidence, commands=commands)
            self.assertEqual(result["status"], "PASS_MISSING_NATIVE_HISTORY_REFUSAL")
            self.assertFalse(target.exists())
            self.assertEqual((evidence/"retained-original-native-journal-private.bin").read_bytes(),
                             b"original-unique-private-history")
            self.assertEqual(F.read_json(root/"NSR-DAMAGED-LINEAGE.json")["policy"], "NEVER_RESTORE_OR_RESUME_FOR_SIGNING")
            run.start.assert_not_called()

    def invalid_invocation(self):
        summary = {key: 0 for key in F.FIXTURE_SUMMARY}
        summary.update(schema="cec-nsr-reliability-fixture-summary-v1", state="PASS", action="stopped_invalid",
            operators_examined=9, signed_replays=9, invalid_transactions=1,
            cf_rows_examined=9*len(F.FORENSIC_FAMILIES), original_validator_state_unchanged=True, restart_comparison=False)
        rows = [dict(operator="v%03d" % index,
            families=[dict(family=family, rows_examined=1, matched_rows=0, complete=True)
                      for family in sorted(F.FORENSIC_FAMILIES)],
            history_authorization_bytes_examined=128, history_authorization_matches=0,
            history_authorization_record_count=3, trusted_minimum_durable_sequence=3,
            verified_durable_sequence=3, full_guard_image_matches=True, guard_image_rows_examined=17,
            original_files_unchanged=True, native_invalid_inclusions=0, verified_height=3,
            state_hash_hex="a"*64) for index in range(9)]
        return dict(status="EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE", action="stopped_invalid",
                    summary=summary, data=dict(operators=rows, invalid_tx_ids_hex=["b"*64]))

    def test_stopped_invalid_requires_complete_private_census_and_nine_signed_replays(self):
        run = self.outage_run(Path("/unused"))
        floors = {row["operator_id"]: 3 for row in run.manifest["validators"]}
        invocation = self.invalid_invocation()
        self.assertTrue(F.assess_invalid_fixture(invocation, run, ["b"*64], 3, floors)["private_authorizations_absent"])
        # Unknown/missing rows and merely absent API artifacts cannot prove a
        # complete private authorization census or a successful signed replay.
        for key, value in (("history_authorization_matches", None), ("verified_height", 2),
                           ("native_invalid_inclusions", 1), ("original_files_unchanged", False)):
            bad = self.invalid_invocation(); bad["data"]["operators"][0][key] = value
            with self.assertRaises(F.Failure): F.assess_invalid_fixture(bad, run, ["b"*64], 3, floors)
        bad = self.invalid_invocation(); bad["data"]["operators"][0]["families"].pop()
        with self.assertRaises(F.Failure): F.assess_invalid_fixture(bad, run, ["b"*64], 3, floors)
        bad = self.invalid_invocation(); bad["summary"]["signed_replays"] = 8
        with self.assertRaises(F.Failure): F.assess_invalid_fixture(bad, run, ["b"*64], 3, floors)
        bad = self.invalid_invocation(); bad["data"]["operators"][1]["state_hash_hex"] = "c"*64
        with self.assertRaises(F.Failure): F.assess_invalid_fixture(bad, run, ["b"*64], 3, floors)

    def invalid_consumer_inputs(self, root):
        history=root/'evidence/history';history.mkdir(parents=True)
        run=self.outage_run(root);helpers=Mock();reliability=Mock()
        reliability.transaction_id.return_value='b'*64
        verified=dict(status='PASS',validators=9,height=3,evidence='evidence/history')
        return run,helpers,verified,dict(repository=root,store=Mock(),images={},commands=Mock(),
            reliability=reliability,helpers=helpers,phase=dict(rejected_tx_ids={'invalid_proof':'b'*64}),
            invalid_payments={'invalid_proof':b'x'*193},verified_replay=verified,
            minimum_durable_sequences={},output_directory=root/'census')

    def test_stopped_invalid_requires_explicit_successful_stopped_layout_authentication(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp);run,helpers,verified,kwargs=self.invalid_consumer_inputs(root)
            verified.update(scope='STRICT_STOPPED_PUBLIC_REPLAY; UNCHANGED_CEC_CENSUS_REQUIRED',capture_job={})
            with patch.object(F,'lifecycle_directory',return_value=root),patch.object(F,'validate_durable_floors'), \
                 patch.object(F,'context'),patch.object(F,'fingerprint',return_value=dict(files={},fingerprint_sha256='a'*64)):
                with self.assertRaisesRegex(F.Failure,'^NSR_FAULT_INVALID_STOPPED_REPLAY_AUTHENTICATOR_REQUIRED$'):
                    F.stopped_invalid(None,run,root,**kwargs)
                with self.assertRaisesRegex(F.Failure,'^NSR_FAULT_INVALID_STOPPED_REPLAY_AUTHENTICATION$'):
                    F.stopped_invalid(None,run,root,**kwargs,stopped_replay_authenticator=lambda value:True)
                callback=Mock(return_value=verified)
                with patch.object(F,'invoke_fixture',side_effect=RuntimeError('STOP_AFTER_AUTH'))as fixture:
                    with self.assertRaisesRegex(RuntimeError,'^STOP_AFTER_AUTH$'):
                        F.stopped_invalid(None,run,root,**kwargs,stopped_replay_authenticator=callback)
                    fixture.assert_called_once();callback.assert_called_once_with(verified)
            helpers.recheck_prefix.assert_not_called()

    def test_stopped_invalid_preserves_online_recheck_and_forbids_callback_alias(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp);run,helpers,verified,kwargs=self.invalid_consumer_inputs(root)
            with patch.object(F,'lifecycle_directory',return_value=root),patch.object(F,'validate_durable_floors'), \
                 patch.object(F,'context'),patch.object(F,'fingerprint',return_value=dict(files={},fingerprint_sha256='a'*64)):
                with self.assertRaisesRegex(F.Failure,'^NSR_FAULT_INVALID_ONLINE_REPLAY_AUTHENTICATOR$'):
                    F.stopped_invalid(None,run,root,**kwargs,stopped_replay_authenticator=lambda value:value)
                helpers.recheck_prefix.assert_not_called()
                with patch.object(F,'invoke_fixture',side_effect=RuntimeError('STOP_AFTER_AUTH')):
                    with self.assertRaisesRegex(RuntimeError,'^STOP_AFTER_AUTH$'):
                        F.stopped_invalid(None,run,root,**kwargs)
            helpers.recheck_prefix.assert_called_once_with(None,run,3,verified)

    def test_audits_require_all_nine_source_bound_floors_without_unknown_or_zero(self):
        run = self.outage_run(Path("/unused"))
        floors = {row["operator_id"]: 3 for row in run.manifest["validators"]}
        for action in ("stopped_valid", "stopped_invalid", "conflict_audit"):
            F.validate_durable_floors(run, action, dict(minimum_durable_sequences=floors))
            invalid = [None, {}, {key:value for key,value in floors.items() if key != "v008"},
                       {**floors, "unknown-operator":3}]
            invalid += [{**floors, "v008":value} for value in (None, False, 0, -1, 2**64)]
            for wrong in invalid:
                with self.assertRaises(F.Failure):
                    F.validate_durable_floors(run, action, dict(minimum_durable_sequences=wrong))
            with self.assertRaises(F.Failure): F.validate_durable_floors(run, action, {})
        for action in ("conflict_prepare", "conflict_seed"):
            F.validate_durable_floors(run, action, {})
            with self.assertRaises(F.Failure):
                F.validate_durable_floors(run, action, dict(minimum_durable_sequences=floors))

    def test_invalid_audit_rejects_truncated_guard_replay_and_unknown_full_image(self):
        run = self.outage_run(Path("/unused"))
        floors = {row["operator_id"]: 3 for row in run.manifest["validators"]}
        for key, value in (("trusted_minimum_durable_sequence", 2),
                           ("verified_durable_sequence", 2), ("verified_durable_sequence", None),
                           ("history_authorization_record_count", None),
                           ("full_guard_image_matches", False), ("full_guard_image_matches", None),
                           ("guard_image_rows_examined", 0)):
            bad = self.invalid_invocation(); bad["data"]["operators"][0][key] = value
            with self.assertRaises(F.Failure):
                F.assess_invalid_fixture(bad, run, ["b"*64], 3, floors)

    def test_native_roster_accepts_actual_equal_power_ten_and_refuses_changed_weight(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); root.chmod(0o700); pins = {}
            values = {"network-descriptor.json":dict(roster=[dict(cec_public_key_hex="%064x" % i) for i in range(9)]),
                      "engine-genesis.json":dict(validators=[dict(power="10") for _ in range(9)])}
            for name, value in values.items():
                F.write(root/name, value); pins[name] = F.digest(root/name)
            run = self.outage_run(root); run.manifest["immutable_files_sha256"] = pins
            self.assertEqual(F.lifecycle_directory(run, root), root)
            values["engine-genesis.json"]["validators"][0]["power"] = "20"
            path = root/"engine-genesis.json"; path.write_bytes(F.encoded(values["engine-genesis.json"]))
            pins["engine-genesis.json"] = F.digest(path)
            with self.assertRaises(F.Failure): F.lifecycle_directory(run, root)

    def test_conflict_stages_do_not_promote_preparation_or_partial_votes_to_native_success(self):
        summary = {key: 0 for key in F.FIXTURE_SUMMARY}
        summary.update(schema="cec-nsr-reliability-fixture-summary-v1", state="PREPARED", action="conflict_prepare",
            genuine_payment_count=2, overlap_count=1, losing_nonoverlap_nullifiers=1,
            original_validator_state_unchanged=False, restart_comparison=False)
        F.validate_fixture_summary(summary, "conflict_prepare", {})
        with self.assertRaises(F.Failure):
            F.validate_fixture_summary({**summary, "native_winner_inclusions": 1}, "conflict_prepare", {})
        seed = {**summary, "state":"SEEDED", "action":"conflict_seed", "genuine_payment_count":1,
                "operators_examined":2, "partial_reserve_votes":2}
        F.validate_fixture_summary(seed, "conflict_seed", dict(operators=["v000", "v001"]))
        with self.assertRaises(F.Failure): F.validate_fixture_summary(seed, "conflict_seed", dict(operators=["v000"]))
        audit = {**summary, "state":"PASS", "action":"conflict_audit", "operators_examined":9,
                 "signed_replays":9, "native_winner_inclusions":9, "original_validator_state_unchanged":True}
        F.validate_fixture_summary(audit, "conflict_audit", {})
        with self.assertRaises(F.Failure): F.validate_fixture_summary(audit, "conflict_audit", dict(audit_before={}))
        with self.assertRaises(F.Failure):
            F.validate_fixture_summary({**audit, "native_loser_inclusions":1}, "conflict_audit", {})

    def test_original_prepared_request_rejects_changed_amount_pin_and_private_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);run=types.SimpleNamespace(path=root)
            directory=root/"evidence/prepared";directory.mkdir(parents=True,mode=0o700)
            path=directory/"original-request.json";F.write(path,dict(address="original-private-address",amount=99))
            ref=dict(path=str(path),sha256=F.digest(path))
            self.assertEqual(F.original_prepared_request(run,ref,99),path)
            for bad,amount in (({**ref,"sha256":"0"*64},99),(ref,100),({**ref,"extra":True},99)):
                with self.assertRaises(F.Failure):F.original_prepared_request(run,bad,amount)
            path.chmod(0o644)
            with self.assertRaises(F.Failure):F.original_prepared_request(run,ref,99)
            path.chmod(0o600)
            outside=root/"outside-request.json";F.write(outside,dict(address="original-private-address",amount=99))
            with self.assertRaises(F.Failure):F.original_prepared_request(run,dict(path=str(outside),sha256=F.digest(outside)),99)
            alias=directory/"alias.json";alias.symlink_to(path)
            with self.assertRaises(F.Failure):F.original_prepared_request(run,dict(path=str(alias),sha256=ref["sha256"]),99)

    def test_original_prepared_request_rejects_duplicate_fields_and_bool_amount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);run=types.SimpleNamespace(path=root);directory=root/"evidence/prepared"
            directory.mkdir(parents=True,mode=0o700)
            for index,raw in enumerate((b'{"address":"first","address":"second","amount":99}',
                                        b'{"address":"original-private-address","amount":true}')):
                path=directory/(str(index)+".json");path.write_bytes(raw);path.chmod(0o600)
                with self.assertRaises(F.Failure):F.original_prepared_request(run,dict(path=str(path),sha256=F.digest(path)),99)

    def test_prepared_request_pin_failure_precedes_wallet_and_payment_offer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);directory=root/"evidence/nsr/conflict-winner";directory.mkdir(parents=True,mode=0o700)
            path=directory/"original-request.json";F.write(path,dict(address="original-private-address",amount=99))
            run=types.SimpleNamespace(path=root,manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*9))
            lab=types.SimpleNamespace(request=Mock(side_effect=AssertionError("NO_API_OFFER")))
            with patch.object(F,"lifecycle_directory",return_value=directory),patch.object(F,"context"), \
                 patch.object(F,"wallet_config",return_value=root/"config"),patch.object(F,"wallet_command") as command:
                with self.assertRaisesRegex(F.Failure,"NSR_FAULT_PREPARED_REQUEST_PIN"):
                    F.complete_prepared_payment(lab,run,directory,commands=None,reliability=R,payment=b"private-test-payment",
                        recipient_wallet="conflict-r2",amount_atomic=99,original_request=dict(path=str(path),sha256="0"*64))
                command.assert_not_called()
                lab.request.assert_not_called()

    def test_prepared_auxiliary_submits_payment_never_preformed_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); run = self.outage_run(root); payment = b"test-only-private-payment"; tx = R.transaction_id(payment)
            queries = []
            request_path = root/"evidence/original-request.json"; request_path.parent.mkdir(mode=0o700)
            F.write(request_path, dict(address="original-private-address", amount=99))
            request_ref = dict(path=str(request_path), sha256=F.digest(request_path))
            directory=root/"evidence/nsr/conflict-winner";directory.mkdir(parents=True,mode=0o700)
            def wallet_command(_commands, _run, label, _config, command, *flags):
                self.assertNotEqual(command, "address")
                if command == "receive":
                    self.assertEqual(Path(flags[flags.index("--request")+1]), request_path)
                    return dict(receipt_independently_verified=True)
                return dict(state="INDEPENDENT_SCAN_COMPLETE")
            statuses = iter([dict(status="UNKNOWN"), dict(status="FINAL_NOT_YET_SPENDABLE"),
                             dict(status="CHECKPOINTED", checkpoint_height=3)])
            def request(_address, body, **_):
                queries.append(body)
                return dict(tx_id_hex=tx, status="PENDING_UNKNOWN") if body["operation"] == "submit_payment" else next(statuses)
            lab = types.SimpleNamespace(request=request)
            with patch.object(F, "lifecycle_directory", return_value=directory), patch.object(F, "context"), \
                 patch.object(F, "wallet_config", return_value=root/"mock-config"), \
                 patch.object(F, "wallet_command", side_effect=wallet_command), \
                 patch.object(F, "fetch_receipt", return_value=(b"new-private-receipt", payment)):
                result = F.complete_prepared_payment(lab, run, directory, commands=None, reliability=R,
                    payment=payment, recipient_wallet="conflict-r", amount_atomic=99, original_request=request_ref)
            submission = next(body for body in queries if body["operation"] == "submit_payment")
            self.assertEqual(F.base64.b64decode(submission["payment_b64"]), payment)
            self.assertFalse(result["receipt_submitted"])
            self.assertEqual(result["status"], "PASS_PREPARED_AUXILIARY_FULL_PIPELINE")
            self.assertEqual(result["exact_once"], "ROOT_NINE_SIGNED_REPLAY_ORACLE_REQUIRED")

class ExactProspectiveProbes(unittest.TestCase):
    def duplicate(self):
        rows=[]
        for case,offer,terminal in (("valid_duplicate_first",10,20),("valid_duplicate_repeat",21,30)):
            rows.append(dict(case=case, offered=True, written=True, terminal="completed", code="VALID_DUPLICATE_VOTE",
                sender_offer_elapsed_ns=offer, sender_terminal_elapsed_ns=terminal,
                duplicate_observation=dict(response_type=2,tx_id_hex="a"*64,signer_index=1,
                    vote_sha256="b"*64,signature_strictly_verified=True)))
        return rows

    def test_duplicate_requires_real_strict_equal_vote_and_prior_first_completion(self):
        rows=self.duplicate()
        self.assertEqual(F.assess_peer_duplicate(rows)["unique_payments"],1)
        for mutate in (lambda x:x[1]["duplicate_observation"].update(vote_sha256="c"*64),
                       lambda x:x[0]["duplicate_observation"].update(signature_strictly_verified=False),
                       lambda x:x[1].update(sender_offer_elapsed_ns=19),
                       lambda x:x[1].update(terminal="timed_out")):
            bad=copy.deepcopy(rows);mutate(bad)
            with self.assertRaises(F.Failure): F.assess_peer_duplicate(bad)

    def test_optional_receipt_and_duplicate_are_separate_declared_peer_populations(self):
        peer=Contracts().semantic_peer(); peer["outcomes"] += self.duplicate()
        receipt=dict(request_identity="receipt0",case="invalid_receipt",offered=True,written=True,
            terminal="completed",response_observation=dict(response_type=10,error_code=17,
                semantic_rejected=True,admission_outcome=False))
        peer["outcomes"].append(receipt)
        for index,row in enumerate(peer["outcomes"]): row["request_identity"]=str(index)
        peer["counts"].update(planned=31,offered=31,written=31,completed=20)
        census=dict(planned=1,offered=1,flushed=1,processed_decoded=1,semantic_rejected=1,admission_outcomes=0,processing_unknown=0)
        peer["semantic_cases"].append(dict(case="invalid_receipt",**census))
        for key,value in census.items(): peer["semantic_counts"][key]+=value
        result=F.assess_peer(peer,"a"*64,"b"*32,31,require_semantic=True,require_duplicate=True,
            expected_semantic={"invalid_proof":(16,5),"invalid_authorization":(1,6),"invalid_receipt":(1,17)})
        self.assertEqual(result["valid_duplicate_submission"]["declared_offers"],2)
        with self.assertRaises(F.Failure): F.assess_peer(peer,"a"*64,"b"*32,31,require_semantic=True)

    def receipt_peer(self):
        peer=Contracts().semantic_peer()
        peer['outcomes'].append(dict(request_identity='receipt0',case='invalid_receipt',offered=True,written=True,
            terminal='completed',response_observation=dict(response_type=10,error_code=17,
                semantic_rejected=True,admission_outcome=False)))
        peer['counts'].update(planned=29,offered=29,written=29,completed=18)
        census=dict(planned=1,offered=1,flushed=1,processed_decoded=1,semantic_rejected=1,admission_outcomes=0,processing_unknown=0)
        peer['semantic_cases'].append(dict(case='invalid_receipt',**census))
        for key,value in census.items():peer['semantic_counts'][key]+=value
        return peer

    def test_invalid_receipt_uses_invalid_certificate17_and_rejects_invalid_fee7(self):
        expected={'invalid_proof':(16,5),'invalid_authorization':(1,6),'invalid_receipt':(1,17)}
        peer=self.receipt_peer()
        result=F.assess_peer(peer,'a'*64,'b'*32,29,require_semantic=True,expected_semantic=expected)
        self.assertEqual(result['semantic_cases']['invalid_receipt']['semantic_rejected'],1)
        self.assertEqual(result['semantic_counts']['semantic_rejected'],18)
        bad=copy.deepcopy(peer);bad['outcomes'][-1]['response_observation']['error_code']=7
        with self.assertRaisesRegex(F.Failure,'PEER_DECODED_REJECTION'):
            F.assess_peer(bad,'a'*64,'b'*32,29,require_semantic=True,expected_semantic=expected)
        with self.assertRaisesRegex(F.Failure,'SEMANTIC_DECLARED_POPULATION'):
            F.assess_peer(peer,'a'*64,'b'*32,29,require_semantic=True,
                expected_semantic={**expected,'invalid_receipt':(1,7)})

    def test_invalid_receipt_preserves_response_envelope_flags_and_completed_terminal(self):
        expected={'invalid_proof':(16,5),'invalid_authorization':(1,6),'invalid_receipt':(1,17)}
        for field,value in (('response_type',2),('error_code',True),('error_code',5),('semantic_rejected',False),
                            ('semantic_rejected',1),('admission_outcome',True),('admission_outcome',0)):
            with self.subTest(field=field,value=value):
                peer=self.receipt_peer();peer['outcomes'][-1]['response_observation'][field]=value
                with self.assertRaisesRegex(F.Failure,'PEER_DECODED_REJECTION'):
                    F.assess_peer(peer,'a'*64,'b'*32,29,require_semantic=True,expected_semantic=expected)
        for terminal in ('refused','timed_out'):
            with self.subTest(terminal=terminal):
                peer=self.receipt_peer();peer['outcomes'][-1]['terminal']=terminal
                peer['counts']['completed']-=1;peer['counts'][terminal]+=1
                with self.assertRaisesRegex(F.Failure,'PEER_DECODED_REJECTION'):
                    F.assess_peer(peer,'a'*64,'b'*32,29,require_semantic=True,expected_semantic=expected)

    def test_receipt_admission_unknown_or_counter_mismatch_cannot_supply_required_rejection(self):
        expected={'invalid_proof':(16,5),'invalid_authorization':(1,6),'invalid_receipt':(1,17)}
        for mode in ('admission','unknown','counter','case','identity'):
            with self.subTest(mode=mode):
                peer=self.receipt_peer();row=peer['outcomes'][-1]
                if mode=='admission':
                    row['response_observation'].update(error_code=13,semantic_rejected=False,admission_outcome=True)
                    for census in (peer['semantic_counts'],peer['semantic_cases'][-1]):
                        census['semantic_rejected']-=1;census['admission_outcomes']+=1
                elif mode=='unknown':
                    row['response_observation']=None;row['terminal']='timed_out';peer['counts']['completed']-=1;peer['counts']['timed_out']+=1
                    for census in (peer['semantic_counts'],peer['semantic_cases'][-1]):
                        census['processed_decoded']-=1;census['semantic_rejected']-=1;census['processing_unknown']+=1
                elif mode=='counter':peer['semantic_cases'][-1]['semantic_rejected']=0
                elif mode=='case':row['case']='unknown_receipt'
                elif mode=='identity':row['request_identity']=peer['outcomes'][0]['request_identity']
                with self.assertRaises(F.Failure):F.assess_peer(peer,'a'*64,'b'*32,29,require_semantic=True,expected_semantic=expected)

    def test_signature_mutation_preserves_exact_valid_payment_and_all_other_bytes(self):
        p=bytearray(193)
        for a,b,c in ((2,34,b"a"),(34,66,b"b"),(66,98,b"c")): p[a:b]=c*(b-a)
        p[106:114]=(1).to_bytes(8,"little");p=bytes(p);tx=R.transaction_id(p)
        context=dict(run_id="d"*32,network_id_hex=(b"a"*32).hex(),config_hash_hex=(b"b"*32).hex(),profile_id_hex=(b"c"*32).hex())
        run=types.SimpleNamespace(manifest=dict(mode="cec",validators=[{}]*9,**context))
        cert=lambda phase:bytes([phase])+bytes.fromhex(tx)+(2).to_bytes(4,"little")+b"\xff\x01"+(9).to_bytes(4,"little")+b"x"*(64*9)
        raw=b"".join(len(part).to_bytes(4,"little")+part for part in (p,cert(1),cert(2)))
        verification=dict(status="PASS",receipt_sha256=F.hashlib.sha256(raw).hexdigest(),payment_sha256=F.hashlib.sha256(p).hexdigest(),
            tx_id_hex=tx,strict_certificates_verified=True,genuine_payment_verified=True,**context)
        mutated,pin=F.mutate_receipt_signature(raw,run,R,tx,verification)
        self.assertEqual(F.receipt_payment(mutated,run,R,tx),p)
        self.assertEqual(sum(a!=b for a,b in zip(raw,mutated)),1)
        self.assertGreater(pin["offset"],4+len(p))
        verification["strict_certificates_verified"]=False
        with self.assertRaises(F.Failure): F.mutate_receipt_signature(raw,run,R,tx,verification)

    def census(self):
        return dict(schema="cec-nsr-valid-tx-census-v1",tx_id_hex="a"*64,complete=True,signed_replay_verified=True,
            run_id="b"*32,network_id_hex="c"*64,config_hash_hex="d"*64,profile_id_hex="e"*64,
            operators=[dict(operator_id="v%03d"%i,original_guard_history_verified=True,complete_families=sorted(F.FORENSIC_FAMILIES),
                rows={"b"*64:"c"*64},signing_intents={"d"*64:"e"*64},exact_receipt_counts={"f"*64:1,"0"*64:0}) for i in range(9)])

    def test_invalid_receipt_preserves_existing_rows_and_intent_not_zero_id_census(self):
        before=self.census();after=copy.deepcopy(before)
        pin=dict(tx_id_hex="a"*64,monetary_payment_unchanged=True,original_receipt_sha256="f"*64,mutated_receipt_sha256="0"*64)
        F.assess_preserved_valid_rows(before,after,run=types.SimpleNamespace(manifest={**before,"validators":[dict(operator_id="v%03d"%i) for i in range(9)]}),tx="a"*64,mutation_pin=pin)
        for mutate in (lambda x:x["operators"][0]["rows"].clear(),
                       lambda x:x["operators"][0]["signing_intents"].update({"1"*64:"2"*64}),
                       lambda x:x["operators"][0]["exact_receipt_counts"].update({"0"*64:1}),
                       lambda x:x.update(complete=False)):
            bad=copy.deepcopy(after);mutate(bad)
            with self.assertRaises(F.Failure): F.assess_preserved_valid_rows(before,bad,run=types.SimpleNamespace(manifest={**before,"validators":[dict(operator_id="v%03d"%i) for i in range(9)]}),tx="a"*64,mutation_pin=pin)
        once=dict(signed_replay_verified=True,tx_id_hex="a"*64,native_inclusions=1,applications=1,fee_occurrences=1,value_and_fee_conserved=True)
        F.assess_preserved_valid_rows(before,after,run=types.SimpleNamespace(manifest={**before,"validators":[dict(operator_id="v%03d"%i) for i in range(9)]}),tx="a"*64,exact_once=once)
        once["applications"]=2
        with self.assertRaises(F.Failure): F.assess_preserved_valid_rows(before,after,run=types.SimpleNamespace(manifest={**before,"validators":[dict(operator_id="v%03d"%i) for i in range(9)]}),tx="a"*64,exact_once=once)

    def cold(self):
        pressure,_=Contracts().honest_trace()
        generation=dict(pid=123,start_ticks=1,boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
        census=dict(schema="cec-nsr-cold-input-census-v1",run_id="b"*32,tx_id_hex="a"*64,payment_sha256="c"*64,
            complete=True,receiver_generation=generation,no_cache_or_history_reset=True,prior_offer_count=0,
            prior_verification_count=0,prior_positive_cache_count=0,generated_ns=1020,first_offer_ns=1040,
            source_bound_closed_offer_population=True,node_image_sha256="d"*64,network_id_hex="e"*64,config_hash_hex="f"*64,profile_id_hex="0"*64)
        events=dict(complete=True,run_id="b"*32,node_image_sha256="d"*64,network_id_hex="e"*64,config_hash_hex="f"*64,profile_id_hex="0"*64,receiver_generation=generation,rows=[dict(schema="cec-bench-node-events-v1",
            clock="CLOCK_MONOTONIC",process_id=123,sequence=i,monotonic_ns=t,tx_id_hex="a"*64,stage=stage,outcome=outcome)
            for i,t,stage,outcome in ((1,1045,"ADMISSION_REQUEST","STARTED"),(2,1050,"COLD_VERIFICATION","STARTED"),(3,1060,"COLD_VERIFICATION","SUCCESS"))])
        return pressure,generation,census,events

    def test_receiver_cold_requires_exact_job_generation_and_actual_overlap(self):
        pressure,generation,census,events=self.cold()
        args=dict(tx="a"*64,packet_sha256="c"*64,generation=generation,events=events,
            run=types.SimpleNamespace(manifest=census),node_image_sha256="d"*64)
        actual=F.assess_cold_receiver_admission(pressure,**args)
        self.assertTrue(actual["actual_cold_job_observed"])
        self.assertEqual(actual["prior_offer_count"],"UNKNOWN")
        self.assertTrue(actual["first_admission_under_attack"].startswith("PASS_"))
        for count,expected in ((1,1),(False,"UNKNOWN"),(0,0)):
            actual=F.assess_cold_receiver_admission(pressure,census=dict(census,prior_offer_count=count),**args)
            self.assertEqual(actual["prior_offer_count"],expected)
        for mutate in (lambda e:e["rows"][2].update(outcome="ERROR"),
                       lambda e:e["rows"][1].update(stage="VERIFICATION"),
                       lambda e:e["rows"][2].update(monotonic_ns=1200),
                       lambda e:e.update(complete=False),
                       lambda e:e.update(receiver_generation=dict(generation,pid=124))):
            bad=copy.deepcopy(events);mutate(bad)
            with self.assertRaises(F.Failure): F.assess_cold_receiver_admission(pressure,**dict(args,events=bad))

    def test_high_duty_plan_cannot_replace_whole_cold_job_actual_containment(self):
        pressure,generation,census,events=self.cold()
        pressure["plan"] = F.default_plan(R)
        args=dict(tx="a"*64,packet_sha256="c"*64,generation=generation,events=events,
            run=types.SimpleNamespace(manifest=census),node_image_sha256="d"*64)
        actual=F.assess_cold_receiver_admission(pressure,**args)
        self.assertTrue(actual["actual_cold_job_observed"])
        # Both endpoints individually overlap, but no one actual HTTP socket
        # spans this complete genuine job. Planned zero wave gap is irrelevant.
        pressure["http"]["attempts"] = [
            dict(sent_bytes=1,first_written_ns=1040,finish_ns=1055),
            dict(sent_bytes=1,first_written_ns=1055,finish_ns=1100)]
        with self.assertRaises(F.Failure):
            F.assess_cold_receiver_admission(pressure,**args)
        pressure["http"]["attempts"] = [dict(sent_bytes=1,first_written_ns=1051,finish_ns=1100)]
        with self.assertRaises(F.Failure):
            F.assess_cold_receiver_admission(pressure,**args)

    def test_prior_attack_first_admission_cannot_claim_first_admission_under_attack(self):
        pressure,generation,census,events=self.cold()
        events["rows"][0]["monotonic_ns"]=1030
        actual=F.assess_cold_receiver_admission(pressure,
            run=types.SimpleNamespace(manifest=census),node_image_sha256="d"*64,
            tx="a"*64,packet_sha256="c"*64,generation=generation,events=events)
        self.assertEqual(actual["status"],"PASS_EXACT_COLD_RECEIVER_VERIFICATION_DURING_WRITTEN_ATTACK")
        self.assertEqual(actual["first_admission_under_attack"],"UNKNOWN_NOT_PROVEN")
        self.assertEqual(actual["prior_offer_count"],"UNKNOWN")

    def test_cold_missing_generation_and_missing_expected_context_fail_closed(self):
        pressure,generation,census,events=self.cold()
        manifest=dict(census)
        for key in ("network_id_hex", "config_hash_hex", "profile_id_hex"):
            census.pop(key);events.pop(key);manifest.pop(key)
        with self.assertRaises(F.Failure): F.assess_cold_receiver_admission(pressure,
            run=types.SimpleNamespace(manifest=manifest), node_image_sha256="d"*64,
            tx="a"*64,packet_sha256="c"*64,generation=generation,census=census,events=events)
        pressure,generation,census,events=self.cold()
        generation.pop("pid")
        for row in events["rows"]: row.pop("process_id")
        with self.assertRaises(F.Failure): F.assess_cold_receiver_admission(pressure,
            run=types.SimpleNamespace(manifest=census), node_image_sha256="d"*64,
            tx="a"*64,packet_sha256="c"*64,generation=generation,census=census,events=events)

    def test_valid_fixture_summary_cannot_promote_missing_n9_or_original_state(self):
        summary={key:0 for key in F.FIXTURE_SUMMARY}
        summary.update(schema="cec-nsr-reliability-fixture-summary-v1",state="PASS",action="stopped_valid",
            operators_examined=9,signed_replays=9,genuine_payment_count=1,native_winner_inclusions=9,
            cf_rows_examined=100,original_validator_state_unchanged=True,restart_comparison=False)
        F.validate_fixture_summary(summary,"stopped_valid",{})
        for field,value in (("signed_replays",8),("genuine_payment_count",0),("native_winner_inclusions",1),
                            ("cf_rows_examined",0),("original_validator_state_unchanged",False)):
            with self.assertRaises(F.Failure): F.validate_fixture_summary(dict(summary,**{field:value}),"stopped_valid",{})

    def test_valid_fixture_references_bind_private_original_packets_source_and_floors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);manifest=dict(run_id="b"*32,network_id_hex="c"*64,config_hash_hex="d"*64,profile_id_hex="e"*64,binaries=dict(node=dict(sha256="c"*64)),
                validators=[dict(operator_id="v%03d"%i) for i in range(9)])
            run=types.SimpleNamespace(path=root,manifest=manifest,manifest_hash="d"*64)
            def reference(name,raw):
                path=root/name;path.write_bytes(raw);path.chmod(0o600)
                return dict(path=str(path),sha256=F.hashlib.sha256(raw).hexdigest())
            binding=dict(schema="cec-nsr-qualified-producer-binding-v1",run_id="b"*32,manifest_sha256="d"*64,
                helper_sha256="e"*64,node_image_sha256="c"*64,helper_source_sha256="f"*64)
            fields=dict(operators=[row["operator_id"] for row in manifest["validators"]],
                payments=[reference("payment.bin",b"private-synthetic-payment")],
                original_receipts=[reference("receipt.bin",b"private-synthetic-receipt")],rejected_receipts=[],
                source_binding=reference("binding.json",F.encoded(binding)),history_directory=str(root),height=3,
                minimum_durable_sequences={row["operator_id"]:3 for row in manifest["validators"]})
            self.assertEqual(F.validate_valid_fixture_fields(run,fields,"e"*64),binding)
            for mutate in (lambda f:f["original_receipts"].clear(),lambda f:f["minimum_durable_sequences"].pop("v000"),
                           lambda f:f["payments"][0].update(sha256="0"*64),lambda f:f.update(extra=True)):
                bad=copy.deepcopy(fields);mutate(bad)
                with self.assertRaises(F.Failure): F.validate_valid_fixture_fields(run,bad,"e"*64)
            with self.assertRaises(F.Failure): F.validate_valid_fixture_fields(run,fields,"0"*64)
            with self.assertRaises(F.Failure): F.assess_valid_fixture(dict(status="PASS",action="stopped_valid"),run,fields)
            data=self.census();data.update(manifest_sha256=run.manifest_hash,helper_sha256="e"*64,
                node_image_sha256="c"*64,helper_source_sha256="f"*64,source_binding_sha256=fields["source_binding"]["sha256"],
                payment_sha256=fields["payments"][0]["sha256"],exact_once=dict(signed_replay_verified=True,tx_id_hex="a"*64,
                    native_inclusions=1,applications=1,fee_occurrences=1,value_and_fee_conserved=True,verified_n9_replays=9))
            for row in data["operators"]: row.update(original_files_unchanged=True,trusted_minimum_durable_sequence=3,
                verified_durable_sequence=3,verified_height=3,native_inclusions=1,applications=1,
                exact_receipt_counts={fields["original_receipts"][0]["sha256"]:1})
            summary={key:0 for key in F.FIXTURE_SUMMARY};summary.update(schema="cec-nsr-reliability-fixture-summary-v1",
                state="PASS",action="stopped_valid",operators_examined=9,signed_replays=9,genuine_payment_count=1,
                native_winner_inclusions=9,cf_rows_examined=100,original_validator_state_unchanged=True,restart_comparison=False)
            invocation=dict(status="EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE",action="stopped_valid",run_id="b"*32,
                manifest_sha256=run.manifest_hash,helper_sha256="e"*64,summary=summary,data=data)
            self.assertEqual(F.assess_valid_fixture(invocation,run,fields)["status"],"PASS_SOURCE_QUALIFIED_ORIGINAL_VALID_CENSUS_ONLY")
            for mutate in (lambda x:x["data"].update(helper_source_sha256="0"*64),
                           lambda x:x["data"]["operators"][0]["exact_receipt_counts"].clear(),
                           lambda x:x["data"]["operators"][0].update(original_files_unchanged=False),
                           lambda x:x["data"]["operators"][0].update(native_inclusions=True)):
                bad=copy.deepcopy(invocation);mutate(bad)
                with self.assertRaises(F.Failure): F.assess_valid_fixture(bad,run,fields)


class GenuinePressureComposition(unittest.TestCase):
    fields = dict(sender_wallet="pressure-s", recipient_wallet="pressure-r", allocation_atomic=101, amount_atomic=100)
    def load(self, name, relative):
        loader=importlib.machinery.SourceFileLoader(name,str(ROOT/relative))
        spec=importlib.util.spec_from_loader(name,loader); result=importlib.util.module_from_spec(spec);loader.exec_module(result)
        return result
    def summary(self):
        result={key:0 for key in F.FIXTURE_SUMMARY}
        result.update(schema="cec-nsr-reliability-fixture-summary-v1",state="PREPARED",action="pressure_prepare",
            genuine_payment_count=1,original_validator_state_unchanged=False,restart_comparison=False)
        return result
    def prepared(self, root):
        wallets=[dict(name="pressure-s",allocations_atomic=["101"]),dict(name="pressure-r",allocations_atomic=[])]
        F.write(root/"input-plan.json",dict(wallets=wallets,fixed_fee_atomic="1"))
        manifest=dict(mode="cec",validators=[dict(operator_id="v%03d"%i) for i in range(9)],run_id="a"*32,
            network_id_hex=(b"a"*32).hex(),config_hash_hex=(b"b"*32).hex(),profile_id_hex=(b"c"*32).hex(),
            immutable_files_sha256={"input-plan.json":F.digest(root/"input-plan.json")})
        run=types.SimpleNamespace(path=root,manifest=manifest,manifest_hash="e"*64)
        output=root/"evidence/pressure-prepared";output.mkdir(parents=True,mode=0o700)
        payment=bytearray(193)
        for a,b,c in ((2,34,b"a"),(34,66,b"b"),(66,98,b"c")):payment[a:b]=c*(b-a)
        payment[106:114]=(1).to_bytes(8,"little");payment=bytes(payment)
        path=output/"pressure-payment.bin";path.write_bytes(payment);path.chmod(0o600)
        request_path=output/"pressure-request.json";F.write(request_path,dict(address="original-private-address",amount=100))
        data=dict(schema="cec-nsr-pressure-prepared-v1",**self.fields,fee_atomic=1,
            original_request=dict(path=str(request_path),sha256=F.digest(request_path)),
            payment=dict(path=str(path),sha256=F.digest(path)),tx_id_hex=R.transaction_id(payment),
            real_input_count=1,nullifiers_hex=["f"*64,"0"*64],durable_pending_reopened=True,
            submission_attempted=False,validator_key_copy=False,wallet_fork=False)
        invocation=dict(status="EXECUTED_QUALIFIED_REQUIRES_ACTION_ORACLE",action="pressure_prepare",run_id="a"*32,
            manifest_sha256="e"*64,summary=self.summary(),data=data,raw_reference=dict(path=str(output/"RAW.json")))
        return run,invocation
    def test_prospective_denominators_and_finite_workers(self):
        plan=F.genuine_pressure_plan()
        self.assertEqual((plan["total_peer_offers"],plan["hostile_http_offers"]),(158,320))
        self.assertEqual((plan["ordinary_measured_unique"],plan["expected_total_unique_committed"],
                          plan["expected_genesis_issued_atomic"],plan["expected_total_fee_atomic"]),(4,6,606,6))
        for fields in (dict(ordinary_count=5),dict(preparation_workers=0),dict(issuer_workers=9),dict(issuer_workers=True)):
            with self.assertRaises(F.Failure):F.genuine_pressure_plan(**fields)
    def test_unoffered_qualified_preparation_cannot_claim_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,invocation=self.prepared(Path(tmp))
            result=F.assess_pressure_prepared(invocation,run,self.fields)
            self.assertEqual(result["admission"],"NOT_RUN")
            self.assertEqual(result["durable_duplicate_baseline"],"NOT_RUN")
            for change in (dict(submission_attempted=True),dict(wallet_fork=True),dict(tx_id_hex="0"*64),
                           dict(durable_pending_reopened=False),dict(real_input_count=2)):
                bad=copy.deepcopy(invocation);bad["data"].update(change)
                with self.assertRaises(F.Failure):F.assess_pressure_prepared(bad,run,self.fields)
    def test_preparation_packet_and_genesis_funding_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,invocation=self.prepared(Path(tmp))
            with self.assertRaises(F.Failure):F.validate_pressure_prepare_fields(run,{**self.fields,"allocation_atomic":102})
            path=Path(invocation["data"]["payment"]["path"]);path.chmod(0o644)
            with self.assertRaises(F.Failure):F.assess_pressure_prepared(invocation,run,self.fields)
            path.chmod(0o600);path.write_bytes(path.read_bytes()+b"changed")
            with self.assertRaises(F.Failure):F.assess_pressure_prepared(invocation,run,self.fields)
            F.write(Path(tmp)/"different-plan.json",dict(wallets=[],fixed_fee_atomic="1"))
            (Path(tmp)/"input-plan.json").write_bytes((Path(tmp)/"different-plan.json").read_bytes())
            with self.assertRaises(F.Failure):F.validate_pressure_prepare_fields(run,self.fields)
    def test_preparation_summary_does_not_promote_votes_or_native_counts(self):
        F.validate_fixture_summary(self.summary(),"pressure_prepare",self.fields)
        for change in (dict(native_winner_inclusions=1),dict(partial_reserve_votes=1),dict(genuine_payment_count=2),
                       dict(original_validator_state_unchanged=True)):
            with self.assertRaises(F.Failure):F.validate_fixture_summary({**self.summary(),**change},"pressure_prepare",self.fields)
    def test_n02_funding_is_auxiliary_and_preserves_ordinary_count(self):
        nsr=self.load("pressure_nsr_harness","scripts/cec-nsr.py")
        plan=dict(faults=["N02"],population="E2E",count=4,mode="cec")
        with patch.object(nsr,"validate_plan"),patch.object(nsr,"resources_for",return_value={}):
            funded=nsr.network_plan(plan)
        byname={row["name"]:row["allocations_atomic"] for row in funded["wallets"]}
        self.assertEqual(byname["pressure-s"],["101"]);self.assertEqual(byname["pressure-r"],[])
        self.assertEqual(sum(int(v) for values in byname.values() for v in values),606)
        self.assertEqual(len([name for name in byname if name.startswith("s0")]),4)
    def test_node_event_activation_is_opt_in_unique_and_private(self):
        lab=self.load("pressure_lab_launcher","scripts/cec-lab")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);directory=root/"evidence/events";directory.mkdir(parents=True,mode=0o700)
            with patch.dict(F.os.environ,{},clear=True):self.assertIsNone(lab.node_bench_event_path(root,"v000","node"))
            with patch.dict(F.os.environ,{"CEC_NSR_NODE_EVENTS_DIRECTORY":str(directory)},clear=True):
                one=lab.node_bench_event_path(root,"v000","node");two=lab.node_bench_event_path(root,"v000","node")
                self.assertNotEqual(one,two);self.assertFalse(one.exists())
                self.assertIsNone(lab.node_bench_event_path(root,"v000","engine"))
                directory.chmod(0o755)
                with self.assertRaises(lab.LabError):lab.node_bench_event_path(root,"v000","node")
    def test_duplicate_completion_requires_strict_same_payment_pair_for_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);payment=b"test-private-auxiliary";tx=R.transaction_id(payment)
            run=types.SimpleNamespace(manifest=dict(validators=[dict(api_address="127.0.0.1:1")]*9))
            run.path=root
            request_path=root/"evidence/original-request.json";request_path.parent.mkdir(mode=0o700)
            F.write(request_path,dict(address="original-private-address",amount=100))
            request_ref=dict(path=str(request_path),sha256=F.digest(request_path))
            directory=root/"evidence/nsr/duplicate-completion";directory.mkdir(parents=True,mode=0o700)
            rows=ExactProspectiveProbes().duplicate()
            for row in rows:row["duplicate_observation"]["tx_id_hex"]=tx
            statuses=iter([dict(status="PENDING_UNKNOWN"),dict(status="FINAL_NOT_YET_SPENDABLE"),
                           dict(status="CHECKPOINTED",checkpoint_height=3)])
            def request(_address,body,**_):
                return dict(tx_id_hex=tx,status="PENDING_UNKNOWN") if body["operation"]=="submit_payment" else next(statuses)
            lab=types.SimpleNamespace(request=request)
            with patch.object(F,"lifecycle_directory",return_value=directory),patch.object(F,"context"), \
                 patch.object(F,"wallet_config",return_value=root/"config"), \
                 patch.object(F,"wallet_command",side_effect=[dict(receipt_independently_verified=True),
                     dict(state="INDEPENDENT_SCAN_COMPLETE")]),patch.object(F,"fetch_receipt",return_value=(b"receipt",payment)):
                result=F.complete_prepared_payment(lab,run,directory,commands=None,reliability=R,payment=payment,
                    recipient_wallet="pressure-r",amount_atomic=100,original_request=request_ref,duplicate_rows=rows)
            self.assertEqual(result["declared_api_completion_offers"],1)
            self.assertEqual(result["initial_api_status"],"PENDING_UNKNOWN")
            rows[1]["duplicate_observation"]["tx_id_hex"]="a"*64
            with patch.object(F,"lifecycle_directory",return_value=directory),patch.object(F,"context"):
                with self.assertRaises(F.Failure):F.complete_prepared_payment(lab,run,directory,commands=None,reliability=R,
                    payment=payment,recipient_wallet="pressure-r",amount_atomic=100,original_request=request_ref,duplicate_rows=rows)

    def test_event_capture_requires_exact_live_source_and_complete_endpoint_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);directory=root/"evidence/events";directory.mkdir(parents=True,mode=0o700)
            executable=root/"bin/node";executable.parent.mkdir();executable.write_bytes(b"test-only-node")
            path=directory/"v000-generation.jsonl"
            generation=dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),pid=123,start_ticks=456)
            row=dict(schema="cec-bench-node-events-v1",clock="CLOCK_MONOTONIC",sequence=1,
                     process_id=123,monotonic_ns=100,tx_id_hex="a"*64)
            path.write_bytes(F.encoded(row));path.chmod(0o600)
            record=dict(**generation,operator="v000",kind="node",bench_events=str(path.relative_to(root)),executable=str(executable))
            manifest=dict(validators=[dict(operator_id="v%03d"%i) for i in range(9)],run_id="b"*32,
                network_id_hex="c"*64,config_hash_hex="d"*64,profile_id_hex="e"*64,
                binaries=dict(node=dict(sha256=F.digest(executable))))
            run=types.SimpleNamespace(path=root,manifest=manifest,check_process=Mock(return_value=True))
            bench=dict(schema="cec-bench-node-events-v1",clock="CLOCK_MONOTONIC",enabled=True,complete=True,
                failure=None,event_failures=0,write_failures=0,lock_losses=0,events_written=1,last_sequence=1)
            sample=dict(operator_index=0,generation=generation,errors=[],metrics=dict(bench_events=bench))
            result=F.capture_cold_receiver_events(run,record,sample,copy.deepcopy(sample))
            self.assertEqual(result["prior_offer_count"],"UNKNOWN");self.assertEqual(result["rows"],[row])
            for mutation in (dict(events_written=2,last_sequence=2),dict(complete=False),dict(lock_losses=1),dict(last_sequence=True)):
                bad=copy.deepcopy(sample);bad["metrics"]["bench_events"].update(mutation)
                with self.assertRaises(F.Failure):F.capture_cold_receiver_events(run,record,sample,bad)
            run.check_process.return_value=False
            with self.assertRaises(F.Failure):F.capture_cold_receiver_events(run,record,sample,sample)
    def test_receipt_qualification_metadata_requires_existing_source_producer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);payment=b"test-private-payment";path=root/"payment.bin";path.write_bytes(payment);path.chmod(0o600)
            receipt=b"test-private-receipt";tx=R.transaction_id(payment)
            fields=dict(payments=[dict(path=str(path),sha256=F.digest(path))],
                original_receipts=[dict(sha256=F.hashlib.sha256(receipt).hexdigest())])
            manifest=dict(run_id="a"*32,network_id_hex="b"*64,config_hash_hex="c"*64,profile_id_hex="d"*64)
            run=types.SimpleNamespace(manifest=manifest);invocation=dict(raw_reference=dict(path="private-raw",sha256="e"*64))
            with patch.object(F,"assess_valid_fixture",return_value=dict(data=dict(tx_id_hex=tx))) as verified:
                result=F.qualified_receipt_from_valid_fixture(invocation,run,fields,receipt)
                verified.assert_called_once_with(invocation,run,fields)
                self.assertTrue(result["strict_certificates_verified"])
                with self.assertRaises(F.Failure):F.qualified_receipt_from_valid_fixture(invocation,run,fields,b"unqualified")
            with patch.object(F,"assess_valid_fixture",side_effect=F.Failure("NOT_QUALIFIED")):
                with self.assertRaises(F.Failure):F.qualified_receipt_from_valid_fixture(invocation,run,fields,receipt)

    def test_composition_refuses_checkpointed_warmup_as_uncommitted_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/"mutated-reserve-signature-receipt.bin"
            run=types.SimpleNamespace(manifest=dict(validators=[dict(operator_id="v%03d"%i) for i in range(9)]))
            warm=dict(raw_reference=dict(path=str(root/"RAW.json")))
            with patch.object(F,"assess_pressure_prepared",return_value=dict(tx_id_hex="a"*64,payment={})), \
                 patch.object(F,"qualified_receipt_from_valid_fixture",return_value=dict(tx_id_hex="a"*64)), \
                 patch.object(F,"write_loss_proof_bytes") as writer:
                with self.assertRaises(F.Failure):F.genuine_pressure_inputs({},warm,run,prepared_fields={},warm_fields={},
                    original_receipt=b"private",reliability=R,mutation_path=path,pressure=dict(target_index=0))
                writer.assert_not_called()

    def test_preparation_packet_uses_one_bounded_held_read_for_hash_tx_and_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,invocation=self.prepared(Path(tmp));path=Path(invocation["data"]["payment"]["path"])
            held=path.read_bytes();calls=[];original=F.read_bytes
            def captured(actual,maximum,**kwargs):
                if actual != path:return original(actual,maximum,**kwargs)
                calls.append((actual,maximum,kwargs));path.write_bytes(b"replaced-oversized"*10000);return held
            with patch.object(F,"read_bytes",side_effect=captured):
                result=F.assess_pressure_prepared(invocation,run,self.fields)
            self.assertEqual(result["tx_id_hex"],R.transaction_id(held))
            self.assertEqual(calls,[(path,10000,dict(private=True))])
            with self.assertRaises(F.Failure):F.assess_pressure_prepared(invocation,run,self.fields)
    def test_one_real_input_still_requires_two_distinct_orchard_action_nullifiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            run,invocation=self.prepared(Path(tmp))
            self.assertEqual(invocation["data"]["real_input_count"],1)
            F.assess_pressure_prepared(invocation,run,self.fields)
            for nullifiers in (["f"*64],["f"*64,"f"*64],["f"*64,"0"*64,"1"*64]):
                bad=copy.deepcopy(invocation);bad["data"]["nullifiers_hex"]=nullifiers
                with self.assertRaises(F.Failure):F.assess_pressure_prepared(bad,run,self.fields)


if __name__ == "__main__": unittest.main()
