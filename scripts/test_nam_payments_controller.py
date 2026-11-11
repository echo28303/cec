#!/usr/bin/env python3
"""Focused supervisor checks; no financial worker or native network is launched."""
import importlib.util
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import signal
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('nam_payments_controller', Path(__file__).with_name('nam-payments.py'))
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class ControllerChecks(unittest.TestCase):
    def test_only_opted_in_read_only_fee_status_accepts_exact_busy(self):
        busy = dict(ok=False, code='BUSY', data=None)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            token = root/'validators/v001/metrics-token'
            token.parent.mkdir(parents=True)
            token.write_text('fixture-token')
            response = SimpleNamespace(read=lambda _bound:json.dumps(busy).encode())
            from contextlib import nullcontext
            fake = SimpleNamespace(native_directory=root,
                capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+10**9),
                lab=SimpleNamespace(MAX_RESPONSE=1024,OPENER=SimpleNamespace(open=lambda *_a,**_k:nullcontext(response))),
                fee_record=lambda *_a:None)
            node = dict(operator_id='v001', api_address='127.0.0.1:1')
            self.assertIsNone(controller.Journey.fee_control(fake,node,'status',allow_status_busy=True))
            for kind, allow in (('status', False), ('transition', True)):
                with self.assertRaisesRegex(RuntimeError, 'FEE_CURRENT_CONTROL_REFUSED'):
                    controller.Journey.fee_control(fake,node,kind,allow_status_busy=allow)
            busy['code'] = 'UNAVAILABLE'
            with self.assertRaisesRegex(RuntimeError, 'FEE_CURRENT_CONTROL_REFUSED'):
                controller.Journey.fee_control(fake,node,'status',allow_status_busy=True)

    def test_s12_pool_readback_checks_ceil_reserve_fractional_carry_and_actual_source(self):
        # Fixed arithmetic DATA, independently evaluated in integer quanta.
        # This checks the readback oracle; native finality is a separate run.
        allocation=dict(pool_id_hex='pool',allocation_atoms=4_000_001,
            quote_backing_quanta='4096',quote_supply_units='4096',reserve_before_quanta='0',
            commission_quanta='5461329237',rate_carry=331968,minted_units='2047',cost_quanta='5458672808')
        pool=dict(pool_id_hex='pool',commission_rate=333333,backing_quanta='16381351763',
            supply_units='6143',commission_reserve_quanta='2656429',commission_rate_carry=331968,
            commission_units='2047')
        summary=dict(height=1,native_supply=dict(precision=0,eligible_rewards=1),
            monetary_records=[dict(height=1,fee=1)],staking=dict(pools=[pool],funding_records=[
                dict(height=1,reward_atoms=4_000_000,fee_atoms=1,allocations=[allocation])]))
        controller.reconcile_s12_pool_conversions(summary,{'pool':1})
        for changed,code in (('cost','CEIL_COST'),('reserve','FINAL_POOL'),('subsidy','SUBSIDY_AND_FEE')):
            with self.subTest(changed=changed):
                value=json.loads(json.dumps(summary))
                if changed=='cost':value['staking']['funding_records'][0]['allocations'][0]['cost_quanta']='5458672807'
                elif changed=='reserve':value['staking']['pools'][0]['commission_reserve_quanta']='2656430'
                else:value['staking']['funding_records'][0]['reward_atoms']=4_000_001
                with self.assertRaisesRegex(RuntimeError,code):
                    controller.reconcile_s12_pool_conversions(value,{'pool':1})

    def test_displaced_fresh_constructors_refuse_before_reading_or_writing(self):
        for root in (controller.MIXED_ROOT, *controller.SUPPLY_ROOTS,
                     controller.RECOVERY_ROOT, controller.FEE_ROOT, controller.FEE_PREFLIGHT_ROOT):
            with self.subTest(root=root), patch.object(controller, 'ROOT', root):
                with self.assertRaisesRegex(RuntimeError, 'CURRENT_FRESH_S12_ROOT_REQUIRED'):
                    controller.prepare(SimpleNamespace(roles=Path('/must-not-read')))

    def test_query_only_terminal_does_not_start_native(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = controller.Capture(root/'captures')
            callbacks = []
            folder = capture.call('query', [sys.executable, '-c', 'pass'], timeout=5,
                                  native_ready=lambda deadline: callbacks.append(deadline),
                                  completed_without_ready=True)
            self.assertEqual(callbacks, [])
            self.assertTrue(controller.read(folder/'wait.json')['completed_without_native_ready'])
            capture.stop()

    def test_failed_query_cannot_complete_without_ready(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = controller.Capture(root/'captures')
            with self.assertRaisesRegex(RuntimeError, 'NATIVE_READY'):
                capture.call('failed', [sys.executable, '-c', 'raise SystemExit(2)'], timeout=5,
                             native_ready=lambda _: self.fail('failed query started native'),
                             completed_without_ready=True)
            self.assertEqual(controller.read(root/'captures/failed/wait.json')['actual_exit'], 2)
            capture.stop()

    def test_fee_continue_can_finish_without_handoff_only_with_current_phase_pass(self):
        for name,output,exit_code,error in (
            ('fee-continue-c','1 passed; 0 failed; 0 ignored\nNAM_S07_PHASE_PASS',0,None),
            ('fee-submit-c','1 passed; 0 failed; 0 ignored\nNAM_S07_PHASE_PASS',0,'NATIVE_READY'),
            ('fee-continue-t','1 passed; 0 failed; 0 ignored\nNAM_S07_PHASE_PASS',2,'NATIVE_READY'),
            ('fee-continue-l','1 passed; 0 failed; 0 ignored',0,'NONZERO_CURRENT_PHASE_REQUIRED'),
        ):
            with self.subTest(name=name,exit_code=exit_code),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);worker=root/'worker'
                worker.write_text('#!'+sys.executable+'\nprint('+repr(output)+')\nraise SystemExit('+str(exit_code)+')\n')
                worker.chmod(0o700)
                capture=controller.Capture(root/'captures')
                with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOTS',(root,)):
                    run=lambda:controller.phase(capture,{'wallet_test':{'path':str(worker)}},name,
                        native_ready=lambda _:self.fail('retained local evidence must not start native'))
                    if error:
                        with self.assertRaisesRegex(RuntimeError,error):run()
                    else:
                        folder=run()
                        self.assertTrue(controller.read(folder/'wait.json')['completed_without_native_ready'])
                capture.stop()

    def test_expired_fee_continue_parent_refuses_before_child_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);capture=controller.Capture(root/'captures')
            capture.deadline_ns=time.monotonic_ns()-1
            with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOTS',(root,)):
                with self.assertRaisesRegex(RuntimeError,'INHERITED_NAM_PHASE_PARENT_EXPIRED'):
                    controller.phase(capture,{'wallet_test':{'path':'/must-not-execute'}},'fee-continue-c',
                        native_ready=lambda _:self.fail('expired continuation started native'))
            self.assertEqual(capture.children,[])

    def test_fee_continue_finishes_post_eof_capture_within_original_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);worker=root/'worker'
            worker.write_text('#!'+sys.executable+'\nimport os,time\nos.close(int(os.environ["CEC_NAM_NATIVE_READY_FD"]))\ntime.sleep(2.2)\nprint("1 passed; 0 failed; 0 ignored\\nNAM_S07_PHASE_PASS")\n')
            worker.chmod(0o700);capture=controller.Capture(root/'captures')
            deadline=time.monotonic_ns()+5_000_000_000
            with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOTS',(root,)):
                folder=controller.phase(capture,{'wallet_test':{'path':str(worker)}},'fee-continue-t',
                    native_ready=lambda _:self.fail('post-capture readback started native'),
                    native_ready_deadline_ns=deadline)
            self.assertTrue(controller.read(folder/'wait.json')['completed_without_native_ready'])
            self.assertEqual(controller.read(folder/'native-ready-parent.json')['deadline_monotonic_ns'],deadline)
            capture.stop()

    def test_post_eof_capture_cannot_renew_expired_parent(self):
        script='import os,time;os.close(int(os.environ["CEC_NAM_NATIVE_READY_FD"]));time.sleep(3)'
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);capture=controller.Capture(root/'captures')
            deadline=time.monotonic_ns()+200_000_000;began=time.monotonic()
            with self.assertRaisesRegex(RuntimeError,'ORIGINAL_NATIVE_READY_PARENT_EXPIRED'):
                capture.call('expired-post-eof',[sys.executable,'-c',script],timeout=5,
                    native_ready=lambda _:self.fail('expired post-capture started native'),
                    native_ready_deadline_ns=deadline,completed_without_ready=True)
            self.assertLess(time.monotonic()-began,2)
            self.assertEqual(controller.read(root/'captures/expired-post-eof/native-ready-parent.json')['deadline_monotonic_ns'],deadline)
            self.assertNotEqual(controller.read(root/'captures/expired-post-eof/wait.json')['actual_exit'],0)
            capture.stop()

    def test_ready_handoff_still_requires_actual_go(self):
        script = ('import os,socket; assert "CEC_NAM_NATIVE_READY_LAUNCHER" not in os.environ; '
                  's=socket.socket(fileno=int(os.environ["CEC_NAM_NATIVE_READY_FD"])); '
                  's.sendall(b"R"); assert s.recv(1)==b"G"')
        with tempfile.TemporaryDirectory() as temporary:
            capture = controller.Capture(Path(temporary)/'captures')
            callbacks = []
            folder = capture.call('ready', [sys.executable, '-c', script],
                                  env={**os.environ, 'CEC_NAM_NATIVE_READY_LAUNCHER': 'bwrap'}, timeout=5,
                                  native_ready=lambda deadline: callbacks.append(deadline))
            self.assertEqual(len(callbacks), 1)
            self.assertFalse(controller.read(folder/'wait.json')['completed_without_native_ready'])
            capture.stop()

    def test_preflight_only_requires_completed_resume_before_any_startup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            journey = controller.Journey.__new__(controller.Journey)
            journey.runtime = {'journey': 'recovery'}
            journey.run = SimpleNamespace(start=lambda: self.fail('diagnostic started native'))
            journey.start_providers = lambda: self.fail('incomplete diagnostic started providers')
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root):
                with self.assertRaisesRegex(RuntimeError, 'PREFLIGHT_REQUIRES_EXPLICIT_RESUME'):
                    journey.execute_recovery(preflight_only=True)
                with self.assertRaisesRegex(RuntimeError, 'PREFLIGHT_REQUIRES_COMPLETED_PRE_O_SETUP'):
                    journey.execute_recovery(resume=True, preflight_only=True)
            self.assertEqual(list(root.iterdir()), [])

    def recovery_receipt_fixture(self, root):
        tx = 'ab'*32
        receipt = b'original canonical receipt bytes'
        controller.save(root/'recovery-submitted-i.json', {'transaction': tx, 'command': 'original-command'})
        controller.save(root/'recovery-operation-i.json', {'command': 'original-command', 'proof': 'original'})
        controller.save(root/'forecast.json', {'max_native_height': 48})
        rows = [{'status': 'CHECKPOINTED', 'checkpoint_height': 3, 'tx_id_hex': tx,
                 'receipt_b64': base64.b64encode(receipt).decode()} for _ in range(4)]
        controller.save(root/'recovery-i-node-observations.json', rows)
        (root/'history').mkdir()
        (root/'surfaces').mkdir()
        for height in range(1, 5):
            for kind in ('block', 'commit', 'replay'):
                (root/'history'/f'{kind}-{height}.json').write_bytes(b'exact original public source')
        for kind in ('payment', 'reservation_certificate'):
            raw = ('original '+kind).encode()
            controller.save(root/'surfaces'/f'recovery-{kind}-i.json', {
                'tx_id_hex': tx, 'kind': kind, 'artifact_b64': base64.b64encode(raw).decode()})
            (root/'surfaces'/f'recovery-{kind}-i.bin').write_bytes(raw)
        journey = controller.Journey.__new__(controller.Journey)
        journey.api = lambda *args, **kwargs: self.fail('settled receipt continuation made an RPC')
        journey.start_recovery_history = lambda *args: self.fail('settled receipt continuation started a service')
        return journey, receipt, rows

    def test_settled_capture_resumes_from_exact_receipt_without_financial_phase(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            journey, receipt, _ = self.recovery_receipt_fixture(root)
            original = {path: path.read_bytes() for path in root.rglob('*') if path.is_file()}
            with patch.object(controller, 'ROOT', root):
                self.assertEqual(journey.recovery_retained_height('i'), 4)
                self.assertEqual(journey.recovery_retained_height('i'), 4)
            self.assertTrue(all(path.read_bytes() == raw for path, raw in original.items()))
            self.assertEqual((root/'surfaces/recovery-receipt-i.bin').read_bytes(), receipt)
            self.assertEqual(controller.read(root/'recovery-captured-i.json')['publish_vote_export'],
                             'NOT_CAPTURED_CURRENT_API_AUTHORITY')
            self.assertFalse((root/'surfaces/recovery-publish_vote-i.bin').exists())

    def test_settled_capture_missing_prefix_never_selects_financial_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            journey, _, _ = self.recovery_receipt_fixture(root)
            (root/'history/commit-4.json').unlink()
            with patch.object(controller, 'ROOT', root):
                with self.assertRaisesRegex(RuntimeError, 'RECEIPT_ONLY_HISTORY_CONTINUATION'):
                    journey.recovery_retained_height('i')
            self.assertFalse((root/'recovery-captured-i.json').exists())

    def test_settled_receipt_disagreement_refuses_without_capture_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            journey, _, rows = self.recovery_receipt_fixture(root)
            rows[-1]['receipt_b64'] = base64.b64encode(b'different receipt bytes').decode()
            # Mutating this isolated unsigned fixture models a source disagreement.
            (root/'recovery-i-node-observations.json').write_bytes(controller.encoded(rows))
            with patch.object(controller, 'ROOT', root):
                with self.assertRaisesRegex(RuntimeError, 'COMMON_RETAINED_RECOVERY_RECEIPT_REQUIRED'):
                    journey.recovery_retained_height('i')
            self.assertFalse((root/'recovery-captured-i.json').exists())

    def test_coordinator_readiness_frames_denied_probe_without_empty_connections(self):
        script = (
            'import os,socket,sys,time\n'
            'listener=socket.socket(socket.AF_UNIX); listener.bind(sys.argv[1]); listener.listen(4)\n'
            'expected=b"PNDR-NATIVE-COORD-v1\\n"+bytes([25])+bytes(8)\n'
            'for ordinal in range(3):\n'
            ' conn,_=listener.accept(); conn.settimeout(2); request=b""\n'
            ' while len(request)<len(expected):\n'
            '  part=conn.recv(len(expected)-len(request))\n'
            '  if not part: raise SystemExit(7)\n'
            '  request+=part\n'
            ' assert request==expected and conn.recv(1)==b""\n'
            ' response=b"PNDR-NATIVE-COORD-RESULT-v1\\n"+bytes([6])+(0 if ordinal<2 else 1).to_bytes(8,"big")\n'
            ' conn.sendall(response[:9]); conn.sendall(response[9:]); conn.close()\n'
            'time.sleep(30)\n')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            endpoint = root/'c.sock'
            capture = controller.Capture(root/'captures')
            process, _ = capture.spawn('inert-coordinator', [sys.executable, '-c', script, str(endpoint)])
            try:
                deadline = time.monotonic()+5
                while not endpoint.is_socket() and time.monotonic()<deadline:
                    self.assertIsNone(process.poll())
                    time.sleep(.01)
                self.assertTrue(controller.coordinator_transport_ready(process, endpoint))
                self.assertTrue(controller.coordinator_transport_ready(process, endpoint))
                self.assertIsNone(process.poll())
                with self.assertRaisesRegex(RuntimeError, 'COORDINATOR_READINESS_RESPONSE_INVALID'):
                    controller.coordinator_transport_ready(process, endpoint)
            finally:
                capture.stop()

    def test_real_bwrap_ready_channel_binds_controller_and_exact_launcher_hop(self):
        script = (
            'import os,socket,struct,sys\n'
            'channel=socket.socket(fileno=int(os.environ["CEC_NAM_NATIVE_READY_FD"]))\n'
            'assert channel.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_STREAM\n'
            'peer,uid,gid=struct.unpack("3i",channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n'
            'claim=os.environ.get("CEC_NAM_NATIVE_READY_CONTROLLER_PID")\n'
            'if sys.argv[1]=="wrong": claim=str(int(claim)+1)\n'
            'if sys.argv[1]=="missing": claim=None\n'
            'assert uid==os.geteuid() and claim is not None and int(claim)==peer\n'
            'assert os.environ.get("CEC_NAM_NATIVE_READY_LAUNCHER")=="bwrap"\n'
            'channel.settimeout(5); preface=b""\n'
            'while len(preface)<12: preface+=channel.recv(12-len(preface))\n'
            'parent=os.getppid()\n'
            'assert parent!=peer and preface[:8]==b"S09BWRP1" and int.from_bytes(preface[8:],"big")==parent\n'
            'status=dict(line.split(":",1) for line in open(f"/proc/{parent}/status") if ":" in line)\n'
            'assert int(status["PPid"])==peer and int(status["Uid"].split()[1])==uid\n'
            'channel.sendall(b"R"); assert channel.recv(1)==b"G"\n')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'w/q').mkdir(parents=True)
            capture = controller.Capture(root/'captures')
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root):
                for mode in ('correct', 'wrong', 'missing'):
                    with self.subTest(mode=mode):
                        callbacks = []
                        argv = controller.recovery_owner_sandbox([sys.executable, '-c', script, mode])
                        options = {'env': {**os.environ, 'CEC_NAM_NATIVE_READY_CONTROLLER_PID': '1'},
                                   'timeout': 5, 'native_ready': lambda deadline: callbacks.append(deadline)}
                        if mode == 'correct':
                            try:
                                capture.call(mode, argv, **options)
                            except RuntimeError:
                                self.fail((root/'captures'/mode/'stderr').read_text())
                            self.assertEqual(len(callbacks), 1)
                        else:
                            with self.assertRaisesRegex(RuntimeError, 'NATIVE_READY'):
                                capture.call(mode, argv, **options)
                            self.assertEqual(callbacks, [])
            capture.stop()

    def test_original_controller_pin_is_validated_once_and_source_mismatch_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            main = Path(temporary)
            (main/'scripts').mkdir()
            driver = main/'scripts/cec-lab'
            helper = main/'scripts/cec_artifacts.py'
            driver.write_bytes(b'original driver')
            helper.write_bytes(b'original artifact helper')
            digest = controller.sha(driver)
            store_root = main/'.local/artifact-store'
            store_root.mkdir(parents=True)
            native = main/'native'
            native.mkdir()
            (native/'manifest.json').write_text(json.dumps({'binaries': {'driver': {'sha256': digest}}}))
            build = {'roles': {'driver': {'sha256': digest},
                               'artifact_helper': {'sha256': controller.sha(helper)}}}
            selected = []
            class Store:
                root = store_root
                def select(self, build_id):
                    selected.append(build_id)
                    return build_id, build
                def object(self, value):
                    return self.root/'objects'/value
            runtime = {'runtime_build': 'b'*64, 'native_directory': str(native),
                       'validated': True}  # A serialized flag confers no trust.
            with patch.object(controller, 'C', main), patch.object(controller, 'MAIN', main), \
                 patch.object(controller, 'ROOT', main), patch.object(controller, 'RECOVERY_ROOT', main), \
                 patch.object(controller, '_VALIDATED_BUILDS', {}), \
                 patch.object(controller, 'module', return_value=SimpleNamespace(Store=Store)):
                self.assertEqual(controller.select_controller(runtime, None)[2], store_root/'objects'/digest)
                controller.select_controller(runtime, None)
                self.assertEqual(selected, ['b'*64])
                driver.write_bytes(b'changed driver')
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_EXECUTING_CONTROLLER_SOURCE_REQUIRED'):
                    controller.select_controller(runtime, None)

    def s09_client_fixture(self, main):
        root = main/'.local/CEC-NAM/S09/run-01'
        (root/'native').mkdir(parents=True)
        (root/'native/manifest.json').write_bytes(b'original native manifest')
        (root/'provider-plan').write_bytes(b'original enrolled provider plan')
        store_root = main/'.local/artifact-store'
        store_root.mkdir(parents=True)
        def pin(digest):
            return {'path': str(store_root/'objects/sha256'/digest), 'sha256_hex': digest}
        roles = {'provider': pin('a'*64), 'current_discovery': pin('a'*64),
                 'archive': pin('b'*64), 'verifier': pin('c'*64), 'wallet_test': pin('d'*64)}
        runtime = {'roles': roles, 'native_directory': str(root/'native')}
        controller.save(root/'runtime.json', runtime)
        state = []
        for name in ('funding-origin', 'clock', 'w/p/recovery-backend', 'w/q/receive-key.cipher',
                     'w/r/change-key.cipher', 'p/enrollment', 'w/p/history-trust'):
            path = root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'retained original '+name.encode())
            state.append(path)
        bindings = {'original_runtime_sha256': controller.sha(root/'runtime.json'),
                    'native_manifest_sha256': controller.sha(root/'native/manifest.json'),
                    'provider_plan_sha256': controller.sha(root/'provider-plan'),
                    'original_archive_sha256': 'b'*64, 'original_provider_sha256': 'a'*64,
                    'original_current_discovery_sha256': 'a'*64}
        build = {'roles': {'provider': {'sha256': 'e'*64, 'bytes': 1}}, 'provenance': bindings}
        calls = []
        class Store:
            root = store_root
            def select(self, build_id):
                calls.append(build_id)
                return build_id, build
            def object(self, digest):
                return self.root/'objects/sha256'/digest
        return root, runtime, roles, Store, calls, state

    def test_pre_protection_client_selection_preserves_state_and_reuses_after_kit(self):
        with tempfile.TemporaryDirectory() as temporary:
            main = Path(temporary)
            root, runtime, roles, Store, calls, state = self.s09_client_fixture(main)
            original = {str(path): path.read_bytes() for path in state}
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root), \
                 patch.object(controller, 'MAIN', main), patch.object(controller, '_VALIDATED_BUILDS', {}), \
                 patch.object(controller, 'module', return_value=SimpleNamespace(Store=Store)):
                selected = controller.select_pre_enrollment_workers(runtime, roles, '1'*64)
                self.assertEqual(selected['provider'], selected['current_discovery'])
                self.assertEqual(selected['provider']['sha256_hex'], 'e'*64)
                self.assertEqual(selected['archive'], roles['archive'])
                self.assertEqual(selected['verifier'], roles['verifier'])
                retained = (root/'pre-enrollment-worker-selection.json').read_bytes()
                (root/'w/p/protection-context').write_bytes(b'protected')
                (root/'w/q/original-kit').write_bytes(b'pre-loss kit')
                self.assertEqual(controller.select_pre_enrollment_workers(runtime, roles), selected)
                self.assertEqual((root/'pre-enrollment-worker-selection.json').read_bytes(), retained)
                self.assertEqual(calls, ['1'*64])
                with self.assertRaisesRegex(RuntimeError, 'RETAINED_INITIAL_WORKER_SELECTION_CHANGED'):
                    controller.select_pre_enrollment_workers(runtime, roles, '2'*64)
            self.assertEqual({str(path): path.read_bytes() for path in state}, original)
            self.assertEqual(runtime['roles']['provider']['sha256_hex'], 'a'*64)

    def test_first_client_selection_after_protection_or_archive_repin_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            main = Path(temporary)
            root, runtime, roles, Store, calls, _ = self.s09_client_fixture(main)
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root), \
                 patch.object(controller, 'MAIN', main), patch.object(controller, '_VALIDATED_BUILDS', {}), \
                 patch.object(controller, 'module', return_value=SimpleNamespace(Store=Store)):
                (root/'w/q/protection-context').write_bytes(b'protected')
                with self.assertRaisesRegex(RuntimeError, 'BEFORE_FIRST_PROTECTION_OR_KIT'):
                    controller.select_pre_enrollment_workers(runtime, roles, '1'*64)
                self.assertFalse((root/'pre-enrollment-worker-selection.json').exists())
                self.assertEqual(calls, [])
                altered = {**roles, 'archive': roles['provider']}
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_ARCHIVE_VERIFIER_PINS_REQUIRED'):
                    controller.select_pre_enrollment_workers(runtime, altered, '1'*64)

    def test_phase_worker_and_supervisor_receive_same_remaining_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            controller.save(root/'runtime.json', {'native_directory': str(root/'native')})
            folder = root/'capture'
            folder.mkdir()
            (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored\nNAM_S07_PHASE_PASS\n')
            controller.save(folder/'wait.json', {'actual_exit': 0})
            parent = time.monotonic_ns()+1_000_000_000
            seen = []
            class Capture:
                deadline_ns = parent
                def call(self, label, argv, env, timeout, **options):
                    seen.append((env['CEC_NAM_PHASE_DEADLINE_NS'], options['native_ready_deadline_ns']))
                    return folder
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root):
                controller.phase(Capture(), {'wallet_test': {'path': '/frozen/worker', 'sha256_hex': 'a'*64}},
                                 'recovery-preflight')
            self.assertEqual(seen, [(str(parent), parent)])
            self.assertEqual(controller.read(folder/'phase-result.json')['deadline_monotonic_ns'], parent)

    def test_native_start_inherits_remaining_absolute_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'captures').mkdir()
            journey = controller.Journey.__new__(controller.Journey)
            journey.run = SimpleNamespace(start=lambda: time.sleep(2))
            journey.lab = SimpleNamespace(LabError=KeyError)
            original_handler = signal.getsignal(signal.SIGALRM)
            with patch.object(controller, 'ROOT', root):
                started = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, 'INHERITED_NATIVE_STARTUP_PARENT_EXPIRED'):
                    journey.lifecycle('bounded-start', 'start', deadline_ns=time.monotonic_ns()+30_000_000)
                self.assertLess(time.monotonic()-started, 1)
            self.assertEqual(signal.getsignal(signal.SIGALRM), original_handler)
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)
            self.assertFalse(controller.read(root/'captures/bounded-start/lifecycle.json')['success'])

    def test_restore_boundary_denies_private_state_and_host_alias(self):
        with tempfile.TemporaryDirectory(prefix='cec-controller-boundary-') as temporary:
            main = Path(temporary)/'main'
            root = main/'.local/CEC-NAM/S09/run-01'
            root.mkdir(parents=True, mode=0o700)
            for directory in ('saved-recovery', 'native/profile', 'restored', 'recovery/q', 'recovery/q/sa',
                              'recovery/q/sb', 'w/q', 'history', 'q/sa', 'q/ra', 'q/rb', 'q/rc'):
                (root/directory).mkdir(parents=True, mode=0o700)
            for name in ('runtime.json', 'recovery-kit-check.json', 'clock',
                         'saved-recovery/bob-original-kit', 'saved-recovery/bob-original-card.json',
                         'native/manifest.json', 'native/engine-genesis.json',
                         'native/pndr-local-authorization.json', 'recovery/q/enrollment',
                         'recovery/q/original-recovery-kit', 'recovery/q/sa/config', 'recovery/q/sb/config',
                         'pre-enrollment-worker-selection.json', 'pre-protection-client-acceptance.json',
                         'provider-plan'):
                (root/name).write_bytes(b'original')
            secret = root/'w/q/donor'
            secret.write_bytes(b'private')
            (root/'history/oracle').write_bytes(b'private')
            provider_private = [root/'recovery/q/sa/private-key', root/'recovery/q/sb/private-database',
                                root/'q/sa/private-database', root/'q/ra/private-database',
                                root/'q/rb/private-key', root/'q/rc/private-database']
            for path in provider_private:
                path.write_bytes(b'provider private state')
            worker = main/'.local/artifact-store/objects/sha256'/('a'*64)
            worker.parent.mkdir(parents=True)
            worker.write_bytes(b'public frozen worker')
            journey = controller.Journey.__new__(controller.Journey)
            journey.roles = {'archive': {'path': str(worker), 'sha256_hex': 'a'*64}}
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(str(root/'recovery/q/c.sock'))
            selected = []
            for service in ('rb', 'rc'):
                endpoint = root/'q'/service/'m.sock'
                selected_listener = socket.socket(socket.AF_UNIX)
                selected_listener.bind(str(endpoint))
                selected_listener.listen(1)
                selected_listener.settimeout(2)
                selected.append((endpoint, selected_listener))
            left, right = socket.socketpair()
            oracles = [root/'recovery-kit-check.json', root/'initial-2-snapshot.json', root/'result.json']
            for path in oracles:
                path.write_bytes(b'private acceptance oracle')
            aliases = [Path('/proc')/str(os.getpid())/'root'/str(path).lstrip('/')
                       for path in [secret, *provider_private, *oracles]]
            script = ('import os,socket,struct,sys\n'
                      'pid,uid,gid=struct.unpack("3i",socket.socket(fileno=0).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n'
                      'assert pid>0 and uid==os.getuid()\n'
                      'for name in sys.argv[1:6]: assert open(name,"rb").read()==b"original"\n'
                      'try: fd=os.open(sys.argv[3],os.O_WRONLY)\n'
                      'except OSError as error: assert error.errno in (13,30)\n'
                      'else: os.close(fd); raise AssertionError("authority mount writable")\n'
                      'for name in sys.argv[6:8]:\n'
                      ' assert os.stat(os.path.dirname(name)).st_mode & 0o777 == 0o700\n'
                      ' with socket.socket(socket.AF_UNIX) as selected: selected.connect(name); selected.sendall(b"R")\n'
                      'for name in sys.argv[8:]:\n'
                      ' try: fd=os.open(name,os.O_RDONLY)\n'
                      ' except (PermissionError,FileNotFoundError): continue\n'
                      ' os.close(fd); raise AssertionError(name)\n')
            try:
                with patch.object(controller, 'MAIN', main), patch.object(controller, 'ROOT', root):
                    argv = journey.recovery_restore_sandbox([sys.executable, '-c', script,
                        root/'saved-recovery/bob-original-kit', root/'provider-plan',
                        root/'recovery/q/original-recovery-kit', root/'recovery/q/sa/config', root/'recovery/q/sb/config',
                        *(endpoint for endpoint, _ in selected), secret, root/'history/oracle', *provider_private, *oracles, *aliases])
                    result = subprocess.run(argv, stdin=right, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertTrue(all(path.read_bytes() == b'private acceptance oracle' for path in oracles))
                for _, selected_listener in selected:
                    connection, _ = selected_listener.accept()
                    with connection:
                        self.assertEqual(connection.recv(2), b'R')
            finally:
                left.close()
                right.close()
                listener.close()
                for _, selected_listener in selected:
                    selected_listener.close()


class FeeContinuationChecks(unittest.TestCase):
    def test_current_native_cut_reuses_signed_bytes_without_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'history').mkdir()
            for height in range(1,7):
                for kind in ('block','commit'):(root/'history'/f'{kind}-{height}.json').write_bytes(b'original')
            controller.save(root/'fee-cut-t-c.json',dict(transactions={'t':'11'*32,'c':'22'*32},checkpoints={'t':4,'c':4},through=5))
            journey=object.__new__(controller.Journey);journey.fee_height=2
            journey.fee_known_settlement=lambda stages,**kwargs:{'t':('11'*32,4),'c':('22'*32,4)}
            journey.history=lambda height:self.fail('retained signed bytes must be reused')
            journey.fee_ready=lambda:self.fail('no new native readiness/dispatch')
            with patch.object(controller,'ROOT',root):
                cut=journey.fee_settlement(('t','c'),ready=lambda:self.fail('no engine restart for retained finality'))
                self.assertEqual(cut,5);self.assertEqual(journey.fee_height,5)
                (root/'history/commit-6.json').write_bytes(b'original')
                journey.fee_known_settlement=lambda stages,**kwargs:{'t':('11'*32,4),'c':('22'*32,5)}
                with self.assertRaisesRegex(RuntimeError,'RETAINED_FINALITY_CUT'):journey.fee_settlement(('t','c'))

    def test_retained_resume_starts_original_then_pauses_without_redispatch(self):
        import threading
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'history').mkdir();(root/'history/block-2.json').write_bytes(b'original')
            controller.save(root/'runtime.json',dict(journey='fees'))
            controller.save(root/'forecast.json',dict(controller_seconds=86400))
            controller.save(root/'fee-cut-i.json',dict(through=20))
            for marker in ('create-result.json','setup-result.json','contacts-result.json','supply-provisioned.json',
                           'fee-operation-t.json','fee-operation-l.json','fee-history-forecast.json','fee-private-capacity.json','pending-c-archive-pending-result.json',
                           'pending-c-archive-terminal-result.json','pending-l-archive-pending-result.json',
                           'fee-late-l-0.json','fee-late-l-after-r-0.json'):
                controller.save(root/marker,dict(retained=True))
            journey=object.__new__(controller.Journey);journey.runtime=dict(journey='fees')
            journey.run=SimpleNamespace(manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(4)]),native_preflight=lambda node:dict(height=21,engine_may_have_signed=False))
            journey.capture=SimpleNamespace(stop=lambda:[]);journey.stop_clock=threading.Event();journey.clock_thread=None;journey.clock_error=None
            journey.clock=lambda **kwargs:None;journey.start_providers=lambda:None;journey.fee_ready=lambda:None
            lifecycle=[];phases=[];finished=[]
            journey.lifecycle=lambda label,operation,**kwargs:lifecycle.append(operation) or dict(status='NATIVE_PAUSED' if operation=='pause_native' else 'STOPPED')
            journey.fee_phase=lambda name,*args,**kwargs:phases.append(name)
            journey.fee_known_settlement=lambda stages:{stage:(stage,12) for stage in stages}
            journey.fee_settlement=lambda stages,**kwargs:20
            journey.fee_group=lambda stage:self.fail('a finalized original group must never be rebuilt/submitted')
            journey.fee_window=lambda:self.fail('a finalized group must never open a new selection window')
            journey.api=lambda *args,**kwargs:self.fail('unexpected financial dispatch')
            journey.fee_finish=lambda height:finished.append(height)
            with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOT',root), \
                 patch.object(controller,'FEE_ROOTS',(root,root/'preflight')),patch.object(controller,'stopped_owned_handles',lambda run:None):
                journey.execute_fees(resume=True)
            self.assertEqual(lifecycle,['start','pause_native','stop'])
            self.assertFalse(any('submit' in name or 'continue' in name for name in phases))
            retired=phases.index('fee-archive-terminal-l')
            self.assertEqual(phases[retired-3:retired],['fee-observe-alice','fee-observe-bob','fee-observe-carol'])
            self.assertEqual(phases[retired+1],'fee-query-l')
            self.assertLess(phases.index('fee-query-u'),phases.index('fee-query-r'))
            self.assertEqual(sum(name.startswith('fee-observe-') for name in phases),15)
            self.assertEqual(finished,[20])
            self.assertTrue(controller.read(root/'execution-outcome-0.json')['success'])

    def test_completed_fee_result_never_starts_native_for_reporting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);controller.save(root/'result.json',dict(status='PASS'))
            journey=object.__new__(controller.Journey);journey.runtime=dict(journey='fees')
            journey.lifecycle=lambda *args,**kwargs:self.fail('completed result cannot start native')
            with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOTS',(root,)):
                with self.assertRaisesRegex(RuntimeError,'FEE_COMPLETED_RESULT_RETAINED_NO_NATIVE_RESTART'):
                    journey.execute_fees(resume=True)

    def settled_fee_fixture(self,root,primary=False,s12=False):
        import threading
        native=root/'native';native.mkdir();(root/'history').mkdir()
        (root/'.local/CEC-NAM/S10').mkdir(parents=True)
        runtime=dict(journey='acceptance' if s12 else 'fees',native_directory=str(native),fee_policy=dict(policy_id_hex='policy'))
        controller.save(root/'runtime.json',runtime)
        controller.save(root/'forecast.json',dict(controller_seconds=86400,history_source_bytes=67108864))
        controller.save(root/'limits.json',dict(max_native_height=4096))
        manifest=dict(profile_id_hex='profile',validators=[dict(operator_id=f'v{i:03}') for i in range(4)])
        controller.save(native/'manifest.json',manifest);controller.save(native/'engine-genesis.json',dict(chain_id='original-chain'))
        groups=[(('i',),4),(('t','c'),8),(('o',),12)] if s12 else [(('t','c'),12)]+([(('u',),16),(('r',),20),(('g',),24),(('i',),28)] if primary else [])
        stages=[stage for group,_ in groups for stage in group]
        ids={stage:format(i+1,'x')*64 for i,stage in enumerate(stages+(['l'] if primary else []))}
        for group,at in groups:
            controller.save(root/('fee-cut-'+'-'.join(group)+'.json'),dict(
                transactions={stage:ids[stage] for stage in group},checkpoints={stage:at for stage in group},through=at+1))
        height=groups[-1][1]+1
        for stage,tx in ids.items():
            original=dict(stage=stage,command='original-'+stage)
            controller.save(root/f'fee-operation-{stage}.json',original)
            candidate=('public-candidate-'+stage).encode()
            controller.save(root/f'fee-{stage}-continued-snapshot.json',dict(stage=stage,command=original['command'],
                original_approval=original,native_command='b'*64,candidate_b64=base64.b64encode(candidate).decode(),
                proof_sha256='a'*64,frames_sha256=[],outputs=[],observation=dict(transaction=tx,
                    candidate_sha256=hashlib.sha256(candidate).hexdigest(),proof_dispatch_marker=True)))
        controller.save(root/'pending-c-archive-pending-result.json',dict(status='PASS'))
        if primary:
            controller.save(root/'fee-l-reserved.json',dict(evidence=dict(transaction_id_hex=ids['l'])))
            for phase_name in ('pending','terminal'):
                controller.save(root/f'pending-l-archive-{phase_name}-result.json',dict(status='PASS',height=17))
            for label in ('late-l','late-l-after-r'):
                controller.save(root/f'fee-{label}-0.json',dict(ok=False,code='ALREADY_CHECKPOINTED'))
        for at in range(1,height+2):
            header=dict(height=str(at),chain_id='original-chain',validators_hash='same',next_validators_hash='same')
            controller.save(root/'history'/f'block-{at}.json',dict(result=dict(block=dict(header=header))))
            controller.save(root/'history'/f'commit-{at}.json',dict(result=dict(signed_header=dict(header=header))))
        journey=object.__new__(controller.Journey);journey.runtime=runtime;journey.native_directory=native
        journey.run=SimpleNamespace(manifest=manifest,manifest_hash=controller.sha(native/'manifest.json'),
            native_preflight=lambda node:dict(height=height+1,engine_may_have_signed=False))
        journey.lab=SimpleNamespace(checkpoints=SimpleNamespace(MAX_BLOCK=67108864,MAX_COMMIT=16777216))
        journey.capture=SimpleNamespace(stop=lambda:[]);journey.stop_clock=threading.Event()
        journey.clock_thread=None;journey.clock_error=None
        return journey,height,stages

    def test_s12_complete_cut_continues_receipts_without_native_or_financial_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);journey,height,stages=self.settled_fee_fixture(root,s12=True);events=[]
            journey.lifecycle=lambda *a,**k:self.fail('completed S12 cut started native')
            journey.api=lambda *a,**k:self.fail('completed S12 cut queried node API')
            journey.clock=lambda **k:events.append('clock')
            journey.start_recovery_history=lambda at:events.append(('history',at))
            journey.start_providers=lambda:events.append('providers')
            journey.s12_device_denial=lambda:events.append('original-device-denied')
            journey.fee_phase=lambda name,*a,**k:events.append(name)
            journey.fee_finish=lambda at:events.append(('final-replay',at))
            with patch.object(controller,'ROOT',root),patch.object(controller,'S12_ROOT',root), \
                 patch.object(controller,'S12_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda run:None):
                journey.execute_s12(resume=True)
            self.assertEqual(stages,['i','t','c','o'])
            self.assertEqual([name for name in events if isinstance(name,str) and name.startswith('fee-query-')],
                             ['fee-query-'+stage for stage in stages])
            self.assertEqual(events[-3:],['recovery-reopen','fee-accounting',('final-replay',height)])
            self.assertFalse(any(isinstance(name,str) and ('submit' in name or 'continue' in name) for name in events))
            self.assertTrue(controller.read(root/'execution-outcome-0.json')['success'])

    def test_s12_changed_complete_cut_refuses_before_any_services(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);journey,_,_=self.settled_fee_fixture(root,s12=True)
            path=root/'fee-o-continued-snapshot.json';record=controller.read(path)
            record['candidate_b64']=base64.b64encode(b'changed').decode();path.write_bytes(controller.encoded(record))
            journey.lifecycle=lambda *a,**k:self.fail('changed cut started native')
            journey.start_providers=lambda:self.fail('changed cut started services')
            with patch.object(controller,'ROOT',root),patch.object(controller,'S12_ROOT',root), \
                 patch.object(controller,'S12_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda run:None):
                with self.assertRaisesRegex(RuntimeError,'FEE_RETAINED_COMPLETE_ORIGINAL_CAPTURE'):
                    journey.execute_s12(resume=True)

    def test_s12_completed_same_cut_receipts_reuse_views_but_still_account_and_replay(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);journey,height,_=self.settled_fee_fixture(root,s12=True);events=[]
            tx=controller.read(root/'fee-o-continued-snapshot.json')['observation']['transaction']
            controller.save(root/'recovery-reopen-final.json',dict(status='PASS',height=height,
                disk_reopened=True,all_live_notes_eligible=True,onward_authenticated_terminal=tx))
            view=dict(height=height,state_hash='same-state',tree_root='same-root',tree_size=21,
                      supplies={},notes=[dict(locked=False)])
            for owner in ('alice','bob','carol'):
                controller.save(root/f'fee-{owner}-{height}-v0-snapshot.json',view)
            journey.lifecycle=lambda *a,**k:self.fail('completed receipts started native')
            journey.api=lambda *a,**k:self.fail('completed receipts queried node API')
            journey.clock=lambda **k:None;journey.start_recovery_history=lambda at:None
            journey.start_providers=lambda:None;journey.s12_device_denial=lambda:None
            def phase(name,*a,**k):
                self.assertEqual(name,'fee-accounting');events.append(name)
            journey.fee_phase=phase;journey.fee_finish=lambda at:events.append(('final-replay',at))
            with patch.object(controller,'ROOT',root),patch.object(controller,'S12_ROOT',root), \
                 patch.object(controller,'S12_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda run:None):
                self.assertTrue(journey.s12_completed_receipts(height))
                journey.execute_s12(resume=True)
                self.assertFalse(journey.s12_completed_receipts(height+1))
                changed=dict(view,state_hash='foreign-state')
                controller.save(root/f'fee-bob-{height}-v1-snapshot.json',changed)
                self.assertFalse(journey.s12_completed_receipts(height))
            self.assertEqual(events,['fee-accounting',('final-replay',height)])

    def test_s12_retained_component_preflight_does_not_restart_native(self):
        import threading
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'native').mkdir();(root/'history').mkdir()
            (root/'restored').mkdir();(root/'.local/CEC-NAM/S12/checks').mkdir(parents=True)
            for height in (1,2):
                for kind in ('block','commit','replay'):
                    controller.save(root/'history'/f'{kind}-{height}.json',dict(original=True))
            for name in ('create-result.json','setup-result.json','contacts-result.json','supply-provisioned.json',
                         'fee-private-capacity.json','fee-history-forecast.json','recovery-preflight.json',
                         'recovery-kit-check.json','s12-device-denial.json','restored/recovery-stale-writer-refusal.json'):
                controller.save(root/name,dict(retained=True))
            runtime=dict(journey='acceptance',fee_policy={})
            controller.save(root/'runtime.json',runtime)
            controller.save(root/'forecast.json',dict(controller_seconds=86400,original_candidates=0,max_native_height=128))
            controller.save(root/'native/manifest.json',dict(original=True))
            controller.save(root/'artifact-bindings.json',dict(runtime=dict(roles={}),workers=dict(roles={})))
            (root/'restored/bob').mkdir()
            controller.save(root/'restored/bob/owner-paths.json',dict(status='ORIGINAL_KIT_RESTORED',disk_reopened=True,verified_height=2))
            (root/'restored/bob/restore-complete').write_text('CEC-S26-RESTORED-REOPENED\n')
            journey=object.__new__(controller.Journey);journey.runtime=runtime;journey.roles={}
            journey.capture=SimpleNamespace(stop=lambda:[]);journey.stop_clock=threading.Event()
            journey.clock_thread=None;journey.clock_error=None;events=[]
            journey.run=SimpleNamespace(manifest=dict(validators=[]),native_preflight=lambda _:None)
            journey.clock=lambda **k:None;journey.start_providers=lambda:None
            journey.start_recovery_history=lambda h:events.append(('history',h))
            journey.s12_device_denial=lambda:None;journey.recovery_restore=lambda:None
            journey.fee_phase=lambda name,*a,**k:events.append(name)
            journey.api=lambda *a,**k:self.fail('private preflight must not use native API')
            def lifecycle(label,operation,**kwargs):
                self.assertEqual(operation,'stop');events.append('owned-stop');return dict(status='STOPPED')
            journey.lifecycle=lifecycle
            with patch.object(controller,'ROOT',root),patch.object(controller,'MAIN',root), \
                 patch.object(controller,'S12_ROOT',root/'primary'),patch.object(controller,'S12_PREFLIGHT_ROOT',root), \
                 patch.object(controller,'S12_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda _:None):
                journey.execute_s12(resume=True)
            self.assertEqual(events,[('history',2),'recovery-reopen','owned-stop'])
            self.assertEqual(controller.read(root/'component-result.json')['verified_height'],2)
            self.assertTrue(controller.read(root/'execution-outcome-0.json')['success'])

    def test_complete_fee_cut_continues_receipts_without_nodes_or_financial_actions(self):
        for primary in (False,True):
            with self.subTest(primary=primary),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);journey,height,stages=self.settled_fee_fixture(root,primary);events=[]
                journey.lifecycle=lambda *a,**k:self.fail('receipt-only lifecycle must not launch native')
                journey.api=lambda *a,**k:self.fail('receipt-only must not query node API')
                journey.fee_window=lambda:self.fail('receipt-only must not open a selection window')
                journey.clock=lambda **k:events.append('clock');journey.start_providers=lambda:events.append('providers')
                def phase(name,*args,**kwargs):
                    self.assertTrue(name.startswith(('fee-observe-','fee-query-')) or name=='fee-archive-terminal-c')
                    self.assertIsNone(kwargs.get('ready'));events.append(name)
                journey.fee_phase=phase
                def finish(at):
                    self.assertEqual(at,height);events.append('one-final-replay')
                    controller.save(root/'result.json',dict(status='PASS',roles_sha256={},controller_sha256='controller',
                        replay_capture='captures/replay',replay_stdout_sha256='replay'))
                journey.fee_finish=finish
                with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOT',root if primary else root/'primary'), \
                     patch.object(controller,'FEE_PREFLIGHT_ROOT',root/'preflight' if primary else root), \
                     patch.object(controller,'FEE_ROOTS',(root,)),patch.object(controller,'MAIN',root), \
                     patch.object(controller,'stopped_owned_handles',lambda run:None):
                    journey.execute_fees(resume=True)
                self.assertEqual(events[:5],['clock','providers','fee-observe-alice','fee-observe-bob','fee-observe-carol'])
                self.assertEqual([event for event in events if event.startswith('fee-query-')],
                    ['fee-query-'+stage for stage in stages]+(['fee-query-l'] if primary else []))
                self.assertEqual(events[-2:],['fee-archive-terminal-c','one-final-replay'])
                self.assertNotIn('fee-archive-terminal-l',events)
                self.assertTrue(controller.read(root/'execution-outcome-0.json')['success'])

    def test_invalid_complete_fee_cut_cannot_fall_back_to_native(self):
        for changed in ('identity','prefix','capture'):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);journey,_,_=self.settled_fee_fixture(root)
                if changed=='prefix':(root/'history/block-14.json').unlink()
                else:
                    path=root/('fee-cut-t-c.json' if changed=='identity' else 'fee-t-continued-snapshot.json')
                    record=controller.read(path)
                    if changed=='identity':record['transactions']['t']='f'*64
                    else:record['candidate_b64']=base64.b64encode(b'changed').decode()
                    path.write_bytes(controller.encoded(record))
                journey.lifecycle=lambda *a,**k:self.fail('invalid completed evidence started native')
                journey.start_providers=lambda:self.fail('invalid completed evidence started providers')
                with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_PREFLIGHT_ROOT',root), \
                     patch.object(controller,'FEE_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda run:None):
                    with self.assertRaises((RuntimeError,FileNotFoundError)):journey.execute_fees(resume=True)

    def test_receipt_only_primary_requires_all_six_settlement_cuts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);journey,height,stages=self.settled_fee_fixture(root,True)
            with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOT',root):
                self.assertEqual(journey.fee_retained_complete_cut(),(height,tuple(stages)))
                (root/'fee-cut-i.json').unlink()
                self.assertIsNone(journey.fee_retained_complete_cut())

    def test_retained_reserve_skips_owner_after_node_queries_but_uncertified_c_still_runs(self):
        import threading
        for pending_c in (False,True):
            with self.subTest(pending_c=pending_c),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);(root/'history').mkdir();(root/'history/block-2.json').write_bytes(b'original')
                controller.save(root/'runtime.json',dict(journey='fees'))
                controller.save(root/'forecast.json',dict(controller_seconds=86400))
                for marker in ('create-result.json','setup-result.json','contacts-result.json','supply-provisioned.json',
                               'fee-history-forecast.json','fee-private-capacity.json'):
                    controller.save(root/marker,dict(retained=True))
                controller.save(root/'fee-operation-t.json',dict(command='original-t'))
                controller.save(root/'fee-t-continued-snapshot.json',dict(observation=dict(transaction='11'*32)))
                controller.save(root/'fee-t-reserved.json',dict(result='fee_evidence',command_id='original-t',
                    evidence=dict(transaction_id_hex='11'*32,reserve_b64='b3JpZ2luYWw=',group_b64=None)))
                if pending_c:controller.save(root/'fee-operation-c.json',dict(command='original-c'))
                journey=object.__new__(controller.Journey);journey.runtime=dict(journey='fees')
                journey.run=SimpleNamespace(manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(4)]),
                    native_preflight=lambda node:dict(height=2,engine_may_have_signed=False))
                journey.capture=SimpleNamespace(stop=lambda:[]);journey.stop_clock=threading.Event()
                journey.clock_thread=None;journey.clock_error=None
                journey.clock=lambda **kwargs:None;journey.start_providers=lambda:None;journey.fee_ready=lambda:None
                journey.lifecycle=lambda label,operation,**kwargs:dict(status='NATIVE_PAUSED' if operation=='pause_native' else 'STOPPED')
                queries=[];phases=[]
                def api(index,operation,**kwargs):
                    self.assertEqual(operation,'get_payment_status');queries.append((index,kwargs['tx_id_hex']))
                    return dict(status='RESERVED_NOT_PUBLISHED')
                journey.api=api
                def phase(name,*args,**kwargs):
                    phases.append(name)
                    if name=='fee-capture-c':
                        controller.save(root/'fee-c-captured-snapshot.json',dict(observation=dict(transaction=None)))
                        return
                    self.assertEqual(name,'fee-continue-c' if pending_c else 'fee-submit-c')
                    raise RuntimeError('STOP_BEFORE_UNCERTIFIED_C')
                journey.fee_phase=phase
                with patch.object(controller,'ROOT',root),patch.object(controller,'FEE_ROOT',root/'primary'), \
                     patch.object(controller,'FEE_ROOTS',(root,)),patch.object(controller,'stopped_owned_handles',lambda run:None):
                    with self.assertRaisesRegex(RuntimeError,'STOP_BEFORE_UNCERTIFIED_C'):
                        journey.execute_fees(resume=True)
                self.assertEqual(queries,[(i,'11'*32) for i in range(4)]*2)
                self.assertNotIn('fee-continue-t',phases)
                self.assertNotIn('fee-submit-t',phases)

    def test_every_optional_window_waits_for_an_actual_new_common_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);nodes=[dict(operator_id=f'v{i:03}',api_address=f'127.0.0.1:{12000+i}') for i in range(4)]
            for node in nodes:
                directory=root/'validators'/node['operator_id'];directory.mkdir(parents=True)
                (directory/'metrics-token').write_text('component-token')
            journey=object.__new__(controller.Journey);journey.native_directory=root
            events=[];state=dict(height=7)
            journey.api=lambda *args,**kwargs:dict(height=state['height'])
            def until(action,predicate,code,**kwargs):
                self.assertEqual(code,'FEE_REAL_EMPTY_COMMIT_WINDOW')
                self.assertFalse(predicate(action()))
                state['height']=8
                self.assertTrue(predicate(action()))
                events.append('actual-new-commit')
                return action()
            journey.until=until
            def request(address,body,**kwargs):
                self.assertEqual(body,dict(operation='nam_s10_fee_window',height=9))
                self.assertEqual(events[0],'actual-new-commit')
                events.append(address);return dict(status='OPEN')
            journey.run=SimpleNamespace(manifest=dict(validators=nodes),_local_public_request=request)
            records=[];journey.fee_record=lambda label,value:records.append((label,value))
            journey.fee_window()
            self.assertEqual(len(events),5)
            self.assertEqual(records[0][1]['height'],9)

    def test_partial_inclusion_is_strict_before_dispatch_and_waits_during_settlement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);(root/'history').mkdir()
            for height in range(1,7):
                for kind in ('block','commit'):(root/'history'/f'{kind}-{height}.json').write_bytes(b'original')
            controller.save(root/'fee-t-reserved-snapshot.json',dict(observation=dict(transaction='11'*32)))
            journey=object.__new__(controller.Journey);journey.fee_height=2;common=[False]
            journey.api=lambda index,*args,**kwargs:dict(status='CHECKPOINTED',checkpoint_height=4) if common[0] or index==0 else dict(status='RESERVED')
            journey.fee_ready=lambda:None
            journey.history=lambda _:self.fail('signed prefix already retained')
            polls=[]
            def until(action,predicate,code,seconds):
                self.assertEqual((code,seconds),('FEE_NATIVE_FINALITY',240))
                first=action();polls.append(first);self.assertIsNone(first)
                self.assertFalse(predicate(first));self.assertEqual(journey.fee_height,2)
                self.assertFalse((root/'fee-cut-t.json').exists())
                common[0]=True;settled=action();self.assertTrue(predicate(settled));return settled
            journey.until=until
            with patch.object(controller,'ROOT',root):
                with self.assertRaisesRegex(RuntimeError,'RECONCILE_BEFORE_DISPATCH'):journey.fee_known_settlement(('t',))
                self.assertIsNone(journey.fee_known_settlement(('t',),await_inclusion=True))
                controller.save(root/'fee-cut-t.json',dict(transactions={'t':'11'*32},checkpoints={'t':4},through=5))
                with self.assertRaisesRegex(RuntimeError,'RETAINED_FINALITY_CUT'):
                    journey.fee_settlement(('t',),ready=lambda:self.fail('retained cut mismatch must not start native'))
                self.assertEqual(polls,[])
                (root/'fee-cut-t.json').unlink()
                self.assertEqual(journey.fee_settlement(('t',)),5)
                self.assertEqual(journey.fee_height,5)
                self.assertEqual(controller.read(root/'fee-cut-t.json')['transactions'],{'t':'11'*32})
                self.assertEqual(polls,[None])


class S04ProfileChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = controller.module('swaps_s04_profile_checks', Path(__file__).with_name('swaps-s04.py'))

    def test_selected_wallet_profile_is_checked_before_clock_and_native_start(self):
        # Controller ordering only; the real frozen helper owns profile and
        # genesis authentication. No wallet helper or native service runs here.
        with tempfile.TemporaryDirectory() as temporary:
            journey = self.driver.Journey.__new__(self.driver.Journey)
            journey.capture, journey.roles = object(), {'wallet_test': {'path': '/selected-frozen-wallet'}}
            events = []

            def checked(capture, roles, name):
                self.assertIs(capture, journey.capture)
                self.assertIs(roles, journey.roles)
                self.assertEqual(name, 'validate-profile')
                events.append('profile')

            def start(label, operation):
                self.assertEqual((label, operation), ('s04-native-start', 'start'))
                events.append('native-start')
                raise RuntimeError('STOP_AFTER_START_ORDER')

            with patch.object(self.driver.base, 'ROOT', Path(temporary)), \
                 patch.object(self.driver, 'phase', side_effect=checked), \
                 patch.object(journey, 'clock', side_effect=lambda **_: events.append('clock')), \
                 patch.object(journey, 'lifecycle', side_effect=start):
                with self.assertRaisesRegex(RuntimeError, 'STOP_AFTER_START_ORDER'):
                    journey.setup_original_owners()
            self.assertEqual(events, ['profile', 'clock', 'native-start'])

    def test_profile_refusal_prevents_clock_and_native_start(self):
        journey = self.driver.Journey.__new__(self.driver.Journey)
        journey.capture, journey.roles = object(), {'wallet_test': {'path': '/selected-frozen-wallet'}}
        with patch.object(self.driver, 'phase', side_effect=RuntimeError('CURRENT_PROFILE')) as check, \
             patch.object(journey, 'clock') as clock, patch.object(journey, 'lifecycle') as lifecycle:
            with self.assertRaisesRegex(RuntimeError, 'CURRENT_PROFILE'):
                journey.setup_original_owners()
            check.assert_called_once_with(journey.capture, journey.roles, 'validate-profile')
            clock.assert_not_called()
            lifecycle.assert_not_called()


class S04RestoreSandboxChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = controller.module('swaps_s04_sandbox_checks', Path(__file__).with_name('swaps-s04.py'))

    def test_only_checking_workspace_is_added_to_loss_sandbox(self):
        with tempfile.TemporaryDirectory(prefix='cec-s04-boundary-') as temporary:
            main, source = Path(temporary)/'main', Path(temporary)/'source'
            root = source/'.local/CEC-SWAPS/S04/r10'
            root.mkdir(parents=True, mode=0o700)
            for directory in ('saved-recovery', 'native/profile', 'restored', 'w/q/wallet',
                              'w/q/keyring', 'history', 'history-service', 'requests', 'results',
                              'q/sa', 'q/sb', 'q/ra', 'q/rb'):
                (root/directory).mkdir(parents=True, mode=0o700)
            for name in ('runtime.json', 'clock', 'original-owner-offline.json',
                         'saved-recovery/bob-original-kit', 'saved-recovery/bob-original-card.json',
                         'native/manifest.json', 'native/engine-genesis.json', 'native/pndr-local-authorization.json',
                         'q/c.sock', 'q/enrollment', 'q/own-receive-enrollment', 'q/original-recovery-kit',
                         'q/sa/config', 'q/sb/config', 'q/ra/config', 'q/rb/config',
                         'q/sa/m.sock', 'q/sb/m.sock', 'q/ra/m.sock', 'q/rb/m.sock'):
                (root/name).write_bytes(b'synthetic allowed input')
            forbidden = [root/name for name in ('w/q', 'w/q/wallet', 'w/q/keyring', 'w/q/recovery-backend',
                'w/q/setup-secrets', 'history', 'history-service', 'requests', 'results', 'trade-refund.json',
                'q/sa/private-database')]
            for path in forbidden:
                if not path.exists():path.write_bytes(b'synthetic denied input')
            aliases = [Path('/proc')/str(os.getpid())/'root'/str(path).lstrip('/') for path in forbidden]
            worker = main/'.local/artifact-store/objects/sha256'/('a'*64)
            worker.parent.mkdir(parents=True)
            worker.write_bytes(b'synthetic public artifact')
            journey = self.driver.Journey.__new__(self.driver.Journey)
            journey.roles = {'archive': {'path': str(worker), 'sha256_hex': 'a'*64}}
            checks = root/'recovery-checks'
            script = ('import os,sys\nfrom pathlib import Path\n'
                      'checks=Path(sys.argv[1]); assert checks.stat().st_mode & 0o777 == 0o700\n'
                      '(checks/"kit-check-0").mkdir(mode=0o700)\n'
                      '(checks/"kit-check-0/probe").write_bytes(b"synthetic capture")\n'
                      'assert Path(sys.argv[2]).read_bytes()==b"synthetic allowed input"\n'
                      'try: fd=os.open(sys.argv[2],os.O_WRONLY)\n'
                      'except OSError as error: assert error.errno in (13,30)\n'
                      'else: os.close(fd); raise AssertionError("original kit mount writable")\n'
                      'for path in sys.argv[3:]:\n'
                      ' try: fd=os.open(path,os.O_RDONLY)\n'
                      ' except (PermissionError,FileNotFoundError): continue\n'
                      ' os.close(fd); raise AssertionError("lost-device input exposed")\n')
            with patch.object(self.driver.base, 'MAIN', main), patch.object(self.driver.base, 'ROOT', root), \
                 patch.object(self.driver.history_helpers, 'C', source):
                argv = journey.restore_sandbox([sys.executable, '-c', script, checks,
                    root/'saved-recovery/bob-original-kit', *forbidden, *aliases])
                result = subprocess.run(argv, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual((checks/'kit-check-0/probe').read_bytes(), b'synthetic capture')
            self.assertEqual(list((root/'restored').iterdir()), [])

    def test_checking_workspace_alias_is_refused_before_sandbox(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'unrelated').mkdir(mode=0o700)
            (root/'recovery-checks').symlink_to(root/'unrelated')
            journey = self.driver.Journey.__new__(self.driver.Journey)
            with patch.object(self.driver.base, 'ROOT', root), \
                 patch.object(self.driver.history_helpers.Journey, 'restore_sandbox') as inherited:
                with self.assertRaisesRegex(RuntimeError, 'CANONICAL_PRIVATE_DIRECTORY'):
                    journey.restore_sandbox(['/must-not-execute'])
                inherited.assert_not_called()
            self.assertEqual(list((root/'unrelated').iterdir()), [])


class S04SnapshotChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = controller.module('swaps_s04_controller_checks', Path(__file__).with_name('swaps-s04.py'))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root/'results').mkdir()
        selected = patch.object(self.driver.base, 'ROOT', self.root)
        selected.start()
        self.addCleanup(selected.stop)
        self.journey = self.driver.Journey.__new__(self.driver.Journey)
        self.journey.height = lambda: self.fail('retained evidence must not poll native state')
        self.journey.step = lambda *args, **kwargs: self.fail('retained evidence must not launch another phase')

    def pair(self, owner=1, height=7, name='retained'):
        # Synthetic readback DATA only; these tests do not establish native
        # authentication, wallet recovery or financial completion.
        snapshot = dict(height=height, owner=self.driver.DEVICES[owner], state_hash='11'*32,
                        balances={}, notes=[])
        context = dict(nam={field:[index]*32 for index,field in enumerate(('bootstrap','genesis','proof','policy'),1)},
                       network=[5]*32, configuration=[6]*32, suite=1, profile=[7]*32, engine_genesis=[8]*32)
        state = dict(height=height, consensus_time=dict(seconds=123, nanos=0), native_context=context,
                     disk_reopened=True, restored=owner == 1, trade_ids=[], trade_closure_audited=True)
        snapshot_path = self.root/f's04-{name}-reopened-owner-{owner}-snapshot.json'
        state_path = self.root/'results'/f'state-{name}-{owner}.json'
        snapshot_path.write_text(json.dumps(snapshot))
        state_path.write_text(json.dumps(state))
        return snapshot, state, snapshot_path, state_path

    def refused(self, code, owners=(1,)):
        original = {path: path.read_bytes() for path in self.root.rglob('*.json')}
        with self.assertRaisesRegex(RuntimeError, code):
            self.journey.snapshot('retained', owners)
        self.assertEqual({path: path.read_bytes() for path in self.root.rglob('*.json')}, original)

    def test_complete_retained_pairs_reuse_exact_rows_without_work(self):
        expected = [self.pair(owner)[0] for owner in (2, 0, 1)]
        original = {path: path.read_bytes() for path in self.root.rglob('*.json')}
        self.assertEqual(self.journey.snapshot('retained', (2, 0, 1)), expected)
        self.assertEqual({path: path.read_bytes() for path in self.root.rglob('*.json')}, original)

    def test_missing_member_or_partial_owner_set_stays_guarded(self):
        for missing in (2, 3):
            with self.subTest(missing=missing):
                self.pair()[missing].unlink()
                self.refused('S04_PARTIAL_SNAPSHOT_CONTINUE_ORIGINAL_CUT')
        self.pair()
        self.refused('S04_PARTIAL_SNAPSHOT_CONTINUE_ORIGINAL_CUT', (1, 2))

    def test_false_or_missing_audit_completion_flags_refuse(self):
        for field in ('disk_reopened', 'trade_closure_audited'):
            for value in (False, None, 1):
                with self.subTest(field=field, value=value):
                    _, state, _, path = self.pair()
                    if value is None:
                        del state[field]
                    else:
                        state[field] = value
                    path.write_text(json.dumps(state))
                    self.refused('S04_COMPLETED_SNAPSHOT_AUDIT')

    def test_mismatched_audit_height_or_snapshot_owner_refuses(self):
        for field, value in (('height', 8), ('height', True), ('owner', 'r')):
            with self.subTest(field=field, value=value):
                snapshot, state, snapshot_path, state_path = self.pair()
                row, path = (snapshot, snapshot_path) if field == 'owner' else (state, state_path)
                row[field] = value
                path.write_text(json.dumps(row))
                self.refused('S04_SNAPSHOT_AUDIT_OWNER_AND_CUT')

    def test_multiple_owners_cannot_mix_retained_cuts(self):
        self.pair(0)
        for height, state_hash in ((8, '11'*32), (7, '22'*32)):
            with self.subTest(height=height, state_hash=state_hash):
                snapshot, _, path, _ = self.pair(1, height)
                snapshot['state_hash'] = state_hash
                path.write_text(json.dumps(snapshot))
                self.refused('S04_SNAPSHOT_SHARED_CUT', (0, 1))

    def test_new_snapshot_without_audit_cannot_be_reused_or_restarted(self):
        self.journey.height = lambda: 8
        calls = []
        def incomplete_phase(*args, **kwargs):
            calls.append((args, kwargs))
            self.pair()[3].unlink()
        self.journey.step = incomplete_phase
        with self.assertRaisesRegex(RuntimeError, 'S04_COMPLETE_SNAPSHOT_AUDIT_PAIR'):
            self.journey.snapshot('retained', (1,))
        self.assertEqual(calls, [(('snapshot', 7), dict(CEC_SWAPS_S04_LABEL='retained', CEC_SWAPS_S04_OWNER='1'))])
        self.journey.height = lambda: self.fail('partial evidence must not select a new cut')
        self.journey.step = lambda *args, **kwargs: self.fail('partial evidence must not restart')
        self.refused('S04_PARTIAL_SNAPSHOT_CONTINUE_ORIGINAL_CUT')

    def test_final_reuses_onward_pairs_and_only_observes_alice_at_their_cut(self):
        onward = [self.pair(owner, name='refund-onward-received')[0] for owner in (1,2)]
        original = {path: path.read_bytes() for path in self.root.rglob('*.json')}
        calls = []
        def observe(name, height, **extra):
            calls.append((name, height, extra))
            self.pair(int(extra['CEC_SWAPS_S04_OWNER']), height, extra['CEC_SWAPS_S04_LABEL'])
        self.journey.step = observe
        rows, evidence = self.journey.final_snapshots()
        self.assertEqual(calls, [('snapshot',7,dict(CEC_SWAPS_S04_LABEL='final',CEC_SWAPS_S04_OWNER='0'))])
        self.assertEqual(rows[1:], onward)
        self.assertEqual([row['owner'] for row in rows], ['p','q','r'])
        self.assertEqual(evidence, {
            'alice':dict(snapshot='s04-final-reopened-owner-0-snapshot.json',audit='results/state-final-0.json'),
            'bob':dict(snapshot='s04-refund-onward-received-reopened-owner-1-snapshot.json',audit='results/state-refund-onward-received-1.json'),
            'carol':dict(snapshot='s04-refund-onward-received-reopened-owner-2-snapshot.json',audit='results/state-refund-onward-received-2.json')})
        self.assertEqual({path: path.read_bytes() for path in original}, original)
        self.assertEqual({path.relative_to(self.root).as_posix() for path in self.root.rglob('*.json')},
                         {path for pair in evidence.values() for path in pair.values()})
        self.journey.step = lambda *args, **kwargs: self.fail('completed final pairs must be reused')
        self.assertEqual(self.journey.final_snapshots(), (rows, evidence))

    def test_final_requires_completed_onward_pairs_before_any_alice_work(self):
        with self.assertRaisesRegex(RuntimeError, 'S04_FINAL_RETAINED_ONWARD_PAIRS'):
            self.journey.final_snapshots()
        self.pair(2, name='refund-onward-received')
        for missing in (2,3):
            with self.subTest(missing=missing):
                self.pair(1, name='refund-onward-received')[missing].unlink()
                with self.assertRaisesRegex(RuntimeError, 'S04_FINAL_RETAINED_ONWARD_PAIRS'):
                    self.journey.final_snapshots()
        _, state, _, path = self.pair(1, name='refund-onward-received')
        state['trade_closure_audited'] = False
        path.write_text(json.dumps(state))
        with self.assertRaisesRegex(RuntimeError, 'S04_COMPLETED_SNAPSHOT_AUDIT'):
            self.journey.final_snapshots()

    def test_final_refuses_different_alice_cut_state_or_context_without_rewind(self):
        for owner in (1,2):self.pair(owner, name='refund-onward-received')
        for height, changed, code in ((6,None,'S04_SNAPSHOT_EXPLICIT_CUT'),
                                      (8,None,'S04_SNAPSHOT_EXPLICIT_CUT'),
                                      (7,'state','S04_FINAL_AUTHENTICATED_SHARED_CUT'),
                                      (7,'context','S04_FINAL_AUTHENTICATED_SHARED_CONTEXT'),
                                      (7,'restored','S04_FINAL_ORIGINAL_AND_RESTORED_OWNERS')):
            with self.subTest(height=height, changed=changed):
                row, state, snapshot, audit = self.pair(0, height, 'final')
                if changed == 'state':
                    row['state_hash'] = '22'*32
                    snapshot.write_text(json.dumps(row))
                if changed == 'context':
                    state['native_context']['engine_genesis'] = [9]*32
                    audit.write_text(json.dumps(state))
                if changed == 'restored':
                    state['restored'] = True
                    audit.write_text(json.dumps(state))
                original = {path: path.read_bytes() for path in self.root.rglob('*.json')}
                with self.assertRaisesRegex(RuntimeError, code):self.journey.final_snapshots()
                self.assertEqual({path: path.read_bytes() for path in self.root.rglob('*.json')}, original)

    def test_snapshot_refuses_missing_or_mixed_native_contexts(self):
        self.pair(0)
        for context in (None, {}, {'engine_genesis':[9]*32}):
            with self.subTest(context=context):
                _, state, _, path = self.pair(1)
                state['native_context'] = context
                path.write_text(json.dumps(state))
                self.refused('S04_SNAPSHOT_SHARED_NATIVE_CONTEXT' if context else 'S04_SNAPSHOT_NATIVE_CONTEXT', (0,1))


if __name__ == '__main__':
    unittest.main()
