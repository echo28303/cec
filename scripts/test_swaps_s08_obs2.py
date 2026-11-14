#!/usr/bin/env python3
"""OBS2 finite controller and disposable DATA transport; no retained services."""
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import test_swaps_s08_ns4 as ns4
import test_swaps_s08_late_schedule as late
from test_cec_checkpoints import frame


class Obs2Tests(unittest.TestCase):
    def test_exact_slot_and_no_financial_or_receiving_phase(self):
        s=ns4.controller(21)
        self.assertEqual(s.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r24-checked.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v18')
        self.assertEqual(s.operational_selected_bounds(),(6144,6143))
        self.assertEqual(s.operational_successor_clock_fields()['failed_clock_sha256'],s.OPERATIONAL_OBS2_PREDECESSOR_SHA)
        with self.assertRaises(RuntimeError):ns4.controller(23)
        for name in ('transfer','snapshot','operational-extension-continue','monitor-tick'):
            with self.assertRaises(RuntimeError):s.require_intake_only_phase(name,{})

    def test_one_durable_admission_preserves_original_and_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            s=ns4.controller(21);s.ROOT=Path(directory)
            (s.ROOT/'requests').mkdir();(s.ROOT/'requests/final-external-bob.json').write_text('{}')
            (s.ROOT/s.OPERATIONAL_SELECTION).write_text('{}')
            deadline=time.monotonic_ns()+10**9
            (s.ROOT/s.OPERATIONAL_CLOCK).write_text(json.dumps(dict(action_deadline_monotonic_ns=deadline,
                deadline_monotonic_ns=deadline+600*10**9)))
            identity=dict(receipt_sha256_hex='unknown-bytes-preserved')
            with mock.patch.object(s,'intake_only_successor_authority',return_value={}), \
                 mock.patch.object(s,'obs2_prior_evidence',return_value=identity):
                row=s.admit_obs2_original_abort(deadline)
                self.assertEqual(row['original_client_identity'],identity)
                self.assertEqual(row['deadline_monotonic_ns'],deadline)
                self.assertEqual((row['max_observation_admissions'],row['max_public_targets']),(1,2))
                with self.assertRaises(FileExistsError):s.admit_obs2_original_abort(deadline)
                with self.assertRaisesRegex(RuntimeError,'CURRENT_PARENT'):s.admit_obs2_original_abort(deadline+1)

    def test_obs2_has_no_early_refresh_or_private_history_export(self):
        with tempfile.TemporaryDirectory() as directory:
            s=ns4.controller(21);s.ROOT=Path(directory)
            (s.ROOT/'requests').mkdir();(s.ROOT/'results').mkdir()
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            current.intake_authority={};current.core=mock.Mock()
            operation=dict(operation='abort')
            with mock.patch.object(current,'command',return_value={'observed':True}) as command, \
                 mock.patch.object(s,'obs2_prior_evidence'),mock.patch.object(s,'record_successor_timing'), \
                 mock.patch.object(s,'observation_result_path',return_value=s.ROOT/'results/current-attempt.json'):
                self.assertEqual(current.external('final-external-bob',1,s.C1_TRADE,operation),{'observed':True})
            self.assertEqual(command.call_count,1);current.core.validate.assert_not_called();current.core.refresh.assert_not_called()
            current.height=lambda:6001;current.native_height_bounds=lambda:(6144,6143)
            current.until=mock.Mock();current.start_obs2_public_source=mock.Mock()
            current.history=mock.Mock(side_effect=AssertionError('private prefetch'))
            current.start_recovery_history=mock.Mock(side_effect=AssertionError('old fixed source'))
            current.sandbox=None;current.capture=mock.Mock();current.roles={}
            with mock.patch.object(s,'phase') as phase:
                s.Journey.step(current,'command',CEC_SWAPS_S08_REQUEST=str(s.ROOT/'requests/final-external-bob.json'))
            current.start_obs2_public_source.assert_called_once();self.assertEqual(phase.call_count,1)

    def test_late_fresh_decision_is_durable_without_mining_consumption(self):
        for stale in (False,True):
            with self.subTest(stale=stale),tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                s,current,btc,rpc,events,scope=late.LateScheduleTests().fixture(root,stale)
                scope['run_ordinal']=21;s.OPERATIONAL_RUN_ORDINAL=21
                parent,child=late.LateScheduleTests().trigger(s,scope)
                with parent,child,mock.patch.object(btc.subprocess,'run',side_effect=rpc), \
                     mock.patch.object(s,'intake_only_successor_authority',return_value={}),mock.patch.object(s,'obs2_prior_evidence'):
                    self.assertTrue(s.receive_late_abort_schedule(parent,scope,current.core,[False]))
                    decision=s.read(root/'s08-obs2-late-decision-r24.json')
                    self.assertEqual(decision['refresh_required'],stale)
                    self.assertEqual((root/'s08-intake-core-freshness-r24.used').exists(),stale)
                    self.assertEqual(current.core.refresh.call_count,int(stale))

    def test_provenance_keeps_base_target_and_financial_cut_separate(self):
        s=ns4.controller(21)
        provenance=dict(kind='unselected_public_suffix',selected_into_wallet=False,protected_base_height=5798,
            observed_target_height=5890,observed_target_consensus_seconds=123456,signed_successor_height=5891,
            **{name:'11'*32 for name in ('protected_base_state_hash_hex','protected_base_selection_sha256_hex',
                'protected_base_public_record_sha256_hex','observed_target_block_hash_hex',
                'observed_target_state_hash_hex','signed_successor_block_hash_hex')})
        value=dict(abort_observation=dict(native_verified_height=5890,native_consensus_time=123456,
            native_observation_provenance=provenance))
        self.assertEqual(s.obs2_observation_provenance(value)['protected_base_height'],5798)
        # The production runtime puts provenance inside the Abort observation.
        # A sibling top-level field cannot substitute for that authenticated DTO.
        crossed=dict(value,abort_observation=dict(value['abort_observation']),native_observation_provenance=provenance)
        del crossed['abort_observation']['native_observation_provenance']
        with self.assertRaises(RuntimeError):s.obs2_observation_provenance(crossed)
        provenance['signed_successor_height']=5890
        with self.assertRaises(RuntimeError):s.obs2_observation_provenance(value)

    def test_executor_transport_cannot_dispatch_the_admission_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            s=ns4.controller(21);s.ROOT=Path(directory)
            (s.ROOT/'s08-obs2-original-abort-admitted-r24.json').write_text('{}')
            end=time.monotonic_ns()+10**9
            selection=dict(deadline_monotonic_ns=end,wallet={})
            request=dict(timeout=.5,env=dict(CEC_SWAPS_S08_PHASE='command'))
            scope=dict(deadline_monotonic_ns=end)
            with mock.patch.object(s,'require_service_selection'),mock.patch.object(s,'require_intake_only_phase'), \
                 mock.patch.object(s,'require_c1_env'),mock.patch.object(s,'late_abort_schedule_scope',return_value=scope), \
                 mock.patch.object(s,'execute_bounded_wallet',return_value={}) as execute:
                s.execute_wallet_request(selection,request,[])
                with self.assertRaises(FileExistsError):s.execute_wallet_request(selection,request,[])
                self.assertEqual(execute.call_count,1)

    def test_retained_unknown_is_never_success_or_an_implicit_redispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            s=ns4.controller(21);s.ROOT=Path(directory)
            (s.ROOT/'requests').mkdir();(s.ROOT/'results').mkdir()
            request=s.ROOT/'requests/final-external-bob.json';request.write_text('{}')
            result=s.ROOT/'results/final-external-bob.json'
            result.write_bytes(s.base.encoded(dict(request_sha256=s.sha(request),response=dict(status='unknown'))))
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            with mock.patch.object(current,'external',side_effect=AssertionError('redispatch')), \
                 mock.patch.object(s,'selected_observation_result',return_value=result):
                with self.assertRaisesRegex(RuntimeError,'EXACT_RETAINED_FINAL_OBSERVATION'):
                    current.abort_check('final-external-bob',1,s.C1_TRADE,'11'*32,'native_resolved')

    def test_disposable_public_source_preserves_bytes_and_refuses_effects(self):
        s=ns4.controller(21)
        requests=[];binary=frame(kind=2,next_height=8,tip=7,height=7)
        validator_bytes=b'{"ok":true,"data":{"height":7,"validators":[]},"code":null}'
        class Native(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                requests.append(request)
                payload=binary if request['operation']=='stream_checkpoints' else validator_bytes
                media='application/vnd.cec.checkpoints.v1+octet-stream' if request['operation']=='stream_checkpoints' else 'application/json'
                self.send_response(200);self.send_header('Content-Type',media)
                self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
        with tempfile.TemporaryDirectory() as directory,http.server.HTTPServer(('127.0.0.1',0),Native) as upstream:
            native_thread=threading.Thread(target=upstream.serve_forever);native_thread.start()
            try:
                s.ROOT=Path(directory);deadline=time.monotonic_ns()+2*10**9
                def put(name,value):
                    path=s.ROOT/name;path.write_bytes(s.base.encoded(value));path.chmod(0o600)
                    return dict(path=str(path),sha256_hex=s.sha(path))
                selection=put(s.OPERATIONAL_SELECTION,{})
                clock=put(s.OPERATIONAL_CLOCK,dict(schema='cec-swaps-s08-operational-extension-clock-v18',run_ordinal=21,
                    boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    action_deadline_monotonic_ns=deadline,selection_sha256=selection['sha256_hex']))
                address=f'127.0.0.1:{upstream.server_address[1]}'
                config=dict(schema='cec-swaps-s08-obs2-public-source-v1',run_ordinal=21,
                    capture_root=str(s.observation_attempt_root()/'public-source'),source_address='127.0.0.1:19457',
                    native_address=address,deadline_monotonic_ns=deadline,clock=clock,selection=selection,
                    history_trust=put('trust.json',dict(history=dict(source=dict(address='127.0.0.1:19457')))),
                    native_config=put('node.json',dict(api_address=address)))
                path=s.ROOT/'s08-obs2-public-source-r24.json';path.write_bytes(s.base.encoded(config))
                put('s08-obs2-original-abort-admitted-r24.json',dict(deadline_monotonic_ns=deadline,run_ordinal=21,
                    clock_sha256=clock['sha256_hex'],selection_sha256=selection['sha256_hex']))
                bound=[];ready=threading.Event();original=http.server.HTTPServer
                def fixture_server(address,handler):
                    server=original(('127.0.0.1',0),handler);bound.append(server.server_address);ready.set();return server
                errors=[]
                def serve():
                    try:s.obs2_history_source(path)
                    except BaseException as error:errors.append(error)
                with mock.patch.object(http.server,'HTTPServer',side_effect=fixture_server):
                    thread=threading.Thread(target=serve);thread.start();self.assertTrue(ready.wait(1))
                    def call(request):
                        with contextlib.closing(http.client.HTTPConnection(*bound[0],timeout=1)) as connection:
                            connection.request('POST','/v0',body=json.dumps(request),headers={'Content-Type':'application/json'})
                            response=connection.getresponse();return response.status,response.read()
                    self.assertEqual(call(dict(operation='stream_checkpoints',from_height=7,limit=1)),(200,binary))
                    self.assertEqual(call(dict(operation='get_native_validators',height=7)),(200,validator_bytes))
                    self.assertEqual(call(dict(operation='submit_payment',payment_b64='AA=='))[0],400)
                    self.assertEqual(len(requests),2)
                    thread.join(timeout=3);self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
                self.assertEqual(len(list(s.observation_capture_root(config).glob('*.bin'))),2)
                with self.assertRaisesRegex(RuntimeError,'PARENT_EXPIRED'):s.obs2_history_source(path)
            finally:upstream.shutdown();native_thread.join()


if __name__=='__main__':unittest.main()
