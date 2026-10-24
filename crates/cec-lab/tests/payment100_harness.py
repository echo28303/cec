#!/usr/bin/env python3
"""Finite workload correlation and preflight regressions, no network or secrets."""
import checkpoint_fixture as CF
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import io

ROOT=Path(__file__).resolve().parents[3]
import sys
sys.path.insert(0,str(ROOT/'scripts'))
loader=importlib.machinery.SourceFileLoader('payment100_harness',str(ROOT/'scripts/cec-bench-payment100.py'))
spec=importlib.util.spec_from_loader(loader.name,loader)
h=importlib.util.module_from_spec(spec)
loader.exec_module(h)

class Tests(unittest.TestCase):
    def test_skip_build_does_not_reread_current_execution_config(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(h,'ROOT',Path(d)), \
             mock.patch.object(h,'load_policy',side_effect=AssertionError('must not read')) as load, \
             mock.patch.object(h,'host_preflight',side_effect=RuntimeError('HOST_PREFLIGHT_STOP')), \
             mock.patch.object(h.os,'umask'), \
             mock.patch.object(sys,'argv',['cec-bench-payment100.py','--skip-build']):
            with self.assertRaisesRegex(RuntimeError,'HOST_PREFLIGHT_STOP'):
                h.main()
        load.assert_not_called()

    def test_shared_policy_changes_build_jobs_only_and_records_snapshot(self):
        original=dict(h.CONFIG)
        policy=dict(config_path='/public/config.json',config_sha256='a'*64,
                    effective_cpu_threads=32,ceilings=dict(cargo_jobs=32))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(h,'ROOT',Path(d)), \
             mock.patch.object(h,'load_policy',return_value=policy), \
             mock.patch.object(h,'host_preflight',return_value={'memory_bytes':{}}), \
             mock.patch.object(h.os,'umask'), \
             mock.patch.object(sys,'argv',['cec-bench-payment100.py','--jobs','7']), \
             mock.patch.object(h.Commands,'run',return_value={'exit_code':1}) as run:
            self.assertEqual(h.main(),1)
            preparations=list((Path(d)/'.local/payment100').glob('*/preparation.json'))
            self.assertEqual(len(preparations),1)
            snapshot=json.loads(preparations[0].read_text())['build_resource_policy']
            self.assertEqual(snapshot['cargo_jobs'],7)
            self.assertEqual(snapshot['policy'],policy)
            for call in run.call_args_list:
                argv=call.args[1]
                self.assertEqual(argv[argv.index('--jobs')+1],'7')
        self.assertEqual(h.CONFIG,original)

    def test_frame_budget_rejects_invalid_plan_before_signing(self):
        p=json.loads((ROOT/'crates/cec-lab/examples/local-plan.json').read_text())
        p['local']['max_pending']=128
        with self.assertRaisesRegex(ValueError,'FRAME_BUDGET'):h.validate_network_budget(p)
        p['local']['max_pending']=64
        self.assertLess(h.validate_network_budget(p),32*1024**2)

    def test_missing_sender_stdout_preserves_durable_intent_identity(self):
        with tempfile.TemporaryDirectory() as d:
            r=dict(value=None,directory=d)
            self.assertEqual(h.sender_value(r),{})
            (Path(d)/'wallet.jsonl').write_text(json.dumps(dict(stage='transaction_prepared',tx_id_hex='a'*64))+'\n')
            value=h.sender_value(r)
            self.assertEqual(value['tx_id_hex'],'a'*64)
            self.assertFalse(value['admission_reported'])

    def test_events_are_correlated_by_explicit_stage_not_assumed_order(self):
        events=[dict(stage='x',phase='end',ts_ns=20),dict(stage='x',phase='start',ts_ns=30),dict(stage='other',ts_ns=1)]
        self.assertEqual(h.event_time(events,'x','end'),20)
        self.assertIsNone(h.event_time(events,'missing'))

    def test_public_history_busy_retry_preserves_verification_response(self):
        lab=h.load_driver();diagnostics=[]
        body=dict(operation='get_checkpoint',height=7)
        checkpoint=CF.checkpoint(7)
        responses=[io.BytesIO(raw) for raw in (CF.frame(body,code='BUSY'),CF.frame(body,[checkpoint]))]
        for response in responses:response.headers=[('Content-Type',CF.cp.MEDIA_TYPE)]
        with mock.patch.object(lab.OPENER,'open',side_effect=responses) as opener, mock.patch.object(h.time,'sleep') as sleep:
            self.assertEqual(h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='get_checkpoint',height=7),diagnostics=diagnostics),checkpoint)
        self.assertEqual(opener.call_count,2);sleep.assert_called_once_with(.2)
        self.assertEqual([r['code'] for r in diagnostics],['BUSY'])

    def test_public_history_retry_is_finite_and_never_retries_submissions(self):
        lab=h.load_driver()
        responses=[io.BytesIO(CF.frame({'operation':'get_checkpoint'},code='BUSY')) for _ in range(8)]
        for response in responses:response.headers=[('Content-Type',CF.cp.MEDIA_TYPE)]
        with mock.patch.object(lab.OPENER,'open',side_effect=responses) as opener, mock.patch.object(h.time,'sleep') as sleep:
            with self.assertRaises(lab.LabError):h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='get_checkpoint',height=7))
        self.assertEqual(opener.call_count,8);self.assertEqual(sleep.call_count,7)
        with mock.patch.object(lab,'request',return_value={'observed':'once'}) as request:
            self.assertEqual(h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='submit_payment')),{'observed':'once'})
        request.assert_called_once()

if __name__=='__main__':unittest.main()
