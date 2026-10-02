#!/usr/bin/env python3
"""Finite workload correlation and preflight regressions, no network or secrets."""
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
        responses=[io.BytesIO(json.dumps(v).encode()) for v in
                   (dict(ok=False,code='BUSY'),dict(ok=True,code=None,data=dict(height=7)))]
        with mock.patch.object(lab.OPENER,'open',side_effect=responses) as opener, mock.patch.object(h.time,'sleep') as sleep:
            self.assertEqual(h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='get_checkpoint',height=7),diagnostics=diagnostics),dict(height=7))
        self.assertEqual(opener.call_count,2);sleep.assert_called_once_with(.2)
        self.assertEqual([r['code'] for r in diagnostics],['BUSY'])

    def test_public_history_retry_is_finite_and_never_retries_submissions(self):
        lab=h.load_driver()
        responses=[io.BytesIO(b'{"ok":false,"code":"BUSY"}') for _ in range(8)]
        with mock.patch.object(lab.OPENER,'open',side_effect=responses) as opener, mock.patch.object(h.time,'sleep') as sleep:
            with self.assertRaises(lab.LabError):h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='get_checkpoint',height=7))
        self.assertEqual(opener.call_count,8);self.assertEqual(sleep.call_count,7)
        with mock.patch.object(lab,'request',return_value={'observed':'once'}) as request:
            self.assertEqual(h.bounded_public_read(lab,'127.0.0.1:1234',dict(operation='submit_payment')),{'observed':'once'})
        request.assert_called_once()

if __name__=='__main__':unittest.main()
