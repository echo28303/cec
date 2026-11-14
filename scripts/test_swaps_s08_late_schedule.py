#!/usr/bin/env python3
"""Changed schedule, one-use durability and closed scope; no retained services."""
import hashlib
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest import mock

import test_swaps_s08_ns4 as ns4


class LateScheduleTests(unittest.TestCase):
    def fixture(self,root,stale=True):
        s=ns4.controller(19)
        current,btc,rpc,events,_=ns4.IntakeOnlyTests().ns8_freshness_fixture(s,root,stale)
        current.core.fixture_wall_time=lambda:time.time()
        request=root/'requests/final-external-bob.json';request.write_text('{}')
        scope=dict(run_ordinal=19,request_path=str(request),selected_clock_sha256='11'*32,
                   selection_sha256='22'*32,deadline_monotonic_ns=time.monotonic_ns()+10**9)
        return s,current,btc,rpc,events,scope

    def trigger(self,s,scope):
        parent,child=socket.socketpair()
        child.sendall(b'A'+hashlib.sha256(s.base.encoded(scope)).digest())
        return parent,child

    def test_actual_trigger_fresh_or_stale_and_duplicate(self):
        for stale in (False,True):
            with self.subTest(stale=stale),tempfile.TemporaryDirectory() as directory:
                s,current,btc,rpc,events,scope=self.fixture(Path(directory),stale)
                parent,child=self.trigger(s,scope)
                with parent,child,mock.patch.object(btc.subprocess,'run',side_effect=rpc):
                    handled=[False]
                    self.assertTrue(s.receive_late_abort_schedule(parent,scope,current.core,handled))
                    self.assertEqual(child.recv(33),b'A'+hashlib.sha256(s.base.encoded(scope)).digest())
                    self.assertEqual(current.core.refresh.call_count,int(stale))
                    self.assertEqual((Path(directory)/'s08-intake-core-freshness-r22.used').exists(),stale)
                    with self.assertRaisesRegex(RuntimeError,'DUPLICATE'):
                        s.receive_late_abort_schedule(parent,scope,current.core,handled)
                    self.assertEqual(current.core.refresh.call_count,int(stale))

    def test_wrong_scope_late_and_uncertain_after_cannot_invoke_again(self):
        for failure in ('scope','late','after'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);s,current,btc,rpc,events,scope=self.fixture(root)
                sent=dict(scope,selection_sha256='33'*32) if failure=='scope' else scope
                parent,child=self.trigger(s,sent)
                if failure=='late':scope['deadline_monotonic_ns']=time.monotonic_ns()-1
                persist=s.persist_freshness_record
                def save(path,value):
                    if path.suffix=='.json':raise RuntimeError('AFTER_UNCERTAIN')
                    persist(path,value)
                with parent,child,mock.patch.object(btc.subprocess,'run',side_effect=rpc), \
                     mock.patch.object(s,'persist_freshness_record',side_effect=save if failure=='after' else persist):
                    handled=[False]
                    with self.assertRaises(RuntimeError):s.receive_late_abort_schedule(parent,scope,current.core,handled)
                    self.assertEqual(current.core.refresh.call_count,int(failure=='after'))
                    if failure=='after':
                        self.assertTrue((root/'s08-intake-core-freshness-r22.used').is_file())
                        self.assertFalse((root/'s08-intake-core-freshness-r22.json').exists())
                        with self.assertRaises(RuntimeError):s.receive_late_abort_schedule(parent,scope,current.core,handled)
                        self.assertEqual(current.core.refresh.call_count,1)

    def test_expiry_during_refresh_preserves_consume_and_starts_no_after_rpc(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);s,current,btc,rpc,events,scope=self.fixture(root)
            parent,child=self.trigger(s,scope)
            refresh=current.core.refresh.side_effect;expired=[False]
            def consume_then_expire(**options):
                refresh(**options);expired[0]=True
            now=time.monotonic_ns
            with parent,child,mock.patch.object(btc.subprocess,'run',side_effect=rpc), \
                 mock.patch.object(s.time,'monotonic_ns',side_effect=lambda:scope['deadline_monotonic_ns']+1 if expired[0] else now()):
                current.core.refresh.side_effect=consume_then_expire
                with self.assertRaisesRegex(RuntimeError,'PARENT_EXPIRED'):
                    s.receive_late_abort_schedule(parent,scope,current.core,[False])
                self.assertEqual(events.count('getbestblockhash'),1)
                self.assertTrue((root/'s08-intake-core-freshness-r22.used').is_file())
                self.assertFalse((root/'s08-intake-core-freshness-r22.json').exists())

    def test_existing_service_has_no_late_lane_and_ns9_is_not_allocated(self):
        s=ns4.controller(20)
        self.assertIsNone(s.late_abort_schedule_scope(dict(operational_run_ordinal=20),{}))
        with self.assertRaises(RuntimeError):s.select_further_operational_run(21)


if __name__=='__main__':unittest.main()
