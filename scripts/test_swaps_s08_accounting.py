#!/usr/bin/env python3
"""Bounded immutable-adapter checks; never starts an original process or writer."""
from pathlib import Path
import copy
import importlib.util
import unittest
from unittest import mock

SOURCE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('s08_accounting_checked',SOURCE/'scripts/swaps-s08-accounting.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)


@unittest.skipUnless((a.PRIOR/'closed-attempt.json').is_file(), 'requires exact retained r27 completion')
class RetainedCompletionTests(unittest.TestCase):
    def test_exact_completed_reply_and_failure_cleanup_are_distinct(self):
        m=a.controller();checked=a.retained_completion(m)
        self.assertEqual(checked['result']['response']['status'],'observed')
        self.assertEqual(checked['provenance']['signed_successor_height'],6002)
        self.assertFalse(checked['cleanup']['success'])
        self.assertIsNone(checked['cleanup']['early_native_stop'])
        self.assertTrue(checked['stop']['success'])

    def test_failed_phase_missing_terminal_crossed_provenance_or_unsafe_stop_refuse(self):
        m=a.controller();original_read=a.read
        cache={}
        def changed(path,case):
            key=str(path)
            if key not in cache:cache[key]=original_read(path)
            value=copy.deepcopy(cache[key])
            if case=='wait' and str(path).endswith('/wait.json'):value['actual_exit']=101
            if case=='process' and str(path).endswith('/process.json'):value['capture']='wrong-incarnation'
            if case=='phase' and str(path).endswith('/s08-intake-only-phase-evidence-r27.json'):
                value['phases'][0]['terminal_report_status']='UNKNOWN'
            if case=='provenance' and str(path).endswith('/final-external-bob.json'):
                value['response']['swap']['abort_observation']['native_observation_provenance']['signed_successor_height']=6001
            if case=='stop' and str(path).endswith('/cleanup-1794664026927638261.json'):
                value['native_stop_complete']=False
            if case=='old-transition' and str(path).endswith('/cleanup-1794664026927638261.json'):
                value['early_native_stop']={'invented':True}
            return value
        for case in ('wait','process','phase','provenance','stop','old-transition'):
            with self.subTest(case=case),mock.patch.object(a,'read',side_effect=lambda path:changed(path,case)):
                with self.assertRaises((AssertionError,RuntimeError)):a.retained_completion(m)




class AttemptOutputTests(unittest.TestCase):
    def test_partial_accountant_output_does_not_occupy_the_other_slot(self):
        import tempfile
        import time
        import test_swaps_s08_core_only as original
        import test_swaps_s08_ns4 as ns4
        with tempfile.TemporaryDirectory(prefix='s08-accounting-outputs-') as directory:
            m=ns4.controller(24);m.ROOT=Path(directory)
            for slot in (25,26):
                output=m.ROOT/f'slot-{slot}';output.mkdir()
                actor=m.IntakeOnlyJourney.__new__(m.IntakeOnlyJourney)
                actor.native_phase_stopped=True
                setup,external,_,_=original.accounting_fixture(m,actor,[])
                # This is the maintained accountant's disposable Decimal case;
                # the original fixture's separate headroom/parent test remains.
                deadline=time.monotonic_ns()+6600*10**9
                origin=int(time.time())
                (m.ROOT/m.OPERATIONAL_CLOCK).write_text(__import__('json').dumps(dict(action_deadline_monotonic_ns=deadline)))
                (m.ROOT/'clock-origin.json').write_text(__import__('json').dumps(dict(unix_seconds=origin)))
                (m.ROOT/'limits.json').write_text(__import__('json').dumps(dict(funded_seconds=10000)))
                actor.core_accounting_scope=lambda:dict(clock_sha256='11'*32,
                    action_deadline_monotonic_ns=deadline,parent_deadline_monotonic_ns=deadline+600*10**9,
                    service_wall_horizon=origin+10000,continuation_slot=slot)
                actor.require_core_accounting_services=lambda:None
                actor.require_operational_headroom=lambda:None
                actor.native_stop_receipt={'scope':'stopped-fixture'}
                actor.intake_result_path=lambda name,output=output:output/name
                actor.check_external_accounting(setup,external)
                self.assertEqual(m.read(output/'external-accounting.json')['status'],'PASS')
            self.assertFalse((m.ROOT/'external-accounting.json').exists())
            self.assertTrue((m.ROOT/'slot-25/external-accounting.json').exists())
            self.assertTrue((m.ROOT/'slot-26/external-accounting.json').exists())


if __name__=='__main__':unittest.main()
