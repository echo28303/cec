#!/usr/bin/env python3
"""OBS6 finite adoption/forecast controls; no original services or financial claim."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import test_swaps_s08_ns4 as ns4
import test_swaps_s08_core_only as core_only

class Obs6Tests(unittest.TestCase):
    def test_finite_lane_and_authorized_two_horizon_forecast(self):
        s=ns4.controller(24)
        self.assertEqual(s.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r27-checked.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v21')
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_OBS6_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_OBS6_CHECKPOINT['checkpoint_height'],5968)
        with self.assertRaises(RuntimeError):ns4.controller(25)
        for name in ('snapshot','transfer','operational-extension-continue'):
            with self.assertRaises(RuntimeError):s.require_intake_only_phase(name,{})
        f=dict(startup_seconds=675,bob_open_seconds=150,command_overhead_seconds=180,
            target1_seconds=180,target2_seconds=180,accounting_seconds=360,shutdown_seconds=60,total_seconds=1785)
        j=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);j.intake_completed_stages=set()
        j.intake_authority=dict(remaining_intake_forecast=f)
        with mock.patch.object(s,'intake_only_successor_authority',return_value=j.intake_authority):
            self.assertEqual(j.operational_tail_seconds(True)+600,2385)
            self.assertEqual(j.operational_native_seconds(True)+600,2025)
            self.assertEqual(5968+(2025+11)//12,6137)
            j.intake_completed_stages.update(('bob_open_seconds','command_overhead_seconds','target1_seconds','target2_seconds'))
            self.assertEqual(j.operational_tail_seconds(),420)
            j.native_phase_stopped=True
            self.assertEqual(j.operational_native_seconds(),0)

    def test_reply_parent_uses_tighter_original_height_service_and_action_cutoffs(self):
        s=ns4.controller(24);ns=10**9
        clock=dict(checkpoint_height=5968,started_monotonic_ns=100*ns,action_deadline_monotonic_ns=6700*ns)
        plan=s.observation_parent_plan(clock,6000,20000,clock['action_deadline_monotonic_ns'],now_ns=500*ns,unix=10000)
        self.assertEqual(plan['deadline_monotonic_ns'],1600*ns)
        self.assertEqual(plan['native_safe_stop_height'],6093)
        service=s.observation_parent_plan(clock,6000,10700,6700*ns,now_ns=500*ns,unix=10000)
        self.assertEqual(service['deadline_monotonic_ns'],600*ns)
        action=s.observation_parent_plan(clock,6000,20000,800*ns,now_ns=500*ns,unix=10000)
        self.assertEqual(action['deadline_monotonic_ns'],680*ns)
        for height in (6093,6143):
            with self.assertRaises(RuntimeError):s.observation_parent_plan(clock,height,20000,6700*ns,now_ns=500*ns,unix=10000)
        with self.assertRaises(RuntimeError):s.observation_parent_plan(clock,6000,20000,6700*ns,now_ns=2200*ns,unix=10000)

    def test_safe_stop_tracks_highest_validator_not_progress_minimum(self):
        s=ns4.controller(24);j=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
        plan=dict(native_safe_stop_height=6093,deadline_monotonic_ns=10**30)
        j.api=lambda index,method:dict(height=[6000,6092,6000,6001][index])
        self.assertEqual(j.observation_native_height(),6092)
        j.check_observation_safe_stop(plan)
        j.api=lambda index,method:dict(height=[6000,6093,6000,6001][index])
        with self.assertRaisesRegex(RuntimeError,'SAFE_STOP_BOUNDARY'):j.check_observation_safe_stop(plan)
        j.native_shutdown_started=True
        with self.assertRaisesRegex(RuntimeError,'NATIVE_PHASE_TERMINAL'):j.check_observation_safe_stop(plan)

    def test_finite_current_decision_dispatch_and_refresh_records_collect_idempotently(self):
        with tempfile.TemporaryDirectory(prefix='obs6-record-collection-') as directory:
            s=ns4.controller(24);s.ROOT=Path(directory)
            service=s.CoreService.__new__(s.CoreService);service.view=s.ROOT/'view'
            tree=service.view/'root';tree.mkdir(parents=True)
            names=('s08-obs6-late-decision-r27.json','s08-obs6-original-abort-dispatched-r27.used',
                's08-intake-core-freshness-r27.used','s08-intake-core-freshness-r27.json')
            for name in names:(tree/name).write_bytes(b'{"scope":"collector-only-fixture"}')
            with mock.patch.object(s,'mounted_input_roles',return_value=set()), \
                 mock.patch.object(s,'collect_original_abort_retained'), \
                 mock.patch.object(s,'collect_observation_result'):
                service.collect();service.collect()
                for name in names:self.assertEqual((s.ROOT/name).read_bytes(),(tree/name).read_bytes())
                (s.ROOT/names[0]).write_bytes(b'{"changed":true}')
                with self.assertRaisesRegex(RuntimeError,'ORIGINAL_RESULT_UNCHANGED'):service.collect()

    def test_current_phase_collection_native_stop_and_core_accountant_compose(self):
        fixture=core_only.ConnectedBoundaryTests()
        for failure in (None,'missing_terminal','refused_result','accountant'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory(prefix='obs6-control-') as directory:
                fixture.run_boundary(Path(directory),failure,ordinal=24)

if __name__=='__main__':unittest.main()
