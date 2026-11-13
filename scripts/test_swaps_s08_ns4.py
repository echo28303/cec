#!/usr/bin/env python3
"""NS4's closed routing and original DATA joins; no wallet, chain or money."""
import copy
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


def controller(ordinal=15):
    spec=importlib.util.spec_from_file_location('s08_ns4_tests',Path(__file__).with_name('swaps-s08.py'))
    value=importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ,{},clear=True):spec.loader.exec_module(value)
    value.select_further_operational_run(ordinal);value.select_operational_tail()
    return value


class IntakeOnlyTests(unittest.TestCase):
    def test_original_receiving_mounts_include_owner_archive_authority_read_only(self):
        s=controller(16)
        mounts=[]
        s.original_receiving_local_mounts(lambda path, **options: mounts.append((path,options)))
        for actor in ('p','r'):
            self.assertIn((s.ROOT/actor/'original-recovery-kit',{}),mounts)
            self.assertIn((s.ROOT/actor/'own-receive-enrollment',{}),mounts)
        self.assertTrue(all(not options and not str(path).endswith('.sock') for path,options in mounts))


    def fixture(self,s,root):
        s.ROOT=root
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(s.base.encoded(value))
            return dict(path=str(path),sha256_hex=s.sha(path))
        required='11'*32;candidate='22'*32;state='33'*32
        request=dict(schema='cec-swaps-s08-transfer-v1',label='native-onward',owner=1,recipient=0,
            asset_hex=s.CEC,amount=39,fee=1,required_input=required)
        result=dict(schema='cec-swaps-s08-transfer-result-v1',command=s.NS4_COMMAND,transaction=s.NS4_TRANSFER,
            asset_hex=s.CEC,amount=39,fee=1,required_input=required)
        inputs=dict(transaction=s.NS4_TRANSFER,inputs=[required],required_input=required,candidate_sha256=candidate)
        value=dict(original_request=save('requests/native-onward.json',request),
            original_result=save('results/native-onward.json',result),original_inputs=save('results/native-onward-inputs.json',inputs))
        report=dict(schema='cec-swaps-s08-ns4-guarded-data-v1',status='PASS',ns3_selection_sha256=s.OPERATIONAL_NS4_SELECTION_SHA,
            source_unchanged=True,services_started=False,financial_authority=False,
            original=dict(owner_command=s.NS4_COMMAND,native_command=s.NS4_NATIVE_COMMAND,preparation_sha256=s.NS4_PREPARATION,
                transaction=s.NS4_TRANSFER,consumption_pair='CONSUMED_MATCHING_PAIR',candidate_sha256=candidate,
                consumed_record_sha256='44'*32,result_sha256=value['original_result']['sha256_hex']))
        value['original_outcome_evidence']=save('guarded.json',report)
        bob=dict(height=5477,state_hash=state,private_generation=139,payment_count=3,balances={s.CEC:29})
        audit=dict(height=5477,disk_reopened=True,trade_closure_audited=True,native_context={'network':'test'})
        replay=dict(status='VERIFIED_SIGNED_FULL_REPLAY',height=5477,state_hash_hex=state,
            signed_state_checkpoint=dict(signed_follow_on_height=5478),applied_transactions=[dict(transaction=s.NS4_TRANSFER)])
        value['shared_cut']=dict(height=5477,state_hash_hex=state,
            bob_snapshot=save('s08-native-onward-received-reopened-owner-1-snapshot.json',bob),
            bob_audit=save('results/state-native-onward-received-1.json',audit),signed_replay=save('replay/stdout',replay))
        return value,save

    def test_original_consumed_binding_and_shared_signed_cut(self):
        s=controller()
        with tempfile.TemporaryDirectory() as directory:
            value,_=self.fixture(s,Path(directory))
            result,inputs,bob,_=s.ns4_original_outcome(value)
            self.assertEqual(result['transaction'],s.NS4_TRANSFER)
            self.assertEqual(inputs['inputs'],[result['required_input']])
            self.assertEqual(bob['height'],5477)
            with mock.patch.object(s,'sha',wraps=s.sha) as digest:
                for _ in range(3):s.ns4_signed_replay(value['shared_cut']['signed_replay'])
                self.assertEqual(digest.call_count,0)

    def test_missing_crossed_or_unconsumed_original_never_dispatches(self):
        for change in ('missing_result','crossed_input','unconsumed','crossed_cut','missing_signed_anchor'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                s=controller();value,save=self.fixture(s,Path(directory))
                if change=='missing_result':(s.ROOT/'results/native-onward.json').unlink()
                elif change=='crossed_input':
                    inputs=s.read(s.ROOT/'results/native-onward-inputs.json');inputs['inputs']=['aa'*32]
                    value['original_inputs']=save('results/native-onward-inputs.json',inputs)
                elif change=='unconsumed':
                    report=s.read(s.ROOT/'guarded.json');report['original']['consumption_pair']='ABSENT'
                    value['original_outcome_evidence']=save('guarded.json',report)
                elif change=='crossed_cut':value['shared_cut']['state_hash_hex']='ff'*32
                else:
                    replay=s.read(s.ROOT/'replay/stdout');replay['signed_state_checkpoint']['signed_follow_on_height']=5477
                    value['shared_cut']['signed_replay']=save('replay/stdout',replay)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
                with mock.patch.object(s,'intake_only_successor_authority',return_value=value), \
                     mock.patch.object(s.Journey,'step',side_effect=AssertionError('queued work')), \
                     mock.patch.object(s.Journey,'transfer',side_effect=AssertionError('payment fallback')):
                    with self.assertRaises(RuntimeError):current.finish_intake_only({})

    def test_outgoing_and_recovery_rejected_before_phase_or_queue(self):
        s=controller();current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
        with mock.patch.object(s.Journey,'step',side_effect=AssertionError('queued')):
            for phase in ('transfer','operational-extension-continue','unit4-recovery-continue','monitor-tick'):
                with self.subTest(phase=phase),self.assertRaisesRegex(RuntimeError,'NS4_'):
                    current.step(phase)
            with self.assertRaisesRegex(RuntimeError,'TRANSFER_DISPATCH_FORBIDDEN'):current.transfer('11'*32)
            with self.assertRaisesRegex(RuntimeError,'OUTGOING_COMMAND_FORBIDDEN'):
                current.command('outgoing',1,dict(op='continue'))
            with self.assertRaisesRegex(RuntimeError,'NO_MONETARY_RELEASE'):
                current.step('snapshot',release=True,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
        for owner,label in (('1','native-onward-received'),('0','final-carol'),('2','native-onward-received')):
            with self.subTest(owner=owner),self.assertRaisesRegex(RuntimeError,'MISSING_RECIPIENT'):
                s.require_intake_only_phase('snapshot',dict(CEC_SWAPS_S08_OWNER=owner,CEC_SWAPS_S08_LABEL=label))

    def test_ns5_outgoing_and_recovery_rejected_before_phase_or_queue(self):
        s=controller(16);current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
        with mock.patch.object(s.Journey,'step',side_effect=AssertionError('queued')):
            for phase in ('transfer','operational-extension-continue','unit4-recovery-continue','monitor-tick'):
                with self.subTest(phase=phase),self.assertRaisesRegex(RuntimeError,'NS4_'):
                    current.step(phase)
            with self.assertRaisesRegex(RuntimeError,'TRANSFER_DISPATCH_FORBIDDEN'):current.transfer('11'*32)
            with self.assertRaisesRegex(RuntimeError,'OUTGOING_COMMAND_FORBIDDEN'):
                current.command('outgoing',1,dict(op='continue'))
            with self.assertRaisesRegex(RuntimeError,'NO_MONETARY_RELEASE'):
                current.step('snapshot',release=True,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
        for owner,label in (('1','native-onward-received'),('0','final-carol'),('2','native-onward-received')):
            with self.subTest(owner=owner),self.assertRaisesRegex(RuntimeError,'MISSING_RECIPIENT'):
                s.require_intake_only_phase('snapshot',dict(CEC_SWAPS_S08_OWNER=owner,CEC_SWAPS_S08_LABEL=label))

    def test_partial_snapshot_invokes_only_missing_alice(self):
        s=controller()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);s.ROOT=root;(root/'results').mkdir()
            def put(owner):
                (root/f's08-native-onward-received-reopened-owner-{owner}-snapshot.json').write_bytes(
                    s.base.encoded(dict(height=5477,state_hash='ab'*32)))
                (root/f'results/state-native-onward-received-{owner}.json').write_bytes(
                    s.base.encoded(dict(height=5477,disk_reopened=True,trade_closure_audited=True,native_context={'same':True})))
            put(1)
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            def step(name,height,**env):
                self.assertEqual((name,height,env['CEC_SWAPS_S08_OWNER']),('snapshot',5477,'0'));put(0)
            with mock.patch.object(current,'step',side_effect=step) as called:
                result=current.snapshot('native-onward-received',(1,0),height=5477)
            called.assert_called_once();self.assertEqual([row['height'] for row in result],[5477,5477])

    def test_actual_new_actor_report_required_to_establish_zero_proofs_and_terminal(self):
        for changed in (None,'proof_jobs_started','unfinished_workers','worker_failures','terminal_error'):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as directory:
                s=controller();s.ROOT=Path(directory)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
                current.intake_phases=[];current.intake_actor_reports=[]
                report=dict(outcome='stopped',terminal_error=None,proof_jobs_started=0,network_jobs_started=2,
                    unfinished_workers=0,worker_failures=0)
                if changed is not None:report[changed]='failed' if changed=='terminal_error' else 1
                def execute(*args,**options):
                    (s.ROOT/'s08-native-onward-received-owner-0-attempt-2-actor.json').write_bytes(s.base.encoded(report))
                with mock.patch.object(s.Journey,'step',side_effect=execute):
                    if changed is None:
                        current.step('snapshot',5477,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
                        self.assertEqual(current.intake_actor_reports[0]['proof_jobs_started'],0)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'ACTUAL_TERMINAL_AND_ZERO'):
                            current.step('snapshot',5477,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')

    def test_owner_context_is_request_derived_and_cannot_be_injected(self):
        s=controller()
        env=dict(CEC_SWAPS_S08_PHASE='snapshot',CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
        context=s.execution_owner_context(env)
        self.assertEqual(context['CEC_SWAPS_S08_ACTOR_OWNER'],'0')
        self.assertEqual(context['CEC_SWAPS_S08_ACTOR_PHASE'],'snapshot')
        for owner,label in (('0','final-carol'),('2','native-onward-received')):
            with self.assertRaisesRegex(RuntimeError,'SELECTED_SNAPSHOT'):
                s.execution_owner_context(dict(env,CEC_SWAPS_S08_OWNER=owner,CEC_SWAPS_S08_LABEL=label))
        with self.assertRaisesRegex(RuntimeError,'NOT_CALLER_SELECTED'):
            s.execution_owner_context(dict(env,**context))
        carol=s.execution_owner_context(dict(env,CEC_SWAPS_S08_OWNER='2',CEC_SWAPS_S08_LABEL='final-carol'))
        self.assertEqual(carol['CEC_SWAPS_S08_ACTOR_OWNER'],'2')

    def test_finite_clock_and_single_new_slot(self):
        s=controller()
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r18.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v12')
        self.assertEqual(s.operational_successor_clock_fields()['confirmed_transfer_sha256'],s.NS4_TRANSFER)
        self.assertEqual(s.operational_selected_bounds(),(6144,6143))
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(16)

    def test_ns5_refreshes_only_stale_original_abort_dependency(self):
        for stale in (False,True):
            with self.subTest(stale=stale),tempfile.TemporaryDirectory() as directory:
                s=controller(16);s.ROOT=Path(directory);(s.ROOT/'requests').mkdir()
                timing=dict(external_clock_lag=300,clock_uncertainty=2)
                (s.ROOT/'requests/terms.json').write_bytes(s.base.encoded(dict(timing=timing)))
                (s.ROOT/'trade.json').write_bytes(s.base.encoded(dict(terms=dict(timing=timing))))
                now=int(s.time.time());before=dict(height=100,time=now-(400 if stale else 1),mediantime=now-(400 if stale else 1))
                after=dict(height=106,time=now,mediantime=now)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);current.core=mock.Mock()
                current.core.validate.return_value=dict(policy=dict(maximum_tip_age=300))
                current.core.rpc.side_effect=['before',before,'after',after]
                with mock.patch.object(current,'command',return_value='observed'):
                    self.assertEqual(current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort')),'observed')
                    self.assertEqual(current.core.refresh.call_count,1 if stale else 0)
                    with self.assertRaisesRegex(RuntimeError,'EXACT_EXTERNAL_OBSERVATION'):
                        current.external('wrong',1,s.C1_TRADE,dict(operation='refund'))
                    self.assertEqual(current.core.refresh.call_count,1 if stale else 0)
                self.assertEqual((s.ROOT/'s08-intake-core-freshness-r19.json').exists(),stale)

    def test_ns5_finite_successor_keeps_consumed_original(self):
        s=controller(16)
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r19.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v13')
        self.assertEqual(s.operational_successor_clock_fields()['confirmed_transfer_sha256'],s.NS4_TRANSFER)
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_NS5_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_TIME_OWNER,s.OPERATIONAL_NS5_OWNER)
        self.assertEqual(s.operational_selected_bounds(),(6144,6143))
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(17)

    def test_ns6_finite_successor_keeps_consumed_original_and_stopped_checkpoint(self):
        s=controller(17)
        self.assertEqual(s.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r20-checked.json')
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r20.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v14')
        self.assertEqual(s.operational_successor_clock_fields()['confirmed_transfer_sha256'],s.NS4_TRANSFER)
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_NS6_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_TIME_OWNER,s.OPERATIONAL_NS6_OWNER)
        self.assertEqual(s.OPERATIONAL_NS6_CHECKPOINT['checkpoint_height'],5623)
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(18)

    def test_ns7_finite_successor_keeps_consumed_original_and_stopped_checkpoint(self):
        s=controller(18)
        self.assertEqual(s.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r21-checked.json')
        self.assertEqual(s.OPERATIONAL_ROLES,'s08-operational-extension-roles-r21-checked.json')
        self.assertEqual(s.OPERATIONAL_READER_ADOPTION,'s08-operational-extension-reader-adoption-r21-checked.json')
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r21.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v15')
        self.assertEqual(s.operational_successor_clock_fields()['confirmed_transfer_sha256'],s.NS4_TRANSFER)
        self.assertEqual(s.operational_successor_clock_fields()['failed_cleanup_sha256'],s.OPERATIONAL_NS7_CLEANUP_SHA)
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_NS7_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_TIME_OWNER,s.OPERATIONAL_NS7_OWNER)
        self.assertEqual(s.OPERATIONAL_NS7_CHECKPOINT['checkpoint_height'],5641)
        self.assertEqual(s.operational_selected_bounds(),(6144,6143))
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(19)

    def test_ns7_outgoing_and_recovery_rejected_before_phase_or_queue(self):
        s=controller(18);current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
        with mock.patch.object(s.Journey,'step',side_effect=AssertionError('queued')):
            for phase in ('transfer','operational-extension-continue','unit4-recovery-continue','monitor-tick'):
                with self.subTest(phase=phase),self.assertRaisesRegex(RuntimeError,'NS4_'):
                    current.step(phase)
            with self.assertRaisesRegex(RuntimeError,'TRANSFER_DISPATCH_FORBIDDEN'):current.transfer('11'*32)
            with self.assertRaisesRegex(RuntimeError,'OUTGOING_COMMAND_FORBIDDEN'):
                current.command('outgoing',1,dict(op='continue'))
            with self.assertRaisesRegex(RuntimeError,'NO_MONETARY_RELEASE'):
                current.step('snapshot',release=True,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')

    def test_ns6_failed_phase_keeps_terminal_reports_and_unknown_absence(self):
        for ordinal in (17,18):
            for reported in (False,True):
                with self.subTest(reported=reported),tempfile.TemporaryDirectory() as directory:
                    s=controller(ordinal);s.ROOT=Path(directory)
                    current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
                    current.intake_phases=[];current.intake_actor_reports=[]
                    current.provider=mock.Mock();current.provider.poll.return_value=None
                    current.provider_unexpected_exit=False
                    def failed(*args,**options):
                        if reported:
                            (s.ROOT/'s08-native-onward-received-owner-0-attempt-2-actor.json').write_bytes(s.base.encoded(dict(
                                outcome='failed',terminal_error='receiving_refused',proof_jobs_started=0,
                                network_jobs_started=2,unfinished_workers=0,worker_failures=0)))
                        raise RuntimeError('ORIGINAL_INTAKE_REFUSAL')
                    with mock.patch.object(s.Journey,'step',side_effect=failed):
                        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_INTAKE_REFUSAL'):
                            current.step('snapshot',5477,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
                    evidence=s.read(s.ROOT/f's08-intake-only-phase-evidence-r{ordinal+3}.json')
                    self.assertEqual(evidence['phases'][0]['phase_status'],'FAILED_OR_REFUSED')
                    self.assertEqual(evidence['phases'][0]['terminal_report_status'],'FAIL' if reported else 'UNKNOWN')
                    self.assertEqual(len(evidence['actor_reports']),int(reported))
                    if reported:self.assertEqual(evidence['actor_reports'][0]['terminal_error'],'receiving_refused')

    def test_ns6_refresh_consumed_before_call_and_never_retried(self):
        for ordinal in (17,18):
            with tempfile.TemporaryDirectory() as directory:
                s=controller(ordinal);s.ROOT=Path(directory);(s.ROOT/'requests').mkdir()
                timing=dict(external_clock_lag=300,clock_uncertainty=2)
                (s.ROOT/'requests/terms.json').write_bytes(s.base.encoded(dict(timing=timing)))
                (s.ROOT/'trade.json').write_bytes(s.base.encoded(dict(terms=dict(timing=timing))))
                now=int(s.time.time());before=dict(height=100,time=now-400,mediantime=now-400)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);current.core=mock.Mock()
                current.core.validate.return_value=dict(policy=dict(maximum_tip_age=300))
                current.core.rpc.side_effect=lambda method,*args:'before' if method=='getbestblockhash' else before
                def refuse():
                    self.assertTrue((s.ROOT/f's08-intake-core-freshness-r{ordinal+3}.used').exists())
                    raise RuntimeError('REFRESH_REPLY_LOST')
                current.core.refresh.side_effect=refuse
                current.require_operational_headroom=mock.Mock()
                with mock.patch.object(current,'command') as command:
                    with self.assertRaisesRegex(RuntimeError,'EXACT_EXTERNAL_OBSERVATION'):
                        current.external('final-external-bob',1,s.C1_TRADE,dict(operation='refund'))
                    current.core.refresh.assert_not_called()
                    for error in (RuntimeError,FileExistsError):
                        with self.assertRaises(error):
                            current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort'))
                    current.core.refresh.assert_called_once();command.assert_not_called()

    def test_ns6_stage_reserves_and_cleanup_remain_in_height_gate(self):
        for ordinal in (17,18):
            s=controller(ordinal);current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            checkpoint=getattr(s,f'OPERATIONAL_NS{ordinal-11}_CHECKPOINT')
            forecast=dict(startup_seconds=770,alice_intake_reopen_seconds=1800,carol_observation_seconds=1500,
                accounting_seconds=600,corpus_export_seconds=300,shutdown_seconds=60,total_seconds=5030)
            current.intake_completed_stages=set()
            current.operational_extension=object.__new__(s.VerifiedOperationalExtension)
            current.total_deadline_ns=7200*10**9
            current.native_height_bounds=lambda:(6144,6143)
            current.height=lambda:checkpoint['checkpoint_height']
            records={s.OPERATIONAL_CLOCK:{},'clock-origin.json':dict(unix_seconds=0),'limits.json':dict(funded_seconds=10000)}
            with mock.patch.object(s,'intake_only_successor_authority',return_value=dict(remaining_intake_forecast=forecast)), \
                 mock.patch.object(s,'read',side_effect=lambda path:records[Path(path).name]), \
                 mock.patch.object(s,'validate_operational_clock',return_value=(7200*10**9,6600*10**9)), \
                 mock.patch.object(s,'operational_checkpoint',return_value=checkpoint), \
                 mock.patch.object(s.time,'monotonic_ns',return_value=0),mock.patch.object(s.time,'time',return_value=0):
                self.assertEqual(current.operational_tail_seconds(True),5030)
                self.assertEqual(current.operational_tail_seconds(),4260)
                current.require_operational_headroom(startup=True)
                current.height=lambda:5750  # Tail alone fits; full tail + cleanup does not.
                with self.assertRaisesRegex(RuntimeError,'HEIGHT_HEADROOM'):current.require_operational_headroom()
                current.intake_completed_stages.add('alice_intake_reopen_seconds')
                self.assertEqual(current.operational_tail_seconds(),2460)
                current.require_operational_headroom()


    def test_ns7_provider_exit_stops_only_ready_active_owner_incarnations_and_forbids_next_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            s=controller(18);s.ROOT=Path(directory)
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            current.provider=mock.Mock(pid=9001);current.provider.poll.return_value=None
            active=[];children=[];signalled={}
            for index,(label,status) in enumerate([('s08-snapshot-12',None),('s08-command-13',None),
                                 ('s08-snapshot-closed',0),('providers-61',None),('unrelated',None)]):
                process=mock.Mock(pid=9002+index);process.poll.return_value=status
                children.append((process,s.ROOT,dict(label=label,start_ticks=str(100+index))))
                if label in ('s08-snapshot-12','s08-command-13'):
                    active.append(process);signalled[process.pid]=s.threading.Event()
                    process.send_signal.side_effect=lambda _,event=signalled[process.pid]:event.set()
            current.capture=mock.Mock(children=children)
            with mock.patch.object(s.Journey,'start_providers') as startup:
                current.start_providers()
            startup.assert_called_once_with()
            def join_watcher():
                current.provider_watch_stop.set()
                current.provider_watch.join(timeout=2)
            self.addCleanup(join_watcher)
            current.provider.poll.return_value=1
            deadline=s.time.monotonic()+2
            while not current.provider_unexpected_exit and s.time.monotonic()<deadline:s.time.sleep(.005)
            self.assertTrue(current.provider_unexpected_exit)
            # A lost provider does not signal a wrapper before its handler exists.
            for process,_,_ in children:process.send_signal.assert_not_called()
            # Creation is not publication: retry an incomplete readiness marker.
            partial=s.ROOT/f's08-ns7-stop-ready-{active[0].pid}.json';partial.write_bytes(b'')
            observed_partial=s.threading.Event();read=s.read
            def observe_read(path):
                if path==partial:observed_partial.set()
                return read(path)
            with mock.patch.object(s,'read',side_effect=observe_read):
                self.assertTrue(observed_partial.wait(2))
            active[0].send_signal.assert_not_called()
            self.assertTrue(current.provider_watch.is_alive())
            for index,process in enumerate(active):
                ready=s.ROOT/f's08-ns7-stop-ready-{process.pid}.json'
                ready.write_bytes(s.base.encoded(dict(pid=process.pid,start_ticks='100' if index==0 else 'stale')))
            self.assertTrue(signalled[active[0].pid].wait(2))
            self.assertFalse(signalled[active[1].pid].wait(.15))
            ready=s.ROOT/f's08-ns7-stop-ready-{active[1].pid}.json'
            ready.write_bytes(s.base.encoded(dict(pid=active[1].pid,start_ticks='101')))
            self.assertTrue(signalled[active[1].pid].wait(2))
            with mock.patch.object(s.Journey,'step') as queued:
                with self.assertRaisesRegex(RuntimeError,'PROVIDER_UNEXPECTED_TERMINAL'):
                    current.step('snapshot',5477,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
                queued.assert_not_called()
            current.intake_provider_teardown()
            current.intake_provider_teardown()  # The first teardown marker owns ordering.
            self.assertFalse(current.provider_watch.is_alive())
            for process,_,_ in children:
                if process in active:process.send_signal.assert_called_once_with(s.signal.SIGTERM)
                else:process.send_signal.assert_not_called()
            rows=sorted((s.read(p) for p in s.ROOT.glob('s08-ns7-lifecycle-*.json')),key=lambda row:row['monotonic_ns'])
            self.assertEqual([row['event'] for row in rows],
                ['PROVIDER_START','PROVIDER_READY','PROVIDER_UNEXPECTED_EXIT','DEPENDENCY_TEARDOWN_BEGIN'])
            self.assertIsNone(rows[1]['actual_exit'])
            self.assertEqual(rows[2]['actual_exit'],1)
            self.assertEqual(rows[3]['provider_actual_exit'],1)
            self.assertTrue(rows[3]['unexpected_exit'])
            self.assertTrue(current.provider_watch_stop.is_set())

    def test_ns7_shutdown_retains_real_provider_exit_when_dependency_pointer_is_cleared(self):
        with tempfile.TemporaryDirectory() as directory:
            s=controller(18);s.ROOT=Path(directory)
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            provider=mock.Mock(pid=9001);provider.poll.return_value=None
            current.provider=provider
            def shutdown(*args):
                provider.poll.return_value=1
                current.provider=None
            with mock.patch.object(s.Journey,'shutdown',side_effect=shutdown) as stopped:
                current.shutdown(False,'S08-NS7')
            stopped.assert_called_once_with(False,'S08-NS7')
            rows=sorted((s.read(p) for p in s.ROOT.glob('s08-ns7-lifecycle-*.json')),key=lambda row:row['monotonic_ns'])
            self.assertEqual([row['event'] for row in rows],['DEPENDENCY_TEARDOWN_BEGIN','DEPENDENCIES_STOPPED'])
            self.assertIsNone(rows[0]['provider_actual_exit'])
            self.assertEqual(rows[1]['provider_actual_exit'],1)
            self.assertNotIn('graceful',rows[1])

    def test_ns7_provider_exit_after_owner_result_still_refuses_and_keeps_terminal_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            s=controller(18);s.ROOT=Path(directory)
            current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            current.provider=mock.Mock();current.provider.poll.return_value=None
            current.provider_unexpected_exit=False
            current.intake_phases=[];current.intake_actor_reports=[]
            def completed(*args,**kwargs):
                report=dict(outcome='stopped',terminal_error=None,proof_jobs_started=0,
                    network_jobs_started=2,unfinished_workers=0,worker_failures=0)
                (s.ROOT/'s08-native-onward-received-owner-0-attempt-2-actor.json').write_bytes(s.base.encoded(report))
                current.provider.poll.return_value=1
                return 'owner result'
            with mock.patch.object(s.Journey,'step',side_effect=completed):
                with self.assertRaisesRegex(RuntimeError,'PROVIDER_UNEXPECTED_TERMINAL'):
                    current.step('snapshot',5477,CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
            rows=sorted((s.read(p) for p in s.ROOT.glob('s08-ns7-lifecycle-*.json')),key=lambda row:row['monotonic_ns'])
            self.assertEqual([row['event'] for row in rows],['OWNER_STAGE_BEGIN','OWNER_STAGE_END'])
            self.assertTrue(rows[1]['phase_completed'])
            self.assertEqual(rows[1]['provider_actual_exit'],1)
            self.assertEqual(rows[1]['terminal_reports'],1)
            self.assertEqual(len(current.intake_actor_reports),1)
            self.assertEqual(current.intake_actor_reports[0]['proof_jobs_started'],0)


if __name__=='__main__':unittest.main()
