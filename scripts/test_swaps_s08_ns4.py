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
                now=int(s.time.time());before=dict(hash="ab"*32,height=100,time=now-(400 if stale else 1),mediantime=now-(400 if stale else 1))
                after=dict(hash="cd"*32,height=106,time=now,mediantime=now)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);current.core=mock.Mock()
                current.core.validate.return_value=dict(policy=dict(maximum_tip_age=300))
                current.core.rpc.side_effect=['ab'*32,before,'cd'*32,after,'ab'*32]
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
                now=int(s.time.time());before=dict(hash="ab"*32,height=100,time=now-400,mediantime=now-400)
                current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);current.core=mock.Mock()
                current.core.validate.return_value=dict(policy=dict(maximum_tip_age=300))
                current.core.rpc.side_effect=lambda method,*args:'ab'*32 if method=='getbestblockhash' else before
                def refuse():
                    self.assertTrue((s.ROOT/f's08-intake-core-freshness-r{ordinal+3}.used').exists())
                    raise RuntimeError('REFRESH_REPLY_LOST')
                current.core.refresh.side_effect=refuse
                current.require_operational_headroom=mock.Mock()
                with mock.patch.object(current,'command') as command:
                    with self.assertRaisesRegex(RuntimeError,'EXACT_EXTERNAL_OBSERVATION'):
                        current.external('final-external-bob',1,s.C1_TRADE,dict(operation='refund'))
                    current.core.refresh.assert_not_called()
                    for error in (RuntimeError,RuntimeError):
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


    def test_ns8_finite_external_only_route(self):
        s=controller(19)
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r22.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v16')
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_NS8_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_NS8_CHECKPOINT['checkpoint_height'],5733)
        self.assertEqual(s.operational_selected_bounds(),(6144,6143))
        for owner,label in (('0','native-onward-received'),('2','final-carol')):
            with self.assertRaisesRegex(RuntimeError,'COMPLETED_RECEIVING_DISPATCH_FORBIDDEN'):
                s.require_intake_only_phase('snapshot',dict(CEC_SWAPS_S08_OWNER=owner,CEC_SWAPS_S08_LABEL=label))
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(20)

    def ns8_freshness_fixture(self,s,root,stale=True):
        import json
        from types import SimpleNamespace
        s.ROOT=root;(root/'requests').mkdir();(root/'core').mkdir()
        def put(path,value):(root/path).write_bytes(s.base.encoded(value))
        timing=dict(external_clock_lag=300,clock_uncertainty=2)
        put('requests/terms.json',dict(timing=timing));put('trade.json',dict(terms=dict(timing=timing)))
        setup=dict(policy=dict(maximum_tip_age=300),genesis='ef'*32)
        put('core/setup.json',setup);put(s.OPERATIONAL_CLOCK,{});put(s.OPERATIONAL_SELECTION,{})
        current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney);current.intake_authority=dict(prior_closeout=dict(sha256_hex='12'*32))
        btc=s.module('ns8_real_core_decoder',Path(__file__).with_name('cec-swap-btc-local.py'))
        real=btc.LocalCore.__new__(btc.LocalCore);real.cli=Path('/fixture-cli');real.datadir=root/'core'
        current.core=mock.Mock();current.core.validate.return_value=setup;current.core.rpc=real.rpc
        current.require_operational_headroom=mock.Mock();events=[];refreshed=False
        now=int(s.time.time())
        def header(after):
            value=dict(hash=('cd' if after else 'ab')*32,height=106 if after else 100,
                time=now if after or not stale else now-400,mediantime=now if after or not stale else now-400)
            # Representative ancillary fields, not the uncaptured historical field.
            return json.dumps(value)[:-1]+',"difficulty": 4.656542373906925e-10, "fractional": 1.2300, "exponent": 1e40}'
        def rpc(command,**options):
            method=command[-1]
            events.append(method)
            output=json.dumps('ab'*32) if method=='getblockhash' else json.dumps(('cd' if refreshed else 'ab')*32) if method=='getbestblockhash' else header(refreshed)
            return SimpleNamespace(returncode=0,stdout=output.encode())
        def refresh(*arguments,**options):
            nonlocal refreshed
            marker=s.read(root/f's08-intake-core-freshness-r{s.OPERATIONAL_RUN_ORDINAL+3}.used')
            self.assertEqual(marker['before']['hash'],'ab'*32)
            self.assertNotIn('difficulty',marker['before'])
            events.append('durable-before-refresh');refreshed=True
        current.core.refresh.side_effect=refresh
        current.command=mock.Mock(side_effect=lambda *args:events.append('abort') or 'observed')
        return current,btc,rpc,events,header

    def test_ns8_rpc_decimal_headers_round_trip_before_after_and_event_order(self):
        for stale in (True,False):
            with self.subTest(stale=stale),tempfile.TemporaryDirectory() as directory:
                s=controller(19);root=Path(directory);current,btc,rpc,events,header=self.ns8_freshness_fixture(s,root,stale)
                with mock.patch.object(btc.subprocess,'run',side_effect=rpc), \
                     mock.patch.object(s,'ns8_completed_owner_evidence',return_value={}):
                    raw=current.core.rpc('getblockheader',[])
                    with self.assertRaises(TypeError):s.base.encoded(raw)
                    self.assertEqual(current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort')),'observed')
                self.assertEqual(current.core.refresh.call_count,1 if stale else 0)
                if stale:
                    used=s.read(root/'s08-intake-core-freshness-r22.used');result=s.read(root/'s08-intake-core-freshness-r22.json')
                    self.assertEqual(used['before'],result['before']);self.assertEqual(result['after']['height'],106)
                    self.assertEqual(result['consumed_record_sha256'],s.sha(root/'s08-intake-core-freshness-r22.used'))
                    self.assertLess(events.index('durable-before-refresh'),events.index('abort'))
                else:self.assertFalse((root/'s08-intake-core-freshness-r22.used').exists())

    def test_ns8_crossed_after_ancestor_refuses_with_refresh_consumed(self):
        with tempfile.TemporaryDirectory() as directory:
            s=controller(19);root=Path(directory);current,btc,rpc,events,_=self.ns8_freshness_fixture(s,root)
            def crossed(command,**options):
                result=rpc(command,**options)
                if command[-1]=='getblockhash':result.stdout=('"'+'ff'*32+'"').encode()
                return result
            with mock.patch.object(btc.subprocess,'run',side_effect=crossed),mock.patch.object(s,'ns8_completed_owner_evidence',return_value={}):
                with self.assertRaisesRegex(RuntimeError,'PRESERVES_ORIGINAL_ANCESTRY'):
                    current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort'))
            current.core.refresh.assert_called_once();current.command.assert_not_called()
            self.assertTrue((root/'s08-intake-core-freshness-r22.used').exists())
            self.assertFalse((root/'s08-intake-core-freshness-r22.json').exists())

    def test_ns8_bad_required_header_fields_refuse_before_consumption(self):
        s=controller(19)
        header=dict(hash='ab'*32,height=100,time=1000,mediantime=999)
        for field,value in [('hash',None),('height',True),('height',-1),('time',1.2),('time',0),('mediantime',2**32)]:
            with self.subTest(field=field,value=value),self.assertRaises(RuntimeError):s.freshness_header(dict(header,**{field:value}),'ab'*32)
        with self.assertRaises(RuntimeError):s.freshness_header(header,'cd'*32)

    def test_ns8_failed_before_and_after_writes_preserve_effect_boundary(self):
        for fail_suffix in ('used','json'):
            with self.subTest(fail_suffix=fail_suffix),tempfile.TemporaryDirectory() as directory:
                s=controller(19);root=Path(directory);current,btc,rpc,events,_=self.ns8_freshness_fixture(s,root)
                persist=s.persist_freshness_record
                def failure(path,value):
                    if path.suffix=='.'+fail_suffix:raise OSError('DISPOSABLE_WRITE_FAILURE')
                    return persist(path,value)
                with mock.patch.object(btc.subprocess,'run',side_effect=rpc), \
                     mock.patch.object(s,'ns8_completed_owner_evidence',return_value={}), \
                     mock.patch.object(s,'persist_freshness_record',side_effect=failure):
                    with self.assertRaises(OSError):current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort'))
                    self.assertEqual(current.core.refresh.call_count,0 if fail_suffix=='used' else 1)
                    current.command.assert_not_called()
                    if fail_suffix=='json':
                        self.assertTrue((root/'s08-intake-core-freshness-r22.used').exists())
                        with self.assertRaisesRegex(RuntimeError,'ALREADY_CONSUMED_OR_UNCERTAIN'):
                            current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort'))
                        self.assertEqual(current.core.refresh.call_count,1)

    def test_ns8_retained_bob_healthy_terminal_reused_without_new_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            s=controller(19);s.ROOT=Path(directory);current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            path=s.ROOT/'s08-final-external-bob-actor.json'
            terminal=dict(outcome='stopped',terminal_error=None,proof_jobs_started=0,network_jobs_started=1,unfinished_workers=0,worker_failures=0)
            path.write_bytes(s.base.encoded(terminal));row=dict(path=str(path),sha256_hex=s.sha(path),terminal_fields_complete=True)
            phase=dict(phase='command',owner='1',label='final-external-bob',phase_status='PASS',terminal_report_status='PASS',actor_reports=[row])
            evidence=dict(schema='cec-swaps-s08-intake-only-phase-evidence-v1',run_ordinal=19,phases=[phase],actor_reports=[row])
            (s.ROOT/'s08-intake-only-phase-evidence-r22.json').write_bytes(s.base.encoded(evidence))
            current.reuse_ns8_bob_terminal();self.assertEqual(current.intake_reused_bob_reports,[row])
            terminal['proof_jobs_started']=1;path.write_bytes(s.base.encoded(terminal))
            with self.assertRaises(RuntimeError):current.reuse_ns8_bob_terminal()


    def test_ns8_reused_bundle_refuses_crossed_unhealthy_and_missing_evidence(self):
        for change in (None,'missing','crossed','unhealthy'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                s=controller(19);root=Path(directory);value,put=self.fixture(s,root)
                state=value['shared_cut']['state_hash_hex'];bob=s.read(root/'s08-native-onward-received-reopened-owner-1-snapshot.json')
                replay=s.read(root/'replay/stdout');replay['monetary_records']=[dict(transaction=s.NS4_TRANSFER,nullifiers=['11'*32],outputs=['55'*32])]
                value['shared_cut']['signed_replay']=put('replay/stdout',replay)
                pins={};reports=[];phases=[]
                for name,owner,number,generation,balance,label in [('alice','p','0',17,1039,'native-onward-received'),('carol','r','2',39,29,'final-carol')]:
                    snapshot=dict(owner=owner,height=5477,state_hash=state,private_generation=generation,payment_count=3,balances={s.CEC:str(balance)},notes=[])
                    if name=='alice':snapshot['notes']=[dict(origin=s.NS4_TRANSFER,index=0,commitment='55'*32,asset=s.CEC,amount='39',eligible=True,spent=False,locked=False)]
                    audit=dict(height=5477,disk_reopened=True,trade_closure_audited=True,native_context={'network':'test'},trade_ids=[] if name=='alice' else [s.C1_TRADE])
                    terminal=dict(schema='cec-pndr-owner-runtime-v3',outcome='stopped',terminal_error=None,terminal_stage=None,terminal_wallet_error=None,proof_jobs_started=0,network_jobs_started=1,unfinished_workers=0,worker_failures=0)
                    if change=='unhealthy' and name=='alice':terminal['worker_failures']=1
                    if change=='crossed' and name=='alice':snapshot['state_hash']='ff'*32
                    pins[name+'_snapshot']=put(name+'-snapshot.json',snapshot);pins[name+'_audit']=put(name+'-audit.json',audit)
                    pins[name+'_terminal']=put(name+'-terminal.json',terminal)
                    report=dict(pins[name+'_terminal'],terminal_fields_complete=True,**{k:terminal[k] for k in ('outcome','terminal_error','proof_jobs_started','network_jobs_started','unfinished_workers','worker_failures')})
                    reports.append(report);phases.append(dict(phase='snapshot',owner=number,label=label,actor_reports=[report],phase_status='PASS',terminal_report_status='PASS'))
                pins['phase_evidence']=put('phase.json',dict(schema='cec-swaps-s08-intake-only-phase-evidence-v1',run_ordinal=18,phases=phases,actor_reports=reports))
                pins['native_accounting']=put('native.json',dict(status='PASS',cut=5477,signed_successor=5478,balances=[1039,29,29],private_generations=[17,139,39],native_fees=3,transactions=[s.NS4_TRANSFER],replay_sha256=value['shared_cut']['signed_replay']['sha256_hex'],**{k:True for k in ('alice_unspent_unlocked_eligible','exact_transfer_output0','sole_original_onward_input','subsidy_supply_separate','unchanged_registry_and_tokens','unique_nullifiers')}))
                pins['closeout']=put('closeout.json',dict(ordinal=18,revision='r21',clock=dict(sha256_hex=s.OPERATIONAL_NS8_PREDECESSOR_SHA),selection=dict(sha256_hex=s.OPERATIONAL_NS8_SELECTION_SHA),native_accounting=pins['native_accounting'],failure=dict(refresh_invocations=0,refresh_used_record_created=False,bob_abort_dispatches=0,bob_actor='NOT_RUN'),reconstruction='CONSUMED_UNCHANGED',terminal_reports=reports))
                value['reused_ns7']=pins
                if change=='missing':Path(pins['alice_audit']['path']).unlink()
                if change is None:
                    checked=s.ns8_completed_owner_evidence(value);self.assertEqual(checked['alice_snapshot']['private_generation'],17)
                else:
                    with self.assertRaises((RuntimeError,FileNotFoundError)):s.ns8_completed_owner_evidence(value)

    def test_ns8_final_status_requires_actual_cleanup_bob_and_external_joins(self):
        for change in (None,'cleanup','provider','bob','external'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                s=controller(19);s.ROOT=Path(directory);current=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
                def put(name,value):
                    p=s.ROOT/name;p.write_bytes(s.base.encoded(value));return dict(path=str(p),sha256_hex=s.sha(p))
                current.intake_authority={};current.total_deadline_ns=100;current.ns8_provider_actual_exit=0 if change!='provider' else 1;current.provider_unexpected_exit=False
                current.ns8_cleanup_pin=put('cleanup.json',dict(success=change!='cleanup',native_stop_complete=True,cleanup_overrun_seconds=0,original_parent_deadline_ns=100,cleanup_finished_monotonic_ns=50))
                put(s.OPERATIONAL_CLOCK,dict(started_monotonic_ns=1))
                current.intake_phases=[dict(phase='command',owner='1',label='final-external-bob',phase_status='PASS',terminal_report_status='PASS')]
                current.intake_actor_reports=[put('bob.json',dict(outcome='stopped',terminal_error=None,proof_jobs_started=0,network_jobs_started=7,unfinished_workers=0,worker_failures=1 if change=='bob' else 0))]
                external=dict(bob='same',carol='same');put('external-accounting.json',dict(status='PASS' if change!='external' else 'PARTIAL',external=external))
                journey=dict(external=external,native_transactions=[s.NS4_TRANSFER])
                with mock.patch.object(s,'ns8_completed_owner_evidence',return_value={}):
                    if change is None:current.require_ns8_final_terminal(journey)
                    else:
                        with self.assertRaises(RuntimeError):current.require_ns8_final_terminal(journey)


    def test_original_abort_pointer_collected_exactly_and_crossed_records_refused(self):
        import json
        for change in (None,'request','receipt','pointer'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                s=controller(19);s.ROOT=Path(directory)/'host';s.ROOT.mkdir()
                tree=Path(directory)/'guest';(tree/'requests').mkdir(parents=True);(s.ROOT/'requests').mkdir()
                state=s.ROOT/'restored/bob/owner/client';state.mkdir(parents=True)
                local_id='11'*16;raw=local_id.encode()
                request=dict(schema='cec-swaps-s08-command-v1',label='final-external-bob',owner=1,
                    operation=dict(op='external',trade_id_hex=s.C1_TRADE,operation=dict(operation='abort')),drop_native_ack=False)
                typed=dict(schema='cec-wallet-runtime-ipc-v1',command=dict(command='swap',operation=request['operation']))
                digest=s.base.hashlib.sha256(json.dumps(typed,separators=(',',':')).encode()).hexdigest()
                command=dict(schema='cec-wallet-runtime-client-request-v1',local_request_id=local_id,
                    socket_path_sha256_hex='22'*32,request_sha256_hex=digest,request=typed)
                receipt=dict(schema='cec-wallet-runtime-client-receipt-v1',local_request_id=local_id,
                    request_sha256_hex=digest,phase='delivery_attempted_unknown',response=dict(status='unknown'))
                if change=='request':request['operation']['operation']['operation']='status'
                if change=='receipt':receipt['local_request_id']='33'*16
                if change=='pointer':raw=b'bad'
                (tree/'requests/final-external-bob.retained').write_bytes(raw)
                (s.ROOT/'requests/final-external-bob.json').write_bytes(s.base.encoded(request))
                command_path=state/f'{local_id}.request.json';receipt_path=state/f'{local_id}.receipt.json'
                command_path.write_text(json.dumps(command,separators=(',',':')))
                receipt_path.write_bytes(s.base.encoded(receipt));before=(command_path.read_bytes(),receipt_path.read_bytes())
                if change is None:
                    result=s.collect_original_abort_retained(tree)
                    self.assertEqual(result['local_request_id'],local_id)
                    self.assertEqual((s.ROOT/'requests/final-external-bob.retained').read_bytes(),raw)
                    self.assertEqual((command_path.read_bytes(),receipt_path.read_bytes()),before)
                    self.assertEqual(s.collect_original_abort_retained(tree),result)
                else:
                    with self.assertRaises(RuntimeError):s.collect_original_abort_retained(tree)
                    self.assertFalse((s.ROOT/'requests/final-external-bob.retained').exists())


    def test_ns8_r1_finite_successor_preserves_closed_ns8(self):
        s=controller(20)
        self.assertEqual(s.OPERATIONAL_CLOCK,'s08-operational-extension-started-r23.json')
        self.assertEqual(s.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v17')
        self.assertEqual(s.operational_installed_clock_sha(),s.OPERATIONAL_NS8_R1_PREDECESSOR_SHA)
        self.assertEqual(s.OPERATIONAL_NS8_R1_CHECKPOINT['checkpoint_height'],5783)
        self.assertEqual(s.intake_lifecycle_label(),'ns8-r1')
        with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):s.select_further_operational_run(21)
        with self.assertRaisesRegex(RuntimeError,'COMPLETED_RECEIVING_DISPATCH_FORBIDDEN'):
            s.require_intake_only_phase('snapshot',dict(CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received'))

    def prior_ns8_freshness_fixture(self,s,root,setup):
        def put(name,value):
            path=root/name;path.write_bytes(s.base.encoded(value));return dict(path=str(path),sha256_hex=s.sha(path))
        request=dict(schema='cec-swaps-s08-command-v1',label='final-external-bob',owner=1,
            operation=dict(op='external',trade_id_hex=s.C1_TRADE,operation=dict(operation='abort')),drop_native_ack=False)
        (root/'requests/final-external-bob.json').write_bytes(s.base.encoded(request))
        now=int(s.time.time());before=dict(schema='cec-swaps-s08-core-freshness-header-v1',hash='ef'*32,height=94,time=now-800,mediantime=now-800)
        after=dict(schema='cec-swaps-s08-core-freshness-header-v1',hash='ab'*32,height=100,time=now-400,mediantime=now-400)
        common=dict(before=before,core_context_sha256=s.base.hashlib.sha256(s.base.encoded(setup)).hexdigest(),fixture_blocks=6,
            run_ordinal=19,request_sha256=s.sha(root/'requests/final-external-bob.json'),selected_clock_sha256=s.OPERATIONAL_NS8_R1_PREDECESSOR_SHA,
            selection_sha256=s.OPERATIONAL_NS8_R1_SELECTION_SHA,prior_closeout_sha256='12'*32)
        used=put('s08-intake-core-freshness-r22.used',dict(schema='cec-swaps-s08-intake-core-freshness-used-v2',**common))
        result=put('s08-intake-core-freshness-r22.json',dict(schema='cec-swaps-s08-intake-core-freshness-v2',**common,after=after,
            consumed_record_sha256=used['sha256_hex'],scope='ORIGINAL_TRADE_READ_ONLY_ABORT_DEPENDENCY',transaction_signing=False,transaction_broadcast=False,mocktime=False))
        closeout=put('closed-ns8.json',dict(ordinal=19,attempt_closed=True,clock=dict(sha256_hex=s.OPERATIONAL_NS8_R1_PREDECESSOR_SHA),
            selection=dict(sha256_hex=s.OPERATIONAL_NS8_R1_SELECTION_SHA),freshness=dict(state='CONSUMED_WITH_VALIDATED_AFTER',actual_invocations=1,
                actual_blocks=6,marker=used,result=result)))
        return dict(task='S08-NS8-R1',authorized_run_ordinal=20,additional_freshness_invocations_maximum=1,paired_helper_seconds=120,
            prior_freshness_consumption=used,prior_freshness_result=result,prior_closeout=closeout,reused_ns7=dict(closeout=dict(sha256_hex='12'*32)))

    def test_ns8_r1_validates_prior_consumed_after_before_new_conditional_refresh(self):
        for missing in (False,True):
            with self.subTest(missing=missing),tempfile.TemporaryDirectory() as directory:
                s=controller(20);root=Path(directory);current,btc,rpc,events,_=self.ns8_freshness_fixture(s,root)
                current.intake_authority=self.prior_ns8_freshness_fixture(s,root,current.core.validate.return_value)
                prior_bytes=(root/'s08-intake-core-freshness-r22.used').read_bytes()
                if missing:(root/'s08-intake-core-freshness-r22.json').unlink()
                def original_ancestry(command,**options):
                    result=rpc(command,**options)
                    if command[-1]=='getblockhash' and options['input']==b'94\n':result.stdout=('"'+'ef'*32+'"').encode()
                    return result
                with mock.patch.object(btc.subprocess,'run',side_effect=original_ancestry),mock.patch.object(s,'ns8_completed_owner_evidence',return_value={}):
                    if missing:
                        with self.assertRaises((RuntimeError,FileNotFoundError)):
                            current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort'))
                        current.core.refresh.assert_not_called();current.command.assert_not_called()
                    else:
                        self.assertEqual(current.external('final-external-bob',1,s.C1_TRADE,dict(operation='abort')),'observed')
                        current.core.refresh.assert_called_once()
                        self.assertEqual(s.read(root/'s08-intake-core-freshness-r23.used')['run_ordinal'],20)
                self.assertEqual((root/'s08-intake-core-freshness-r22.used').read_bytes(),prior_bytes)


if __name__=='__main__':unittest.main()
