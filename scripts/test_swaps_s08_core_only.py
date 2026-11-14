#!/usr/bin/env python3
"""OBS5 bounded controller/Core facades; never original financial acceptance."""
import contextlib
import copy
import errno
from decimal import Decimal
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import test_swaps_s08_ns4 as ns4
import test_swaps_s08_namespace as namespace


def accounting_fixture(s, journey, events):
    """Exact BTC amounts go through the production Decimal-to-satoshi decoder."""
    fund, claim = '11'*32, '22'*32
    witness = bytes(range(32))
    def btc(amount):
        return Decimal(amount)/Decimal(100000000)
    def output(amount, script='bob-script'):
        return dict(n=0, value=btc(amount), scriptPubKey=dict(hex=script))
    def accounting():
        return [dict(canonical_paid=n, unresolved_reserved=0) for n in (0,1000,0)]
    external = dict(bob=dict(accounting=accounting()),carol=dict(accounting=accounting()))
    for action, owner, txid, height in (('Fund',1,fund,158),('Claim',2,claim,242)):
        block=dict(height=height,hash=action.lower()+'-block')
        charge=dict(block=block,paid=1000,principal_vout=0,transaction=list(bytes.fromhex(txid)),wtxid=list(witness))
        delivery=dict(block=block,paid=1000,principal_sats=1000000,path='Claim' if owner==2 else None,
            outpoint=txid+':0',transaction=list(bytes.fromhex(txid)),wtxid=list(witness))
        namespace.put(s.ROOT,f'results/external-terminal-external-{action.lower()}.json',dict(
            action=action,owner=owner,transaction_id_hex=txid,canonical_charge=charge,checked_delivery=delivery))
        if owner==2:external['carol']['perspective']=dict(canonical_charge=charge)
    amounts={'fund-input':1010000,'reserve':100000,'claim-fee':100000}
    rows={name:dict(txid=name,hex=name+'-raw',confirmations=10,
        vin=[dict(txid='fixture-origin',vout=0)],vout=[output(amount,'carol-script' if name=='claim-fee' else 'bob-script')])
        for name,amount in amounts.items()}
    rows['fixture-origin']=dict(txid='fixture-origin',confirmations=10,vout=[output(3000000)])
    rows[fund]=dict(txid=fund,hash=witness[::-1].hex(),confirmations=10,blockhash='fund-block',vsize=200,
        vin=[dict(txid='fund-input',vout=0)],vout=[output(1000000,'escrow'),output(9000)])
    rows[claim]=dict(txid=claim,hash=witness[::-1].hex(),confirmations=10,blockhash='claim-block',vsize=200,
        vin=[dict(txid=fund,vout=0),dict(txid='claim-fee',vout=0)],
        vout=[output(1000000,'carol-script'),output(99000,'carol-script')])
    reserve=dict(confirmations=10,value=btc(100000),scriptPubKey=dict(hex='bob-script'))
    class CoreFacade:
        stopped=False
        def rpc(self,method,args=(),deadline_ns=None):
            assert not self.stopped,'Core called after dependency shutdown'
            assert journey.native_phase_stopped,'accountant ran before safe native Stop'
            events.append(('core',method,tuple(args)))
            if deadline_ns is not None:
                journey.fixture_rpc_deadlines.append(deadline_ns)
                clock=s.read(s.ROOT/s.OPERATIONAL_CLOCK)
                horizon=s.read(s.ROOT/'clock-origin.json')['unix_seconds']+s.read(s.ROOT/'limits.json')['funded_seconds']
                assert deadline_ns<=clock['action_deadline_monotonic_ns']
                assert deadline_ns<=time.monotonic_ns()+int((horizon-time.time())*10**9)+1000000
            if method=='getbestblockhash':return 'aa'*32
            if method=='getblockheader':return dict(hash='aa'*32,height=500,time=int(time.time()),mediantime=int(time.time()))
            if method=='getrawtransaction':return copy.deepcopy(rows[args[0]])
            if method=='getblockhash':return {'158':'fund-block','242':'claim-block','500':'aa'*32}[args[0]]
            if method=='gettxout':return copy.deepcopy(reserve)
            raise AssertionError('unexpected Core effect: '+method)
    journey.core=CoreFacade();journey.btc=s.core_module();journey.c1=True
    journey.fixture_rpc_deadlines=[]
    journey.plan=s.default_plan()
    setup=dict(fee_satoshis=dict(Fund=1000,Claim=1000),
        policy=dict(minimum_sat_vbyte=1,claim_fee_reserve='claim-fee:0',refund_fee_reserve='reserve:0'),
        actors=dict(bob=dict(script='bob-script'),carol=dict(script='carol-script')),
        coins={kind:dict(parent=tx+'-raw',vout=0) for kind,tx in
            (('bob_funding','fund-input'),('bob_refund_fee','reserve'),('carol_claim_fee','claim-fee'))},
        setup_transactions=[dict(kind=kind,transaction=tx,parent_hex=tx+'-raw',vout=0,satoshis=amounts[tx])
            for kind,tx in (('bob_funding','fund-input'),('bob_refund_fee','reserve'),('carol_claim_fee','claim-fee'))])
    return setup,external,rows,reserve


def observation_fixture(s, journey, events):
    """Attempt-bound controller DATA; synthetic native result is orchestration only."""
    authority=namespace.fixture(s.ROOT,s)
    namespace.put(s.ROOT,s.OPERATIONAL_SELECTION,dict(facade_attempt=s.OPERATIONAL_RUN_ORDINAL))
    deadline=time.monotonic_ns()+4000*10**9
    namespace.put(s.ROOT,s.OPERATIONAL_CLOCK,dict(run_ordinal=s.OPERATIONAL_RUN_ORDINAL,
        action_deadline_monotonic_ns=deadline,deadline_monotonic_ns=deadline+600*10**9,
        started_monotonic_ns=time.monotonic_ns()))
    identity=authority['prior_original_abort_identity']
    scope=dict(run_ordinal=s.OPERATIONAL_RUN_ORDINAL,deadline_monotonic_ns=deadline,
        selected_clock_sha256=s.sha(s.ROOT/s.OPERATIONAL_CLOCK),
        selection_sha256=s.sha(s.ROOT/s.OPERATIONAL_SELECTION),
        request_sha256=s.sha(s.ROOT/'requests/final-external-bob.json'),original_client_identity=identity)
    admission=dict(run_ordinal=s.OPERATIONAL_RUN_ORDINAL,deadline_monotonic_ns=deadline,
        clock_sha256=scope['selected_clock_sha256'],selection_sha256=scope['selection_sha256'],
        request_sha256=scope['request_sha256'],original_client_identity=identity)
    namespace.put(s.ROOT,s.observation_record_name('original-abort-admitted'),admission)
    tree=s.observation_service_view()/'root'
    namespace.put(tree,s.observation_record_name('original-abort-admitted'),admission)
    namespace.put(tree,Path(s.observation_record_name('original-abort-dispatched')).with_suffix('.used'),dict(
        admission_sha256=s.sha(s.ROOT/s.observation_record_name('original-abort-admitted')),
        deadline_monotonic_ns=deadline,scope=scope))
    value=dict(trade_id_hex=s.C1_TRADE,backend='bitcoin',state='native_resolved',
        abort_observation=dict(decision='native_resolved',financial_effects=False,external=dict(state='Claimed'),
            native_consumed_by_transaction_id_hex='33'*32,
            native_funding_transaction_id_hex='44'*32,native_escrow_commitment_hex='55'*32,native_consumption_hex='66'*32))
    namespace.put(tree,'results/final-external-bob.json',dict(schema='cec-swaps-s08-command-result-v1',
        request_sha256=scope['request_sha256'],local_request_id=identity['local_request_id'],
        command_request_sha256=identity['request_sha256_hex'],response=dict(status='observed',swap=value)))
    # Synthetic Capture completion is required alongside the synthetic reply;
    # published bytes alone must not bypass REPLY1's completion guard.
    label=f's08-command-final-external-bob-tail-r{s.OPERATIONAL_RUN_ORDINAL+3}'
    namespace.put(s.ROOT/'captures'/label,'process.json',dict(label=label,capture=label))
    namespace.put(s.ROOT/'captures'/label,'wait.json',dict(
        actual_exit=0,completed_without_native_ready=False,timed_out=False))
    actor=namespace.put(s.observation_attempt_root()/'produced','s08-final-external-bob-fixture-actor.json',dict(
        outcome='stopped',terminal_error=None,proof_jobs_started=0,network_jobs_started=1,
        unfinished_workers=0,worker_failures=0))
    actor['terminal_fields_complete']=True
    phases=[dict(phase='command',owner='1',label='final-external-bob',phase_status='PASS',
        terminal_report_status='PASS',actor_reports=[actor])]
    namespace.put(s.ROOT,f's08-intake-only-phase-evidence-r{s.OPERATIONAL_RUN_ORDINAL+3}.json',dict(
        schema='cec-swaps-s08-intake-only-phase-evidence-v1',run_ordinal=s.OPERATIONAL_RUN_ORDINAL,
        phases=phases,actor_reports=[actor]))
    label=f's08-command-final-external-bob-tail-r{s.OPERATIONAL_RUN_ORDINAL+3}'
    namespace.put(s.ROOT/'captures'/label,'wait.json',dict(actual_exit=0,completed_without_native_ready=False,timed_out=False))
    namespace.put(s.ROOT/'captures'/label,'process.json',dict(label=label,capture=label))
    journey.intake_phases=phases;journey.intake_actor_reports=[actor]
    journey.intake_authority=authority
    journey.operational_context=dict(native_funding=dict(trade_id_hex=s.C1_TRADE))
    namespace.put(s.ROOT,'monitor-completion.json',dict(transaction_id_hex='33'*32))
    namespace.put(s.ROOT,'results/bob-abort-both-funded.json',dict(response=dict(swap=dict(
        abort_observation=copy.deepcopy(value['abort_observation'])))))
    journey.total_deadline_ns=deadline+600*10**9
    journey.intake_completed_stages=set()
    namespace.put(s.ROOT,'clock-origin.json',dict(unix_seconds=int(time.time())))
    namespace.put(s.ROOT,'limits.json',dict(funded_seconds=10000))
    namespace.put(s.observation_attempt_root()/'public-source','00001.json',dict(
        request_started_monotonic_ns=time.monotonic_ns(),response_captured_monotonic_ns=time.monotonic_ns()))
    service=s.CoreService.__new__(s.CoreService);service.view=tree.parent;service.journey=journey
    journey.sandbox=service
    return value,service,tree


class CoreOnlyAccountingTests(unittest.TestCase):
    def test_actual_accountant_with_native_unavailable_and_decimal_amounts(self):
        with tempfile.TemporaryDirectory(prefix='obs5-accounting-') as directory:
            s=ns4.controller(22);s.ROOT=Path(directory)
            journey=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            journey.native_phase_stopped=True;events=[]
            def native_forbidden(*args,**kwargs):
                raise AssertionError('post-stop native endpoint or owner effect')
            for name in ('api','height','step','external','start_obs2_public_source','start_providers','lifecycle'):
                setattr(journey,name,native_forbidden)
            setup,external,rows,reserve=accounting_fixture(s,journey,events)
            journey.check_external_accounting(setup,external)
            result=s.read(s.ROOT/'external-accounting.json')
            self.assertEqual(result['status'],'PASS')
            self.assertEqual(result['transactions']['Claim']['principal_satoshis'],1000000)
            self.assertEqual(result['transactions']['Claim']['change_satoshis'],99000)
            self.assertEqual(result['transactions']['Fund']['change_satoshis'],9000)
            self.assertEqual(result['refund_reserve_satoshis'],100000)
            self.assertEqual(result['setup_fees_satoshis'],7790000)
            self.assertEqual(result['transactions']['Claim']['actual_fee_satoshis'],1000)
            self.assertTrue(all(row[0]=='core' for row in events))
            self.assertEqual(sum(row[1]=='getrawtransaction' and row[2][0]=='fixture-origin' for row in events),1)
            for mutation in ('parent','txid','wtxid','block','fee','change','reserve','charged_twice','fractional_sat'):
                with self.subTest(refusal=mutation):
                    original=copy.deepcopy((rows,reserve,external))
                    if mutation=='parent':rows['fund-input']['hex']='replaced'
                    if mutation=='txid':rows['11'*32]['txid']='ff'*32
                    if mutation=='wtxid':rows['22'*32]['hash']='ff'*32
                    if mutation=='block':rows['22'*32]['blockhash']='reorg'
                    if mutation=='fee':rows['22'*32]['vsize']=1001
                    if mutation=='change':rows['22'*32]['vout'][1]['scriptPubKey']['hex']='wrong-owner'
                    if mutation=='reserve':reserve['value']=Decimal('0.00099999')
                    if mutation=='charged_twice':external['bob']['accounting'][0]['canonical_paid']=1000
                    if mutation=='fractional_sat':rows['fund-input']['vout'][0]['value']+=Decimal('0.000000001')
                    with self.assertRaises((RuntimeError,ValueError)):
                        journey.check_external_accounting(setup,external)
                    rows.clear();rows.update(original[0]);reserve.clear();reserve.update(original[1])
                    external.clear();external.update(original[2])
            print('PASS OBS5 actual accountant; Decimal/integer canonical refusals; zero native calls; facade scope only',flush=True)


class NativeFacade:
    """Disposable process DATA, not native signing/Stop qualification."""
    def __init__(self,label,events):self.label=label;self.events=events;self.stopped=False
    def poll(self):return 0 if self.stopped else None
    def wait(self,timeout):self.stopped=True;self.events.append((self.label,'exit'))


class ConnectedBoundaryTests(unittest.TestCase):
    def run_boundary(self, root, failure=None, service_seconds=10000, ordinal=23):
        s=ns4.controller(ordinal);s.ROOT=root;events=[]
        journey=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
        bob,service,tree=observation_fixture(s,journey,events)
        setup,external,rows,reserve=accounting_fixture(s,journey,events)
        namespace.put(root,'limits.json',dict(funded_seconds=service_seconds))
        bob['accounting']=external['bob']['accounting']
        # Persist the same completed DATA presented to the controller.
        outcome=s.read(tree/'results/final-external-bob.json');outcome['response']['swap']=bob
        namespace.put(tree,'results/final-external-bob.json',outcome)
        bob['perspective']=dict(scope='controller projection; not wire response')
        journey.native_phase_stopped=False;journey.native_shutdown_started=False;journey.clock_error=None
        journey.provider=NativeFacade('provider',events);journey.provider_unexpected_exit=False
        journey.history_server=NativeFacade('source',events)
        service.process=NativeFacade('Core',events)
        service.client=SimpleNamespace(rpc=lambda method:events.append(('Core',method)))
        journey.stop_clock=threading.Event();journey.clock_thread=None
        journey.run=SimpleNamespace(path=root/'native',manifest=dict(validators=[dict(
            api_address='127.0.0.1:1',abci_address='127.0.0.1:2',engine_rpc='127.0.0.1:3') for _ in range(4)]))
        records=[dict(pid=1000000+i,start_ticks=100+i,terminal=None) for i in range(8)]
        namespace.put(journey.run.path,'processes.json',records)
        journey.run.processes=lambda:s.read(journey.run.path/'processes.json')
        journey.run.check_process=lambda row:row['terminal'] is None
        stopped_checkpoint=namespace.put(root,'fixture-signed-stopped.json',dict(checkpoint_height=6000))
        journey.read_native_stopped_checkpoint=lambda:stopped_checkpoint
        journey.native_height_bounds=lambda:(6144,6143)
        journey.require_operational_headroom=lambda:events.append(('headroom',journey.native_phase_stopped))
        journey.operational_tail_seconds=lambda startup=False:420
        def stop_one(process):
            events.append((process.label,'stop'));process.stopped=True
        def stop_all():
            events.append(('remaining-dependencies','stop'))
            for process in (journey.provider,service.process):stop_one(process)
            journey.core.stopped=True
            return []
        journey.capture=SimpleNamespace(stop_one=stop_one,stop=stop_all)
        native_stops=[]
        def safe_stop(label,operation,**kwargs):
            self.assertEqual(operation,'stop')
            native_stops.append(label);events.append(('native','stop'))
            if label=='s08-obs5-native-stop':
                self.assertTrue(s.observation_result_path().is_file())
                self.assertTrue(s.observation_result_path().with_suffix('.binding.json').is_file())
                journey.reuse_ns8_bob_terminal()
                self.assertFalse((root/'external-accounting.json').exists())
                if failure=='native_stop':raise RuntimeError('INJECTED_NATIVE_STOP_FAILURE')
            for row in records:row['terminal']='STOPPED_PIDFD_EXIT_OBSERVED'
            namespace.put(journey.run.path,'processes.json',records)
            return dict(status='STOPPED',history_preserved=True)
        original_collect=service.collect
        def collect():
            events.append(('collection','attempt'))
            if failure=='collection':raise RuntimeError('INJECTED_COLLECTION_FAILURE')
            original_collect();events.append(('collection','durable'))
        service.collect=collect
        if failure=='missing_result':(tree/'results/final-external-bob.json').unlink()
        if failure=='refused_result':
            outcome['response']['status']='refused';namespace.put(tree,'results/final-external-bob.json',outcome)
        if failure=='missing_terminal':(root/f's08-intake-only-phase-evidence-r{s.OPERATIONAL_RUN_ORDINAL+3}.json').unlink()
        if failure=='accountant':rows['22'*32]['blockhash']='reorg'
        primary=None
        with mock.patch.object(s,'mounted_input_roles',return_value=set()), \
             mock.patch.object(s,'obs2_observation_provenance',return_value=dict(signed_successor_height=5999)), \
             mock.patch.object(s.native.Journey,'lifecycle',side_effect=safe_stop), \
             mock.patch.object(s.socket,'socket') as socket_class:
            socket_class.return_value.__enter__.return_value.connect_ex.return_value=errno.ECONNREFUSED
            try:
                receipt=journey.stop_native_for_accounting(bob)
                self.assertFalse(receipt['whole_journey_pass'])
                self.assertEqual(events.index(('collection','durable'))<events.index(('native','stop')),True)
                stop_pin=dict(journey.native_stop_receipt);stop_bytes=Path(stop_pin['path']).read_bytes()
                for action,args in ((journey.api,(0,'get_health')),(journey.height,()),
                                    (journey.history,(1,)),(journey.step,('command',)),
                                    (journey.command,('final-external-bob',1,{})),
                                    (journey.external,('final-external-bob',1,s.C1_TRADE,{})),
                                    (journey.start_obs2_public_source,()),(journey.lifecycle,('restart','start'))):
                    with self.assertRaisesRegex(RuntimeError,'NATIVE_PHASE_TERMINAL'):action(*args)
                if failure=='late_native':journey.height()
                with contextlib.ExitStack() as conditions:
                    if failure=='expired_parent':conditions.enter_context(mock.patch.object(s.time,'monotonic_ns',return_value=journey.total_deadline_ns))
                    if failure=='expired_service':conditions.enter_context(mock.patch.object(s.time,'time',return_value=time.time()+11000))
                    journey.check_external_accounting(setup,external)
                self.assertEqual(Path(stop_pin['path']).read_bytes(),stop_bytes)
            except BaseException as error:primary=error
            finally:
                service.__exit__(type(primary) if primary else None,primary,None)
                journey.shutdown(primary is None,'OBS5 bounded fixture')
                cleanup=s.read(s._operational_pin(journey.ns8_cleanup_pin))
                old_pin=dict(journey.ns8_cleanup_pin)
                journey.shutdown(primary is None,'OBS5 repeated cleanup')
                self.assertEqual(journey.ns8_cleanup_pin,old_pin)
                self.assertEqual(cleanup['success'],primary is None)
                self.assertTrue(cleanup['native_stop_complete'])
        self.assertTrue(journey.provider.stopped and service.process.stopped)
        self.assertTrue(journey.stop_clock.is_set())
        if journey.native_phase_stopped:
            self.assertEqual(native_stops,['s08-obs5-native-stop'])
        if primary:
            self.assertEqual(service.collection_outcome['primary']['error'],str(primary))
        if failure is None:
            self.assertIsNone(primary)
            self.assertTrue((root/'external-accounting.json').is_file())
            self.assertTrue(journey.fixture_rpc_deadlines)
            self.assertTrue(all(deadline<journey.total_deadline_ns-600*10**9 for deadline in journey.fixture_rpc_deadlines) if service_seconds<4000 else True)
            self.assertFalse((root/'journey-result.json').exists())
            self.assertLess(events.index(('native','stop')),next(i for i,event in enumerate(events) if event[0]=='core'))
        else:
            self.assertIsNotNone(primary,failure)
            if failure in ('collection','native_stop'):self.assertIn('INJECTED_'+failure.upper()+'_FAILURE',str(primary))
            if failure in ('missing_result','missing_terminal'):self.assertIsInstance(primary,FileNotFoundError)
            expected=dict(refused_result='COLLECTED_SUCCESS_REQUIRED',late_native='NATIVE_PHASE_TERMINAL',
                accountant='ACTUAL_CANONICAL_BITCOIN_TRANSACTION',expired_parent='CORE_ACCOUNTING_PARENT_AND_SERVICES',
                expired_service='CORE_ACCOUNTING_PARENT_AND_SERVICES').get(failure)
            if expected:self.assertIn(expected,str(primary))
            self.assertFalse((root/'external-accounting.json').exists())
        return primary,events

    def test_watcher_teardown_failure_still_stops_dependencies_and_keeps_first_cause(self):
        for base_failure in (False,True):
            with self.subTest(base_cleanup_failure=base_failure),tempfile.TemporaryDirectory(prefix='obs5-watch-stop-') as directory:
                s=ns4.controller(23);s.ROOT=Path(directory);events=[]
                journey=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
                journey.provider=NativeFacade('provider',events)
                core=NativeFacade('Core',events)
                journey.stop_clock=threading.Event();journey.clock_thread=None
                journey.total_deadline_ns=time.monotonic_ns()+600*10**9
                journey.provider_watch_stop=threading.Event()
                journey.provider_watch=SimpleNamespace(join=lambda timeout:events.append(('watcher','join')),
                    is_alive=lambda:True)
                first=[];actual_teardown=journey.intake_provider_teardown
                def teardown():
                    try:actual_teardown()
                    except BaseException as error:first.append(error);raise
                journey.intake_provider_teardown=teardown
                def stop_all():
                    events.append(('remaining-dependencies','stop'))
                    for process in (journey.provider,core):process.stopped=True
                    if base_failure:raise RuntimeError('INJECTED_BASE_CAPTURE_STOP_FAILURE')
                    return []
                journey.capture=SimpleNamespace(stop=stop_all)
                def native_stop(label,operation,**kwargs):
                    self.assertEqual(operation,'stop');events.append(('native','stop'))
                    return dict(status='STOPPED',history_preserved=True)
                with mock.patch.object(s.native.Journey,'lifecycle',side_effect=native_stop):
                    with self.assertRaisesRegex(RuntimeError,'PROVIDER_WATCH_STOPPED') as raised:
                        journey.shutdown(True,'OBS5 watcher failure fixture')
                self.assertIs(raised.exception,first[0])
                self.assertTrue(journey.provider_watch_stop.is_set() and journey.stop_clock.is_set())
                self.assertTrue(journey.provider.stopped and core.stopped)
                self.assertEqual(journey.ns8_provider_actual_exit,0)
                self.assertEqual(events,[('watcher','join'),('remaining-dependencies','stop'),('native','stop')])
                cleanup=s.read(s._operational_pin(journey.ns8_cleanup_pin))
                self.assertFalse(cleanup['success']);self.assertTrue(cleanup['native_stop_complete'])
                if base_failure:
                    self.assertTrue(any('INJECTED_BASE_CAPTURE_STOP_FAILURE' in note for note in raised.exception.__notes__))
                    self.assertFalse(journey.shutdown_finished)
                else:self.assertTrue(journey.shutdown_finished)
        print('PASS OBS5 watcher refusal still stops Core/provider/native; simultaneous cleanup failure preserves first cause',flush=True)

    def test_connected_stop_accounting_failures_and_idempotent_cleanup(self):
        for failure in (None,'missing_result','refused_result','missing_terminal','native_stop',
                        'late_native','accountant','collection','expired_parent','expired_service'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory(prefix='obs5-boundary-') as directory:
                self.run_boundary(Path(directory),failure)
        with tempfile.TemporaryDirectory(prefix='obs5-service-cap-') as directory:
            self.run_boundary(Path(directory),service_seconds=1200)
        print('PASS OBS5 connected collection/terminal -> native Stop -> Core accountant -> cleanup; nine refusal paths; facade scope only',flush=True)


class HeadroomTests(unittest.TestCase):
    def test_two_horizons_round_up_and_same_wall_service_parent(self):
        s=ns4.controller(23)
        forecast=dict(startup_seconds=675,bob_open_seconds=150,command_overhead_seconds=180,
            target1_seconds=360,target2_seconds=360,accounting_seconds=360,
            final_joins_seconds=0,shutdown_seconds=60,total_seconds=2145)
        with tempfile.TemporaryDirectory(prefix='obs5-headroom-') as directory:
            s.ROOT=Path(directory)
            namespace.put(s.ROOT,s.OPERATIONAL_CLOCK,dict(fixture=True))
            namespace.put(s.ROOT,'clock-origin.json',dict(unix_seconds=1000))
            namespace.put(s.ROOT,'limits.json',dict(funded_seconds=10000))
            journey=s.IntakeOnlyJourney.__new__(s.IntakeOnlyJourney)
            journey.operational_extension=object.__new__(s.VerifiedOperationalExtension)
            journey.intake_completed_stages=set();journey.native_phase_stopped=False
            journey.intake_authority=dict(remaining_intake_forecast=forecast)
            journey.native_height_bounds=lambda:(6144,6143)
            journey.height=mock.Mock(return_value=5928)
            action=7000*10**9;journey.total_deadline_ns=action+600*10**9
            with mock.patch.object(s,'intake_only_successor_authority',return_value=dict(remaining_intake_forecast=forecast)), \
                 mock.patch.object(s,'validate_operational_clock',side_effect=lambda value:(journey.total_deadline_ns,action)), \
                 mock.patch.object(s,'operational_checkpoint',return_value=dict(checkpoint_height=5928)), \
                 mock.patch.object(s.time,'monotonic_ns',return_value=0), \
                 mock.patch.object(s.time,'time',return_value=1000):
                self.assertEqual(journey.operational_tail_seconds(True),2145)
                self.assertEqual(journey.operational_native_seconds(True),1785)
                self.assertEqual(journey.operational_tail_seconds(True)+600,2745)
                self.assertEqual(journey.operational_native_seconds(True)+600,2385)
                self.assertEqual(5928+(2385+11)//12,6127)
                journey.require_operational_headroom(startup=True)
                # Strict monitor limit and upward rounding; equality refuses.
                with mock.patch.object(s,'operational_checkpoint',return_value=dict(checkpoint_height=5943)):
                    journey.require_operational_headroom(startup=True)
                with mock.patch.object(s,'operational_checkpoint',return_value=dict(checkpoint_height=5944)):
                    with self.assertRaisesRegex(RuntimeError,'HEIGHT_HEADROOM'):
                        journey.require_operational_headroom(startup=True)
                with mock.patch.object(s.time,'monotonic_ns',return_value=action-2145*10**9):
                    with self.assertRaisesRegex(RuntimeError,'FULL_TAIL_AND_CLEANUP_HEADROOM'):
                        journey.require_operational_headroom(startup=True)
                namespace.put(s.ROOT,'limits.json',dict(funded_seconds=2745))
                with self.assertRaisesRegex(RuntimeError,'SERVICE'):
                    journey.require_operational_headroom(startup=True)
                namespace.put(s.ROOT,'limits.json',dict(funded_seconds=10000))
                journey.total_deadline_ns+=1
                with self.assertRaisesRegex(RuntimeError,'FULL_TAIL_AND_CLEANUP_HEADROOM'):
                    journey.require_operational_headroom(startup=True)
                journey.total_deadline_ns-=1
                journey.native_phase_stopped=True
                journey.intake_completed_stages.update(('bob_open_seconds','command_overhead_seconds','target1_seconds','target2_seconds'))
                journey.require_native_stop_receipt=mock.Mock(return_value=dict(checkpoint=dict(checkpoint_height=6000)))
                self.assertEqual(journey.operational_native_seconds(),0)
                self.assertEqual(journey.operational_tail_seconds(),420)
                journey.require_operational_headroom()
                journey.height.assert_not_called()
                namespace.put(s.ROOT,'limits.json',dict(funded_seconds=1020))
                with self.assertRaisesRegex(RuntimeError,'SERVICE'):
                    journey.require_operational_headroom()
                namespace.put(s.ROOT,'limits.json',dict(funded_seconds=10000))
                with mock.patch.object(s.time,'monotonic_ns',return_value=action-420*10**9):
                    with self.assertRaisesRegex(RuntimeError,'FULL_TAIL_AND_CLEANUP_HEADROOM'):
                        journey.require_operational_headroom()
                journey.height.assert_not_called()
        print('PASS OBS5 two horizons 2145+600 / 1785+600; ceil and unchanged strict parent/service refusal',flush=True)


if __name__=='__main__':
    unittest.main()
