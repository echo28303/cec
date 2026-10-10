"""Slice B evidence contracts. Runtime dispatch is qualified by Rust actor tests."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import time
import unittest

ROOT=Path(__file__).resolve().parents[3]


def load(path,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


C=load('scripts/cec-llwr-benchmark-candidate.py','m4_b_contract_controller')
M=C.observation_module()
R=load('scripts/cec-llwr-runner.py','m4_b_contract_runner')


class ObservationContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-m4-b-contract-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.tx='a1'*32; self.command='b2'*16
        request=self.root/'request.json'
        request.write_text(json.dumps(dict(address='synthetic-original-address',amount=100)))
        request.chmod(0o600)
        self.contract=dict(input=dict(execution_phase=M.PHASE,
            manifest=dict(sha256='01'*32),reference_plan=dict(sha256='02'*32),concurrent_plan=dict(sha256='03'*32),
            entries=[dict(command_sha256=hashlib.sha256(self.command.encode()).hexdigest(),
                          original_action_request=dict(path=str(request),sha256=C.digest(request)))]),
            old_rows={'M4':[{},dict(tx_id_hex=self.tx)]},
            header=dict(retained_input=dict(sha256='04'*32)),prior_stage=dict(prior_offers=[dict(index=1,started_ns=20)]))
        self.binding=dict(execution_phase=M.PHASE,measured_denominator=1,observed_action_indices=[1],
            selected_action_indices=list(range(1,101)),new_offer_population=0,prior_offer_observation_population=1,
            active_actor_limit=2,actual_sender_proof_jobs_bound=0,retained_input_sha256='04'*32,
            manifest_sha256='01'*32,reference_plan_sha256='02'*32,concurrent_plan_sha256='03'*32,adapter_sha256='05'*32)
        self.row=dict(index=1,tx_id_hex=self.tx,original_retained_tx_id_hex=self.tx,
            prior_offer=dict(index=1,started_ns=20),offered=False,started_ns=None,deadline_ns=None,
            new_proof_constructed=False,offsets_ns={},status='UNKNOWN',
            exact_sender_command_status=dict(schema='cec-wallet-runtime-ipc-v1',status='observed',error_code=None,
                command_id=self.command,transaction_id_hex=self.tx,command_progress='released'))
        self.trace=dict(schema='cec-llwr-runtime-m4-action1-observation-trace-v1',binding=self.binding,
                        observations=[self.row],status='INCOMPLETE',completion_status='INCOMPLETE')
        association=dict(schema='cec-wallet-runtime-backend-v1',local_id=list(bytes.fromhex(self.command)),
                         kind='prepare',address='synthetic-original-address',amount=100,original=None)
        self.command_row=dict(command_id=self.command,kind='prepare',coherent=True,
            payload_sha256=hashlib.sha256(b'CEC-WALLET-RUNTIME-ASSOCIATION-v1\0'+json.dumps(association,separators=(',',':')).encode()).hexdigest(),
            outbox_sha256='06'*32,transaction_id_hex=self.tx,input_origins_hex=['07'*32],input_nullifiers_hex=['08'*32],
            owned_input_value_atomic='101',internal_counter_digest='09'*32,external_counter_digest='10'*32,
            payment_amount_atomic=100,change_amount_atomic=0,fee_atomic=1,owned_input_count=1,
            reservation_owned_count=1,authenticated_spent_count=0,input_spenders_hex=[None],verified_height=518,private_scan_height=518)
        self.inventory=dict(next_receiver=[0]*11,notes=[],verified_height=518,private_scan_height=518)
        configs=[]
        for role in ('sender','recipient'):
            p=self.root/(role+'.json');C.atomic(p,{'synthetic':True})
            configs.append(dict(path=str(p),sha256=C.digest(p)))
        plan=self.root/'plan.json'
        C.atomic(plan,dict(actions=[dict(sender_config=configs[0]['path'],recipient_config=configs[1]['path'])]*2))
        self.contract['input']['reference_plan']=dict(path=str(plan),sha256=C.digest(plan))
        self.contract['input']['entries'][0].update(sender_config=configs[0],recipient_config=configs[1])
        self.binding.update(reference_plan_sha256=C.digest(plan),observation_actor_slots=[1,0],
                            observation_actor_config_sha256=[p['sha256'] for p in configs])

    def payment(self,**changes):
        args=dict(baseline=self.command_row,command=copy.deepcopy(self.command_row),recipient=self.inventory,
                  sender=self.inventory,before_recipient=self.inventory,public={})
        args.update(changes)
        return M.private_payment(C,self.contract,self.trace,**args)

    def test_phase_is_explicit_and_fail_closed(self):
        self.assertFalse(M.selected({}))
        self.assertTrue(M.selected(dict(execution_phase=M.PHASE)))
        for value in (None,False,True,'M4','release',1):
            with self.subTest(value=value),self.assertRaises(RuntimeError):M.selected(dict(execution_phase=value))

    def test_one_prior_zero_new_trace(self):
        self.assertEqual(M.validate_trace(C,self.contract,self.trace,'05'*32),[self.row])
        for key,value in [('new_offer_population',99),('observed_action_indices',[1,2]),('active_actor_limit',100),
                          ('adapter_sha256','ff'*32),('measured_denominator',100),
                          ('observation_actor_slots',[0,1]),('observation_actor_config_sha256',['ff'*32]*2)]:
            bad=copy.deepcopy(self.trace);bad['binding'][key]=value
            with self.subTest(key=key),self.assertRaises(C.Refused):M.validate_trace(C,self.contract,bad,'05'*32)

    def test_foreign_action_and_new_offer_clock_refused(self):
        for key,value in [('index',2),('tx_id_hex','ff'*32),('offered',True),('started_ns',1),('deadline_ns',20),('status','PASS')]:
            bad=copy.deepcopy(self.trace);bad['observations'][0][key]=value
            with self.subTest(key=key),self.assertRaises(C.Refused):M.validate_trace(C,self.contract,bad,'05'*32)

    def test_pending_retains_input_lock_and_is_not_terminal(self):
        got=self.payment()
        self.assertEqual(got['status'],'PARTIAL');self.assertFalse(got['payment_completion'])
        self.assertEqual(got['input_reservation_owned_count'],1);self.assertFalse(got['terminal_non_success'])

    def test_pending_unlock_refused(self):
        changed=copy.deepcopy(self.command_row);changed['reservation_owned_count']=0
        with self.assertRaisesRegex(C.Refused,'PENDING_INPUT_LOCK'):self.payment(command=changed)

    def test_missing_or_foreign_status_refused(self):
        for status in (None,dict(self.row['exact_sender_command_status'],command_id='ff'*16),
                       dict(self.row['exact_sender_command_status'],transaction_id_hex='ff'*32)):
            self.row['exact_sender_command_status']=status
            with self.assertRaises(C.Refused):self.payment()

    def completed(self):
        command=dict(self.command_row,authenticated_spent_count=1,input_spenders_hex=[self.tx],reservation_owned_count=0)
        note=dict(origin_hex=self.tx,value_atomic=100,commitment_hex='11'*32,witness_verified=True,
                  spent_by_hex=None,reserved=False,sealed=False)
        recipient=dict(self.inventory,notes=[note])
        public={self.tx:dict(payment_sha256=self.command_row['outbox_sha256'],fee_atomic=1,
                            nullifiers=['08'*32,'12'*32],commitments=['11'*32,'13'*32])}
        return command,recipient,public

    def test_ack_is_not_command_status_completion(self):
        command,recipient,public=self.completed()
        for progress,tx in [('released',None),('released',self.tx),('unknown',None)]:
            self.row['exact_sender_command_status'].update(command_progress=progress,transaction_id_hex=tx)
            self.assertFalse(self.payment(command=command,recipient=recipient,public=public)['payment_completion'])

    def test_exact_status_signed_bytes_and_recipient_required(self):
        command,recipient,public=self.completed()
        self.row['exact_sender_command_status']['command_progress']='checkpoint_included'
        self.trace['completion_status']='COMPLETE'
        self.assertTrue(self.payment(command=command,recipient=recipient,public=public)['payment_completion'])
        public[self.tx]['payment_sha256']='ff'*32
        with self.assertRaisesRegex(C.Refused,'EXACT_SIGNED_PAYMENT'):self.payment(command=command,recipient=recipient,public=public)

    def test_wrong_witness_cannot_complete(self):
        command,recipient,public=self.completed()
        self.row['exact_sender_command_status']['command_progress']='checkpoint_included'
        recipient['notes'][0]['witness_verified']=False
        self.assertFalse(self.payment(command=command,recipient=recipient,public=public)['payment_completion'])
        self.trace['completion_status']='COMPLETE'
        with self.assertRaisesRegex(C.Refused,'FALSE_PRIVATE_COMPLETION'):self.payment(command=command,recipient=recipient,public=public)

    def test_new_address_and_changed_original_intent_refused(self):
        changed=dict(self.inventory,next_receiver=[1]*11)
        with self.assertRaisesRegex(C.Refused,'ALLOCATION_CHANGED'):self.payment(recipient=changed)
        changed=dict(self.command_row,payment_amount_atomic=99)
        with self.assertRaises(C.Refused):self.payment(command=changed)

    def test_deadlines_reserve_independent_verification(self):
        d=M.durations();b=M.driver_bounds();c=M.deadlines()
        self.assertLessEqual(d['runner_seconds'],3600)
        self.assertLess(d['workload_seconds']+d['finalization_seconds']+2*d['cleanup_seconds']+d['publication_seconds'],d['runner_seconds'])
        self.assertEqual(b['driver_max_seconds'],sum(b[k] for k in ('reopen_seconds','age_seconds','release_seconds','join_seconds')))
        self.assertEqual(sum(c[k] for k in ('startup_authentication_seconds','observation_seconds','final_verification_seconds','census_seconds','cleanup_seconds','final_publication_seconds')),2320)

    def test_runner_b_contract_never_stage100(self):
        result=dict(scope=M.SCOPE,status='PASS',new_authorized_payments=0,new_offered_payments=0,
            previously_offered_payments=1,selected100_status='NOT_RUN',full_m4_status='INCOMPLETE',automatic_continuation_allowed=False,
            disposition='PARTIAL_M4_B_UNRESOLVED',action1={},authority=dict(status='PASS',wallet_runtime_opens=2,
                financial_commands=0,financial_submissions=0,address_allocations=0,proof_jobs=0),
            monetary_census=dict(status='PASS',prior_effects=203))
        scenario=dict(execution_phase=M.PHASE)
        M.result_contract(result,scenario)
        with self.assertRaises(R.Refused):R.retained_m4_result_contract(result,scenario)
        bad=dict(result,disposition='PASS_M4_B_RECONCILED')
        with self.assertRaisesRegex(RuntimeError,'FALSE_RECONCILIATION'):M.result_contract(bad,scenario)
        for key,value in [('new_offered_payments',99),('previously_offered_payments',100),('selected100_status','PASS')]:
            with self.subTest(key=key),self.assertRaises(RuntimeError):M.result_contract(dict(result,**{key:value}),scenario)

    def test_runner_projects_only_b_outcome_dimensions(self):
        result=dict(disposition='PARTIAL_M4_B_UNRESOLVED',action1=dict(payment_completion=False,recipient_spendability=False))
        self.assertEqual(R.observed_dimensions(dict(retained_mode=M.MODE),result),
            dict(disposition=result['disposition'],action1_payment_completion=False,action1_recipient_spendability=False))


class AuthorityContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-m4-b-authority-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.before=dict(protected={'synthetic-protected':'original'},selected={},selected_retained_heads={'old-head':'head'},selected_slots=[1,2])
        self.after=copy.deepcopy(self.before);self.after['selected_retained_heads']['new-head']='new'
        self.events=[]
        self.trace=dict(actual_backend_report_files=[])
        (self.root/'reports').mkdir(mode=0o700)
        for slot in (1,2):
            self.events.extend([dict(stage='runtime_open_complete',detail=dict(slot=slot)),
                dict(stage='runtime_stopped',detail=dict(slot=slot,actor=dict(proof_jobs_started=0)))])
            p=self.root/'reports'/f'{slot}.json'
            C.atomic(p,dict(slot=slot,index=1,actual=dict(observation_only=True,financial_command_dispatches=0,
                address_allocation_invocations=0,financial_network_submissions=0)))
            self.trace['actual_backend_report_files'].append(dict(slot=slot,index=1,file=f'reports/{slot}.json'))

    def check(self):
        p=self.root/'events.jsonl';p.write_text(''.join(json.dumps(e)+'\n' for e in self.events));p.chmod(0o600)
        return M.authority_evidence(C,{},self.trace,self.root,self.before,self.after)

    def test_original_two_actors_and_append_only_history_pass(self):
        got=self.check();self.assertEqual(got['wallet_runtime_opens'],2);self.assertEqual(got['selected_retained_heads_added'],1)

    def test_financial_actual_counters_refuse(self):
        p=self.root/'reports/1.json';original=C.read(p)
        for key in ('financial_command_dispatches','address_allocation_invocations','financial_network_submissions'):
            bad=copy.deepcopy(original);bad['actual'][key]=1;C.atomic(p,bad,replace=True)
            with self.subTest(key=key),self.assertRaisesRegex(C.Refused,'FINANCIAL_SIDE_EFFECT'):self.check()
        C.atomic(p,original,replace=True)

    def test_wrong_actor_or_financial_event_refuse(self):
        self.events.append(dict(stage='runtime_open_complete',detail=dict(slot=3)))
        with self.assertRaisesRegex(C.Refused,'EXACT_RUNTIME_POPULATION'):self.check()
        self.events.pop();self.events.append(dict(stage='prepare_request_retained',detail={}))
        with self.assertRaisesRegex(C.Refused,'FINANCIAL_EVENT'):self.check()

    def test_unrelated_or_historical_authorization_change_refuse(self):
        self.after['protected']['synthetic-protected']='changed'
        with self.assertRaisesRegex(C.Refused,'UNRELATED_WALLET_CHANGED'):self.check()
        self.after['protected']=dict(self.before['protected']);self.after['selected_retained_heads'].pop('old-head')
        with self.assertRaisesRegex(C.Refused,'AUTHORIZATION_HISTORY_CHANGED'):self.check()

    def test_retained_request_authority_and_exact_bytes_checked(self):
        p=self.root/'new.request.json';request=dict(command=dict(command='sync'))
        def write(command):
            request['command']['command']=command
            C.atomic(p,dict(schema='cec-wallet-runtime-client-request-v1',request=request,
                request_sha256_hex=hashlib.sha256(json.dumps(request,separators=(',',':')).encode()).hexdigest()),replace=p.exists())
            self.after['selected'][str(p)]=C.digest(p)
        write('sync');self.assertEqual(self.check()['observed_new_client_requests'],1)
        for command in ('prepare','release','receive_address','recover'):
            write(command)
            with self.subTest(command=command),self.assertRaisesRegex(C.Refused,'FORBIDDEN_RETAINED_REQUEST'):self.check()
        write('sync');p.write_text('{}')
        with self.assertRaisesRegex(C.Refused,'CLIENT_REQUEST_CHANGED'):self.check()


class RunnerDeadlineContracts(unittest.TestCase):
    def test_nonfinite_or_expired_deadline_refuses_before_io(self):
        for deadline in (float('nan'),float('inf'),float('-inf'),True,time.monotonic()-1):
            with self.subTest(deadline=deadline),self.assertRaisesRegex(R.Refused,'ABSOLUTE_DEADLINE'):
                R.execute(Path('/unused'),deadline)

    def test_real_preflight_timer_is_clamped_to_parent_deadline(self):
        code='''import importlib.util,pathlib,time,json,sys
s=importlib.util.spec_from_file_location('runner',sys.argv[1]);r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
def slow(*a):time.sleep(5)
r.document=slow
start=time.monotonic();exit=r.execute(pathlib.Path('/unused'),start+.25)
print(json.dumps(dict(exit=exit,elapsed=time.monotonic()-start)))
'''
        got=subprocess.run([sys.executable,'-B','-c',code,str(ROOT/'scripts/cec-llwr-runner.py')],capture_output=True,timeout=3,check=True)
        result=json.loads(got.stdout);self.assertEqual(result['exit'],1);self.assertLess(result['elapsed'],1.0)

    def test_real_runner_preserves_parent_absolute_cap(self):
        fixture=load('scripts/test_cec_llwr_runner.py','m4_b_existing_runner_fixture')
        with tempfile.TemporaryDirectory(prefix='m4-b-runner-',dir=ROOT/'.local') as tmp:
            plan,out=fixture.make_case(Path(tmp)/'normal','normal')
            cap=time.monotonic()+4
            got=subprocess.run([sys.executable,'-B',str(ROOT/'scripts/cec-llwr-runner.py'),'execute','--plan',str(plan),
                '--absolute-deadline',str(cap)],capture_output=True,timeout=5)
            self.assertEqual(got.returncode,0,got.stderr.decode())
            receipt=C.read(out/'receipt.json')
            self.assertEqual(receipt['overall_deadline_monotonic'],cap)
            self.assertEqual(receipt['owned_remaining'],0);self.assertTrue(receipt['census_complete'])
            self.assertLess(time.monotonic(),cap)


class StateInventoryContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-m4-b-state-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.configs=[]
        self.wallets=[];self.keyrings=[]
        self.namespaces=('applied','block-evidence','commitments','controls','orchard','payments','root_history',
            'root_membership','seal_payments','sealed','seals','spends','unresolved_seals','unresolved_seals_by_nf')
        clients=self.root/'clients';clients.mkdir(mode=0o700)
        for i in range(4):
            wallet=self.root/f'wallet-{i}';wallet.mkdir(mode=0o700);self.wallets.append(wallet)
            C.atomic(wallet/'wallet.age',dict(synthetic=i))
            for relative in ['indexed-objects-v2','indexed-objects-v2/objects','public-pages-v2',
                *('public-pages-v2/'+n for n in self.namespaces),
                *('public-pages-v2/'+n+'/objects' for n in self.namespaces if n != 'orchard')]:
                (wallet/relative).mkdir(mode=0o700)
            keyring=self.root/f'keys-{i}';keyring.mkdir(mode=0o700);self.keyrings.append(keyring)
            C.atomic(keyring/'identity.txt',dict(synthetic=i));C.atomic(keyring/'current-head',dict(synthetic=i))
            cfg=self.root/f'{i:02}.json';C.atomic(cfg,dict(wallet_dir=str(wallet),keyring_dir=str(keyring)))
            self.configs.append(str(cfg));slot=clients/str(i);slot.mkdir(mode=0o700);C.atomic(slot/'context.json',dict(synthetic=i))
        plan=self.root/'plan.json';C.atomic(plan,dict(actions=[
            dict(sender_config=self.configs[a],recipient_config=self.configs[b]) for a,b in [(0,1),(2,3),(0,1)]]))
        self.contract=dict(input=dict(reference_plan=dict(path=str(plan),sha256=C.digest(plan)),original_trace=dict(path=str(self.root/'trace.json'))))

    def inventory(self):return M.state_inventory(C,self.contract)

    def test_compact_census_has_exact_selectors_and_explicit_omission(self):
        got=self.inventory();self.assertEqual(got['selected_slots'],[2,3])
        self.assertEqual(got['immutable_object_full_byte_census'],'NOT_RUN')
        self.assertIn(str(self.wallets[0]/'wallet.age'),got['protected'])
        self.assertIn(str(self.wallets[2]/'wallet.age'),got['protected'])
        self.assertIn(str(self.wallets[0]/'indexed-objects-v2/objects'),got['protected_directories'])

    def test_unselected_leaf_membership_and_selector_changes_detected(self):
        before=self.inventory();p=self.wallets[0]/'indexed-objects-v2/objects/synthetic'
        p.write_text('public synthetic');p.chmod(0o444)
        after=self.inventory();self.assertNotEqual(before['protected_directories'],after['protected_directories'])
        C.atomic(self.wallets[0]/'wallet.age',dict(synthetic='changed'),replace=True)
        self.assertNotEqual(before['protected'],self.inventory()['protected'])

    def test_selected_observation_advances_without_relabeling_authorization(self):
        before=self.inventory()
        C.atomic(self.keyrings[2]/'current-head',dict(synthetic='advanced'),replace=True)
        after=self.inventory();self.assertEqual(before['protected'],after['protected'])
        self.assertEqual(before['protected_directories'],after['protected_directories'])
        self.assertNotEqual(before['selected'],after['selected'])
        C.atomic(self.wallets[2]/'wallet.age',dict(synthetic='forbidden'),replace=True)
        self.assertNotEqual(before['protected'],self.inventory()['protected'])

    def test_symlinked_leaf_refused_without_dereferencing(self):
        leaf=self.wallets[0]/'indexed-objects-v2/objects';leaf.rmdir();leaf.symlink_to(self.wallets[1]/'indexed-objects-v2/objects')
        with self.assertRaisesRegex(C.Refused,'DIRECTORY_METADATA'):self.inventory()


class FailedAdmissionGrantContracts(unittest.TestCase):
    """Real file/hash/ledger boundary, using only disposable synthetic records."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='m4-b-admission-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.pins=[]
        self.before=dict(attempts=[dict(attempt_id=f'closed-{i}',end='closed') for i in range(40)],
            schema='synthetic-ledger',goal='synthetic-goal',budget={},authorization_extension={},
            supplemental_grant=dict(fresh_initializations_consumed=8,retained_continuations_consumed=3,
                fresh_initializations_remaining=0,retained_continuations_remaining=21,
                lifetime_fresh_initializations_consumed=20,lifetime_retained_continuations_consumed=20))
        original=self.put('original-ledger.json',self.before)
        self.data={k:{} for k in ('manifest','original_trace','original_events','reference_plan','concurrent_plan')}
        self.data.update(terminal_ledger=original,entries=[{'synthetic':True}],selected_action_indices=list(range(1,101)),original_socket_root=str(self.root/'sockets'))
        original_input=self.put('old-input.json',self.data)
        state=dict(run_directory=str(self.root/'run'),run_id='original-run',manifest_sha256='01'*32)
        self.header=dict(state,attempt_id='B1-N9-11-M4-B-ACTION1-cont02',network_attempt_id='B1-N9-11',
            execution_phase=M.PHASE,original_scenario={'synthetic':'unchanged'})
        previous=dict(self.header,attempt_id='B1-N9-11-M4-B-ACTION1-cont01',retained_input=original_input,
            source_binding=dict(source_head='02'*20),output_directory=str(self.root/'absent-controller'))
        previous_pin=self.put('previous-scenario.json',previous)
        self.row=dict(attempt_id=previous['attempt_id'],kind='retained_continuation',network_attempt_id='B1-N9-11',
            end='closed',outcome='BLOCKED_M4_B',execution_phase=M.PHASE,actual_native_debit=dict(fresh=0,retained=1),
            budget_consumed=True,new_authorized_payments=0,new_offered_payments=0,previously_offered_payments=1,
            automatic_continuation_allowed=False,state_identity=state,
            absolute_episode_end_monotonic_ns=3610*10**9,
            prospective_plan=dict(path=previous_pin['path'],plan_sha256=previous_pin['sha256']))
        failure=self.put('root-execute-failure-r01.json',dict(status='BLOCKED_M4_B',failure_code='M4_B_EPISODE_PREREQUISITE_SHORTFALL',
            started_ledger_exists=True,grant_invocation_exists=True))
        self.row['root_episode']=failure;self.ledger=copy.deepcopy(self.before);self.ledger['attempts'].append(self.row)
        self.ledger['supplemental_grant'].update(retained_continuations_consumed=4,retained_continuations_remaining=20,lifetime_retained_continuations_consumed=21)
        started=copy.deepcopy(self.ledger);started['attempts'][-1].pop('root_episode');started['attempts'][-1].update(end=None,outcome='CONTINUATION_DECLARED')
        start_pin=self.put('attempt-ledger.started.action1-r01.json',started)
        invocation={k:self.row[k] for k in ('attempt_id','kind','network_attempt_id','state_identity','prospective_plan','budget_consumed')}
        invocation['monotonic_ns']=11*10**9;inv_pin=self.put('invocation.json',invocation)
        pre_pin=self.put('native-preflight.charged-r01.json',dict(status='PASS_CHARGED_STATIC_NATIVE_NOT_STARTED',network_started=False,
            scenario=previous_pin,episode_origin_monotonic=10,absolute_episode_end_monotonic=3610,grant_invocation=inv_pin))
        launcher=self.root/'root-b-episode-r01.py';launcher.write_text('# synthetic inert reviewed launcher\n');launcher.chmod(0o600)
        review=dict(schema='cec-m4-b-distinct-launch-review-v1',kind='charged',status='PASS',findings=[],source_head='02'*20,
            evidence_pins={r['path']:r['sha256'] for r in (previous_pin,start_pin,pre_pin,dict(path=str(launcher),sha256=C.digest(launcher)))})
        self.header['grant_prior_admission_review']=self.put('review.json',review)
        self.repin()

    def put(self,name,value):
        path=self.root/name;C.atomic(path,value,replace=path.exists());return dict(path=str(path),sha256=C.digest(path))

    def repin(self):self.header['grant_terminal_ledger']=self.put('closed-ledger.json',self.ledger)
    def check(self):return C.retained_grant_baseline(self.header,self.data,self.pins)

    def test_exact_failed_admission_debit_preserved_financial_lineage_unchanged(self):
        financial=copy.deepcopy(self.data);self.assertEqual(self.check(),self.ledger)
        self.assertEqual(self.data,financial);self.assertEqual(self.check()['supplemental_grant']['retained_continuations_remaining'],20)

    def test_arbitrary_extension_or_refund_refused(self):
        self.ledger['supplemental_grant']['retained_continuations_remaining']=21;self.repin()
        with self.assertRaisesRegex(C.Refused,'GRANT_ACCOUNTING_CHANGED'):self.check()
        self.ledger['supplemental_grant']['retained_continuations_remaining']=20
        self.ledger['attempts'].append(copy.deepcopy(self.row));self.repin()
        with self.assertRaisesRegex(C.Refused,'ONE_FAILED_ADMISSION_ONLY'):self.check()

    def test_open_or_financial_prior_cannot_be_skipped(self):
        self.row['end']=None;self.repin()
        with self.assertRaisesRegex(C.Refused,'FAILED_ADMISSION_ROW'):self.check()
        self.row['end']='closed';self.row['new_offered_payments']=1;self.repin()
        with self.assertRaisesRegex(C.Refused,'FAILED_ADMISSION_ROW'):self.check()

    def test_other_failure_refused(self):
        path=Path(self.row['root_episode']['path']);bad=C.read(path);bad['failure_code']='OTHER_FAILURE'
        self.row['root_episode']=self.put(path.name,bad);self.repin()
        with self.assertRaisesRegex(C.Refused,'PRE_NATIVE_REFUSAL_REQUIRED'):self.check()

    def test_changed_original_input_refused(self):
        self.data['entries']=[{'synthetic':'changed original intent'}]
        with self.assertRaisesRegex(C.Refused,'FINANCIAL_LINEAGE_CHANGED'):self.check()

    def test_restarted_deadline_refused_even_when_duration_is_unchanged(self):
        review=C.retained_document(self.header['grant_prior_admission_review'])
        path=self.root/'native-preflight.charged-r01.json';preflight=C.read(path)
        preflight.update(episode_origin_monotonic=11,absolute_episode_end_monotonic=3611)
        pin=self.put(path.name,preflight);review['evidence_pins'][pin['path']]=pin['sha256']
        self.header['grant_prior_admission_review']=self.put('review.json',review)
        with self.assertRaisesRegex(C.Refused,'FAILED_ADMISSION_CLOCK_LEDGER'):self.check()

    def test_any_prior_native_marker_refuses(self):
        for name in ('native-invocation-r01.json','root-owner','absent-controller'):
            p=self.root/name;p.write_text('synthetic marker')
            with self.subTest(name=name),self.assertRaisesRegex(C.Refused,'PRIOR_NATIVE_ACTIVITY_PRESENT'):self.check()
            p.unlink()

    def test_grant_overlay_requires_observation_and_both_pins(self):
        self.header['execution_phase']='release'
        with self.assertRaisesRegex(C.Refused,'GRANT_ADMISSION_PAIR'):self.check()
        self.header['execution_phase']=M.PHASE
        for key in ('grant_terminal_ledger','grant_prior_admission_review'):
            pin=self.header.pop(key)
            with self.subTest(key=key),self.assertRaisesRegex(C.Refused,'GRANT_ADMISSION_PAIR'):self.check()
            self.header[key]=pin


if __name__ == '__main__':unittest.main()
