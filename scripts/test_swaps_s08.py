#!/usr/bin/env python3
"""Focused finite S08 policy and supervisor transport checks; no services."""
import copy
import importlib.util
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

SCRIPTS=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('s08_journey_tests',SCRIPTS/'swaps-s08.py')
journey=importlib.util.module_from_spec(spec)
spec.loader.exec_module(journey)

class S08ControllerTests(unittest.TestCase):
    def selected(self,plan):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'plan.json';path.write_bytes(journey.base.encoded(plan))
            return journey.policy(path)

    def test_finite_tail_includes_capture_restore_and_cleanup(self):
        plan=self.selected(journey.default_plan())
        self.assertEqual(sum(plan['prospective_budget'].values()),plan['controller_seconds'])
        self.assertEqual(plan['prospective_budget']['capture_import_restore'],3600)
        self.assertEqual(plan['prospective_budget']['cleanup'],600)
        self.assertEqual((plan['checkpoint_interval_ms'],plan['epoch_blocks']),(12000,5))
        self.assertEqual(plan['controller_seconds'],18000)

    def test_changed_economics_or_unbalanced_parent_refuse(self):
        for field,value in [('external_atoms','1000001'),('principal_atoms',39),('epoch_blocks',240),
                            ('controller_seconds',18001),('cleanup_reserve_seconds',300)]:
            with self.subTest(field=field):
                plan=copy.deepcopy(journey.default_plan());plan[field]=value
                with self.assertRaises(RuntimeError):self.selected(plan)

    def test_supervisor_frame_roundtrip_and_bounded_refusal(self):
        left,right=socket.socketpair()
        try:
            message={'env':{'CEC_SWAPS_S08_ROOT':str(journey.ROOT)},'timeout':30}
            journey.send_message(left,message)
            self.assertEqual(journey.read_message(right),message)
            left.sendall((131073).to_bytes(8,'big'))
            with self.assertRaises(RuntimeError):journey.read_message(right)
        finally:left.close();right.close()

    def test_relative_unix_socket_supports_long_parent_and_restores_cwd(self):
        original=Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            control=Path(directory)/('private-control-'+('x'*110));control.mkdir()
            self.assertGreater(len(str(control/'service.sock').encode()),107)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
                with self.assertRaises(OSError):server.bind(str(control/'service.sock'))
                journey.bind_control_socket(server,control);server.listen(1)
                self.assertEqual(Path.cwd(),original)
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    journey.connect_control_socket(client,control)
                    self.assertEqual(Path.cwd(),original)
                    accepted,_=server.accept()
                    with accepted:accepted.sendall(b'checked')
                    self.assertEqual(client.recv(7),b'checked')
                with self.assertRaises(OSError):journey.bind_control_socket(server,control)
                self.assertEqual(Path.cwd(),original)
        self.assertEqual(Path.cwd(),original)

    def test_two_executor_hops_preserve_only_ready_fd_and_parent_control(self):
        frontend,broker=socket.socketpair();relay,inner=socket.socketpair();ready_parent,ready_child=socket.socketpair()
        received=[]
        try:
            request=dict(env={},timeout=5)
            journey.send_executor_request(frontend,request,[ready_child.fileno()])
            first,fds=journey.receive_executor_request(broker);received.extend(fds)
            journey.send_executor_request(relay,first,fds)
            second,owner_fds=journey.receive_executor_request(inner);received.extend(owner_fds)
            nonce=b'1'*32;ready_parent.sendall(b'R'+nonce+b'\x01')
            with tempfile.TemporaryDirectory() as directory:
                child=Path(directory)/'fd-child'
                child.write_text("#!/usr/bin/python3\nimport json,os,socket\nfds=[]\nfor n in os.listdir('/proc/self/fd'):\n try:os.fstat(int(n))\n except OSError:continue\n fds.append(int(n))\nassert sorted(fds)==[0,1,2,3],fds\ns=socket.socket(fileno=3)\nx=s.recv(34)\nassert x==b'R'+b'1'*32+b'\\x01'\ns.sendall(b'G'+x[1:])\nprint(json.dumps({'ready_only':True}))\n")
                child.chmod(0o700)
                result=journey.execute_bounded_wallet({'path':str(child)},{'PATH':'/usr/bin:/bin'},owner_fds,5)
            self.assertEqual(result['code'],0,journey.base64.b64decode(result['stderr']).decode())
            self.assertEqual(ready_parent.recv(34),b'G'+nonce+b'\x01')
            journey.send_message(frontend,dict(control='still-live'))
            self.assertEqual(journey.read_message(broker),dict(control='still-live'))
            journey.send_message(relay,dict(executor='still-live'))
            self.assertEqual(journey.read_message(inner),dict(executor='still-live'))
        finally:
            for fd in received:journey.os.close(fd)
            for channel in (frontend,broker,relay,inner,ready_parent,ready_child):channel.close()

    def test_python_only_correction_cannot_replace_any_role_object(self):
        runtime=dict(roles={name:{'sha256':name} for name in journey.RUNTIME})
        workers=dict(roles={name:{'sha256':name} for name in journey.WORKERS})
        current_runtime=copy.deepcopy(runtime);current_runtime['provenance']='new-source-inventory'
        journey.require_all_role_objects_unchanged(runtime,workers,current_runtime,workers)
        for role in journey.WORKERS:
            changed=copy.deepcopy(workers);changed['roles'][role]={'sha256':'replacement'}
            with self.subTest(role=role),self.assertRaises(RuntimeError):
                journey.require_all_role_objects_unchanged(runtime,workers,current_runtime,changed)

    def test_truncated_frame_refuses(self):
        left,right=socket.socketpair()
        try:
            left.sendall((10).to_bytes(8,'big')+b'{}');left.shutdown(socket.SHUT_WR)
            with self.assertRaises(RuntimeError):journey.read_message(right)
        finally:left.close();right.close()

    def test_s08_core_selection_does_not_change_historical_default(self):
        configured=journey.core_module()
        self.assertEqual(configured.ROOT,journey.ROOT)
        self.assertEqual(configured.PORT,19467)
        self.assertIn('/S07/tools/',str(configured.TOOLS))
        self.assertEqual(configured.LocalCore(journey.ROOT).datadir,journey.ROOT/'core/data')
        with self.assertRaises(RuntimeError):configured.LocalCore(journey.ROOT.parent/'r1')

    def test_one_original_parent_no_rerun(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            value=object.__new__(journey.Journey)
            value.plan=journey.default_plan()
            value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root):
                value.enroll_parent()
                first=(root/'controller-parent.json').read_bytes()
                self.assertEqual(value.total_deadline_ns-value.capture.deadline_ns,600*10**9)
                with self.assertRaises(RuntimeError):value.enroll_parent()
                self.assertEqual((root/'controller-parent.json').read_bytes(),first)


class S08PretermsContinuationTests(unittest.TestCase):
    def parent(self):
        plan=journey.default_plan();now=journey.time.monotonic_ns()
        return plan,dict(schema='cec-swaps-s08-parent-v1',boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=now,deadline_monotonic_ns=now+plan['controller_seconds']*10**9,
            budget_seconds=plan['controller_seconds'],cleanup_reserve_seconds=plan['cleanup_reserve_seconds'])

    def test_original_parent_cannot_expire_change_boot_or_renew_policy(self):
        plan,parent=self.parent();now=parent['started_monotonic_ns']+10**9
        self.assertEqual(journey.retained_parent(parent,plan,now,parent['boot_id'])[0],parent['deadline_monotonic_ns'])
        for change in ('expired','boot','deadline','budget','cleanup'):
            with self.subTest(change=change):
                changed=copy.deepcopy(parent);at=now;boot=parent['boot_id']
                if change=='expired':at=parent['deadline_monotonic_ns']
                elif change=='boot':boot='different-boot'
                elif change=='deadline':changed['deadline_monotonic_ns']+=1
                elif change=='budget':changed['budget_seconds']+=1
                else:changed['cleanup_reserve_seconds']-=1
                with self.assertRaises(RuntimeError):journey.retained_parent(changed,plan,at,boot)

    def test_only_fixture_object_may_change(self):
        runtime=dict(roles={name:{'sha256':name} for name in journey.RUNTIME})
        workers=dict(roles={name:{'sha256':name} for name in journey.WORKERS})
        changed=copy.deepcopy(workers);changed['roles']['wallet_test']={'sha256':'corrected'}
        journey.require_only_wallet_test_changed(runtime,workers,copy.deepcopy(runtime),changed)
        bad_runtime=copy.deepcopy(runtime);bad_runtime['roles']['node']={'sha256':'changed'}
        with self.assertRaises(RuntimeError):journey.require_only_wallet_test_changed(runtime,workers,bad_runtime,changed)
        bad_workers=copy.deepcopy(changed);bad_workers['roles']['provider']={'sha256':'changed'}
        with self.assertRaises(RuntimeError):journey.require_only_wallet_test_changed(runtime,workers,runtime,bad_workers)

    def scaffold(self,root):
        plan,parent=self.parent()
        def raw(name,data=b'retained-original'):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        def save(name,value):raw(name,journey.base.encoded(value))
        (root/'requests').mkdir();(root/'results').mkdir()
        save('controller-parent.json',parent)
        raw('captures/s08-snapshot/stderr',b'SWAPS_S08_PHASE_FAIL class=S04_OWNER\n')
        save('captures/s08-snapshot/wait.json',dict(actual_exit=101,completed_without_native_ready=False,timed_out=False))
        save(journey.PRETERMS_CLEANUP,dict(success=False,native_stop_complete=True,original_parent_deadline_ns=parent['deadline_monotonic_ns'],
            cleanup_overrun_seconds=0,owned_children=[]))
        save('setup-result.json',dict(status='PASS',owners=3,actual_two_copy_protection=True,saved_kit_checked=True))
        save('contacts-result.json',dict(status='PASS',owners=3,trusted_current_contacts_per_owner=4))
        save('recovery-kit-check.json',dict(status='PASS'));save('core/setup.json',dict(trade_transactions=0))
        save('native/processes.json',dict(processes=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(8)]))
        for name in ('runtime.json','artifact-bindings.json','native/manifest.json','native/engine-genesis.json',
                     'native/pndr-local-authorization.json','reviewed-plan.json','clock-origin.json',
                     'saved-recovery/bob-original-kit','saved-recovery/bob-original-card.json'):
            raw(name)
        for device in journey.DEVICES:
            for name in ('setup-secrets','identity-ready','original','original-kit','keyring/current-head','keyring/llwr-wallet-id'):
                raw(f'w/{device}/{name}')
        return plan

    def test_existing_terms_financial_or_loss_state_and_repeated_use_refuse(self):
        for changed in ('none','requests/terms.json','trade.json','results/native-fund.json','original-owner-offline.json',journey.PRETERMS_CONSUMED):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);plan=self.scaffold(root)
                if changed!='none':(root/changed).write_bytes(b'used')
                with mock.patch.object(journey,'ROOT',root):
                    if changed=='none':
                        selected=journey.preterms_failure_context(root,plan)
                        self.assertTrue(selected['original_setup_reused'])
                        before=selected['retained_files']['w/q/keyring/current-head']
                        (root/'w/q/keyring/current-head').write_bytes(b'changed-owner-head')
                        self.assertNotEqual(journey.preterms_failure_context(root,plan)['retained_files']['w/q/keyring/current-head'],before)
                    else:
                        with self.assertRaises(RuntimeError):journey.preterms_failure_context(root,plan)


    def test_bob_route_continuation_preserves_consumed_history_and_alice_cut(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);plan=self.scaffold(root)
            (root/'reviewed-plan.json').write_bytes(journey.base.encoded(plan))
            def save(name,value):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
            with mock.patch.object(journey,'ROOT',root):
                context=journey.preterms_failure_context(root,plan)
                save(journey.PRETERMS_CORRECTION,dict(schema='cec-swaps-s08-preterms-owner-routing-correction-v1',context=context))
                save(journey.PRETERMS_CONSUMED,dict(schema='cec-swaps-s08-preterms-owner-routing-continuation-v1',
                    correction_sha256=journey.sha(root/journey.PRETERMS_CORRECTION),original_parent_sha256=journey.sha(root/'controller-parent.json')))
                original_history={name:(root/name).read_bytes() for name in (journey.PRETERMS_CORRECTION,journey.PRETERMS_CONSUMED)}
                save('captures/s08-snapshot-02/wait.json',dict(actual_exit=0))
                failure=root/'captures/s08-snapshot-03/stderr';failure.parent.mkdir(parents=True)
                failure.write_bytes(b'SWAPS_S08_PHASE_FAIL class=PRIVATE_READ\n')
                save('captures/s08-snapshot-03/wait.json',dict(actual_exit=101,completed_without_native_ready=False,timed_out=False))
                parent=journey.read(root/'controller-parent.json')
                save(journey.BOB_ROUTE_CLEANUP,dict(success=False,native_stop_complete=True,original_parent_deadline_ns=parent['deadline_monotonic_ns'],
                    cleanup_overrun_seconds=0,owned_children=[]))
                save('native/processes.json',dict(processes=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(16)]))
                alice=dict(height=21,balances={journey.CEC:'1000'})
                save(journey.ALICE_ORIGINAL,alice)
                save('results/state-original-0.json',dict(height=21,disk_reopened=True,restored=False,trade_closure_audited=True,trade_ids=[]))
                save('s08-original-owner-0-actor.json',dict(outcome='stopped',proof_jobs_started=0,worker_failures=0))
                save('s08-original-owner-0-config.json',dict(history_target=21))
                selected=journey.bob_route_failure_context(root,plan)
                self.assertEqual((selected['retained_alice_height'],selected['missing_owners']),(21,[1,2]))
                self.assertEqual({name:(root/name).read_bytes() for name in original_history},original_history)
                alice['height']=22;save(journey.ALICE_ORIGINAL,alice)
                with self.assertRaises(RuntimeError):journey.bob_route_failure_context(root,plan)
                alice['height']=21;save(journey.ALICE_ORIGINAL,alice)
                save('s08-original-reopened-owner-1-snapshot.json',dict(height=21))
                with self.assertRaises(RuntimeError):journey.bob_route_failure_context(root,plan)


class S08FundedMonitorTests(unittest.TestCase):
    def test_narrow_draft_preserves_original_start_command_fee_and_inputs(self):
        original=dict(command=[7]*16,fee=1,trade=[8]*32,bounds=dict(start_unix=1000,deadline_unix=13022,max_ticks=64,poll_seconds=2))
        frozen=journey.base.encoded(original)
        result=journey.narrow_unenrolled_policy(original,1100)
        self.assertEqual(result['bounds']['deadline_unix'],8199)
        self.assertEqual(result['bounds']['start_unix'],1000)
        self.assertEqual({k:v for k,v in result.items() if k!='bounds'},{k:v for k,v in original.items() if k!='bounds'})
        self.assertEqual(journey.base.encoded(original),frozen)
        with self.assertRaises(RuntimeError):journey.narrow_unenrolled_policy(original,8200)
        tighter={**original,'bounds':{**original['bounds'],'deadline_unix':7000}}
        self.assertEqual(journey.narrow_unenrolled_policy(tighter,1100)['bounds']['deadline_unix'],7000)

    def test_retained_funded_forecast_is8400_without_changing_hard_bounds(self):
        plan=journey.default_plan();original=journey.base.encoded(plan)
        self.assertEqual(journey.funded_tail_forecast(plan)['total_seconds'],8400)
        self.assertEqual(journey.base.encoded(plan),original)
        self.assertEqual((plan['controller_seconds'],plan['cleanup_reserve_seconds']),(18000,600))
        parent=dict(schema='cec-swaps-s08-parent-v1',boot_id='same',started_monotonic_ns=1000,
            deadline_monotonic_ns=1000+18000*10**9,budget_seconds=18000,cleanup_reserve_seconds=600)
        self.assertEqual(journey.retained_funded_parent(parent,plan,1000+9000*10**9,'same'),
            (parent['deadline_monotonic_ns'],parent['deadline_monotonic_ns']-600*10**9))
        with self.assertRaises(RuntimeError):journey.retained_funded_parent(parent,plan,1000+9600*10**9,'same')

    def test_funded_tail_uses_original_parent_and_excludes_completed_funding(self):
        plan=journey.default_plan();start=1000;boot='same'
        parent=dict(schema='cec-swaps-s08-parent-v1',boot_id=boot,started_monotonic_ns=start,
            deadline_monotonic_ns=start+18000*10**9,budget_seconds=18000,cleanup_reserve_seconds=600)
        now=start+6500*10**9
        self.assertEqual(journey.retained_funded_parent(parent,plan,now,boot)[0],parent['deadline_monotonic_ns'])
        with self.assertRaises(RuntimeError):journey.retained_parent(parent,plan,now,boot)
        with self.assertRaises(RuntimeError):journey.retained_funded_parent(parent,plan,parent['deadline_monotonic_ns'],boot)

    def test_funded_resume_only_queries_original_attempt_and_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'results').mkdir()
            old=dict(native_funding_transaction_id_hex='native-original',native_escrow_commitment_hex='C',native_consumption_hex='N')
            (root/'results/bob-abort-both-funded.json').write_bytes(journey.base.encoded(dict(response=dict(swap=dict(abort_observation=old)))))
            (root/'results/bob-abort-native-only.json').write_bytes(journey.base.encoded(dict(response=dict(swap=dict(original=True)))))
            (root/journey.BOUNDED_MONITOR_POLICY).write_bytes(b'{}')
            external=dict(attempt_id_hex='original-attempt',transaction_id_hex='original-btc',canonical_charge={'paid':1000},checked_delivery={'principal_sats':1000000})
            selected=dict(context=dict(native_funding=dict(trade_id_hex='trade',transaction_id_hex='native-original'),external_funding=external))
            value=type('Reconcile',(),{})();calls=[]
            value.included=lambda tx:calls.append(('included',tx))
            def observe(label,owner,trade,operation):
                calls.append(('external',operation))
                return external
            value.external=observe
            value.abort_check=lambda *args:({'observed':True},old)
            value.complete_funded_tail=lambda *args:calls.append(('tail',args[1],args[2]))
            with mock.patch.object(journey,'ROOT',root):journey.Journey.resume_original_funded_monitor(value,{},selected)
            operations=[row[1]['operation'] for row in calls if row[0]=='external']
            self.assertEqual(operations,['query','verify_delivery'])
            self.assertEqual(calls[0],('included','native-original'))
            self.assertEqual(calls[-1],('tail','trade','native-original'))


class S08FreshProfileTests(unittest.TestCase):
    def fake(self,root,mutate=False):
        native=root/'native';native.mkdir();(root/'Cargo.lock').write_bytes(b'independent-lock')
        generator=native/'generator'
        script="#!/usr/bin/python3\nimport json,os,sys\nassert os.environ['RAYON_NUM_THREADS']=='2'\nassert os.environ['GOMAXPROCS']=='1'\n"
        if mutate:script+="with open(sys.argv[0],'a') as f:f.write('\\n# changed image\\n')\n"
        script+="print(json.dumps({'compiled':True}))\n"
        generator.write_text(script);generator.chmod(0o700)
        run=type('Run',(),{})();run.path=native;run.runtime_selection=None;run._context=None;run._compiled_profile_identity=None
        run.binary=lambda name:str(generator);run.binary_sha256=lambda name:journey.sha(generator)
        lab=type('Lab',(),{})();lab.ROOT=root;lab.digest=journey.sha;lab.pairs=dict
        calls=[]
        def validate(value,expected):
            self.assertEqual(value,{'compiled':True});self.assertEqual(expected,{'Cargo.lock':journey.sha(root/'Cargo.lock')});calls.append('validator')
        lab.validate_profile_identity=validate
        def active():
            self.assertEqual(run._compiled_profile_identity[0],(str(generator),journey.sha(generator),None,None));calls.append('unchanged-active-gate')
        run.require_active_profile=active
        return run,lab,calls

    def test_actual_fresh_fd_query_uses_existing_validator_and_cache_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);run,lab,calls=self.fake(root)
            with mock.patch.object(journey,'ROOT',root):
                record=journey.fresh_s08_profile_handoff(run,lab)
                self.assertEqual(calls,['validator','unchanged-active-gate'])
                self.assertEqual((record['rayon_threads'],record['timeout_seconds']),(2,30))
                with self.assertRaises(RuntimeError):journey.fresh_s08_profile_handoff(run,lab)

    def test_changed_generator_and_runtime_selection_refuse(self):
        for mutation in ('image','selection','hash'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);run,lab,calls=self.fake(root,mutate=mutation=='image')
                if mutation=='selection':run.runtime_selection={'unapproved':True}
                if mutation=='hash':run.binary_sha256=lambda name:'00'*32
                with mock.patch.object(journey,'ROOT',root),self.assertRaises(RuntimeError):journey.fresh_s08_profile_handoff(run,lab)
                self.assertEqual(calls,[])


class S08PostImportTests(unittest.TestCase):
    def test_only_current_owner_cli_and_test_sdk_may_change(self):
        runtime=dict(roles={name:{'sha256':name} for name in journey.RUNTIME})
        workers=dict(roles={name:{'sha256':name} for name in journey.WORKERS})
        current=copy.deepcopy(runtime);current['roles']['wallet']={'sha256':'current-owner-cli'}
        sdk=copy.deepcopy(workers);sdk['roles']['wallet_test']={'sha256':'current-sdk'}
        journey.require_post_import_sdk_changes(runtime,workers,current,sdk)
        for role in ('generator','node','engine_guard'):
            changed=copy.deepcopy(current);changed['roles'][role]={'sha256':'unauthorized'}
            with self.subTest(role=role),self.assertRaises(RuntimeError):journey.require_post_import_sdk_changes(runtime,workers,changed,sdk)
        changed=copy.deepcopy(sdk);changed['roles']['provider']={'sha256':'unauthorized'}
        with self.assertRaises(RuntimeError):journey.require_post_import_sdk_changes(runtime,workers,current,changed)
        plan=journey.default_plan();before=journey.base.encoded(plan)
        self.assertEqual(journey.post_import_tail_forecast(plan)['total_seconds'],4800)
        self.assertEqual(journey.base.encoded(plan),before)

    def test_resume_after_public_claim_uses_only_existing_partial_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'results').mkdir()
            old=dict(native_funding_transaction_id_hex='native-original',native_escrow_commitment_hex='C',native_consumption_hex='N')
            for actor in ('bob','carol'):
                (root/f'results/{actor}-abort-both-funded.json').write_bytes(journey.base.encoded(dict(response=dict(swap=dict(abort_observation=old)))))
            (root/'results/bob-abort-native-only.json').write_bytes(journey.base.encoded(dict(response=dict(swap={'original':True}))))
            (root/'monitor-idle-metrics.json').write_bytes(b'{}');(root/'package-capture.json').write_bytes(b'{}')
            tx='12'*32;calls=[]
            value=type('Resume',(),{})()
            def rpc(method,args):
                calls.append(method)
                return {'confirmations':2,'txid':tx,'blockhash':'original-block'} if method=='getrawtransaction' else 'original-block'
            value.core=type('Core',(),{'rpc':staticmethod(rpc)})()
            value.finish_imported_recovery=lambda *args,**kwargs:calls.append(('existing-recovery',kwargs))
            selected=dict(context=dict(native_funding=dict(trade_id_hex='trade',transaction_id_hex='native-original'),
                original_public_claim=dict(transaction_id_hex=tx,canonical_charge=dict(block=dict(height=242)))))
            with mock.patch.object(journey,'ROOT',root):journey.Journey.resume_imported_public_claim(value,{},selected)
            self.assertEqual(calls,['getrawtransaction','getblockhash',('existing-recovery',{'resume':True})])

class S08PostActivationTests(unittest.TestCase):
    def test_exact_deferred_original_no_effect_refuses_changed_history(self):
        policy=dict(command=list(bytes.fromhex('12'*16)),bounds=dict(deadline_unix=100))
        response=dict(status='deferred',error_code='AUTHORITY_GUARDED',swap=dict(monitor=dict(
            issued=False,observation='unknown',ticks=3,command_id='12'*16,deadline_unix=100)))
        journey.require_deferred_original_monitor(response,policy)
        for field,value in (('issued',True),('ticks',4),('command_id','13'*16),('deadline_unix',101)):
            changed=copy.deepcopy(response);changed['swap']['monitor'][field]=value
            with self.subTest(field=field),self.assertRaises(RuntimeError):journey.require_deferred_original_monitor(changed,policy)
        changed=copy.deepcopy(response);changed['swap']['transaction_id_hex']='already-issued'
        with self.assertRaises(RuntimeError):journey.require_deferred_original_monitor(changed,policy)

    def test_activated_resume_skips_all_recovery_and_uses_original_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'results').mkdir()
            old=dict(native_funding_transaction_id_hex='fund',native_escrow_commitment_hex='C',native_consumption_hex='N')
            for actor in ('bob','carol'):
                (root/f'results/{actor}-abort-both-funded.json').write_bytes(journey.base.encoded(dict(response=dict(swap=dict(abort_observation=old)))))
            (root/'results/bob-abort-native-only.json').write_bytes(journey.base.encoded(dict(response=dict(swap={}))))
            for name in ('monitor-idle-metrics.json','package-capture.json'):(root/name).write_bytes(b'{}')
            calls=[];value=type('Resume',(),{})()
            value.finish_activated_monitor_tail=lambda *args:calls.append(args)
            with mock.patch.object(journey,'ROOT',root):
                journey.Journey.resume_activated_monitor(value,{},dict(context=dict(native_funding=dict(trade_id_hex='trade',transaction_id_hex='fund'))))
            self.assertEqual(len(calls),1);self.assertEqual(calls[0][1:3],('trade','fund'))

if __name__=='__main__':unittest.main()
