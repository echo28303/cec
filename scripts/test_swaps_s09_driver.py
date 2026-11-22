"""Real small-process checks for the S09 supervisor, without native services."""
import importlib.machinery
import importlib.util
import concurrent.futures
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PATH = Path(__file__).with_name('swaps-s09.py')
SPEC = importlib.util.spec_from_loader('s09_driver_test', importlib.machinery.SourceFileLoader('s09_driver_test',str(PATH)))
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


class Supervisor(unittest.TestCase):
    def test_stopped_socket_cleanup_preserves_live_endpoint_and_other_files(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            account=Path(directory)/'w/q/account';account.mkdir(parents=True)
            history=account/'history';history.write_bytes(b'unchanged retained state')
            endpoint=account/'owner.sock'
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
                server.bind(str(endpoint));endpoint.chmod(0o600)
            removed=driver.remove_stopped_owner_endpoints()
            self.assertEqual(len(removed),1);self.assertFalse(endpoint.exists())
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
                server.bind(str(endpoint));endpoint.chmod(0o600);server.listen(1)
                inode=endpoint.stat().st_ino
                with self.assertRaisesRegex(RuntimeError,'LIVE_OWNER_ENDPOINT_PRESERVED'):
                    driver.remove_stopped_owner_endpoints()
                self.assertEqual(endpoint.stat().st_ino,inode)
            endpoint.unlink();endpoint.write_bytes(b'not a socket');endpoint.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError,'NOT_OWNED_SOCKET'):
                driver.remove_stopped_owner_endpoints()
            self.assertEqual(endpoint.read_bytes(),b'not a socket')
            self.assertEqual(history.read_bytes(),b'unchanged retained state')

    def test_terminal_resident_cleanup_never_queues_a_new_stop(self):
        fake=object.__new__(driver.Journey);future=concurrent.futures.Future()
        fake.resident=lambda *args,**fields:self.fail('queued Stop for a terminal owner')
        fake.residents={1:dict(future=future)};future.set_result('healthy stopped phase')
        fake.close_resident(1,'cleanup');self.assertNotIn(1,fake.residents)
        failed=concurrent.futures.Future();failed.set_exception(RuntimeError('original startup refusal'))
        fake.residents={1:dict(future=failed)}
        with self.assertRaisesRegex(RuntimeError,'original startup refusal'):fake.close_resident(1,'cleanup')

    def test_bootstrap_reexport_refuses_partial_later_retention(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'captures/s09-providers').mkdir(parents=True)
            owners=[]
            for device in driver.DEVICES:
                account=root/'w'/device/'account';account.mkdir(parents=True)
                archive=account/'service-retention.age';archive.write_bytes(b'retained')
                archive.chmod(0o600)
                directories={device,f'service-inputs/w/{device}',f'public-contacts/{device}'}
                files={f'{device}/archive-worker-pin',*(f'service-inputs/w/{device}/{name}' for name in
                    ('original','recovery-backend','receive-key.cipher','change-key.cipher')),
                    *(f'public-contacts/{device}/{name}' for name in ('receive-key.cipher','change-key.cipher'))}
                owners.append(dict(owner=device,archive=str(archive),archive_bytes=8,
                    inventory=dict(entries=[dict(path=p,kind='directory') for p in directories]
                        +[dict(path=p,kind='file') for p in files])))
            driver.save(root/'retained-services.json',dict(schema='cec-swaps-s09-retained-services-v1',owners=owners))
            fake=object.__new__(driver.Journey)
            with patch.object(driver,'ROOT',root):
                self.assertTrue(fake.can_reexport_initial_bootstrap())
                (root/'w/q/account/service-retention-key-123.authority-stage').write_bytes(b'partial')
                self.assertFalse(fake.can_reexport_initial_bootstrap())

    def test_application_resume_reuses_original_deadline_and_refuses_exposure(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            deadline=time.monotonic_ns()+20_000_000_000
            original=dict(schema='cec-swaps-s09-parent-v1',
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                budget_seconds=21600,cleanup_reserve_seconds=900,
                deadline_monotonic_ns=deadline)
            driver.save(root/'controller-parent.json',original)
            before=(root/'controller-parent.json').read_bytes()
            fake=object.__new__(driver.Journey)
            fake.resuming=True
            fake.service_restore_id=None
            fake.application_selection=dict(original_parent_deadline_ns=deadline)
            fake.plan=dict(controller_seconds=21600,cleanup_reserve_seconds=900)
            fake.capture=type('Capture',(),{})()
            with patch.object(driver,'ROOT',root):
                fake.enroll_parent()
                self.assertEqual(fake.total_deadline_ns,deadline)
                self.assertEqual(fake.capture.deadline_ns,deadline-900_000_000_000)
                self.assertEqual((root/'controller-parent.json').read_bytes(),before)
                driver.save(root/'service-bootstrap-result.json',{})
                with self.assertRaisesRegex(RuntimeError,'PRE_SERVICE_BOOTSTRAP_ONLY'):
                    fake.enroll_parent()

    def test_selected_intake_waits_for_verified_and_private_cuts(self):
        fake = object.__new__(driver.Journey)
        calls = []
        fake.height = lambda: 225
        fake.history = lambda cut: calls.append(('signed', cut))
        fake.start_recovery_history = lambda cut: calls.append(('export', cut))
        fake.resuming_bootstrap = False
        statuses = iter((dict(verified_height=182, private_scan_height=182),
                         dict(verified_height=224, private_scan_height=182),
                         dict(verified_height=224, private_scan_height=224)))
        def resident(_owner, _label, action):
            calls.append(action)
            if action == 'status':
                return dict(response=dict(status='observed', payload=dict(
                    **next(statuses), seed_only_guard=False, contradiction_guard=False, paused=False)))
            return dict(response=dict(status='accepted'))
        fake.resident = resident
        def until(observe, ready, _description, **_fields):
            for _ in range(4):
                value = observe()
                if ready(value):
                    return value
            self.fail('did not wait for the selected owner cut')
        fake.until = until
        fake.intake(2, 'claim-resume-fresh', require_selected_cut=True)
        self.assertEqual(calls, [('signed', 225), ('export', 225),
                                'sync', 'status', 'status', 'status'])

    def test_cold_claim_queries_exact_original_then_waits_for_signed_successor(self):
        fake = object.__new__(driver.Journey)
        calls = []
        command, digest, transaction = '11'*16, '22'*32, '33'*32
        def result(stage, successor, candidate=transaction, request_sha=digest):
            return dict(command_request_sha256=request_sha, response=dict(
                status='observed', command_id=command,
                swap=dict(request_sha256_hex=request_sha, transaction_id_hex=candidate,
                          original_stage=stage, original=dict(inclusion=dict(successor=successor)))))
        stale = result('submission_acknowledged', None)
        fresh = result('signed_successor', [4]*32)
        replies = iter((stale, fresh))
        def resident(_owner, label, action, **fields):
            calls.append((label, action, fields['original_label']))
            return next(replies)
        fake.resident = resident
        fake.intake = lambda n, label, **flags: calls.append((n, label, flags))
        actual = fake.cold_claim_original(1, 'native-claim', command, digest, transaction)
        self.assertEqual(actual, fresh['response'])
        self.assertEqual(calls, [
            ('native-claim-cold-original', 'query', 'native-claim'),
            (1, 'native-claim-cold-sync', dict(require_selected_cut=True)),
            ('native-claim-cold-original-refreshed', 'query', 'native-claim')])
        for crossed in (result('signed_successor', [4]*32, candidate='44'*32),
                        result('signed_successor', [4]*32, request_sha='55'*32)):
            with self.subTest(crossed=crossed):
                replies = iter((crossed,))
                calls.clear()
                with self.assertRaisesRegex(RuntimeError, 'COLD_QUERY_EXACT_ORIGINAL'):
                    fake.cold_claim_original(1, 'native-claim', command, digest, transaction)
                self.assertEqual(len(calls), 1)

    def test_cold_native_claim_reconciles_only_exact_unincluded_unacknowledged_original(self):
        original = dict(command='11'*16, request_sha='22'*32, transaction='33'*32,
                        native_command='44'*32, trade='55'*32)
        def response(stage, *, protected, acknowledged=False, inclusion=None):
            return dict(command_request_sha256=original['request_sha'], response=dict(
                status='observed', command_id=original['command'], swap=dict(
                    retained=True, trade_id_hex=original['trade'], native_command_hex=original['native_command'],
                    request_sha256_hex=original['request_sha'], transaction_id_hex=original['transaction'],
                    original_stage=stage, original=dict(
                        action='claim', prepared=True, proof_dispatched=True, historical_protection=protected,
                        acknowledged=acknowledged, possibly_exposed=True, inclusion=inclusion,
                        command=list(bytes.fromhex(original['command'])),
                        native_command=list(bytes.fromhex(original['native_command'])),
                        transaction=list(bytes.fromhex(original['transaction']))))))
        protected = response('historically_protected', protected=True)
        signed = response('signed_successor', protected=True, acknowledged=True, inclusion=dict(successor=[6]*32))
        unknown = dict(command_request_sha256=original['request_sha'], response=dict(
            status='unknown', command_id=original['command'], error_code='QUERY_COMMAND', swap=None))
        for selected, observation_resume, node, queries, expected in (
                (True, False, 'UNKNOWN', (protected, protected, signed), ['query', 'core', 'sync', 'query', 'node',
                                             'continue_swap', 'marker', 'wait', 'sync', 'query']),
                (False, False, 'UNKNOWN', (protected, protected,), ['query', 'core', 'sync', 'query', 'node']),
                (True, False, 'PENDING_UNKNOWN', (protected, protected, signed), ['query', 'core', 'sync', 'query', 'node',
                                                      'wait', 'sync', 'query']),
                (True, False, 'UNKNOWN', (protected, signed,), ['query', 'core', 'sync', 'query']),
                (True, True, 'UNKNOWN', (unknown, unknown, signed), ['query', 'wait', 'sync', 'query', 'query']),
                (True, True, 'UNKNOWN', (protected, unknown, signed), ['query', 'sync', 'query', 'wait', 'sync', 'query']),
                (True, True, 'UNKNOWN', (protected, protected, signed), ['query', 'sync', 'query', 'node',
                                             'continue_swap', 'marker', 'wait', 'sync', 'query'])):
            with self.subTest(selected=selected, node=node, expected=expected):
                fake = object.__new__(driver.Journey)
                fake.w21_native_claim_resume = selected
                fake.w21_native_claim_observation_resume = observation_resume
                calls = []
                replies = iter(queries)
                def resident(owner, _label, action, *, original_label, **fields):
                    self.assertEqual((owner, original_label), (1, 'native-claim'))
                    calls.append(action)
                    if action == 'query':
                        self.assertFalse(fields)
                        return next(replies)
                    self.assertEqual((action, fields), ('continue_swap', dict(approve=True)))
                    return dict(local_request_id=original['command'],
                                response=dict(status='accepted', command_id=original['command'], swap=dict(
                                    transaction_id_hex=original['transaction'], native_command_hex=original['native_command'])))
                fake.resident = resident
                fake.open_resident = lambda *_a, **_k: None
                fake.verify_native_claim_bitcoin = lambda: calls.append('core')
                fake.intake = lambda *_a, **_k: calls.append('sync')
                fake.record_protected_native_claim_resume = lambda *_a: calls.append('marker')
                fake.wait_native_claim_checkpoint = lambda *_a: calls.append('wait')
                def payment_status(*_args, tx_id_hex):
                    calls.append('node')
                    return dict(status=node, tx_id_hex=tx_id_hex, last_error=None)
                fake.api = payment_status
                def until(check, predicate, _label, **_fields):
                    for _ in range(2):
                        result = check()
                        if predicate(result):
                            return result
                    self.fail('signed successor was not observed')
                fake.until = until
                if selected:
                    self.assertEqual(fake.reconcile_cold_native_claim(original), signed['response'])
                else:
                    with self.assertRaisesRegex(RuntimeError, 'PROTECTED_ORIGINAL_REQUIRES_SELECTED'):
                        fake.reconcile_cold_native_claim(original)
                self.assertEqual(calls, expected)

    def test_native_claim_wait_uses_planned_stage_and_signed_successor(self):
        fake = object.__new__(driver.Journey)
        fake.plan = dict(prospective_budget=dict(native_claim_and_intake=2700))
        calls = []
        transaction = '33'*32
        fake.height = lambda: next(heights)
        fake.resident = lambda *_a, **_k: self.fail('contended with active owner release')
        fake.record_timing = lambda _label, _started, stage: calls.append(stage)
        checkpoints = iter((dict(status='UNKNOWN'), dict(status='CHECKPOINTED', checkpoint_height=287)))
        heights = iter((288, 289))
        def until(observe, ready, description, *, seconds):
            self.assertGreater(seconds, 240)
            self.assertLessEqual(seconds, 2700)
            calls.append(description)
            value = observe()
            self.assertFalse(ready(value))
            value = observe()
            self.assertTrue(ready(value))
            return value
        fake.until = until
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory)/'stderr'
            log.write_text('previous owner stage\n')
            future = concurrent.futures.Future()
            fake.residents = {1: dict(future=future, capture=SimpleNamespace(children=[(None, log.parent, None)]))}
            def api(*_args, tx_id_hex):
                self.assertEqual(tx_id_hex, transaction)
                with log.open('a') as output:
                    output.write('PNDR_PROTECTION_TIMING stage=ARCHIVE_AUDIT event=END status=PASS\n')
                return dict(next(checkpoints), tx_id_hex=tx_id_hex)
            fake.api = api
            self.assertEqual(fake.wait_native_claim_checkpoint(1, transaction, 'native-claim'), 287)
        self.assertEqual(calls, ['S09_W21_ORIGINAL_NATIVE_CLAIM_CHECKPOINT', 'UNKNOWN', 'ARCHIVE_AUDIT_END',
                                 'CHECKPOINTED',
                                 'S09_W21_NATIVE_CLAIM_SIGNED_FOLLOW_ON'])

    def transfer_fake(self,responses,resume=False):
        fake=object.__new__(driver.Journey)
        fake.service_restore_id='151277002063731'
        fake.original_bootstrap_command='12'*16
        fake.original_bootstrap_transaction='34'*32
        fake.original_bootstrap_legs=[dict(root_hex='56'*32,asset_hex=driver.CEC,amount=2)]
        calls=[]
        pending=list(responses)
        def resident(n,label,action,**fields):
            calls.append((action,fields.get('original_label')))
            if action=='transfer_result':return dict(transaction=fake.original_bootstrap_transaction)
            return dict(response=pending.pop(0))
        fake.resident=resident
        fake.included=lambda tx: calls.append(('included',tx))
        fake.api=lambda *_a,**_k: dict(status='CHECKPOINTED' if not pending else 'NOT_FOUND')
        fake.require_tail=lambda stage,**_k:calls.append(('forecast',stage))
        fake.root_id=lambda n:'56'*32
        return fake,calls

    def test_two_additional_observation_runs_preserve_expired_parent_and_stop_third(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory);(root/'native').mkdir()
            parent=dict(schema='cec-swaps-s09-parent-v1',
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                budget_seconds=21600,cleanup_reserve_seconds=900,
                deadline_monotonic_ns=time.monotonic_ns()-10**9)
            for name,value in (('controller-parent.json',parent),('runtime.json',{}),('native/manifest.json',{})):
                driver.save(root/name,value)
            before=(root/'controller-parent.json').read_bytes();issued=time.monotonic_ns()
            authority=dict(schema='cec-swaps-s09-two-additional-runs-v1',root=str(root),
                boot_id=parent['boot_id'],original_parent_sha256=driver.sha(root/'controller-parent.json'),
                original_runtime_sha256=driver.sha(root/'runtime.json'),native_manifest_sha256=driver.sha(root/'native/manifest.json'),
                maximum_runs=2,run_seconds=2700,cleanup_seconds=900,
                scope='FOUR_ORIGINAL_EFFECTS_OBSERVATION_ONLY',issued_monotonic_ns=issued,
                expires_monotonic_ns=issued+7200*10**9)
            path=root/'additional-finalization-authority.json';driver.save(path,authority)
            def owner(ordinal,extra=path):
                fake=object.__new__(driver.Journey);fake.resuming=True;fake.finalizing=True
                fake.additional_runs_authority=extra;fake.service_restore_id=str(ordinal)
                fake.application_selection=dict(original_parent_deadline_ns=parent['deadline_monotonic_ns'])
                fake.plan=dict(controller_seconds=21600,cleanup_reserve_seconds=900)
                fake.finalize_transactions={};fake.capture=type('Capture',(),{})()
                provenance=dict(additional_finalization_authority_sha256=driver.sha(path))
                fake.run=type('Run',(),{'_swaps_s09_application_selection':dict(build=dict(provenance=provenance))})()
                return fake
            with self.assertRaisesRegex(RuntimeError,'ORIGINAL_PARENT_EXPIRED_OR_CHANGED'):
                owner(0,None).enroll_parent()
            first=owner(1);first.enroll_parent()
            try:
                with self.assertRaisesRegex(RuntimeError,'ALREADY_ACTIVE'):owner(2).enroll_parent()
            finally:os.close(first.additional_run_lock)
            second=owner(2);second.enroll_parent();os.close(second.additional_run_lock)
            third=owner(3)
            try:
                with self.assertRaisesRegex(RuntimeError,'TWO_ADDITIONAL_RUNS_EXHAUSTED'):third.enroll_parent()
            finally:os.close(third.additional_run_lock)
            self.assertEqual((root/'controller-parent.json').read_bytes(),before)
            for ordinal in (1,2):
                row=driver.read(root/f'additional-finalization-attempt-{ordinal}.json')
                self.assertEqual(row['attempt'],ordinal)
                self.assertEqual(row['deadline_monotonic_ns']-row['started_monotonic_ns'],2700*10**9)
                self.assertEqual(row['original_deadline_monotonic_ns'],parent['deadline_monotonic_ns'])
            self.assertFalse((root/'additional-finalization-attempt-3.json').exists())
            for name in ('external-accounting.json','journey-completion.json',
                         'final-replay.json','cleanup-final.json','replay-cleanup.json'):
                for fake in (first,second):
                    driver.save(fake.closure_path(name),dict(attempt=fake.additional_attempt))
                self.assertEqual(driver.read(first.closure_path(name)),dict(attempt=1))
                self.assertEqual(driver.read(second.closure_path(name)),dict(attempt=2))
            initial_records={str(n):driver.sha(root/f'additional-finalization-attempt-{n}.json') for n in (1,2)}
            driver.save(root/'additional-finalization-extension-authorization.json',dict(additional_runs=3))
            extension=dict(authority,schema='cec-swaps-s09-three-extension-runs-v1',maximum_runs=3,
                initial_authority_sha256=driver.sha(path),initial_attempts_sha256=initial_records,
                authorization_extension_sha256=driver.sha(root/'additional-finalization-extension-authorization.json'),
                expires_monotonic_ns=issued+10800*10**9)
            ext=root/'additional-finalization-extension-authority.json';driver.save(ext,extension)
            for ordinal in (3,4,5,6):
                fake=owner(ordinal,ext)
                fake.run._swaps_s09_application_selection['build']['provenance']['additional_finalization_authority_sha256']=driver.sha(ext)
                try:
                    if ordinal==6:
                        with self.assertRaisesRegex(RuntimeError,'THREE_EXTENSION_RUNS_EXHAUSTED'):fake.enroll_parent()
                    else:
                        fake.enroll_parent();self.assertEqual(fake.additional_attempt,ordinal)
                finally:os.close(fake.additional_run_lock)
            self.assertFalse((root/'additional-finalization-attempt-6.json').exists())
            self.assertEqual(initial_records,{str(n):driver.sha(root/f'additional-finalization-attempt-{n}.json') for n in (1,2)})

    def operation_response(self,financial='outcome_uncertain',status='observed'):
        return dict(status=status,error_code=None,contact_payment=dict(operation=dict(
            command_id='12'*16,transaction_id_hex='34'*32,
            legs=[dict(root_hex='56'*32,asset_hex=driver.CEC,amount=2)],fee=1,
            financial=financial,freshness='cached')))

    def test_transfer_empty_busy_replies_only_query_original(self):
        busy=dict(status='deferred',error_code='TRANSPORT_BUSY',contact_payment=None,payload=None)
        fake,calls=self.transfer_fake([busy,self.operation_response('verified_final')])
        with patch.object(driver.time,'sleep'):
            result=fake.wait_transfer(2,'bootstrap',busy)
        self.assertEqual(result['transaction'],'34'*32)
        self.assertEqual([a for a,_ in calls],['query','query','included','transfer_result'])
        self.assertTrue(all(label=='bootstrap-confirm' for action,label in calls if action=='query'))

    def test_resume_bootstrap_queries_then_continues_once_through_busy(self):
        busy=dict(status='deferred',error_code='TRANSPORT_BUSY',contact_payment=None,payload=None)
        fake,calls=self.transfer_fake([self.operation_response(),busy,busy,
            self.operation_response(),self.operation_response('verified_final')],True)
        with patch.object(driver.time,'sleep'):
            result=fake.resume_bootstrap()
        actions=[a for a,_ in calls]
        self.assertEqual(result['transaction'],'34'*32)
        self.assertEqual(actions.count('continue_transfer'),1)
        self.assertEqual(actions[:3],['query','forecast','continue_transfer'])
        self.assertNotIn('transfer_quote',actions)
        self.assertNotIn('transfer_confirm',actions)

    def test_swap_empty_busy_replies_preserve_original_and_only_query(self):
        busy=dict(status='deferred',error_code='TRANSPORT_BUSY',swap=None,contact_payment=None)
        fake,calls=self.transfer_fake([dict(status='accepted',swap=dict(trade_id_hex='78'*32)),
            busy,busy,dict(status='observed',swap=dict(transaction_id_hex='34'*32))])
        with patch.object(driver.time,'sleep'):
            result=fake.swap(2,'native-fund',dict(op='fund'),financial=True)
        self.assertEqual(result['trade_id_hex'],'78'*32)
        self.assertEqual(result['transaction_id_hex'],'34'*32)
        self.assertEqual([a for a,_ in calls],['swap','query','query','query'])

    def test_completed_bootstrap_requires_canonical_original_without_continue(self):
        for canonical in (True,False):
            fake,calls=self.transfer_fake([self.operation_response('verified_final')],True)
            fake.bootstrap_completed=True
            fake.api=lambda *_a,**_k:dict(status='CHECKPOINTED' if canonical else 'NOT_FOUND')
            if canonical:
                result=fake.resume_bootstrap()
                self.assertEqual(result['transaction'],'34'*32)
                self.assertEqual([a for a,_ in calls],['query','included','transfer_result'])
            else:
                with self.assertRaisesRegex(RuntimeError,'CANONICAL_BACKING_CHANGED'):
                    fake.resume_bootstrap()
            self.assertNotIn('continue_transfer',[a for a,_ in calls])

    def test_bootstrap_enrollment_prices_once_under_original_parent(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory);deadline=time.monotonic_ns()+9000*10**9
            original=dict(schema='cec-swaps-s09-parent-v1',boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                budget_seconds=21600,cleanup_reserve_seconds=900,deadline_monotonic_ns=deadline)
            driver.save(root/'controller-parent.json',original)
            before=(root/'controller-parent.json').read_bytes()
            fake=object.__new__(driver.Journey)
            fake.resuming=True;fake.resuming_bootstrap=True;fake.service_restore_id='151277002063731'
            fake.original_bootstrap_command='12'*16;fake.original_bootstrap_transaction='34'*32
            fake.application_selection=dict(original_parent_deadline_ns=deadline)
            fake.plan=dict(controller_seconds=21600,cleanup_reserve_seconds=900)
            fake.capture=type('Capture',(),{})()
            fake.enroll_parent()
            plan=driver.read(root/'bootstrap-resume-plan-151277002063731.json')
            self.assertEqual(plan['selected_seconds'],7900)
            self.assertEqual(plan['original_deadline_monotonic_ns'],deadline)
            self.assertEqual(fake.capture.deadline_ns,deadline-900*10**9)
            self.assertEqual((root/'controller-parent.json').read_bytes(),before)

    def test_resume_bootstrap_crossed_candidate_or_terms_refuse(self):
        for field,value in [('transaction_id_hex','78'*32),('command_id','78'*16),
                            ('fee',2),('legs',[]),('freshness','guarded')]:
            response=self.operation_response()
            response['contact_payment']['operation'][field]=value
            fake,calls=self.transfer_fake([])
            with self.subTest(field=field),self.assertRaisesRegex(RuntimeError,'ORIGINAL_CANDIDATE_CHANGED'):
                fake.wait_transfer(2,'bootstrap',response,resume=True)
            self.assertNotIn('continue_transfer',[a for a,_ in calls])

    def bootstrap_graph_fixture(self,root):
        fake=object.__new__(driver.Journey)
        fake.service_restore_id='151277002063731'
        driver.save(root/'trade.json',{})
        (root/'core').mkdir()
        for name in ('negotiation.json','contacts-result.json','native-context.json',
                     'create-result.json','service-bootstrap-result.json','core/setup.json'):
            driver.save(root/name,{})
        for n,balance in enumerate((1000,0,70)):
            driver.save(root/f's09-original-reopened-owner-{n}-snapshot.json',dict(
                height=56,state_hash='ab'*32,payment_count=0,balances={driver.CEC:str(balance)},notes=[]))
        requests=root/'resident-2/requests';requests.mkdir(parents=True)
        client=root/'w/r/account/client';client.mkdir(parents=True)
        (root/'resident-2/inbox').mkdir()
        (root/'resident-2/results').mkdir()
        (root/'results').mkdir()
        for n,label in enumerate(('bootstrap-quote','bootstrap-confirm'),1):
            identity=('12' if label=='bootstrap-confirm' else '90')*16
            (requests/f'{label}.retained').write_text(identity)
            for kind in ('request','receipt'):(client/f'{identity}.{kind}.json').write_bytes(b'encrypted')
            value=dict(label=label,action='transfer_quote' if n==1 else 'transfer_confirm',
                       recipient=1,amount=2,fee=1,original_label='bootstrap-quote')
            driver.save(root/f'resident-2/inbox/{n:06}.json',value)
            driver.save(root/f'resident-2/results/{n:06}.json',{})
        driver.save(requests/'bootstrap-quote-quote.json',dict(response=dict(contact_payment=dict(quote=dict(
            fee=1,legs=[dict(payment=dict(root_hex='56'*32,asset_hex=driver.CEC,amount=2))])))))
        for device in driver.DEVICES:(root/'w'/device/'account').mkdir(parents=True,exist_ok=True)
        driver.save(root/f'retained-services-{fake.service_restore_id}.json',{})
        graph={name:driver.sha(root/name) for name in fake.bootstrap_original_files()}
        provenance=dict(original_bootstrap_files_sha256=graph,original_bootstrap_command_id_hex='12'*16,
                        original_bootstrap_transaction_id_hex='34'*32)
        fake.run=type('Run',(),{'_swaps_s09_application_selection':dict(build=dict(provenance=provenance))})()
        return fake

    def test_original_bootstrap_graph_and_tamper_refusal(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory);fake=self.bootstrap_graph_fixture(root)
            fake.check_original_bootstrap()
            self.assertEqual(fake.original_bootstrap_transaction,'34'*32)
            (root/'trade.json').write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError,'ORIGINAL_FILE_CHANGED'):fake.check_original_bootstrap()

    def test_original_bootstrap_refuses_later_finance_and_retention(self):
        for later in ('fund','partial-retention','result'):
            with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
                root=Path(directory);fake=self.bootstrap_graph_fixture(root)
                if later=='fund':
                    driver.save(root/'resident-2/inbox/000003.json',dict(label='native-fund',operation=dict(op='fund')))
                elif later=='partial-retention':
                    (root/'w/p/account/service-retention-key-151277002063732.authority-stage').write_bytes(b'partial')
                else:driver.save(root/'results/bootstrap.json',{})
                with self.subTest(later=later),self.assertRaises(RuntimeError):fake.check_original_bootstrap()

    def test_resume_bootstrap_forecast_is_8400_with_original_deadline(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory)
            driver.save(root/'trade.json',dict(terms=dict(timing=dict(quote_expiry=time.time()+20000,last_new_exposure=time.time()+20000))))
            fake=object.__new__(driver.Journey)
            fake.plan=driver.default_plan()
            fake.total_deadline_ns=time.monotonic_ns()+10000*10**9
            fake.height=lambda:56
            fake.service_restore_id='151277002063731'
            for resumed,expected in ((False,8800),(True,7900)):
                fake.resuming_bootstrap=resumed
                fake.require_tail('bootstrap_and_intakes')
                saved=driver.read(root/('remaining-journey-bootstrap-resume-151277002063731-bootstrap_and_intakes.json'
                    if resumed else 'remaining-journey-bootstrap_and_intakes.json'))
                self.assertEqual(saved['selected_tail_seconds'],expected)
                self.assertEqual(saved['original_deadline_monotonic_ns'],fake.total_deadline_ns)

    def test_finalize_exact_graph_reads_canonical_query_rows_and_refuses_finance(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory);fake=object.__new__(driver.Journey)
            fake.finalizing=True;fake.service_restore_id='156614271977830'
            transactions={name:f'{n:064x}' for n,name in enumerate(('bootstrap','fund','claim','onward'),1)}
            records=dict(fund='results/native-fund-query-9.json',claim='results/native-claim-query-8.json')
            labels=((2,'bootstrap-quote'),(2,'bootstrap-confirm'),(2,'native-fund'),
                    (1,'native-claim'),(1,'onward-quote'),(1,'onward-confirm'))
            for n,(owner,label) in enumerate(labels,20):
                path=root/f'resident-{owner}/requests/{label}.retained';path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(fake.command_id(label) if label.startswith('native-') else f'{n:032x}')
            files=fake.finalize_original_files(records)
            for name in files:
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
                if not path.exists():driver.save(path,{})
            trade='ab'*32
            for name,atoms,owner in (('bootstrap',2,2),('onward',39,1)):
                command=(root/f'resident-{owner}/requests/{name}-confirm.retained').read_text()
                path=root/f'results/{name}.json';path.unlink()
                driver.save(path,dict(transaction=transactions[name],command=command,asset_hex=driver.CEC,amount=atoms,fee=1))
            for kind,label in (('fund','native-fund'),('claim','native-claim')):
                for path,response in ((root/f'results/{label}.json',dict(command_id=fake.command_id(label),swap=dict(trade_id_hex=trade,transaction_id_hex=None))),
                    (root/records[kind],dict(command_id=fake.command_id(label),swap=dict(trade_id_hex=trade,transaction_id_hex=transactions[kind])))):
                    path.unlink();driver.save(path,dict(response=response))
            for device in driver.DEVICES:(root/'w'/device/'account').mkdir(parents=True,exist_ok=True)
            driver.save(root/f'retained-services-{fake.service_restore_id}.json',{})
            provenance=dict(original_finalize_files_sha256={name:driver.sha(root/name) for name in files},
                original_finalize_transactions=transactions,original_finalize_trade_id_hex=trade,original_finalize_native_records=records)
            fake.run=type('Run',(),{'_swaps_s09_application_selection':dict(build=dict(provenance=provenance))})()
            fake.check_original_finalization()
            self.assertEqual(fake.finalize_transactions,transactions)
            for action,fields in [('transfer_quote',{}),('continue_transfer',{}),('swap',dict(operation=dict(op='fund'))),
                                  ('swap',dict(operation=dict(op='external',operation=dict(operation='submit'))))]:
                with self.subTest(action=action),self.assertRaisesRegex(RuntimeError,'FINANCIAL_COMMAND_FORBIDDEN'):
                    fake.resident(2,'forbidden',action,**fields)
            provenance['original_finalize_transactions']=dict(transactions,onward=transactions['fund'])
            with self.assertRaisesRegex(RuntimeError,'EXACT_FOUR_ORIGINALS'):fake.check_original_finalization()

    def test_finalize_reuses_only_observation_tail_and_covers_cached_successor(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(driver,'ROOT',Path(directory)):
            root=Path(directory)
            for name in ('bootstrap','onward'):
                (root/'results').mkdir(exist_ok=True);driver.save(root/f'results/{name}.json',dict(transaction=name))
            fake=object.__new__(driver.Journey);fake.finalize_transactions=dict(bootstrap='b',fund='f',claim='c',onward='o')
            fake.finalize_trade='trade';calls=[]
            fake.api=lambda n,operation,**kwargs:dict(status='CHECKPOINTED',height=309)
            fake.refresh_terminal_history=lambda:calls.append('history')
            fake.open_resident=lambda n:calls.append(('open',n))
            fake.finish_original=lambda *args:calls.append(('finish',args[3:5]))
            fake.finalize_original({})
            self.assertEqual(calls,['history',('open',1),('open',2),'history',('finish',('f','c'))])
            fake=object.__new__(driver.Journey);fake.residents={1:{},2:{}};fake.active_indices=[0,1,2,3]
            fake.service_restore_id='156614271977830';served=[]
            fake.resident=lambda n,*args:dict(response=dict(payload=dict(verified_height=312)))
            fake.api=lambda n,*args,**kwargs:dict(height=310+n)
            fake.height=lambda:315
            fake.until=lambda action,predicate,*args,**kwargs:self.assertTrue(predicate(action()))
            fake.history=lambda through:served.append(through)
            fake.start_recovery_history=lambda through:served.append(through)
            self.assertEqual(fake.refresh_terminal_history(),314)
            self.assertEqual(served,[314,314])

    def test_stage_timings_append_without_rewriting_original_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            driver.save(root/'timings.json',[dict(name='original',status='FAIL',seconds=1)])
            original=(root/'timings.json').read_bytes()
            fake=object.__new__(driver.Journey)
            fake.timings=[]
            fake.timing_events=root/'timing-events'
            fake.timing_events.mkdir()
            self.assertEqual(fake.timed('one',lambda:3),3)
            self.assertEqual(fake.timed('two',lambda:4),4)
            with self.assertRaisesRegex(RuntimeError,'actual-failure'):
                fake.timed('three',lambda:(_ for _ in ()).throw(RuntimeError('actual-failure')))
            self.assertEqual([row['status'] for row in fake.timings],['PASS','PASS','FAIL'])
            self.assertEqual(len(list(fake.timing_events.glob('*.json'))),3)
            self.assertEqual((root/'timings.json').read_bytes(),original)

    def test_stop_collects_original_reply_after_action_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            inbox=root/'resident-1/inbox';inbox.mkdir(parents=True)
            results=root/'resident-1/results';results.mkdir()
            probe='''import hashlib,json,time
from pathlib import Path
p=Path(__import__('sys').argv[1]);r=Path(__import__('sys').argv[2])
while not p.exists():time.sleep(.01)
b=p.read_bytes();v=json.loads(b)
assert v['action']=='stop'
r.write_text(json.dumps(dict(sequence=v['sequence'],label=v['label'],request_sha256=hashlib.sha256(b).hexdigest(),outcome=dict(ok=True,result=dict(stopping=True)))))
'''
            child=subprocess.Popen([sys.executable,'-c',probe,str(inbox/'000001.json'),str(results/'000001.json')])
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(child.wait)
                fake=object.__new__(driver.Journey)
                fake.capture=type('ActionBoundary',(),{'deadline_ns':time.monotonic_ns()-1})()
                fake.total_deadline_ns=time.monotonic_ns()+5_000_000_000
                fake.residents={1:dict(sequence=1,future=future)}
                fake.until=lambda *_a,**_k:self.fail('Stop must not require provider or action liveness')
                with patch.object(driver,'ROOT',root):
                    result=fake.resident(1,'cleanup-stop','stop')
                self.assertTrue(result['stopping'])
                self.assertEqual(future.result(timeout=5),0)

    def test_coordinator_observation_tracks_actual_selected_child(self):
        with tempfile.TemporaryDirectory() as directory:
            child = subprocess.Popen(['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev',
                '--proc','/proc','--bind',directory,directory,sys.executable,'-c',
                'import time; time.sleep(5)'],start_new_session=True)
            try:
                deadline = time.monotonic()+3
                row = None
                while row is None and time.monotonic()<deadline:
                    row = driver.coordinator_identity(child,Path(sys.executable).resolve())
                    time.sleep(.02)
                self.assertIsNotNone(row)
                self.assertNotEqual(row['pid'],child.pid)
                self.assertEqual(row['supervisor_pid'],child.pid)
                self.assertTrue(driver.base.retained_handle_live(row))
                self.assertIsNone(driver.coordinator_identity(child,Path('/usr/bin/true')))
            finally:
                os.killpg(child.pid,15)
                child.wait(timeout=5)

    def test_six_resident_handoffs_keep_one_actual_parent_and_metadata(self):
        probe = '''import os,socket
s=socket.socket(fileno=int(os.environ['CEC_NAM_NATIVE_READY_FD']))
n=bytes.fromhex(os.environ['CEC_NAM_NATIVE_READY_NONCE'])
for i in range(1,7):
 s.sendall(b'R'+n+bytes([i]))
 result=b''
 while len(result)<34: result+=s.recv(34-len(result))
 assert result==b'G'+n+bytes([i])
s.close()
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = driver.base.Capture(root/'captures')
            capture.deadline_ns = time.monotonic_ns()+10_000_000_000
            parent = capture.deadline_ns
            calls = []
            env = {**os.environ,'CEC_SWAPS_S09_ROOT':str(root),
                'CEC_NAM_NATIVE_READY_NONCE':'12'*32}
            with patch.object(driver.base,'ROOT',root),patch.object(driver.base,'SWAPS_S09_ROOTS',(root,)):
                folder = capture.call('resident-probe',[sys.executable,'-c',probe],env,timeout=10,
                    native_ready=lambda deadline:calls.append(deadline),native_ready_deadline_ns=parent)
                self.assertEqual(len(calls),6)
                self.assertEqual(set(calls),{parent/1e9})
                self.assertEqual(driver.read(folder/'native-ready-parent.json')['deadline_monotonic_ns'],parent)
                self.assertEqual(driver.read(folder/'wait.json')['actual_exit'],0)
                self.assertEqual(driver.read(folder/'process.json')['label'],'resident-probe')
                env['CEC_SWAPS_S09_ROOT']=str(root/'crossed')
                with self.assertRaisesRegex(RuntimeError,'NATIVE_READY_ROOT_MISMATCH'):
                    capture.call('refused',[sys.executable,'-c','raise SystemExit(97)'],env,timeout=1)
            rows = capture.stop()
            self.assertEqual(len(rows),1)
            self.assertFalse(driver.base.retained_handle_live(driver.read(folder/'process.json')))


if __name__ == '__main__':
    unittest.main()
