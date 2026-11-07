"""Pure stage16 controller tests; no wallet, crypto, native or service execution."""
import ast
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import types
import unittest

SOURCE = Path(__file__).with_name('dpos-s06.py')
LABEL = 'restored-close-exit'
OLD = 325339045914800
NOW = 400000000000000

class RemainingStage16Tests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        code = Path(temporary.name)/'code'
        root = code/'fixture'
        (root/'requests').mkdir(parents=True)
        (root/'results').mkdir(); (root/'native').mkdir(); (root/'history').mkdir()
        def write(path,value):
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(value if isinstance(value,bytes) else json.dumps(value,sort_keys=True).encode())
        def read(path):return json.loads(path.read_text())
        def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
        def need(ok,error):
            if not ok:raise RuntimeError(error)
        def save(path,value):
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as stream:stream.write(json.dumps(value,sort_keys=True).encode())
        def exact(path,raw):
            if path.exists():need(path.read_bytes() == raw,'RETAINED_BYTES_CHANGED')
            else:path.write_bytes(raw)
        clock = types.SimpleNamespace(now=NOW)
        fake_time = types.SimpleNamespace(monotonic_ns=lambda:clock.now,monotonic=lambda:clock.now/1e9,sleep=lambda seconds:None)
        timers=[]
        fake_signal=types.SimpleNamespace(SIGALRM=14,ITIMER_REAL=0,getsignal=lambda _:None,getitimer=lambda _:(0,0),
            signal=lambda *args:None,setitimer=lambda *args:timers.append(args))
        ns=dict(base=types.SimpleNamespace(ROOT=root,hashlib=hashlib,encoded=lambda v:json.dumps(v,sort_keys=True).encode()),
            need=need,read=read,sha=sha,save=save,exact=exact,Path=Path,C=code,ROOTS=(code/'unused',root),
            re=re,time=fake_time,os=os,base64=base64,threading=threading,signal=fake_signal,__file__=str(SOURCE))
        tree=ast.parse(SOURCE.read_text()); journey=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Journey')
        names={n.name for n in journey.body if isinstance(n,ast.FunctionDef) and
               (n.name.startswith('_remaining_close') or n.name in ('continue_original_close_remaining_stage16',
                   'original_close_remaining_stage16_completion','readiness_gate','start_native','settle'))}
        body=[n for n in journey.body if isinstance(n,ast.FunctionDef) and n.name in names]
        exec(compile(ast.Module(body=body,type_ignores=[]),str(SOURCE),'exec'),ns)
        runner=types.SimpleNamespace()
        for name in names:setattr(runner,name,types.MethodType(ns[name],runner))
        runner._remaining_close_boot_id=lambda:'test-boot'
        runner.capture=types.SimpleNamespace(deadline_ns=NOW+9000*10**9)
        runner.recovery_deadline_ns=None; runner.active_indices=[1,2,3]
        runner.provider=runner.history_server=runner.clock_thread=None
        runner.clock_error=None; runner.roles={}; runner.owner_build='02'*32
        runner.controller_selection=root/f"controller-selection-{'01'*32}.json"
        runner.controller_correction=dict(provider_daemon_build_id='03'*32)
        events=[]
        processes=[dict(terminal='STOPPED') for _ in range(106)]
        runner.run=types.SimpleNamespace(lock=lambda:contextlib.nullcontext(),processes=lambda:processes,
            check_process=lambda row:False)
        plan,tx,claim='11'*32,'22'*32,'33'*32
        nullifier,output='44'*32,'55'*32
        raw=b'original-signed-close-candidate'
        candidate=dict(transaction=tx,candidate_b64=base64.b64encode(raw).decode(),candidate_sha256=hashlib.sha256(raw).hexdigest())
        operation=dict(op='close',fee=1,claim=claim)
        write(root/'runtime.json',{})
        write(root/'native/manifest.json',{})
        write(root/'native/processes.json',dict(processes=processes))
        write(root/'operator-offline.json',dict(never_restart=True))
        write(root/f'requests/{LABEL}-prepare.json',dict(schema='cec-dpos-s06-command-v1',label=LABEL+'-prepare',owner=1,operation=operation))
        write(root/f'requests/{LABEL}-prepare.retained',b'original-prepare-id')
        write(root/f'requests/{LABEL}-session.json',dict(schema='cec-dpos-s06-owner-session-v1',label=LABEL,owner=1,
            prepare_request_sha256=sha(root/f'requests/{LABEL}-prepare.json')))
        write(root/f'results/{LABEL}-session.json',dict(identity=dict(original_deadline_monotonic_ns=str(OLD))))
        prepared=dict(plan=plan,original=operation,action=7,fee=1,payout_atoms=0,input_claims=[claim],inputs=[nullifier],outputs=[output])
        write(root/f'results/{LABEL}-prepare.json',dict(response=dict(status='observed',staking=prepared)))
        write(root/f'results/{LABEL}-session-finished.json',dict(schema='cec-dpos-s06-owner-session-finished-v1',label=LABEL,
            owner=1,healthy=True,candidate_exported=False,operation_complete=False))
        gate_path=root/f'results/readiness-gate-{LABEL}-submit.json'
        write(gate_path,dict(schema='cec-dpos-s06-readiness-gate-v1',label=LABEL+'-submit',deadline_ns=OLD))
        write(root/f'requests/{LABEL}-prove.json',dict(schema='cec-dpos-s06-command-v1',label=LABEL+'-prove',owner=1,operation=dict(op='prove',plan=plan)))
        write(root/f'requests/{LABEL}-prove.retained',b'original-proof-id')
        nine=[f'requests/{LABEL}-prepare.json',f'requests/{LABEL}-prepare.retained',f'requests/{LABEL}-session.json',
            f'results/{LABEL}-session.json',f'results/{LABEL}-prepare.json',f'results/{LABEL}-session-finished.json',
            f'results/readiness-gate-{LABEL}-submit.json',f'requests/{LABEL}-prove.json',f'requests/{LABEL}-prove.retained']
        write(root/f'results/{LABEL}-serial-started.json',dict(schema='cec-dpos-s06-original-close-serial-started-v1',deadline_ns=OLD,
            pins={name:sha(root/name) for name in nine[:-2]}))
        status_row=dict(plan=plan,tx=tx,proof_started=True,submission_reply=None,confirmed=None,action=7,
            inputs=[claim],nullifiers=[nullifier],outputs=[output])
        write(root/f'results/{LABEL}-proof-observation13.json',dict(response=dict(status='observed',error_code=None,
            staking=dict(schema='cec-dpos-owner-status-v1',plans=[status_row],claims=[dict(claim=claim,locked=True)]))))
        write(root/f'results/{LABEL}-prove.json',dict(status=dict(plans=[status_row])))
        write(root/f'results/{LABEL}-prove-candidate.json',candidate)
        write(root/f'requests/{LABEL}-candidate-check15.json',dict(schema='cec-dpos-s06-command-v1',label=LABEL+'-candidate-check15',
            owner=1,operation=dict(op='check',plan=plan)))
        write(root/f'requests/{LABEL}-candidate-check15.retained',b'check-original-id')
        write(root/f'results/{LABEL}-candidate-check15.json',dict(response=dict(status='observed',error_code=None,
            staking=dict(schema='cec-dpos-owner-status-v1',plans=[status_row]))))
        others=[f'results/{LABEL}-serial-started.json',f'results/{LABEL}-prove.json',f'results/{LABEL}-prove-candidate.json',
            f'results/{LABEL}-proof-observation13.json',f'requests/{LABEL}-candidate-check15.json',
            f'requests/{LABEL}-candidate-check15.retained',f'results/{LABEL}-candidate-check15.json']
        d=code/'.local/dpos-s06-finish-session/preparation-observation-proposal01'
        paths=dict(status14=d/'original-proof-observation14-result.json',export15=d/'original-candidate-export15-observation.json',
            cleanup15=d/'data-only-stop15.json',all_stop15=d/'stop-audit-candidate-export15.json')
        write(paths['status14'],dict(proof_started=True,candidate_present=True,submission_recorded=False,confirmed=None,
            original_claim_locked=True,result_sha256=sha(root/f'results/{LABEL}-proof-observation13.json')))
        write(paths['export15'],dict(status='PASS_EXISTING_ORIGINAL_CANDIDATE_EXPORT_CHECK15_UNRESOLVED',check15_eligible='UNKNOWN_REPLY_LOST_STATUS_ONLY',
            original_query_result_sha256=sha(root/f'results/{LABEL}-prove.json'),candidate_file_sha256=sha(root/f'results/{LABEL}-prove-candidate.json'),
            check_result_sha256=sha(root/f'results/{LABEL}-candidate-check15.json')))
        write(paths['cleanup15'],dict(success=False,clock_error=None,native_services_started=False,native_process_ledger_unchanged=True))
        write(paths['all_stop15'],dict(status='PASS_ORIGINAL_CANDIDATE_EXPORT_CHECK_UNRESOLVED_ALL_OWNED_STOPPED',live_matching_identities=[],remaining_group_or_session_members=[],
            unreadable_owned_processes=[],stopped_native_height=4041,native_process_ledger_sha256=sha(root/'native/processes.json')))
        controller_sha=sha(SOURCE)
        artifacts=dict(controller=runner.controller_selection,owner=root/f"owner-selection-{'02'*32}.json",
            daemon=root/f"provider-daemon-selection-{'03'*32}.json")
        for role,path in artifacts.items():write(path,dict(controller_sha256=controller_sha) if role=='controller' else {})
        for index in range(19):write(root/'results'/f'handover-{index+1}.json',dict(gate_label='prior',pin=dict(transition_id_hex=f'{index+1:064x}')))
        value=dict(schema='cec-dpos-s06-original-close-remaining-stage16-v1',root=str(root),label=LABEL,owner=1,
            old_deadline_ns=OLD,created_ns=NOW-1,deadline_ns=NOW+60*10**9,boot_id='test-boot',plan=plan,transaction=tx,
            candidate_sha256=candidate['candidate_sha256'],runtime_sha256=sha(root/'runtime.json'),
            native_manifest_sha256=sha(root/'native/manifest.json'),controller_sha256=controller_sha,
            retained_history_through=4036,phase_height=4035,stopped_native_height=4041,
            artifact_bindings={role:dict(path=path.name,sha256=sha(path)) for role,path in artifacts.items()},
            bindings={name:sha(root/name) for name in nine+others},evidence={role:dict(path=str(path),sha256=sha(path)) for role,path in paths.items()},
            native_ledger_before=dict(path='native/processes.json',count=106,sha256=sha(root/'native/processes.json')),
            gate_cut_ids_before=[],global_cut_ids_before=runner._remaining_close_cut_ids())
        selection=root/'results/remaining-stage16-selection.json'; write(selection,value)
        runner.clock=lambda **kwargs:events.append('clock')
        runner.start_recovery_history=lambda h:events.append(('history-server',h))
        def providers():events.append('providers'); runner.provider=types.SimpleNamespace(poll=lambda:None)
        runner.start_providers=providers
        def start_native(deadline_ns=None):
            events.append(('start-native',deadline_ns))
            processes.extend(dict(terminal='LIVE') for _ in range(6))
            write(root/'native/processes.json',dict(processes=processes))
        runner.start_native=start_native
        def handover(label,end,remaining_stage=None):
            events.append(('handover',label,end))
            if not (root/'results/handover-800.json').exists():
                write(root/'results/handover-800.json',dict(gate_label=label,pin=dict(transition_id_hex='aa'*32)))
        runner.handover=handover
        runner.height=lambda:4044
        runner.api=lambda index,op,**fields:dict(status='CHECKPOINTED',tx_id_hex=tx,checkpoint_height=4042)
        def until(observe,predicate,*args,**kwargs):
            result=observe(); need(predicate(result),'TEST_UNTIL'); return result
        runner.until=until
        def history(height):
            events.append(('history',height))
            for stem in ('block','commit','replay'):write(root/'history'/f'{stem}-{height}.json',dict(signed=True))
        runner.history=history
        def phase(capture,roles,name,height,native_ready=None,**extra):
            need(name=='command','TEST_PHASE'); request=read(Path(extra['CEC_DPOS_S06_REQUEST']))
            events.append((request['operation']['op'],height))
            need(int(extra['CEC_NAM_PHASE_DEADLINE_NS'])==value['deadline_ns'],'TEST_DEADLINE')
            if request['operation']['op']=='submit':
                need(height==4035 and native_ready is not None,'TEST_SUBMIT')
                native_ready(value['deadline_ns']/1e9); native_ready(value['deadline_ns']/1e9)
                row={**status_row,'submission_reply':dict(plan=plan,transaction=tx,candidate_sha256=candidate['candidate_sha256'],
                    submission=dict(status='PENDING_UNKNOWN',tx_id_hex=tx))}
                result=dict(status=dict(plans=[row]))
            else:
                need(request['operation']['op']=='confirm' and height==4043 and native_ready is None,'TEST_CONFIRM')
                result=dict(response=dict(status='observed',error_code=None,staking=dict(plan=plan,transaction=tx,height=4042,
                    action=7,outputs=1,payout_atoms=0,payout_nullifier=None,reserve_result=None)))
            suffix=request['label']
            write(root/'requests'/f'{suffix}.retained',b'actual-retained-id')
            write(root/'results'/f'{suffix}.json',result)
        ns['phase']=phase
        return types.SimpleNamespace(root=root,runner=runner,ns=ns,write=write,read=read,sha=sha,clock=clock,
            value=value,selection=selection,gate=gate_path,events=events,timers=timers,processes=processes,nine=nine)

    def test_same_old_gate_counts_new_parent_ready_once_actual_completion(self):
        f=self.fixture(); old={name:(f.root/name).read_bytes() for name in f.nine}
        result=f.runner.continue_original_close_remaining_stage16(f.selection)
        self.assertEqual((result['action'],result['height'],result['transaction']),(7,4042,f.value['transaction']))
        self.assertEqual({name:(f.root/name).read_bytes() for name in old},old)
        self.assertEqual(f.runner._remaining_close_cut_ids(LABEL+'-submit'),['aa'*32])
        self.assertEqual(len(f.runner._remaining_close_cut_ids()),20)
        self.assertEqual([e for e in f.events if isinstance(e,tuple) and e[0]=='start-native'],[('start-native',f.value['deadline_ns'])])
        self.assertEqual([e for e in f.events if isinstance(e,tuple) and e[0] in ('submit','confirm')],[('submit',4035),('confirm',4043)])
        self.assertLess(f.events.index('providers'),f.events.index(('start-native',f.value['deadline_ns'])))
        self.assertEqual(len(f.processes),112)  # Mutable ledger is only pinned before STARTED.
        self.assertTrue(f.runner._remaining_close_stage16_live)
        self.assertFalse(f.read(f.root/f'results/{LABEL}-session-finished.json')['operation_complete'])
        self.assertEqual(f.ns['settle'](f.runner,LABEL,1,lambda:self.fail('original completed Close redispatched')),result)
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_ONCE_ONLY$'):
            f.runner.continue_original_close_remaining_stage16(f.selection)
        f.clock.now=f.value['deadline_ns']+10**9
        self.assertEqual(f.runner.original_close_remaining_stage16_completion(),result)  # DATA reader after expiry.
        f.write(f.root/f'results/{LABEL}-submit.json',dict(status=dict(plans=[])))
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_ACTUAL_SUBMIT_RESULT$'):
            f.runner.original_close_remaining_stage16_completion()

    def test_binding_expiry_boot_prior_submit_and_count_refusals(self):
        for key,wrong,code in [('runtime_sha256','00'*32,'S06_REMAINING_EXACT_ORIGINAL_CONTEXT'),
            ('boot_id','other','S06_REMAINING_CURRENT_ALLOWANCE'),
            ('deadline_ns',NOW-1,'S06_REMAINING_BOUNDED_NEW_ALLOWANCE'),
            ('deadline_ns',NOW+7201*10**9,'S06_REMAINING_BOUNDED_NEW_ALLOWANCE')]:
            with self.subTest(key=key,wrong=wrong):
                f=self.fixture(); f.write(f.selection,{**f.value,key:wrong})
                with self.assertRaisesRegex(RuntimeError,'^'+code+'$'):f.runner.continue_original_close_remaining_stage16(f.selection)
                self.assertFalse((f.root/'results/remaining-stage16-started.json').exists())
        f=self.fixture(); f.write(f.root/f'requests/{LABEL}-submit.json',{})
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_NO_PREVIOUS_SUBMIT_OR_CONFIRM$'):
            f.runner.continue_original_close_remaining_stage16(f.selection)
        f=self.fixture(); f.write(f.root/'results/handover-900.json',dict(gate_label=LABEL+'-submit',pin=dict(transition_id_hex='bb'*32)))
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_ORIGINAL_COUNTS$'):
            f.runner.continue_original_close_remaining_stage16(f.selection)
        f=self.fixture(); (f.root/f'requests/{LABEL}-prove.retained').write_bytes(b'changed-original-id')
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_IMMUTABLE_BINDING$'):
            f.runner.continue_original_close_remaining_stage16(f.selection)

    def test_old_expired_gate_never_autoloads_selection_or_resets_counters(self):
        f=self.fixture()
        with self.assertRaisesRegex(RuntimeError,'^S06_ORIGINAL_READINESS_PARENT_EXPIRED$'):
            f.runner.readiness_gate(LABEL+'-submit')
        self.assertEqual(f.read(f.gate)['deadline_ns'],OLD)
        for index in range(3):f.write(f.root/'results'/f'handover-{900+index}.json',dict(gate_label=LABEL+'-submit',pin=dict(transition_id_hex=f'{100+index:064x}')))
        # Even an explicit context cannot alter the same label's two-cut capacity.
        started=f.root/'results/remaining-stage16-started.json';f.write(started,{})
        context=dict(selection_path=f.selection,selection_sha256=f.sha(f.selection),deadline_ns=f.value['deadline_ns'],old_gate_sha256=f.sha(f.gate),started_sha256=f.sha(started))
        f.runner._remaining_close_stage16=context
        with self.assertRaisesRegex(RuntimeError,'^S06_READINESS_GATE_RECORD$'):
            f.runner.readiness_gate(LABEL+'-submit',f.value['deadline_ns']/1e9,context)
        self.assertEqual(f.read(f.gate)['deadline_ns'],OLD)

    def test_failed_start_is_once_only_and_timer_is_parent_clamped(self):
        f=self.fixture(); started=f.root/'results/remaining-stage16-started.json';f.write(started,{})
        context=dict(selection_path=f.selection,selection_sha256=f.sha(f.selection),deadline_ns=f.value['deadline_ns'],old_gate_sha256=f.sha(f.gate),
            started_sha256=f.sha(started),native_started=False,native_start_attempted=False)
        f.runner._remaining_close_stage16=context
        def fail(deadline_ns=None):
            self.assertEqual(deadline_ns,f.value['deadline_ns']); raise RuntimeError('TEST_START_FAILED')
        f.runner.start_native=fail
        with self.assertRaisesRegex(RuntimeError,'^TEST_START_FAILED$'):
            f.runner._remaining_close_native_ready(context,f.value['deadline_ns']/1e9)
        self.assertTrue(context['native_start_attempted']);self.assertFalse(context['native_started'])
        self.assertLessEqual(f.timers[0][1],60)
        self.assertEqual(f.timers[-1],(0,0))
        with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_NATIVE_START_ONCE$'):
            f.runner._remaining_close_native_ready(context,f.value['deadline_ns']/1e9)

    def test_start_native_saves_partial_launch_and_never_launches_zero(self):
        f=self.fixture(); rows=[]; saved=[]; deadline=NOW+100
        f.runner.nodes=[dict(operator_id=str(i),abci_address='127.0.0.1:1') for i in range(4)]
        def spawn(node,kind,records):
            self.assertNotEqual(node['operator_id'],'0'); records.append(dict(node=node['operator_id'],kind=kind)); f.clock.now=deadline
        f.runner.run=types.SimpleNamespace(lock=lambda:contextlib.nullcontext(),require_reference_signing=lambda:None,
            enforce_workload_envelope=lambda:None,processes=lambda:rows,spawn=spawn,save_processes=lambda p:saved.append(list(p)))
        # Use the actual proposal startup body, not the fixture's simulated native hook.
        with self.assertRaisesRegex(RuntimeError,'^S06_NATIVE_STARTUP_PARENT_EXPIRED$'):
            f.ns['start_native'](f.runner,deadline_ns=deadline)
        self.assertEqual(rows,[dict(node='1',kind='node')]);self.assertEqual(saved,[rows])

    def test_already_live_startup_requires_same_journey_and_skips_all_startups(self):
        f=self.fixture()
        tree=ast.parse(SOURCE.read_text())
        method=next(node for node in ast.walk(tree) if isinstance(node,ast.FunctionDef) and node.name=='execute_s06')
        guard=next(node for node in ast.walk(method) if isinstance(node,ast.If) and isinstance(node.test,ast.Name) and node.test.id=='already_live')
        code=compile(ast.Module(body=[guard],type_ignores=[]),str(SOURCE),'exec')
        runner=types.SimpleNamespace(_remaining_close_stage16_live=True,
            original_close_remaining_stage16_completion=lambda:dict(height=4042),active_indices=[1,2,3],
            provider=types.SimpleNamespace(poll=lambda:None),clock_thread=types.SimpleNamespace(is_alive=lambda:True),
            stop_clock=types.SimpleNamespace(is_set=lambda:False),clock_error=None)
        f.ns.update(self=runner,already_live=True,cold=False,root=f.root)
        exec(code,f.ns)
        runner._remaining_close_stage16_live=False
        with self.assertRaisesRegex(RuntimeError,'^S06_SAME_JOURNEY_ALREADY_LIVE_REQUIRED$'):exec(code,f.ns)

    def test_check15_status_is_history_and_fabricated_check_pass_is_refused(self):
        f=self.fixture()
        check=f.read(f.root/f'results/{LABEL}-candidate-check15.json')['response']['staking']
        self.assertEqual(check['schema'],'cec-dpos-owner-status-v1')
        self.assertNotIn('eligible',check)
        self.assertFalse((Path(f.value['evidence']['export15']['path']).parent/'original-candidate-export15-result.json').exists())
        f.runner._remaining_close_stage16_inputs(f.selection,active=True)
        path=Path(f.value['evidence']['export15']['path'])
        original=f.read(path)
        for changed in [dict(original,status='PASS_EXISTING_ORIGINAL_CANDIDATE_EXPORTED_AND_CHECKED'),
                        dict(original,check15_eligible=True)]:
            f.write(path,changed)
            value={**f.value,'evidence':{**f.value['evidence'],'export15':dict(path=str(path),sha256=f.sha(path))}}
            f.write(f.selection,value)
            with self.assertRaisesRegex(RuntimeError,'^S06_REMAINING_ACTUAL_EXPORT15_CHECK_UNRESOLVED$'):
                f.runner._remaining_close_stage16_inputs(f.selection,active=True)

if __name__=='__main__':unittest.main()
