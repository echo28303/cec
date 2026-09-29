#!/usr/bin/env python3
"""Public inert coordinator fixtures: no real children, sockets or native inputs."""
import ast
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT/'scripts/ironwood-concurrent-namespace.py'
spec = importlib.util.spec_from_file_location('w07_coordinator', SOURCE)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
NS = types.SimpleNamespace


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()


class FakeSocket:
    def __init__(self, events, ready_sha):
        self.events, self.data, self.closed = events, b'', False
        self.notice = json.dumps({'schema':'cec-w07-driver-ready-notice-v1','ready_sha256':ready_sha}).encode()+b'\n'
    def settimeout(self, value):
        assert value > 0
    def connect(self, path):
        self.events.append('connect')
    def getsockopt(self, *args):
        return struct.pack('3i', 321, os.geteuid(), os.getegid())
    def recv(self, limit):
        raw, self.notice = self.notice[:limit], self.notice[limit:]
        return raw
    def sendall(self, raw):
        self.events.append('send')
        self.data += raw
    def shutdown(self, how):
        self.events.append('half_close')
    def close(self):
        self.closed = True


class FakePeer(FakeSocket):
    def check(self):
        self.events.append('peer_check')
    def connect(self, driver, ready_sha, remaining):
        assert remaining > 0
        self.events.append('connect')
        M.require(json.loads(self.notice) == {
            'schema': 'cec-w07-driver-ready-notice-v1', 'ready_sha256': ready_sha}, 'W07_READY_NOTICE')
        return (driver['pid'], os.geteuid(), os.getegid())
    def release(self, command, remaining):
        assert remaining > 0
        self.sendall(json.dumps(command).encode()+b'\n')
        self.shutdown(M.socket.SHUT_WR)
        return {'sent_monotonic_ns': 1000, 'finished_monotonic_ns': 1000}


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cec-public-w07-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.directory, self.runtime = self.root/'benchmark', self.root/'runtime'
        self.directory.mkdir(); self.runtime.mkdir()
        (self.directory/'driver').mkdir()
        for name in ('warmup-terminal.json','trace.json','summary.json'):
            (self.directory/'driver'/name).write_bytes(b'{}\n')
        self.events=[]
        self.plan={'w07_barrier':{'socket_path':str(self.root/'w07.sock'),
            'supervisor_pid':123,'supervisor_start_ticks':44,'supervisor_executable_sha256':'c'*64}}
        self.ready={'driver':{'pid':321,'uid':os.geteuid()},'concurrent_plan_sha256':'a'*64,
            'clock_bridge':{'monotonic_before_ns':100,'monotonic_after_ns':101,'rust_relative_marker_ns':0,
                            'clock_name':'CLOCK_MONOTONIC','boot_id':'public-boot','time_namespace_inode':42},
            'hold_deadline_relative_ns':100000000000}
        self.ready_sha=sha(b'{}\n')
        def new_file(path, raw, **unused):
            with path.open('xb') as stream: stream.write(raw)
        def save(name, value):
            self.events.append('save:'+name)
            new_file(self.runtime/name, encoded(value))
        self.S=NS(DIRECTORY=self.runtime, read=lambda p,n:p.read_bytes(), sha=sha,
            parsed=lambda b,n:json.loads(b), encoded=encoded, new_file=new_file, save=save,
            now_ns=lambda:1000, remaining=lambda:100)
        clock={'clock_name':'CLOCK_MONOTONIC','boot_id':'public-boot','time_namespace':42}
        self.S.clock=lambda:dict(clock)
        self.S.PLAN={'clock':dict(clock)}
        def validate(*args):
            self.events.append('validate_ready')
            return self.ready, self.ready_sha
        self.B=NS(validate_w07_ready=validate, sha=lambda p:sha(p.read_bytes()),
            remember_failure=lambda first,error:first if first is not None else error)
        self.C=NS(TERMINATION_REQUESTED=None,child_exited=lambda c:False)
        self.patches=[patch.object(M,'S',self.S),patch.object(M,'B',self.B),patch.object(M,'C',self.C)]
        for p in self.patches:p.start();self.addCleanup(p.stop)
        self.leader=NS(pid=300,returncode=None,cec_accounting_index=9)
        self.process={'pid':300,'start_ticks':45}
        self.owned=NS(manifest={'run_id':'public-run','mode':'cec'},manifest_hash='b'*64)
        self.cap=NS(cutoff_ns=150000000500)
        def arm(reference,deadline):
            self.events.append('arm')
            self.assertEqual(reference,{'path':'w07-warmup-terminal.json','sha256':self.ready_sha})
            return {'start_ns':500,'cutoff_ns':self.cap.cutoff_ns}
        self.outage=NS(continuity=lambda:self.events.append('continuity'),arm=arm,
            close_measurement=lambda *args:self.events.append(('closed',args)))
        self.sock=FakePeer(self.events,self.ready_sha)
        self.hook=M.W07Coordinator(self.owned,self.directory,self.plan,
            {'expected_trace_provenance':{}},NS(),self.outage,self.cap,10**12,self.sock)
        self.hook.authenticate=lambda peer=None:[{'pid':321,'start_ticks':46,'parent_pid':300},
                                                {'pid':300,'start_ticks':45,'parent_pid':123}]

    def test_safe_failure_mapping_preserves_fixed_outage_code(self):
        class OutageFailure(Exception):
            pass
        with patch.object(M, 'S', NS(Failure=RuntimeError)), \
             patch.object(M, 'B', NS(Failure=RuntimeError)), \
             patch.object(M, 'C', NS(Failure=RuntimeError, Termination=RuntimeError)), \
             patch.dict(M.MODULES, {'cec-benchmark-outage.py': NS(Failure=OutageFailure)}):
            self.assertEqual(M.checked_failure(OutageFailure('W07_FIXED_DRAIN_CUTOFF')),
                             'W07_FIXED_DRAIN_CUTOFF')
            self.assertEqual(M.checked_failure(OutageFailure('PUBLIC_UNSAFE MESSAGE')),
                             'NAMESPACE_MEASUREMENT_FAILED')

    def start(self):
        with patch.object(M.os,'pidfd_open',return_value=70),patch.object(M.os,'close'), \
             patch.object(Path,'lstat',return_value=NS(st_mode=stat.S_IFSOCK|0o600,st_uid=os.geteuid())):
            self.hook.after_driver_start(self.leader,self.process)

    def test_validate_arm_and_exact_release_order(self):
        self.start()
        self.assertLess(self.events.index('validate_ready'),self.events.index('arm'))
        self.assertLess(self.events.index('arm'),self.events.index('send'))
        self.assertLess(self.events.index('send'),self.events.index('half_close'))
        self.assertEqual(self.sock.data.count(b'\n'),1)
        command=json.loads(self.sock.data)
        self.assertEqual(command['start_monotonic_ns'],500) # Never replace with current1000.
        dispatch=json.loads((self.directory/'w07-dispatch.json').read_bytes())
        self.assertEqual(dispatch['command'],command)
        self.assertEqual(dispatch['retained_parent']['pid'],300)
        self.assertEqual(dispatch['ancestry'][0]['pid'],321)
        self.assertFalse(self.sock.closed) # Remains live for Rust's second peer authentication.
        self.assertEqual(self.hook.driver_fd,70)
        with patch.object(M.os,'close'):self.hook.close()
        self.assertTrue(self.sock.closed)

    def test_bad_ready_never_arms(self):
        self.B.validate_w07_ready=lambda *args:(_ for _ in ()).throw(M.Refused('BAD_READY'))
        with self.assertRaisesRegex(M.Refused,'BAD_READY'):self.start()
        self.assertNotIn('arm',self.events); self.assertEqual(self.sock.data,b'')

    def test_wrong_notice_never_arms(self):
        self.sock.notice=b'{"schema":"wrong"}\n'
        with self.assertRaisesRegex(M.Refused,'W07_READY_NOTICE'):self.start()
        self.assertNotIn('arm',self.events)
        with patch.object(M.os,'close'):self.hook.close()

    def test_changed_boot_clock_never_arms(self):
        self.ready['clock_bridge']['boot_id']='different-public-boot'
        with self.assertRaisesRegex(M.Refused,'W07_LIVE_CLOCK_JOIN'):self.start()
        self.assertNotIn('arm',self.events)

    def test_arm_failure_never_releases(self):
        self.outage.arm=lambda *args:(_ for _ in ()).throw(M.Refused('STOP_FAILED'))
        with self.assertRaisesRegex(M.Refused,'STOP_FAILED'):self.start()
        self.assertEqual(self.sock.data,b'')
        with patch.object(M.os,'close'):self.hook.close()

    def test_release_failure_retains_cleanup_handles(self):
        self.sock.sendall=lambda raw:(_ for _ in ()).throw(OSError('public fake send failure'))
        with self.assertRaises(OSError):self.start()
        self.assertIs(self.hook.stream,self.sock);self.assertEqual(self.hook.driver_fd,70)
        with patch.object(M.os,'close') as close:self.hook.close();close.assert_called_once_with(70)

    def test_cancelled_barrier_never_arms(self):
        self.C.TERMINATION_REQUESTED=15
        with self.assertRaisesRegex(M.Refused,'EXTERNAL_TERMINATION'):self.start()
        self.assertNotIn('arm',self.events)
        with patch.object(M.os,'close'):self.hook.close()

    def test_close_measurement_preserves_actual_resource_bytes(self):
        self.leader.returncode=0;self.hook.leader=self.leader;self.hook.released=True
        resource={'network_accounting':{'status':'COMPLETE'}}
        (self.directory/'resources.json').write_bytes(encoded(resource))
        self.hook.finish_measurement(resource,{'result':'actual-validator-output'})
        self.assertEqual((self.runtime/'w07-measured-resources.json').read_bytes(),encoded(resource))
        census=json.loads((self.runtime/'w07-measured-census.json').read_bytes())
        self.assertEqual(census['measurement_cutoff_ns'],self.cap.cutoff_ns)
        self.assertEqual(census['resources_sha256'],sha(encoded(resource)))
        self.assertEqual(self.events[-1][0],'closed')

    def test_incomplete_network_cannot_close_measurement(self):
        self.leader.returncode=0;self.hook.leader=self.leader;self.hook.released=True
        with self.assertRaisesRegex(M.Refused,'W07_MEASURED_COLLECTION_INCOMPLETE'):
            self.hook.finish_measurement({'network_accounting':{'status':'INCOMPLETE'}},{})
        self.assertFalse((self.runtime/'w07-measured-census.json').exists())

    def test_close_attempts_pidfd_even_when_socket_close_fails(self):
        self.hook.stream=NS(close=lambda:(_ for _ in ()).throw(OSError('first')))
        self.hook.driver_fd=80
        with patch.object(M.os,'close') as close:
            with self.assertRaisesRegex(OSError,'first'):self.hook.close()
            close.assert_called_once_with(80)
        self.assertIsNone(self.hook.driver_fd);self.hook.close()

    def test_descendant_chain_accepts_wrapper_then_rejects_unowned_parent(self):
        rows={300:{'pid':300,'start_ticks':45,'parent_pid':123,'state':'S'},
              321:{'pid':321,'start_ticks':46,'parent_pid':300,'state':'S'}}
        driver={'pid':321,'start_ticks':46}
        chain=M.w07_descendant_chain(driver,self.leader,self.process,lambda pid:dict(rows[pid]))
        self.assertEqual([row['pid'] for row in chain],[321,300])
        rows[321]['parent_pid']=1
        with self.assertRaisesRegex(M.Refused,'W07_RUST_DRIVER_DESCENDANT'):
            M.w07_descendant_chain(driver,self.leader,self.process,lambda pid:dict(rows[pid]))

    def test_reused_driver_or_time_leader_is_rejected(self):
        rows={300:{'pid':300,'start_ticks':99,'parent_pid':123,'state':'S'},
              321:{'pid':321,'start_ticks':46,'parent_pid':300,'state':'S'}}
        with self.assertRaisesRegex(M.Refused,'W07_RETAINED_DRIVER_LEADER'):
            M.w07_descendant_chain({'pid':321,'start_ticks':46},self.leader,self.process,rows.__getitem__)
        rows[300]['start_ticks']=45
        with self.assertRaisesRegex(M.Refused,'W07_RUST_DRIVER_IDENTITY'):
            M.w07_descendant_chain({'pid':321,'start_ticks':47},self.leader,self.process,rows.__getitem__)

    def test_same_user_socket_peer_is_actual_rust_driver(self):
        M.w07_socket_peer((321,os.geteuid(),os.getegid()),self.ready['driver'])
        for peer in ((300,os.geteuid(),os.getegid()),(321,os.geteuid()+1,os.getegid())):
            with self.assertRaisesRegex(M.Refused,'W07_SOCKET_PEER'):M.w07_socket_peer(peer,self.ready['driver'])

    def test_selected_flow_closes_evidence_before_restart_and_replay(self):
        source=SOURCE.read_text()
        body=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='execute')
        text=ast.get_source_segment(source,body)
        self.assertLess(text.index('w07.finish_measurement('),text.index('outage.restart('))
        self.assertLess(text.index('outage.restart('),text.index('result[\'verified_replay\'] = run.verify()'))
        self.assertIn('daemon_cleanup.stop(items)',text)
        self.assertIn('rows = attempt(S.close_all)',text)
        self.assertIn('result[\'w07_generations_sha256\']',text)

    def test_retained_socket_peer_identity_is_bound_before_prepare(self):
        self.sock.identity={'pid':123,'start_ticks':567,'executable_sha256':'f'*64}
        barrier=M.w07_barrier_plan(NS(path=self.root),self.sock)
        self.assertIn('peer_check',self.events)
        self.assertEqual(barrier['supervisor_pid'],123)
        self.assertEqual(barrier['supervisor_start_ticks'],567)
        self.assertEqual(barrier['supervisor_executable_sha256'],'f'*64)
        self.assertEqual(barrier['socket_path'],str(self.root/'w07.sock'))

    def test_real_supervisor_prepare_accepts_only_selected_six_action_shape(self):
        spec=importlib.util.spec_from_file_location('public_b_w07',ROOT/'scripts/cec-bench-concurrent.py')
        real=importlib.util.module_from_spec(spec);spec.loader.exec_module(real)
        workload={'schema':'cec-w07-workload-v1','schedule':{'arrival_interval_ms':5000,
            'offered_interval_ms':30000,'drain_seconds':120},'actions':[
                {'sample':'warmup' if i==0 else 'measured','sender':f's{i:02}',
                 'recipient':f'r{i:02}','amount':40,'depends_on':None} for i in range(7)]}
        schedule=real.validate_workload(workload)
        self.assertEqual(schedule['measured_actions'],6)
        self.assertEqual(schedule['schema'],'cec-concurrent-load-plan-v3')
        paths={f'wallet-configs/{kind}{i:02}.json':'a'*64 for i in range(7) for kind in ('s','r')}
        run=NS(path=self.root,manifest={'run_id':'run','immutable_files_sha256':paths},
            manifest_hash='a'*64,binary=lambda kind:'/public/inert-wallet')
        def write(path,raw):
            with path.open('xb') as stream:stream.write(raw)
            path.chmod(0o600)
        lab=NS(new_directory=lambda path:path.mkdir(mode=0o700),write_new=write,encoded=encoded)
        def command(lab,argv,stdout,stderr,timeout):
            self.assertEqual(argv[:3],['/public/inert-wallet','address','--config'])
            write(stdout,encoded({'address':'synthetic-public-address'}));write(stderr,b'')
            return 0
        barrier={'schema':'cec-w07-driver-barrier-v1','socket_path':str(self.root/'w07.sock'),
            'supervisor_pid':123,'supervisor_start_ticks':456,'supervisor_executable_sha256':'a'*64,
            'hold_timeout_seconds':120}
        path,hashes=real.prepare(NS(command_record=command),lab,run,self.directory,workload,
                                'real_wallet',w07_barrier=barrier)
        self.assertEqual(path,self.directory/'private/concurrent-plan.json')
        plan=json.loads(path.read_bytes())
        self.assertEqual(plan['w07_barrier'],barrier)
        self.assertEqual(hashes['wrapper_sha256'],sha(path.read_bytes()))
        self.assertEqual(len(json.loads((path.parent/'reference-plan.json').read_bytes())['actions']),7)
        workload['actions'][1]['recipient']='r-measured'
        with self.assertRaises(real.Failure):real.validate_workload(workload)

    def signed_heads_fixture(self, mismatch=False):
        calls=[]
        self.S.deadline_scope=lambda deadline:contextlib.nullcontext()
        self.S.remaining=lambda *args:100
        self.S.PLAN={'input':{'binary_sha256':{'generator':'a'*64},'profile_identity':{}}}
        self.S.health_context=lambda health,manifest,profile:health['ready']
        self.S.hexdigest=lambda value:len(value)==64
        self.S.command=lambda label,argv,*args,**kwargs:(calls.append(argv) or encoded({
            'status':'VERIFIED_SIGNED_FULL_REPLAY','height':2,'verified_blocks':2,
            'engine_genesis_sha256':'b'*64,'state_hash_hex':'c'*64,'root_hex':'d'*64,
            'tree_size':0,'native_tip_hex':'e'*64}),None)
        manifest={'validators':[{'operator_id':f'v{i:03}','api_address':f'public-{i}'} for i in range(4)],
                  'engine_genesis_sha256':'b'*64,'resources':{'proof_workers':1}}
        def request(address,body,timeout):
            calls.append((address,body))
            if body['operation']=='get_health':return {'ready':True,'height':2}
            return {'height':body['height'],'block_json_b64':base64.b64encode(b'public-block').decode(),
                'commit_json_b64':base64.b64encode(b'public-commit').decode(),
                'replay':{'state_hash_hex':'c'*64,'root_hex':'d'*64,'tree_size':0,
                         'engine_block_hash_hex':('f' if mismatch else 'e')*64}}
        run=NS(path=self.root,manifest=manifest,public_request=request,binary=lambda role:'/public/generator')
        return M.W07SignedHeads(run),calls

    def test_selected_survivor_heads_use_exact_full_replay_and_no_victim_api(self):
        verifier,calls=self.signed_heads_fixture()
        heads=verifier(('v000','v001','v002'),10**12)
        self.assertEqual(set(heads),{'v000','v001','v002'})
        commands=[c for c in calls if isinstance(c,list)]
        self.assertEqual(len(commands),3)
        self.assertTrue(all(c[:2]==['/public/generator','__replay'] and c[-1]=='2' for c in commands))
        self.assertFalse(any(c[0]=='public-3' for c in calls))

    def test_health_does_not_replace_signed_replay_join(self):
        verifier,calls=self.signed_heads_fixture(mismatch=True)
        with self.assertRaisesRegex(M.Refused,'W07_SIGNED_REPLAY_JOIN'):
            verifier(('v000','v001','v002'),10**12)

    def final_role_gate(self, accounting, generations):
        # Execute the actual finalization call subtree, with the real B method.
        # This catches a missing keyword at the integration boundary without
        # launching the native coordinator or manufacturing wait4 evidence.
        tree=ast.parse(SOURCE.read_text())
        execute=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='execute')
        final=next(n for n in ast.walk(execute) if isinstance(n,ast.FunctionDef) and n.name=='finalize')
        gates=[n for n in ast.walk(final) if isinstance(n,ast.If)
               and ast.unparse(n.test)=="result['status'] == 'PASS'"]
        self.assertEqual(len(gates),1)
        exec(compile(ast.fix_missing_locations(ast.Module(body=gates,type_ignores=[])),
                     str(SOURCE),'exec'),{'result':{'status':'PASS'},
                     'accounting':accounting,'generations':generations})

    def accounting_api_fixture(self, restarted):
        spec=importlib.util.spec_from_file_location('public_final_accounting',ROOT/'scripts/cec-bench-concurrent.py')
        real=importlib.util.module_from_spec(spec);spec.loader.exec_module(real)
        account=object.__new__(real.LifecycleAccounting)
        roles=[(kind,index) for kind in ('node','engine') for index in range(4)]+[('driver',None)]
        if restarted:roles += [('node',3),('engine',3)]
        account.rows=[{'role':kind,'validator_index':index} for kind,index in roles]
        account.issues=set()
        return real,account

    def test_actual_finalization_passes_exact_w07_capability_for_ten_generations(self):
        real,account=self.accounting_api_fixture(True)
        cap=object.__new__(real.W07ExpectedGenerations)
        cap.accounting=account
        calls=[]
        cap.require_primary_roles=lambda:calls.append('exact-capability-census')
        self.final_role_gate(account,cap)
        self.assertEqual(calls,['exact-capability-census'])
        self.assertEqual(account.issues,set())

    def test_actual_finalization_keeps_ordinary_eight_generation_census(self):
        _,account=self.accounting_api_fixture(False)
        self.final_role_gate(account,None)
        self.assertEqual(account.issues,set())


if __name__=='__main__':
    unittest.main(verbosity=2)
