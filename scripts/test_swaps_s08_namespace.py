#!/usr/bin/env python3
"""OBS3 actual two-layer namespace regression; bounded Core facade, no Core RPC."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import test_swaps_s08_ns4 as ns4

SOURCE=Path(__file__).resolve().parents[1]
ORIGINAL=SOURCE/'.local/CEC-SWAPS/S08/r2'


def put(root,name,value):
    path=root/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    path.write_bytes(value if isinstance(value,bytes) else json.dumps(value,sort_keys=True,separators=(',',':')).encode())
    path.chmod(0o600)
    return dict(path=str(path),sha256_hex=hashlib.sha256(path.read_bytes()).hexdigest())


def fixture(root,s):
    timing=dict(external_clock_lag=300,clock_uncertainty=2,external_refund=1900000000)
    public='02'+'11'*32
    destination=b'\x00\x14'+hashlib.new('ripemd160',hashlib.sha256(bytes.fromhex(public)).digest()).digest()
    terms=dict(timing=timing,hashlock=[3]*32,beneficiaries={kind:dict(kind='bitcoin-script',bytes=list(destination))
        for kind in ('external_claim','external_refund')})
    policy=dict(maximum_tip_age=300,anchor=dict(height=1,hash='01'*32))
    request=dict(schema='cec-swaps-s08-command-v1',label='final-external-bob',owner=1,
        operation=dict(op='external',trade_id_hex=s.C1_TRADE,operation=dict(operation='abort')),drop_native_ack=False)
    put(root,'requests/terms.json',dict(timing=timing));put(root,'trade.json',dict(terms=terms,terms_digest='09'*32))
    put(root,'core/setup.json',dict(policy=policy));put(root,'core-preflight-policy.json',dict(policy,
        escrow=dict(hash=terms['hashlock'],expiry=timing['external_refund'],claim_key=public,refund_key=public)))
    put(root,'requests/final-external-bob.json',request)
    local_id='f53c14a9e64e914d6361022d6bb7768a';put(root,'requests/final-external-bob.retained',local_id.encode())
    command=dict(schema='cec-wallet-runtime-ipc-v1',command=dict(command='swap',operation=request['operation']))
    digest=hashlib.sha256(json.dumps(command,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    put(root,f'restored/bob/owner/client/{local_id}.request.json',dict(schema='cec-wallet-runtime-client-request-v1',
        local_request_id=local_id,request=command,request_sha256_hex=digest,socket_path_sha256_hex='01'*32))
    put(root,f'restored/bob/owner/client/{local_id}.receipt.json',dict(schema='cec-wallet-runtime-client-receipt-v1',
        local_request_id=local_id,request_sha256_hex=digest,phase='delivery_attempted_unknown'))
    for actor,owner in (('bob',1),('carol',2)):
        pin=put(root,f'requests/approve-{actor}.json',dict(owner=owner,label=f'approve-{actor}',operation=dict(op='approve')))
        put(root,f'requests/approve-{actor}.retained',b'original-id')
        put(root,f'results/approve-{actor}.json',dict(request_sha256=pin['sha256_hex'],local_request_id='original-id',
            response=dict(status='observed',swap=dict(approved=True))))
    retained={name:s.sha(root/name) for name in ('requests/terms.json','trade.json',*s.LATE_ABORT_APPROVAL_INPUTS[1:])}
    anchor=put(root,s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR,dict(context=dict(retained_files=retained,
        original_approvals_and_signed_clocks_reused=True)))
    s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA=anchor['sha256_hex']
    authority=dict(late_schedule_inputs={name:dict(path=str(root/name),sha256_hex=s.sha(root/name))
        for name in s.LATE_ABORT_IMMUTABLE_INPUTS},prior_original_abort_identity=s.original_abort_retained_identity(local_id.encode()))
    put(root,'fixture-authority.json',dict(authority=authority,anchor_sha=anchor['sha256_hex']))
    for name in ('core/data','s08-import','q/routes','public-contacts','recovery-inputs'):(root/name).mkdir(parents=True,exist_ok=True,mode=0o700)
    for name in ('clock','native/manifest.json','native/engine-genesis.json','native/pndr-local-authorization.json','native/profile',
        'tools/bitcoin-cli','tools/bitcoind','q/enrollment','q/own-receive-enrollment','q/original-recovery-kit',
        *(f'q/{provider}/config' for provider in ('sa','sb','ra','rb'))):put(root,name,b'not-an-endpoint')
    put(root,'w/bob/private',b'unrelated-secret');put(root,'requests/unrelated-private',b'unrelated-secret')
    return authority


def worker(root,scenario,outer):
    s=ns4.controller(22);s.ROOT=root
    data=json.loads((root/'fixture-authority.json').read_bytes());authority=data['authority']
    s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA=data['anchor_sha']
    s.intake_only_successor_authority=lambda **_:authority
    if outer:
        argv=s.core_executor_restrictions()
        argv += [sys.executable,'-B',__file__,'--inner',str(root),scenario]
        result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr)
        return result.returncode
    assert Path.cwd()==root
    for relative in ('q/c.sock',*(f'q/{provider}/m.sock' for provider in ('sa','sb','ra','rb'))):
        endpoint=root/relative
        assert stat.S_ISCHR(endpoint.stat().st_mode),relative
        self_stat=endpoint.stat()
        assert self_stat.st_rdev==Path('/dev/null').stat().st_rdev,relative
        # A nodev parent can make the bound null device unreadable; either
        # behavior is a closed endpoint and cannot contact an original service.
        try:assert endpoint.read_bytes()==b'',relative
        except PermissionError:pass
        try:
            with endpoint.open('wb') as stream:stream.write(b'probe')
        except OSError:pass
        else:raise AssertionError('static endpoint mask writable: '+relative)
    assert not (root/'w/bob/private').exists()
    assert not (root/'requests/unrelated-private').exists()
    assert not (ORIGINAL/'core/data').exists(), 'original endpoint visible'
    denied=0
    if scenario!='old':
        for name in (*s.LATE_ABORT_IMMUTABLE_INPUTS,*s.LATE_ABORT_APPROVAL_INPUTS):
            try:
                with (root/name).open('ab') as stream:stream.write(b'x')
            except OSError:denied+=1
            else:raise AssertionError('immutable file writable: '+name)
    s.observation_prior_evidence=lambda *args,**kwargs:authority['prior_original_abort_identity']
    now=int(time.time())
    scope=dict(run_ordinal=22,request_path=str(root/'requests/final-external-bob.json'),selected_clock_sha256='11'*32,
        selection_sha256='22'*32,deadline_monotonic_ns=time.monotonic_ns()+5*10**9)
    calls=[]
    class CoreFacade:
        invocations=0
        fixture_wall_time=staticmethod(lambda:now)
        def validate(self,deadline_ns=None):calls.append('validate');return s.read(root/'core/setup.json')
        def rpc(self,method,args=(),deadline_ns=None):
            calls.append(method)
            if method=='getbestblockhash':return ('bb' if self.invocations else 'aa')*32
            if method=='getblockheader':
                fresh=scenario=='fresh' or self.invocations
                return dict(hash=args[0],height=106 if self.invocations else 100,
                    time=now if fresh else now-400,mediantime=now if fresh else now-400)
            if method=='getblockhash':return 'aa'*32
            raise AssertionError(method)
        def refresh(self,deadline_ns=None):
            used=root/'s08-intake-core-freshness-r25.used'
            assert used.is_file() and s.read(used)['run_ordinal']==22
            self.invocations+=1;assert self.invocations==1
            put(root,'facade-invoked.json',dict(used_sha256=s.sha(used)))
    core=CoreFacade()
    if scenario=='outer-errors':
        fake=root/'bounded-wallet-facade.py'
        put(root,fake.name,b"#!/usr/bin/python3\nimport os,socket,time\ns=socket.socket(fileno=int(os.environ['CEC_SWAPS_S08_ABORT_SCHEDULE_FD']))\ns.sendall(b'X')\ns.recv(33)\ntime.sleep(5)\n")
        fake.chmod(0o700)
        with mock.patch.object(s,'execution_owner_context',return_value=None):
            try:s.execute_bounded_wallet(dict(path=str(fake)),dict(PATH='/usr/bin:/bin'),[],.15,late_schedule=scope,core=core)
            except RuntimeError as cause:
                assert 'S08_LATE_ABORT_WRONG_SCOPE' in str(cause) and 'DEADLINE' in str(cause),str(cause)
            else:raise AssertionError('outer deadline accepted')
        a,b=socket.socketpair();b.close()
        with a:
            try:s.read_message(a)
            except RuntimeError as outer:
                assert 'FRAME' in str(outer)
                cause=s.late_abort_first_cause(outer)
                assert 'S08_LATE_ABORT_WRONG_SCOPE' in str(cause) and 'FRAME' in str(cause),str(cause)
            else:raise AssertionError('empty frame accepted')
        assert core.invocations==0
        print(json.dumps(dict(status='PASS',scenario=scenario,core_facade_invocations=0,
            first_cause='S08_LATE_ABORT_WRONG_SCOPE',outer_errors=['Deadline','Frame'],immutable_write_refusals=denied)))
        return 0
    parent,child=socket.socketpair();handled=[False]
    if scenario=='expired':scope['deadline_monotonic_ns']=time.monotonic_ns()-1
    sent=dict(scope,selection_sha256='crossed') if scenario=='scope' else scope
    child.sendall(b'A'+hashlib.sha256(s.base.encoded(sent)).digest());child.settimeout(.2)
    if scenario=='output':(root/'s08-obs3-late-decision-r25.json').mkdir()
    if scenario=='readonly-output':(root/'results').chmod(0o500)
    persist=s.persist_freshness_record
    def save(path,value):
        if scenario=='after' and path.name=='s08-intake-core-freshness-r25.json':raise OSError('AFTER_WRITE_REFUSED')
        return persist(path,value)
    error=None
    with parent,child,mock.patch.object(s,'persist_freshness_record',side_effect=save):
        try:s.receive_late_abort_schedule(parent,scope,core,handled)
        except Exception as cause:error=type(cause).__name__+': '+str(cause)
        expected_failure=scenario not in ('fresh','stale')
        assert bool(error)==expected_failure,(scenario,error)
        assert core.invocations==int(scenario in ('stale','after')),(scenario,core.invocations)
        if not expected_failure:
            assert child.recv(33)==b'A'+hashlib.sha256(s.base.encoded(scope)).digest()
            assert s.read(root/'s08-obs3-late-decision-r25.json')['refresh_required']==(scenario=='stale')
        if scenario in ('fresh','stale','after'):
            try:s.receive_late_abort_schedule(parent,scope,core,handled)
            except RuntimeError as cause:assert 'DUPLICATE' in str(cause)
            else:raise AssertionError('target2 renewed decision')
        if scenario in ('fresh','stale','after'):
            again,second=socket.socketpair()
            with again,second:
                second.sendall(b'A'+hashlib.sha256(s.base.encoded(scope)).digest())
                try:s.receive_late_abort_schedule(again,scope,core,[False])
                except RuntimeError as cause:assert 'OUTPUT_ALREADY_PRESENT' in str(cause),str(cause)
                else:raise AssertionError('durable decision/consumption renewed')
            assert core.invocations==int(scenario in ('stale','after'))
        assert (root/'s08-intake-core-freshness-r25.used').exists()==(scenario in ('stale','after'))
        assert (root/'s08-intake-core-freshness-r25.json').exists()==(scenario=='stale')
        if scenario=='old':assert isinstance(error,str) and 'terms.json' in error
        if scenario in ('expired','scope','old','changed','missing','policy','output','readonly-output'):assert calls==[],(scenario,calls)
    print(json.dumps(dict(status='PASS',scenario=scenario,immutable_write_refusals=denied,
        core_facade_invocations=core.invocations,first_cause=error,original_endpoints_masked=True)))
    return 0


class ActualNamespaceTests(unittest.TestCase):
    def test_finite_successor_preserves_closed_predecessor_and_financial_key(self):
        selected=ns4.controller(22);old=ns4.controller(21)
        self.assertEqual(selected.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r25-checked.json')
        self.assertEqual(selected.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v19')
        self.assertEqual(old.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v18')
        self.assertEqual(selected.OPERATIONAL_MASTER_SHA,old.OPERATIONAL_MASTER_SHA)
        self.assertEqual(selected.operational_selected_bounds(),(6144,6143))
        for name in ('transfer','snapshot','operational-extension-continue','monitor-tick'):
            with self.assertRaises(RuntimeError):selected.require_intake_only_phase(name,{})
        current=ns4.controller(23)
        self.assertEqual(current.OPERATIONAL_SELECTION,'s08-operational-extension-selection-r26-checked.json')
        self.assertEqual(current.operational_clock_schema(),'cec-swaps-s08-operational-extension-clock-v20')
        self.assertEqual(current.OPERATIONAL_MASTER_SHA,selected.OPERATIONAL_MASTER_SHA)
        self.assertEqual(current.operational_installed_clock_sha(),current.OPERATIONAL_OBS5_PREDECESSOR_SHA)
        for name in ('transfer','snapshot','operational-extension-continue','monitor-tick'):
            with self.assertRaises(RuntimeError):current.require_intake_only_phase(name,{})
        with self.assertRaises(RuntimeError):ns4.controller(25)

    def test_obs5_readonly_rebinds_and_first_cause_keep_exact_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);selected=ns4.controller(23);selected.ROOT=root
            authority=fixture(root,selected);mounted=[]
            selected.late_abort_immutable_mounts(mounted.append,authority)
            self.assertEqual(mounted,[root/name for name in
                (*selected.LATE_ABORT_IMMUTABLE_INPUTS,*selected.LATE_ABORT_APPROVAL_INPUTS)])
            clock=put(root,selected.OPERATIONAL_CLOCK,dict(fixture=True))
            for ordinal,stamp,error in ((22,1,'old closed failure'),(23,2,'current first failure'),(23,3,'later failure')):
                put(root,f'executor-stderr/abort-schedule-failure-{stamp}.json',dict(
                    run_ordinal=ordinal,monotonic_ns=stamp,error=error,selected_clock_sha256=clock['sha256_hex']))
            cause=selected.late_abort_first_cause(TimeoutError('outer deadline'))
            self.assertIn('current first failure',str(cause))
            self.assertNotIn('old closed failure',str(cause))

    def test_selected_request_sync_preserves_bound_identity_and_refuses_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);s=ns4.controller(23);s.ROOT=root
            authority=fixture(root,s);original_mount=s.late_abort_immutable_mounts
            def selected_mount(mount):
                ordinal=s.OPERATIONAL_RUN_ORDINAL;s.OPERATIONAL_RUN_ORDINAL=23
                try:original_mount(mount,authority)
                finally:s.OPERATIONAL_RUN_ORDINAL=ordinal
            # Reuse the production builder; replace unrelated retained authority
            # setup with fixture DATA, as in the namespace regression below.
            s.OPERATIONAL_RUN_ORDINAL=5;s.OPERATIONAL_TAIL_ONLY=False
            s.late_abort_immutable_mounts=selected_mount
            for name in ('requests/final-external-bob.json','requests/final-external-bob.retained','core/setup.json'):
                put(root/'core/service-view/root',name,(root/name).read_bytes())
            tools=type('Tools',(),dict(TOOLS=root/'tools'))()
            with mock.patch.object(s,'core_module',return_value=tools):
                _,view=s.service_mounts(dict(wallet_test=dict(path='/usr/bin/true')),static_preflight=True)
            s.OPERATIONAL_RUN_ORDINAL=23
            s.intake_only_successor_authority=lambda **_:authority
            service=s.CoreService.__new__(s.CoreService);service.view=view
            name=Path('requests/final-external-bob.json');backing=view/'root'/name
            identity=backing.stat();description=(view/'mounted-inputs.json').read_bytes()
            for _ in range(2):
                service.sync_input(name)
                self.assertIn(str(name),s.mounted_input_roles(view))
                self.assertEqual(backing.stat(),identity)
                self.assertEqual((view/'mounted-inputs.json').read_bytes(),description)
            # Mutable inputs still synchronize, without touching the bound input.
            put(root,'fixture-mutable.json',dict(fixture='mutable'))
            service.sync_input(Path('fixture-mutable.json'))
            self.assertEqual((view/'root/fixture-mutable.json').read_bytes(),(root/'fixture-mutable.json').read_bytes())
            raw=(root/name).read_bytes();put(root,name,raw+b' ')
            with self.assertRaisesRegex(RuntimeError,'S08_LATE_ABORT_STATIC_PIN'):
                service.sync_input(name)
            put(root,name,raw);s.replace_view(backing,raw)
            with self.assertRaisesRegex(RuntimeError,'S08_MOUNT_INPUT_BACKING_CHANGED'):
                service.sync_input(name)

    def test_production_builder_both_restrictions_and_real_handler(self):
        (SOURCE/'.local').mkdir(mode=0o700,exist_ok=True)
        for scenario in ('old','fresh','stale','changed','missing','policy','request','scope','expired','output','readonly-output','after','outer-errors'):
            started=time.monotonic()
            with self.subTest(scenario=scenario),tempfile.TemporaryDirectory(prefix='obs3-namespace-',dir=SOURCE/'.local') as directory:
                root=Path(directory);root.chmod(0o700)
                s=ns4.controller(22);s.ROOT=root;authority=fixture(root,s)
                original_mount=s.late_abort_immutable_mounts
                def selected_mount(mount):
                    if scenario=='old':return
                    ordinal=s.OPERATIONAL_RUN_ORDINAL;s.OPERATIONAL_RUN_ORDINAL=22
                    try:original_mount(mount,authority)
                    finally:s.OPERATIONAL_RUN_ORDINAL=ordinal
                # Legacy authority/role setup is unrelated to this file adoption
                # regression. The production mount builder and both restrictions
                # execute unchanged; only fixture authority replaces enrolled DATA.
                s.OPERATIONAL_RUN_ORDINAL=5;s.OPERATIONAL_TAIL_ONLY=False
                s.late_abort_immutable_mounts=selected_mount
                # The selected constructor copies these three inputs before
                # applying mounts. Keep that exact backing in the legacy-role
                # fixture shim; the remaining input mountpoints must be empty.
                for name in ('requests/final-external-bob.json','requests/final-external-bob.retained','core/setup.json'):
                    put(root/'core/service-view/root',name,(root/name).read_bytes())
                tools=type('Tools',(),dict(TOOLS=root/'tools'))()
                endpoints=[root/'q/c.sock',*(root/f'q/{provider}/m.sock' for provider in ('sa','sb','ra','rb'))]
                self.assertTrue(all(not os.path.lexists(path) for path in endpoints))
                with mock.patch.object(s,'core_module',return_value=tools):
                    # Production still requires actual endpoint sources.
                    with self.assertRaisesRegex(RuntimeError,'S08_EXACT_SERVICE_MOUNT'):
                        s.service_mounts(dict(wallet_test=dict(path='/usr/bin/true')))
                    args,view=s.service_mounts(dict(wallet_test=dict(path='/usr/bin/true')),static_preflight=True)
                self.assertTrue(all(not os.path.lexists(path) for path in endpoints))
                for path in endpoints:
                    index=args.index(str(path))
                    self.assertEqual(args[index-2:index],['--ro-bind','/dev/null'])
                put(view/'root','fixture-authority.json',dict(authority=authority,anchor_sha=s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA))
                # Corrupt only after the constructor's pinned static validation.
                if scenario=='changed':put(root,'trade.json',dict(terms=dict(timing={})))
                if scenario=='missing':(root/'requests/terms.json').unlink()
                if scenario=='policy':put(root,'core-preflight-policy.json',dict(maximum_tip_age=301))
                if scenario=='request':put(root,'requests/final-external-bob.json',dict(owner=2))
                if scenario=='old':
                    # Inner reapplication must preserve the old missing-file
                    # reproduction, so use a scope version without the repair.
                    code=Path(__file__).read_text().replace('argv=s.core_executor_restrictions()',
                        "s.late_abort_immutable_mounts=lambda mount:None;argv=s.core_executor_restrictions()")
                    put(view/'root','old-worker.py',code.encode());entry=root/'old-worker.py'
                else:entry=Path(__file__)
                args += ['--unshare-net','--chdir',str(root),sys.executable,'-B',str(entry),'--outer',str(root),scenario]
                result=subprocess.run(args,env=dict(PATH='/usr/bin:/bin',PYTHONDONTWRITEBYTECODE='1',
                    PYTHONPATH=str(SOURCE/'scripts')),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
                if scenario in ('changed','missing','policy','request'):
                    self.assertNotEqual(result.returncode,0)
                    expected='No such file or directory' if scenario=='missing' else 'S08_LATE_ABORT_STATIC_PIN'
                    self.assertIn(expected,result.stderr.decode())
                    self.assertFalse((view/'root/facade-invoked.json').exists())
                    print(json.dumps(dict(status='PASS',scenario=scenario,refusal='BEFORE_INNER_LAUNCH',
                        core_facade_invocations=0,seconds=round(time.monotonic()-started,3))))
                    continue
                self.assertEqual(result.returncode,0,result.stderr.decode())
                report=json.loads(result.stdout);self.assertEqual(report['status'],'PASS')
                print(json.dumps(dict(report,seconds=round(time.monotonic()-started,3))))


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1] in ('--outer','--inner'):
        raise SystemExit(worker(Path(sys.argv[2]),sys.argv[3],sys.argv[1]=='--outer'))
    unittest.main()
