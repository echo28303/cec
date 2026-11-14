#!/usr/bin/env python3
"""Connected OBS capture/collection rehearsal; facades are not financial evidence."""
import contextlib
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import test_swaps_s08_namespace as namespace
import test_swaps_s08_ns4 as ns4
from test_cec_checkpoints import frame

SOURCE=namespace.SOURCE
put=namespace.put


def checked_failure(function,*args):
    try:function(*args)
    except (RuntimeError,OSError,ValueError,KeyError) as error:return str(error)
    raise AssertionError('unsafe lifecycle operation accepted')


def configured(root,ordinal):
    s=ns4.controller(ordinal);s.ROOT=root
    data=json.loads((root/'fixture-authority.json').read_bytes())
    authority=data['authority'];s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA=data['anchor_sha']
    s.intake_only_successor_authority=lambda **_:authority
    s.observation_prior_evidence=lambda *args,**kwargs:authority['prior_original_abort_identity']
    if ordinal==21:
        mounted=s.late_abort_immutable_mounts
        def selected_mount(mount,*args,**kwargs):
            s.OPERATIONAL_RUN_ORDINAL=22
            try:return mounted(mount,authority)
            finally:s.OPERATIONAL_RUN_ORDINAL=ordinal
        s.late_abort_immutable_mounts=selected_mount
    return s,authority


def late_decision(s,ordinal,stale):
    """The real scheduler owns consumption and ancestry; only Core RPC is a facade."""
    now=int(time.time())
    class CoreFacade:
        invocations=0
        fixture_wall_time=staticmethod(lambda:now)
        def validate(self,deadline_ns=None):return s.read(s.ROOT/'core/setup.json')
        def rpc(self,method,args=(),deadline_ns=None):
            if method=='getbestblockhash':return ('bb' if self.invocations else 'aa')*32
            if method=='getblockheader':
                stamp=now if self.invocations or not stale else now-400
                return dict(hash=args[0],height=106 if self.invocations else 100,time=stamp,mediantime=stamp)
            if method=='getblockhash':return 'aa'*32
            raise AssertionError(method)
        def refresh(self,deadline_ns=None):
            assert s.read(s.ROOT/f's08-intake-core-freshness-r{ordinal+3}.used')['run_ordinal']==ordinal
            self.invocations+=1;assert self.invocations==1
    core=CoreFacade()
    scope=dict(run_ordinal=ordinal,request_path=str(s.ROOT/'requests/final-external-bob.json'),
        selected_clock_sha256=s.sha(s.ROOT/s.OPERATIONAL_CLOCK),selection_sha256=s.sha(s.ROOT/s.OPERATIONAL_SELECTION),
        deadline_monotonic_ns=s.read(s.ROOT/s.OPERATIONAL_CLOCK)['action_deadline_monotonic_ns'])
    parent,child=socket.socketpair();handled=[False]
    with parent,child:
        child.sendall(b'A'+hashlib.sha256(s.base.encoded(scope)).digest())
        assert s.receive_late_abort_schedule(parent,scope,core,handled)
        assert child.recv(33)==b'A'+hashlib.sha256(s.base.encoded(scope)).digest()
        assert core.invocations==int(stale)
        assert 'DUPLICATE' in checked_failure(s.receive_late_abort_schedule,parent,scope,core,handled)
    assert s.read(s.ROOT/s.observation_record_name('late-decision'))['refresh_required']==stale
    return core.invocations


def public_source(s,ordinal):
    """Two public targets and repeated requests through the production bridge."""
    received=[];timings={};started=time.monotonic()
    class NativeFacade(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            received.append(request)
            if request.get('height')==9:
                self.send_error(503,'INJECTED_FETCH_REFUSAL');return
            height=request.get('from_height',request.get('height'))
            checkpoint=request['operation']=='stream_checkpoints'
            payload=(frame(kind=2,next_height=height+1,tip=height,height=height,
                block=json.dumps(dict(facade_attempt=ordinal)).encode()) if checkpoint else
                json.dumps(dict(ok=True,data=dict(height=height,validators=[],facade_attempt=ordinal),code=None)).encode())
            self.send_response(200)
            self.send_header('Content-Type','application/vnd.cec.checkpoints.v1+octet-stream' if checkpoint else 'application/json')
            self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
    server_class=http.server.HTTPServer
    with server_class(('127.0.0.1',0),NativeFacade) as upstream:
        native=threading.Thread(target=upstream.serve_forever);native.start()
        try:
            deadline=s.read(s.ROOT/s.OPERATIONAL_CLOCK)['action_deadline_monotonic_ns']
            selection=dict(path=str(s.ROOT/s.OPERATIONAL_SELECTION),sha256_hex=s.sha(s.ROOT/s.OPERATIONAL_SELECTION))
            clock=dict(path=str(s.ROOT/s.OPERATIONAL_CLOCK),sha256_hex=s.sha(s.ROOT/s.OPERATIONAL_CLOCK))
            address=f'127.0.0.1:{upstream.server_address[1]}'
            config=dict(schema='cec-swaps-s08-obs2-public-source-v1',run_ordinal=ordinal,
                source_address='127.0.0.1:19457',native_address=address,deadline_monotonic_ns=deadline,
                clock=clock,selection=selection,
                history_trust=put(s.ROOT,'fixture-trust.json',dict(history=dict(source=dict(address='127.0.0.1:19457')))),
                native_config=put(s.ROOT,'fixture-node.json',dict(api_address=address)))
            config['capture_root']=str(s.observation_attempt_root()/'public-source')
            path=s.ROOT/s.observation_record_name('public-source');put(s.ROOT,path.name,config)
            for key,value in (('run_ordinal',ordinal+1),('capture_root',str(s.ROOT/'obs2-public-source')),
                              ('clock',dict(clock,sha256_hex='00'*32))):
                assert 'CAPTURE_BINDING' in checked_failure(s.observation_capture_root,dict(config,**{key:value}))
            capture_parent=s.observation_attempt_root();s.observation_directory(capture_parent)
            capture_parent.chmod(0o500)
            try:assert 'PRIVATE_DIRECTORY' in checked_failure(s.obs2_history_source,path)
            finally:capture_parent.chmod(0o700)
            captured=s.observation_capture_root(config);captured.symlink_to(s.ROOT/'obs2-public-source')
            try:assert isinstance(checked_exception(s.obs2_history_source,path),OSError)
            finally:captured.unlink()
            bound=[];ready=threading.Event();errors=[]
            def server(address,handler):
                value=server_class(('127.0.0.1',0),handler);bound.append(value.server_address);ready.set();return value
            def serve():
                try:s.obs2_history_source(path)
                except BaseException as error:errors.append(error)
            with mock.patch.object(http.server,'HTTPServer',side_effect=server):
                bridge=threading.Thread(target=serve);bridge.start();assert ready.wait(1),errors
                def call(request):
                    with contextlib.closing(http.client.HTTPConnection(*bound[0],timeout=1)) as connection:
                        connection.request('POST','/v0',body=json.dumps(request),headers={'Content-Type':'application/json'})
                        response=connection.getresponse();return response.status,response.read()
                for target in (7,8):
                    target_started=time.monotonic()
                    assert call(dict(operation='stream_checkpoints',from_height=target,limit=1))[0]==200
                    assert call(dict(operation='get_native_validators',height=target))[0]==200
                    timings[f'target_{target}_capture_seconds']=time.monotonic()-target_started
                assert 'FileExistsError' in type(checked_exception(s.obs2_history_source,path)).__name__
                decision_started=time.monotonic()
                refreshes=late_decision(s,ordinal,ordinal==22)
                timings['late_decision_seconds']=time.monotonic()-decision_started
                refusal_started=time.monotonic()
                assert call(dict(operation='get_native_validators',height=9))[0]==400
                timings['fetch_refusal_seconds']=time.monotonic()-refusal_started
                bridge.join(timeout=3);assert not bridge.is_alive() and not errors,errors
            assert 'PARENT_EXPIRED' in checked_failure(s.obs2_history_source,path)
            captured=s.observation_capture_root(config)
            assert len(list(captured.glob('*.bin')))==4
            assert any('UPSTREAM_STATUS' in p.read_text() for p in captured.glob('failure-*.json'))
            timings['public_source_total_seconds']=time.monotonic()-started
            return dict(capture_root=str(captured),requests=len(received),refresh_invocations=refreshes,
                refusal='S08_OBS2_PUBLIC_SOURCE_UPSTREAM_STATUS',timings=timings)
        finally:upstream.shutdown();native.join()


def checked_exception(function,*args):
    try:function(*args)
    except Exception as error:return error
    raise AssertionError('expected refusal')


def worker(root,ordinal,outer):
    s,authority=configured(root,ordinal)
    if outer:
        # Both production restriction layers execute. No original endpoint is bound.
        args=s.core_executor_restrictions()+[sys.executable,'-B',__file__,'--inner',str(root),str(ordinal)]
        return subprocess.run(args,stdin=subprocess.DEVNULL).returncode
    assert Path.cwd()==root
    for name in ('q/c.sock',*(f'q/{p}/m.sock' for p in ('sa','sb','ra','rb'))):
        assert stat.S_ISCHR((root/name).stat().st_mode),name
    assert not (namespace.ORIGINAL/'core/data').exists()
    assert not (root/'w/bob/private').exists() and not (root/'requests/unrelated-private').exists()
    for name in (*s.LATE_ABORT_IMMUTABLE_INPUTS,*s.LATE_ABORT_APPROVAL_INPUTS):
        assert isinstance(checked_exception(lambda:(root/name).open('ab')),OSError),name
    report=public_source(s,ordinal)
    # This result is explicitly a facade response: no signed-native or BTC claim.
    put(root,'results/final-external-bob.json',dict(schema='cec-swaps-s08-command-result-v1',
        request_sha256=s.sha(root/'requests/final-external-bob.json'),
        local_request_id=authority['prior_original_abort_identity']['local_request_id'],
        command_request_sha256=authority['prior_original_abort_identity']['request_sha256_hex'],
        response=dict(status='refused' if ordinal==22 else 'observed',
            swap=dict(state='native_resolved' if ordinal==21 else 'HISTORY_NOT_READY',facade=True))))
    print(json.dumps(dict(report,status='READY_FOR_COLLECTION',ordinal=ordinal)),flush=True)
    end=time.monotonic()+6
    while not (root/'fixture-collection-complete').exists():
        assert time.monotonic()<end,'host collection handshake expired';time.sleep(.02)
    return 0


class ConnectedLifecycleTests(unittest.TestCase):
    def test_attempt_capture_mount_collection_and_teardown_lifecycle(self):
        with tempfile.TemporaryDirectory(prefix='obs-lifecycle-',dir=SOURCE/'.local') as directory:
            root=Path(directory);root.chmod(0o700)
            s=ns4.controller(22);s.ROOT=root;namespace.fixture(root,s)
            put(root,'obs2-public-source/00001.bin',b'OBS2 retained first capture')
            self.assertIn('RETAINED_BYTES_CHANGED',checked_failure(s.exact,root/'obs2-public-source/00001.bin',b'different response'))
            put(root,'results/final-external-bob.json',dict(request_sha256=s.sha(root/'requests/final-external-bob.json'),
                response=dict(status='refused',code='HISTORY_NOT_READY')))
            put(root,'core/service-view/root/results/final-external-bob.json',(root/'results/final-external-bob.json').read_bytes())
            preserved={str(path.relative_to(root)):path.read_bytes() for path in (root/'obs2-public-source/00001.bin',
                root/'results/final-external-bob.json',root/'core/service-view/root/results/final-external-bob.json',
                root/'results/approve-bob.json',root/'results/approve-carol.json')}
            captures=[];outcomes=[]
            for ordinal in (21,22):
                s,authority=configured(root,ordinal)
                put(root,s.OPERATIONAL_SELECTION,dict(facade_attempt=ordinal))
                attempt_view=s.observation_service_view()
                s.observation_directory(attempt_view)
                for name in ('requests/final-external-bob.retained','requests/final-external-bob.json','core/setup.json'):
                    put(attempt_view/'root',name,(root/name).read_bytes())
                original_mount=s.late_abort_immutable_mounts
                def immutable(mount):
                    selected=s.OPERATIONAL_RUN_ORDINAL;s.OPERATIONAL_RUN_ORDINAL=22
                    try:original_mount(mount,authority)
                    finally:s.OPERATIONAL_RUN_ORDINAL=selected
                # Legacy role authorization is replaced only by disposable DATA;
                # shared mounts, finite role metadata and both restrictions are real.
                s.OPERATIONAL_RUN_ORDINAL=5;s.OPERATIONAL_TAIL_ONLY=False
                tools=type('Tools',(),dict(TOOLS=root/'tools'))()
                with mock.patch.object(s,'late_abort_immutable_mounts',side_effect=immutable), \
                     mock.patch.object(s,'observation_service_view',return_value=attempt_view), \
                     mock.patch.object(s,'operational_selected',return_value=False), \
                     mock.patch.object(s,'core_module',return_value=tools):
                    bad_view=attempt_view.with_name('unexpected-backing-service-view');s.observation_directory(bad_view)
                    for name in ('requests/final-external-bob.retained','requests/final-external-bob.json','core/setup.json'):
                        put(bad_view/'root',name,(root/name).read_bytes())
                    put(bad_view/'root','results/approve-bob.json',b'unexpected initial approval backing')
                    with mock.patch.object(s,'observation_service_view',return_value=bad_view):
                        self.assertIn('S08_MOUNT_INPUT_UNEXPECTED_BACKING',checked_failure(s.service_mounts,
                            dict(wallet_test=dict(path='/usr/bin/true'))))
                    args,view=s.service_mounts(dict(wallet_test=dict(path='/usr/bin/true')),static_preflight=True)
                s.OPERATIONAL_RUN_ORDINAL=ordinal;s.OPERATIONAL_TAIL_ONLY=True
                put(view/'root','fixture-authority.json',s.read(root/'fixture-authority.json'))
                put(view/'root',s.OPERATIONAL_SELECTION,(root/s.OPERATIONAL_SELECTION).read_bytes())
                self.assertEqual((view/'root/results/approve-bob.json').read_bytes(),b'')
                self.assertEqual((view/'root/results/approve-carol.json').read_bytes(),b'')
                deadline=time.monotonic_ns()+3*10**9
                clock=put(root,s.OPERATIONAL_CLOCK,dict(schema=s.operational_clock_schema(),run_ordinal=ordinal,
                    boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    action_deadline_monotonic_ns=deadline,selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION)))
                identity=authority['prior_original_abort_identity']
                admission=put(root,s.observation_record_name('original-abort-admitted'),dict(run_ordinal=ordinal,
                    deadline_monotonic_ns=deadline,clock_sha256=clock['sha256_hex'],
                    selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION),request_sha256=s.sha(root/'requests/final-external-bob.json'),
                    original_client_identity=identity))
                scope=dict(run_ordinal=ordinal,selected_clock_sha256=clock['sha256_hex'],
                    selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION),request_sha256=s.sha(root/'requests/final-external-bob.json'),
                    original_client_identity=identity,deadline_monotonic_ns=deadline)
                for name in (s.OPERATIONAL_CLOCK,s.observation_record_name('original-abort-admitted')):
                    put(view/'root',name,(root/name).read_bytes())
                put(view/'root',Path(s.observation_record_name('original-abort-dispatched')).with_suffix('.used'),
                    dict(admission_sha256=admission['sha256_hex'],deadline_monotonic_ns=deadline,scope=scope))
                args += ['--unshare-net','--chdir',str(root),sys.executable,'-B',__file__,'--outer',str(root),str(ordinal)]
                phase_capture=s.base.Capture(root/'captures')
                label=f's08-command-final-external-bob-tail-r{ordinal+3}'
                process,folder=phase_capture.spawn(label,args,env=dict(PATH='/usr/bin:/bin',PYTHONDONTWRITEBYTECODE='1',
                    PYTHONPATH=str(SOURCE/'scripts')))
                try:
                    ready_deadline=time.monotonic()+12
                    while not (folder/'stdout').stat().st_size and process.poll() is None:
                        self.assertLess(time.monotonic(),ready_deadline,'namespace worker timed out')
                        time.sleep(.02)
                    line=(folder/'stdout').read_bytes().splitlines()[0:1]
                    if not line:self.fail((folder/'stderr').read_text())
                    line=line[0]
                    report=json.loads(line);self.assertEqual(report['status'],'READY_FOR_COLLECTION')
                    service=s.CoreService.__new__(s.CoreService);service.view=view
                    collection_times={};started=time.monotonic()
                    if ordinal==22:
                        current=s.Journey.__new__(s.Journey)
                        current.step=lambda *args,**kwargs:service.collect()
                        self.assertIn('ACTUAL_COMMAND_COMPLETION',checked_failure(current.command,
                            'final-external-bob',1,s.read(root/'requests/final-external-bob.json')['operation']))
                    else:
                        # Sampled Observed bytes cannot be promoted before the
                        # producing phase has actually completed successfully.
                        self.assertIn('PHASE_COMPLETION_REQUIRED',checked_failure(service.collect))
                        self.assertFalse(s.observation_result_path().exists())
                    collection_times['collection_before_teardown_seconds']=time.monotonic()-started
                    outcome=s.observation_result_path();outcomes.append(outcome)
                    if ordinal==22:
                        self.assertIn('EXACT_RETAINED_FINAL_OBSERVATION',checked_failure(current.abort_check,
                            'final-external-bob',1,s.C1_TRADE,'11'*32,'native_resolved'))
                        collected=outcome.read_bytes();before=outcome.stat()
                        started=time.monotonic();service.collect()
                        collection_times['collection_before_repeat_seconds']=time.monotonic()-started
                        self.assertEqual(outcome.read_bytes(),collected)
                        self.assertEqual(outcome.stat().st_mtime_ns,before.st_mtime_ns)
                    put(view/'root','fixture-collection-complete',b'done')
                    process.wait(timeout=12)
                    self.assertEqual(process.returncode,0,(folder/'stderr').read_text())
                    s.save(folder/'wait.json',dict(actual_exit=process.returncode,
                        completed_without_native_ready=False,timed_out=False))
                    started=time.monotonic();service.collect()
                    collection_times['collection_after_teardown_seconds']=time.monotonic()-started
                    collected=outcome.read_bytes();before=outcome.stat()
                    started=time.monotonic();service.collect()
                    collection_times['collection_after_repeat_seconds']=time.monotonic()-started
                    self.assertEqual(outcome.read_bytes(),collected)
                    self.assertEqual(outcome.stat().st_mtime_ns,before.st_mtime_ns)
                    capture=Path(report['capture_root']);captures.append(capture)
                    self.assertEqual(report['refresh_invocations'],int(ordinal==22))
                    self.assertEqual(len(list((view/'root'/capture.relative_to(root)).glob('*.bin'))),4)
                    generic=RuntimeError('GENERIC_PHASE_FRAME_FAILURE')
                    try:
                        try:raise generic
                        finally:service.collect_after_phase(generic)
                    except RuntimeError as error:self.assertIs(error,generic)
                    # Live bridge runs on the host. This fixture deliberately
                    # runs it inside both restrictions; promote its exact DATA
                    # to the normal host location for the real failure lookup.
                    s.observation_directory(capture)
                    for source in (view/'root'/capture.relative_to(root)).iterdir():
                        s.exact(capture/source.name,source.read_bytes())
                    source_cause=s.observation_source_failure()
                    self.assertIn(report['refusal'],str(source_cause))
                    raised=checked_exception(service.collect_after_phase,generic)
                    self.assertIn(report['refusal'],str(raised));self.assertIs(raised.__cause__,generic)
                    self.collection_negatives(s,service,view,outcome,report['refusal'])
                    print(json.dumps(dict(scope='OFFLINE_FACADES_NOT_FINANCIAL_EVIDENCE',ordinal=ordinal,
                        status='PASS',requests=report['requests'],capture_count=4,refresh_invocations=report['refresh_invocations'],
                        **report['timings'],**collection_times)),flush=True)
                finally:
                    phase_capture.stop()
            self.assertNotEqual(captures[0],captures[1]);self.assertNotEqual(outcomes[0],outcomes[1])
            # Each attempt's real backing directory is preserved independently.
            raw=[]
            for ordinal in (21,22):
                current,_=configured(root,ordinal)
                raw.append((current.observation_service_view()/'root'/captures[ordinal-21].relative_to(root)/'00001.bin').read_bytes())
            self.assertNotEqual(*raw)
            for name,value in preserved.items():self.assertEqual((root/name).read_bytes(),value,name)

    def collection_negatives(self,s,service,view,outcome,fetch_refusal):
        """Corrupt disposable copies only; original immutable bytes stay retained."""
        guest=view/'root/results/final-external-bob.json';original=guest.read_bytes()
        for value in (b'',b'{"changed":true}'):
            guest.write_bytes(value)
            self.assertTrue(checked_failure(service.collect))
        guest.unlink();self.assertTrue(checked_failure(service.collect))
        guest.symlink_to(outcome);self.assertTrue(checked_failure(service.collect));guest.unlink()
        guest.write_bytes(original);guest.chmod(0o600)
        dispatch=(view/'root'/s.observation_record_name('original-abort-dispatched')).with_suffix('.used')
        dispatch_raw=dispatch.read_bytes();changed=s.read(dispatch);changed['scope']['selection_sha256']='00'*32
        put(dispatch.parent,dispatch.name,changed)
        self.assertIn('DISPATCH_BINDING',checked_failure(service.collect));dispatch.write_bytes(dispatch_raw)
        self.assertIn('OUTPUT_ALREADY_PRESENT',checked_failure(s.late_abort_output_preflight,
            s.ROOT/s.observation_record_name('late-decision')))
        service.collect()
        unexpected=view/'root/results/unexpected-command.json';put(unexpected.parent,unexpected.name,dict(status='observed'))
        self.assertTrue(checked_failure(service.collect));unexpected.unlink()
        placeholder=view/'root/results/approve-bob.json';placeholder.write_bytes(b'unexpected input backing bytes')
        self.assertIn('BACKING_CHANGED',checked_failure(service.collect))
        # Reproduce the first-fetch refusal plus later collector failure with
        # real collection and teardown code. Only the disposable process is a facade.
        primary=RuntimeError('GENERIC_PHASE_FRAME_FAILURE')
        raised=checked_exception(service.collect_after_phase,primary)
        self.assertIn(fetch_refusal,str(raised))
        self.assertTrue(any('BACKING_CHANGED' in note for note in raised.__notes__))
        events=[]
        class ProcessFacade:
            stopped=False
            def poll(self):return 0 if self.stopped else None
            def wait(self,timeout):events.append('wait');self.stopped=True
        service.process=ProcessFacade()
        service.client=SimpleNamespace(rpc=lambda method:events.append(method))
        service.journey=SimpleNamespace(c1=True,intake_provider_teardown=lambda:events.append('provider-terminal'),
            capture=SimpleNamespace(stop_one=lambda process:events.append('forced-stop')))
        raised=checked_exception(service.__exit__,RuntimeError,primary,None)
        self.assertIn(fetch_refusal,str(raised));self.assertIs(raised.__cause__,primary)
        self.assertIn(fetch_refusal,service.collection_outcome['primary']['error'])
        self.assertEqual([row['stage'] for row in service.collection_outcome['secondary']],
            ['phase','collection_before_teardown','collection_after_teardown'])
        self.assertTrue(service.collection_outcome['service_stopped'])
        self.assertEqual(events,['provider-terminal','stop','wait'])


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1] in ('--outer','--inner'):
        raise SystemExit(worker(Path(sys.argv[2]),int(sys.argv[3]),sys.argv[1]=='--outer'))
    unittest.main()
