#!/usr/bin/env python3
"""Focused finite S08 policy and supervisor transport checks; no services."""
import copy
import os
import importlib.util
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPTS=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('s08_journey_tests',SCRIPTS/'swaps-s08.py')
journey=importlib.util.module_from_spec(spec)
spec.loader.exec_module(journey)

class S08ControllerTests(unittest.TestCase):

    def test_historical_subprocess_absence_distinguishes_leaders_from_reused_tids(self):
        with mock.patch.object(journey.Path,'read_text',side_effect=FileNotFoundError):
            self.assertTrue(journey.historical_owned_process_absent(661218))
        for status,absent in [
            ('Name:\tThreadPoolForeg\nTgid:\t661180\nPid:\t661218\n',True),
            ('Name:\tcurrent-process\nTgid:\t661218\nPid:\t661218\n',False),
        ]:
            with self.subTest(status=status),mock.patch.object(journey.Path,'read_text',return_value=status):
                self.assertEqual(journey.historical_owned_process_absent(661218),absent)
        self.assertFalse(journey.historical_owned_process_absent(os.getpid()))

    def test_historical_subprocess_identity_and_read_errors_fail_closed(self):
        for status in ['','Pid: 661218\n','Tgid: 661180\n','Pid: wrong\nTgid: 661180\n',
                       'Pid: 661219\nTgid: 661180\n','Pid: 661218\nTgid: 1\n',
                       'Pid: 661218\nTgid: -3\n','Pid: 661218\nTgid: 999999999999\n',
                       'Pid: 0661218\nTgid: 661180\n','Pid: 661218\nTgid: 661180\nPid: 661218\n']:
            with self.subTest(status=status),mock.patch.object(journey.Path,'read_text',return_value=status):
                self.assertFalse(journey.historical_owned_process_absent(661218))
        for error in [PermissionError('private proc'),OSError('failed read'),UnicodeError('invalid proc bytes')]:
            with self.subTest(error=type(error).__name__),mock.patch.object(journey.Path,'read_text',side_effect=error):
                self.assertFalse(journey.historical_owned_process_absent(661218))
        for pid in (True,False,1,0,-1,'661218',2**31):
            with self.subTest(pid=pid),mock.patch.object(journey.Path,'read_text',side_effect=AssertionError('invalid PID read')):
                self.assertFalse(journey.historical_owned_process_absent(pid))

    def test_c2r_stopped_inventory_accepts_only_reused_nonleader_and_keeps_socket_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def put(name,value):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
            put('native/processes.json',dict(processes=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(152)]))
            put('historical-cleanup.json',dict(scope='S08-C1',success=False,native_stop_complete=True,cleanup_overrun_seconds=0,
                owned_children=[dict(pid=661218,actual_exit=0)]))
            put(journey.C2R_FINAL_STATE,dict(stopped=dict(cleanup_file='historical-cleanup.json',
                cleanup_sha256=journey.sha(root/'historical-cleanup.json'),native_records=152,closed_ports=[]),all_recorded_owned_pids_absent=[661218]))
            original_read=Path.read_text
            for tgid in (661180,661218):
                def proc_status(path,*args,**options):
                    if path==Path('/proc/661218/status'):return f'Name:\tThreadPoolForeg\nTgid:\t{tgid}\nPid:\t661218\n'
                    if str(path).startswith('/proc/'):raise FileNotFoundError(str(path))
                    return original_read(path,*args,**options)
                with mock.patch.object(journey.Path,'read_text',autospec=True,side_effect=proc_status):
                    if tgid==661180:self.assertIn(661218,journey.c2r_stopped(root)['absent_pids'])
                    else:
                        with self.assertRaisesRegex(RuntimeError,'CURRENT_PROCESS_SOCKET_OWNERSHIP'):journey.c2r_stopped(root)
            socket_path=root/'core/service-view/root/owner-1.sock';socket_path.parent.mkdir(parents=True);socket_path.touch()
            with mock.patch.object(journey,'historical_owned_process_absent',return_value=True):
                with self.assertRaisesRegex(RuntimeError,'CURRENT_PROCESS_SOCKET_OWNERSHIP'):journey.c2r_stopped(root)



    def test_operational_executable_reuses_checked_image_and_rechecks_replacement(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(journey._OPERATIONAL_EXECUTABLE_IMAGES, clear=True):
            path=Path(directory)/'generator'
            path.write_bytes(b'checked executable');path.chmod(0o555)
            row=dict(path=str(path),sha256_hex=journey.sha(path))
            with mock.patch.object(journey,'sha',wraps=journey.sha) as digest:
                for _ in range(20):
                    self.assertEqual(journey._operational_executable_pin(row),path)
                self.assertEqual(digest.call_count,1)
                lab=journey.module('s08_reused_image_lab',SCRIPTS/'cec-lab')
                with mock.patch.object(lab,'digest',side_effect=AssertionError('duplicate executable read')):
                    self.assertEqual(lab.s08_verify_execution_image(path,row['sha256_hex']),journey.observer_file_image(path))
                replacement=path.with_name('replacement')
                replacement.write_bytes(path.read_bytes());replacement.chmod(0o555);replacement.replace(path)
                self.assertEqual(journey._operational_executable_pin(row),path)
                self.assertEqual(digest.call_count,2)
                with self.assertRaisesRegex(RuntimeError,'S08_OPERATIONAL_PIN_CHANGED'):
                    journey._operational_executable_pin(dict(row,sha256_hex='00'*32))
                self.assertEqual(digest.call_count,3)

    def test_operational_executable_refuses_changed_bytes_mode_and_path(self):
        for change in ('bytes','mode','symlink'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory, mock.patch.dict(journey._OPERATIONAL_EXECUTABLE_IMAGES, clear=True):
                path=Path(directory)/'generator'
                path.write_bytes(b'original');path.chmod(0o555)
                row=dict(path=str(path),sha256_hex=journey.sha(path))
                journey._operational_executable_pin(row)
                before=path.stat()
                if change=='bytes':
                    path.chmod(0o755);path.write_bytes(b'modified');path.chmod(0o555)
                    os.utime(path,ns=(before.st_atime_ns,before.st_mtime_ns))
                elif change=='mode':path.chmod(0o755)
                else:
                    actual=path.with_name('actual');path.rename(actual);path.symlink_to(actual)
                with self.assertRaisesRegex(RuntimeError,'S08_OPERATIONAL_'):
                    journey._operational_executable_pin(row)

    def test_operational_executable_does_not_cache_an_unstable_read(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(journey._OPERATIONAL_EXECUTABLE_IMAGES, clear=True):
            path=Path(directory)/'generator'
            path.write_bytes(b'original');path.chmod(0o555)
            row=dict(path=str(path),sha256_hex=journey.sha(path))
            digest=journey.sha
            def changing(path):
                result=digest(path);path.chmod(0o444);return result
            with mock.patch.object(journey,'sha',side_effect=changing):
                with self.assertRaisesRegex(RuntimeError,'S08_OPERATIONAL_PIN_CHANGED_DURING_READ'):
                    journey._operational_executable_pin(row)
            self.assertNotIn(path,journey._OPERATIONAL_EXECUTABLE_IMAGES)

    def test_native_ready_reobserves_busy_status_without_repeating_handover(self):
        old = (7).to_bytes(8, 'little').hex() + '11'*32
        new = (12).to_bytes(8, 'little').hex() + '22'*32
        def row(authority, ready=False):
            return dict(consensus_ready=True, financial_ready=ready, sealed=False,
                        pending_transition_id_hex=None, pending_transition_b64=None,
                        effective_authority_hex=authority)
        for crossed in (False, True):
            with self.subTest(crossed=crossed):
                samples = iter([*[row(old)]*8, None, *[row(new)]*7,
                                None, row(old if crossed else new), *[row(new)]*6,
                                *[row(new, True)]*4])
                end = time.monotonic_ns() + 300*10**9
                events = []
                def history(through):
                    self.assertNotIn('window', events)
                    events.append(('history', through))
                current = SimpleNamespace(capture=SimpleNamespace(deadline_ns=end),
                    recovery_deadline_ns=end, run=SimpleNamespace(manifest={'validators':range(4)}),
                    height=lambda:10, history=mock.Mock(side_effect=history), fee_handover=mock.Mock(),
                    fee_record=mock.Mock(),native_height_bounds=lambda:(4096,4095))
                def control(_node, kind, *, allow_status_busy):
                    self.assertEqual(kind, 'status')
                    self.assertTrue(allow_status_busy)
                    return next(samples)
                def until(action, predicate, code, *, seconds):
                    for _ in range(4):
                        result = action()
                        if predicate(result):
                            if code == 'S06_NEW_COMMON_AUTHORITY_WINDOW':
                                events.append('window')
                            return result
                    self.fail(code)
                current.fee_control, current.until = control, until
                if crossed:
                    with self.assertRaisesRegex(RuntimeError, 'S06_WINDOW_STILL_CURRENT'):
                        journey.previous.Journey.financial_ready(current, end/10**9)
                    current.fee_handover.assert_not_called()
                else:
                    journey.previous.Journey.financial_ready(current, end/10**9)
                    current.fee_handover.assert_called_once_with(range(4))
                current.history.assert_called_once_with(10)
                self.assertEqual(events, [('history', 10), 'window'])
                self.assertEqual(current.fee_height, 11)
                self.assertEqual((current.capture.deadline_ns, current.recovery_deadline_ns), (end, end))

    def test_native_ready_runs_inherited_handover_without_history_in_window(self):
        old = (7).to_bytes(8, 'little').hex() + '11'*32
        new = (12).to_bytes(8, 'little').hex() + '22'*32
        nodes = [dict(operator_id=f'v{i:03d}') for i in range(4)]
        keys = [f'{i+1:02x}'*32 for i in range(4)]
        reports = [f'report-{i}'.encode() for i in range(4)]
        acks = [f'ack-{i}'.encode() for i in range(4)]
        raw = dict(manifest=b'assembled manifest', completion=b'assembled completion')
        def row(authority, ready=False):
            return dict(consensus_ready=True, financial_ready=ready, sealed=False,
                        pending_transition_id_hex=None, pending_transition_b64=None,
                        effective_authority_hex=authority)
        for refusal,extended,window_height in ((None,False,12),('member',False,12),('reference',False,12),('authority',False,12),
                ('legacy_height',False,4097),('extended',True,4102),('extension_height',True,5121),
                ('legacy_manifest_height',False,12),('extension_manifest_height',True,4102),
                ('missing_extension',True,4102),('mismatched_extension',True,4102)):
            with self.subTest(refusal=refusal), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                new = window_height.to_bytes(8,'little').hex()+'22'*32
                current = object.__new__(journey.Journey)
                if extended:
                    selection=root/'operational-selection-test.json'
                    selection.write_text('{"component_fixture":true}')
                    # Only the final common-verifier adapter will mint this
                    # opaque type in production. This fixture tests routing.
                    token=object.__new__(journey.VerifiedOperationalExtension)
                    token._seal=journey._OPERATIONAL_EXTENSION_VERIFIED
                    token._root=root;token._selection_path=selection;token._selection_sha256=journey.sha(selection);token._permit_digest_hex='aa'*32
                    current.operational_extension=token
                    if refusal=='missing_extension':selection.unlink()
                    if refusal=='mismatched_extension':selection.write_text('{"changed":true}')
                current.native_directory = root/'native'
                current.native_directory.mkdir()
                journey.base.save(current.native_directory/'generated-public.json', dict(validators=[
                    dict(node, cec_public_key_hex=key) for node, key in zip(nodes, keys)]))
                current.run = SimpleNamespace(manifest=dict(validators=nodes), binary=lambda _: 'generator')
                end = time.monotonic_ns() + 300*10**9
                events, controls, assemblies = [], [], []
                samples = iter([*[row(old)]*8, *[row(new)]*8,
                                *[row(old if refusal == 'authority' else new, True)]*4])
                def history(through):
                    self.assertNotIn('window', events)
                    events.append(('history', through))
                def until(action, predicate, code, *, seconds):
                    result = action()
                    self.assertTrue(predicate(result), code)
                    if code == 'S06_NEW_COMMON_AUTHORITY_WINDOW':
                        events.append('window')
                    return result
                # Only subprocess output and validator I/O are doubled. The
                # inherited handover, both assembler methods and upload run.
                def assemble(_label, argv, _env, _timeout):
                    self.assertEqual(argv[1:5], ['__p5_assemble', current.native_directory, root/'history', window_height-1])
                    request = journey.base.read(argv[-2])
                    operation = request['operation']
                    assemblies.append(operation)
                    self.assertIn('window', events)
                    if operation == 'manifest':
                        self.assertEqual(request, dict(operation='manifest', reports_hex=[r.hex() for r in reports]))
                        members = [dict(cec_key_hex=key, power=1) for key in keys]
                        value = dict(manifest_hex=raw['manifest'].hex(), old_members=members,
                                     target_members=copy.deepcopy(members), target_authority=dict(effective_height=window_height))
                        if refusal == 'member': value['target_members'][0]['cec_key_hex'] = 'ff'*32
                        if refusal == 'reference': value['target_authority']['effective_height'] = 1
                        if refusal == 'legacy_manifest_height':value['target_authority']['effective_height']=4097
                        if refusal == 'extension_manifest_height':value['target_authority']['effective_height']=5122
                    else:
                        self.assertEqual(request, dict(operation='completion', manifest_hex=raw['manifest'].hex(),
                                                       acks_hex=[a.hex() for a in acks]))
                        value = dict(completion_hex=raw['completion'].hex())
                    journey.base.save(argv[-1], value)
                def control(node, kind, **fields):
                    if kind == 'status':
                        self.assertEqual(fields, dict(allow_status_busy=True))
                        return next(samples)
                    index = nodes.index(node)
                    controls.append((kind, index))
                    if kind == 'seal': return dict(report_b64=journey.base.base64.b64encode(reports[index]).decode())
                    if kind == 'upload':
                        content = raw[fields['record']]
                        self.assertEqual(fields, dict(record=fields['record'], sha256_hex=journey.base.hashlib.sha256(content).hexdigest(),
                            total_bytes=len(content), offset=0, chunk_b64=journey.base.base64.b64encode(content).decode()))
                        return dict(received_bytes=len(content))
                    self.assertIn(kind, ('install', 'release'))
                    content = raw['manifest' if kind == 'install' else 'completion']
                    self.assertEqual(fields, dict(sha256_hex=journey.base.hashlib.sha256(content).hexdigest()))
                    return dict(ack_b64=journey.base.base64.b64encode(acks[index]).decode()) if kind == 'install' else dict(released=True)
                current.capture = SimpleNamespace(deadline_ns=end, call=assemble)
                current.recovery_deadline_ns = end
                current.height, current.history, current.until = lambda:10, history, until
                current.fee_control, current.fee_record = control, mock.Mock()
                errors = dict(member='S04_HANDOVER_EXACT_ORIGINAL_FOUR', reference='S04_HANDOVER_REFERENCE',
                              authority='S06_WINDOW_STILL_CURRENT',legacy_height='S06_WINDOW_REFERENCE',extension_height='S06_WINDOW_REFERENCE',
                              legacy_manifest_height='S04_HANDOVER_REFERENCE',extension_manifest_height='S04_HANDOVER_REFERENCE',
                              missing_extension='S08_OPERATIONAL_EXTENSION_CURRENT_SELECTION_BINDING',mismatched_extension='S08_OPERATIONAL_EXTENSION_CURRENT_SELECTION_BINDING')
                with mock.patch.object(journey.base, 'ROOT', root),mock.patch.object(journey,'ROOT',root):
                    if refusal not in (None,'extended'):
                        with self.assertRaisesRegex(RuntimeError, errors[refusal]):
                            current.financial_ready(end/10**9)
                    else:
                        current.financial_ready(end/10**9)
                before_seal=refusal in ('legacy_height','extension_height','missing_extension','mismatched_extension')
                after_manifest=refusal in ('member','reference','legacy_manifest_height','extension_manifest_height')
                expected=[] if before_seal else [('seal', i) for i in range(4)]
                if not before_seal and not after_manifest:
                    expected += [(kind, i) for i in range(4) for kind in ('upload', 'install')]
                    expected += [(kind, i) for i in range(4) for kind in ('upload', 'release')]
                self.assertEqual(controls, expected)
                self.assertEqual(assemblies, [] if before_seal else ['manifest'] if after_manifest else ['manifest', 'completion'])
                self.assertEqual(events, [('history', 10), 'window'])
                self.assertEqual(current.fee_height, window_height-1)
                self.assertEqual((current.capture.deadline_ns, current.recovery_deadline_ns), (end, end))

    def test_operational_height_bounds_need_a_verified_selection_instance(self):
        current=object.__new__(journey.Journey)
        self.assertEqual(current.native_height_bounds(),(4096,4095))
        self.assertEqual(journey.native.Journey.native_height_bounds(current),(4096,4095))
        for forged in (4608,dict(maximum_height=4608,monitor_max_height=4607),object()):
            current.operational_extension=forged
            with self.assertRaisesRegex(RuntimeError,'VALIDATED_SELECTION_REQUIRED'):current.native_height_bounds()
        with self.assertRaisesRegex(RuntimeError,'COMMON_VERIFIER_REQUIRED'):journey.VerifiedOperationalExtension()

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
                with mock.patch.object(journey,'ROOT',Path(directory)):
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

    def test_executor_private_stderr_is_visible_before_terminal_and_survives_timeout_with_same_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);child=root/'stage-child'
            child.write_text("#!/usr/bin/python3\nimport glob,os,time\nos.write(2,b'PROOF_STAGE retained\\n')\nfor _ in range(200):\n p=glob.glob("+repr(str(root/'executor-stderr/*.stderr'))+")\n if p and b'PROOF_STAGE retained' in open(p[0],'rb').read():break\n time.sleep(.01)\nelse:raise AssertionError('stage was buffered until termination')\nos.write(1,b'spool-visible-before-terminal')\n")
            child.chmod(0o700)
            with mock.patch.object(journey,'ROOT',root):
                result=journey.execute_bounded_wallet(dict(path=str(child)),dict(PATH='/usr/bin:/bin',CEC_SWAPS_S08_PHASE='unit3-recovery-continue'),[],5)
                self.assertEqual(result['code'],0);self.assertEqual(journey.base64.b64decode(result['stdout']),b'spool-visible-before-terminal')
                first=next((root/'executor-stderr').glob('*.stderr'));self.assertEqual(first.stat().st_mode&0o777,0o600)
                child.write_text("#!/usr/bin/python3\nimport os,time\nos.write(2,b'TIMEOUT_STAGE retained\\n')\ntime.sleep(10)\n")
                with self.assertRaisesRegex(RuntimeError,'ORIGINAL_COMMAND_DEADLINE'):
                    journey.execute_bounded_wallet(dict(path=str(child)),dict(PATH='/usr/bin:/bin'),[],.1)
                logs=list((root/'executor-stderr').glob('*.stderr'));self.assertEqual(len(logs),2)
                self.assertTrue(any(p.read_bytes()==b'TIMEOUT_STAGE retained\n' for p in logs))
                child.write_text("#!/usr/bin/python3\nimport os\nfor _ in range(129):os.write(2,b'x'*65536)\n")
                with self.assertRaisesRegex(RuntimeError,'OUTPUT_BOUND'):
                    journey.execute_bounded_wallet(dict(path=str(child)),dict(PATH='/usr/bin:/bin'),[],5)
                self.assertTrue(all(p.stat().st_size<=8*1024*1024 for p in (root/'executor-stderr').glob('*.stderr')))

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
        lab.s08_checked_execution_image=lambda path,digest:None
        calls=[]
        def validate(value,expected):
            self.assertEqual(value,{'compiled':True});self.assertEqual(expected,{'Cargo.lock':journey.sha(root/'Cargo.lock')});calls.append('validator')
        lab.validate_profile_identity=validate
        def active():
            self.assertEqual(run._compiled_profile_identity[0],(str(generator),journey.sha(generator),None,None));calls.append('unchanged-active-gate')
        run.require_active_profile=active
        return run,lab,calls

    def test_actual_fresh_fd_query_uses_existing_validator_and_cache_contract(self):
        for checked in (False,True):
            with self.subTest(checked=checked),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);run,lab,calls=self.fake(root)
                if checked:
                    lab.s08_checked_execution_image=lambda path,digest:journey.observer_file_image(path)
                original_read=os.read;generator_reads=[]
                def counted_read(fd,size):
                    if os.readlink(f'/proc/self/fd/{fd}')==run.binary('generator'):generator_reads.append(size)
                    return original_read(fd,size)
                with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey.os,'read',side_effect=counted_read):
                    record=journey.fresh_s08_profile_handoff(run,lab)
                    if checked:self.assertEqual(generator_reads,[])
                self.assertEqual(calls,['validator','unchanged-active-gate'])
                self.assertEqual((record['rayon_threads'],record['timeout_seconds']),(2,30))
                with mock.patch.object(journey,'ROOT',root),self.assertRaises(RuntimeError):journey.fresh_s08_profile_handoff(run,lab)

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

class S08C1Tests(unittest.TestCase):
    def scaffold(self,root):
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
        save('controller-parent.json',dict(original=True,deadline_monotonic_ns=1))
        save('recovery-inputs/monitor-policy.json',dict(original=True,deadline_unix=1794260169))
        save(journey.C1_SELECTION,dict(context=dict(expected={'original':'bound'})))
        now=journey.time.monotonic_ns();unix=int(journey.time.time())
        value=dict(schema='cec-swaps-s08-c1-local-supplement-v1',root=str(root),restored_owner=str(root/'restored/bob'),
            selection_sha256=journey.sha(root/journey.C1_SELECTION),original_parent_sha256=journey.sha(root/'controller-parent.json'),
            captured_policy_sha256=journey.sha(root/'recovery-inputs/monitor-policy.json'),
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=now,
            deadline_monotonic_ns=now+7200*10**9,action_deadline_monotonic_ns=now+6600*10**9,
            start_unix=unix,deadline_unix=unix+7200,action_deadline_unix=unix+6600,
            budget_seconds=7200,cleanup_reserve_seconds=600,trade_id=journey.C1_TRADE,command_id=journey.C1_COMMAND,
            native_command_id=journey.C1_NATIVE_COMMAND,maximum_height=4096,monitor_max_height=4095,max_ticks=64,prior_ticks=3,
            expected={'original':'bound'})
        return save,value

    def test_finite_boot_bound_parent_and_expected_originals(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root)
            now=value['started_monotonic_ns'];unix=value['start_unix'];boot=value['boot_id']
            self.assertEqual(journey.validate_c1_supplement(value,now,unix,boot,root),
                (value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']))
            for field,changed in [('boot_id','crossed-boot'),('root',str(root/'other')),('command_id','00'*16),
                ('original_parent_sha256','00'*32),('captured_policy_sha256','00'*32),('selection_sha256','00'*32),
                ('deadline_monotonic_ns',value['deadline_monotonic_ns']+1),('action_deadline_monotonic_ns',value['deadline_monotonic_ns']),
                ('deadline_unix',value['deadline_unix']+1),('max_ticks',65),('prior_ticks',0),('monitor_max_height',4096),
                ('expected',{'original':'crossed'})]:
                with self.subTest(field=field),self.assertRaises(RuntimeError):
                    altered=copy.deepcopy(value);altered[field]=changed
                    journey.validate_c1_supplement(altered,now,unix,boot,root)
            for at,wall in [(value['action_deadline_monotonic_ns'],unix+6600),(now-1,unix),
                            (now+10*10**9,unix),(now,unix+6600)]:
                with self.subTest(at=at,wall=wall),self.assertRaises(RuntimeError):
                    journey.validate_c1_supplement(value,at,wall,boot,root)

    def test_consumption_is_no_clobber_and_original_parent_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root)
            selected=dict(context=dict(stopped={'native_records':72},expected=value['expected']))
            save(journey.C1_SELECTION,dict(context=dict(expected=value['expected'])))
            before=(root/'controller-parent.json').read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_selection',return_value=selected),\
                 mock.patch.object(journey,'c1_stopped',return_value=selected['context']['stopped']):
                first=journey.start_c1(selected)
                self.assertTrue((root/journey.C1_SUPPLEMENT).is_file())
                with self.assertRaises(RuntimeError):journey.start_c1(selected)
                self.assertEqual(journey.read(root/journey.C1_SUPPLEMENT),first)
            self.assertEqual((root/'controller-parent.json').read_bytes(),before)

    def test_only_final_72_record_cleanup_is_accepted_and_checked_now(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root)
            rows=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(72)]
            save('native/processes.json',dict(processes=rows))
            save(journey.C1_CLEANUP,dict(native_stop_complete=True,cleanup_overrun_seconds=0,owned_children=[]))
            save('monitor-final-stale-sockets-cleanup.json',dict(status='PASS',process_cleanup=journey.C1_CLEANUP,
                unlinked_only_dead_owned_sockets=True,wallet_history_unchanged=True,verified_removed_socket_inodes=[]))
            self.assertEqual(journey.c1_stopped(root)['native_records'],72)
            for count in (56,64,71,73):
                save('native/processes.json',dict(processes=rows[:count] if count<72 else rows+[rows[0]]))
                with self.subTest(count=count),self.assertRaises(RuntimeError):journey.c1_stopped(root)
            rows[0]['pid']=journey.os.getpid();save('native/processes.json',dict(processes=rows))
            with self.assertRaises(RuntimeError):journey.c1_stopped(root)

    def test_parent_propagates_to_core_executor_and_phase_ready_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root);save(journey.C1_SUPPLEMENT,value)
            captures=[]
            class Capture:
                deadline_ns=value['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**kwargs):
                    captures.append((env,kwargs));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS')
                    return folder
            with mock.patch.object(journey,'ROOT',root):
                selected=journey.selected_service_parent()
                manifest=dict(deadline_monotonic_ns=selected['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.C1_SUPPLEMENT))
                journey.require_service_selection(manifest)
                bad=dict(manifest,deadline_monotonic_ns=1)
                with self.assertRaises(RuntimeError):journey.require_service_selection(bad)
                journey.phase(Capture(),dict(wallet_test=dict(path='/selected/fixture')),'monitor-tick',native_ready=lambda _:None)
                env,kwargs=captures[0]
                self.assertEqual(env['CEC_SWAPS_S08_C1_SUPPLEMENT'],str(root/journey.C1_SUPPLEMENT))
                self.assertEqual(int(env['CEC_NAM_PHASE_DEADLINE_NS']),value['action_deadline_monotonic_ns'])
                self.assertEqual(kwargs['native_ready_deadline_ns'],value['action_deadline_monotonic_ns'])
                journey.require_c1_env(env)
                with self.assertRaises(RuntimeError):journey.require_c1_env({})
                altered=dict(env,CEC_SWAPS_S08_C1_SUPPLEMENT=str(root/'old-grant.json'))
                with self.assertRaises(RuntimeError):journey.require_c1_env(altered)

    def test_original_tail_requests_cannot_issue_new_claim_or_external_funds(self):
        request=dict(owner=1,operation=dict(op='external',trade_id_hex=journey.C1_TRADE,operation=dict(operation='abort')))
        journey.require_c1_request('command',request)
        for op in ('fund','claim','protective_claim','refund','continue','monitor_enroll'):
            with self.subTest(op=op),self.assertRaises(RuntimeError):
                journey.require_c1_request('command',dict(owner=1,operation=dict(op=op)))
        for external in ('prepare_bitcoin','sign_bitcoin','submit'):
            altered=copy.deepcopy(request);altered['operation']['operation']['operation']=external
            with self.subTest(external=external),self.assertRaises(RuntimeError):journey.require_c1_request('command',altered)
        onward=dict(label='native-onward',owner=1,recipient=0,asset_hex=journey.CEC,amount=39,fee=1)
        journey.require_c1_request('transfer',onward)
        for field,val in [('amount',40),('fee',2),('recipient',2),('label','another')]:
            with self.subTest(field=field),self.assertRaises(RuntimeError):journey.require_c1_request('transfer',dict(onward,**{field:val}))

    def test_retry_uses_same_consumed_grant_and_cannot_renew_or_repeat_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root);save(journey.C1_SUPPLEMENT,value)
            save('native/processes.json',dict(processes=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(80)]))
            save('cleanup-c1.json',dict(scope='S08-C1',cleanup_finished_monotonic_ns=value['started_monotonic_ns'],
                native_stop_complete=True,success=False,cleanup_overrun_seconds=0,original_parent_deadline_ns=value['deadline_monotonic_ns'],owned_children=[]))
            selected={};before=(root/journey.C1_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_selection',return_value=selected):
                self.assertEqual(journey.retry_c1(selected),value)
                with self.assertRaises(RuntimeError):journey.retry_c1(selected)
            self.assertEqual((root/journey.C1_SUPPLEMENT).read_bytes(),before)

    def test_service_namespace_exposes_only_selected_authorization_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,value=self.scaffold(root);save(journey.C1_SUPPLEMENT,value)
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):
                save(name,{})
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'public-bound-record')
                return path
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','roles/wallet_test'):file(name)
            # These original private actors exist but must not enter the view.
            file('w/bob/private');file('w/carol/private');file('original-note-selection.json')
            roles=dict(wallet_test=dict(path=str(root/'roles/wallet_test'),sha256_hex=journey.sha(root/'roles/wallet_test')))
            core=type('Core',(),dict(TOOLS=root/'tools'))()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'core_module',return_value=core):
                args,view=journey.service_mounts(roles)
                selected=journey.read(view/'control/selection.json')
                self.assertEqual(selected['deadline_monotonic_ns'],value['action_deadline_monotonic_ns'])
                self.assertEqual(selected['parent_sha256'],journey.sha(root/journey.C1_SUPPLEMENT))
                for name in (journey.C1_SELECTION,journey.C1_SUPPLEMENT,'controller-parent.json'):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                self.assertIn('--unshare-pid',args)
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                self.assertFalse((view/'root/original-note-selection.json').exists())
                self.assertFalse((view/'root/w').exists())

    def test_completed_tail_reuses_carol_receipts_and_only_dispatches_restored_bob(self):
        for continuation in (True,False,'c2','c2r','startup-reissue','unit3','unit4','unit4-completion','postproof','protected','operational'):
            with self.subTest(c1=continuation),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);(root/'results').mkdir()
                def save(name,value):
                    path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
                fund,claim='11'*32,'22'*32;witness=bytes(range(32));block=dict(height=242,hash='claim-block')
                charge=dict(block=block,paid=1000,principal_vout=0,transaction=list(bytes.fromhex(claim)),wtxid=list(witness))
                checked=dict(block=block,paid=1000,path='Claim',principal_sats=1000000,outpoint=claim+':0',
                    transaction=list(bytes.fromhex(claim)),wtxid=list(witness))
                accounting=lambda position:[dict(canonical_paid=1000 if n==position else 0,unresolved_reserved=0) for n in range(3)]
                carol=dict(trade_id_hex=journey.C1_TRADE,backend='bitcoin',accounting=accounting(1),
                    attempt_ids_hex=['original-attempt'],checked_delivery=checked)
                query=dict(carol,canonical_charge=charge);query.pop('checked_delivery')
                save('results/external-claim-delivery.json',dict(response=dict(status='observed',error_code=None,swap=carol)))
                save('results/external-claim-query-0.json',dict(response=dict(status='observed',error_code=None,swap=query)))
                save('results/external-terminal-external-claim.json',dict(owner=2,action='Claim',attempt_id_hex='original-attempt',
                    transaction_id_hex=claim,canonical_charge=charge,checked_delivery=checked))
                save('results/external-terminal-external-fund.json',dict(owner=1,action='Fund',transaction_id_hex=fund,
                    canonical_charge=dict(block=dict(height=158,hash='fund-block'),paid=1000,principal_vout=0,
                        transaction=list(bytes.fromhex(fund)),wtxid=list(witness)),
                    checked_delivery=dict(block=dict(height=158,hash='fund-block'),paid=1000,path=None,principal_sats=1000000,
                        outpoint=fund+':0',transaction=list(bytes.fromhex(fund)),wtxid=list(witness))))
                save('monitor-completion.json',dict(status='PASS',duplicate_tick_same_original=True,
                    controller_injected_preimage=False,transaction_id_hex='native-claim',same_original_continue=True,initial_monitor_admission_repeated=False,recovered_marked_original=True,startup_reissued_original=True,unknown_reissued_original=True,unit4_reissued_original=True,ordinary_retained_outbox_continue=True,protected_original_continue=True,original_command_id=journey.C1_COMMAND,no_new_proof_recovery=True,operational_original_continue=True,time_owner_decision_sha256='0b'*32))
                selected=dict(time_owner_decision_sha256='0b'*32,context=dict(retained_files={name:journey.sha(root/name) for name in
                    ('results/external-claim-delivery.json','results/external-claim-query-0.json')}))
                calls=[]
                class Core:
                    def refresh(self):calls.append('fresh-core')
                    def rpc(self,operation,args):
                        calls.append((operation,tuple(args)))
                        if operation=='getblockhash':return 'claim-block' if args[0]=='242' else 'fund-block'
                        if operation=='gettxout':return dict(confirmations=10,value=100000,scriptPubKey=dict(hex='bob-script'))
                        self.assert_operation(operation)
                        if args[0]=='fixture-origin':return dict(txid='fixture-origin',confirmations=10,vout=[dict(value=3000000)])
                        if args[0] in ('fund-input','claim-fee','reserve'):
                            return dict(txid=args[0],hex=args[0]+'-raw',confirmations=10,
                                vin=[dict(txid='fixture-origin',vout=0)],
                                vout=[dict(n=0,value=1010000 if args[0]=='fund-input' else 100000,
                                    scriptPubKey=dict(hex='carol-script' if args[0]=='claim-fee' else 'bob-script'))])
                        is_claim=args[0]==claim
                        return dict(confirmations=10,txid=args[0],hash=witness[::-1].hex(),
                            blockhash='claim-block' if is_claim else 'fund-block',vsize=200,
                            vin=[dict(txid=fund,vout=0),dict(txid='claim-fee',vout=0)] if is_claim else [dict(txid='fund-input',vout=0)],
                            vout=[dict(value=1000000,scriptPubKey=dict(hex='carol-script')),
                                  dict(value=99000 if is_claim else 9000,scriptPubKey=dict(hex='carol-script' if is_claim else 'bob-script'))])
                    def assert_operation(self,operation):
                        if operation!='getrawtransaction':raise AssertionError(operation)
                value=object.__new__(journey.Journey);value.c1=continuation;value.post_activation_correction=False
                value.c2={'selected':'C2'} if continuation in ('c2','c2r','startup-reissue','unit3','unit4','unit4-completion','postproof','protected') else None
                value.c2r={'selected':'C2R'} if continuation in ('c2r','startup-reissue','unit3','unit4','unit4-completion','postproof','protected') else None
                value.startup_reissue={'selected':'explicit-new-startup-child'} if continuation in ('startup-reissue','unit3','unit4','unit4-completion','postproof','protected') else None
                value.unit3={'selected':'explicit-final-unknown-amendment','time_owner_decision_sha256':'0b'*32} if continuation in ('unit3','unit4','unit4-completion','postproof','protected') else None
                value.unit4=continuation in ('unit4','unit4-completion','postproof','protected')
                value.unit4_completion=continuation in ('unit4-completion','postproof','protected')
                value.postproof=selected if continuation in ('postproof','protected') else None
                value.protected_claim=selected if continuation=='protected' else None
                value.operational_extension=object() if continuation=='operational' else None
                value.require_operational_headroom=lambda:calls.append('operational-headroom')
                value.require_postproof_headroom=lambda:calls.append('postproof-headroom')
                value.core=Core();value.btc=type('BTC',(),dict(sats=staticmethod(int)))();value.plan=journey.default_plan()
                value.require_c1_tail_headroom=lambda:calls.append('headroom')
                value.require_c2_tail_headroom=lambda:calls.append('c2-headroom')
                value.require_c2r_tail_headroom=lambda:calls.append('c2r-headroom')
                value.require_startup_reissue_tail_headroom=lambda:calls.append('startup-reissue-headroom')
                value.step=lambda name,**kwargs:calls.append((name,kwargs))
                value.included=lambda tx:calls.append(('included',tx))
                def payout(label,owner,tx,asset,amount):
                    self.assertEqual((label,owner,tx,asset,amount),('native-payout',1,'native-claim',journey.CEC,40))
                    return 'exact-claim-payout'
                value.payout=payout
                def transfer(note):
                    self.assertEqual(note,'exact-claim-payout')
                    return 'native-onward',[dict(height=500,balances={journey.CEC:29}),dict(height=500,balances={journey.CEC:1039})]
                value.transfer=transfer
                value.snapshot=lambda *args,**kwargs:[dict(height=500,balances={journey.CEC:29})]
                backing=dict(native_funding_transaction_id_hex='native-fund',native_escrow_commitment_hex='C',native_consumption_hex='N')
                def abort(label,owner,trade,funding,decision,actual_backing,consumed_by):
                    calls.append(('owner-command',owner))
                    self.assertEqual((trade,funding,decision,actual_backing,consumed_by),
                        (journey.C1_TRADE,'native-fund','native_resolved',backing,'native-claim'))
                    return dict(accounting=accounting(1 if owner==2 else 0)),backing
                value.abort_check=abort;value.history=lambda height:calls.append(('history',height))
                setup=dict(fee_satoshis=dict(Fund=1000,Claim=1000),policy=dict(minimum_sat_vbyte=1,refund_fee_reserve='reserve:0',claim_fee_reserve='claim-fee:0'),
                    actors=dict(bob=dict(script='bob-script'),carol=dict(script='carol-script')),
                    coins={kind:dict(parent=tx+'-raw',vout=0) for kind,tx in
                        [('bob_funding','fund-input'),('bob_refund_fee','reserve'),('carol_claim_fee','claim-fee')]},
                    setup_transactions=[dict(kind=kind,transaction=tx,parent_hex=tx+'-raw',vout=0,satoshis=amount) for kind,tx,amount in
                        [('bob_funding','fund-input',1010000),('bob_refund_fee','reserve',100000),('carol_claim_fee','claim-fee',100000)]])
                with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_selection',return_value=selected),mock.patch.object(journey,'load_retained_completion_preflight',return_value=dict(transaction_id_hex='native-claim')),mock.patch.object(journey,'load_protected_claim_query',return_value=dict(transaction_id_hex='native-claim')),mock.patch.object(journey,'load_operational_query',return_value=dict(transaction_id_hex='native-claim')):
                    value.finish_activated_monitor_tail(setup,journey.C1_TRADE,'native-fund',{},backing,{}, {},
                        dict(elapsed_seconds=54),journey.time.monotonic_ns())
                owners=[call[1] for call in calls if isinstance(call,tuple) and call[0]=='owner-command']
                self.assertEqual(owners,[1] if continuation else [2,1])
                if continuation=='operational':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='operational-extension-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('protected-claim-continue','monitor-tick','completion-continue','unit4-recovery-continue') for call in calls))
                if continuation=='protected':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='protected-claim-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('retained-completion-continue','unit4-recovery-continue','monitor-tick') for call in calls))
                if continuation=='postproof':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='retained-completion-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('unit4-recovery-continue','unit4-recovery-preflight','monitor-tick') for call in calls))
                if continuation in ('unit4','unit4-completion'):
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='unit4-recovery-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('unit3-recovery-continue','startup-reissue-continue','monitor-tick','completion-continue') for call in calls))
                if continuation=='unit3':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='unit3-recovery-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('startup-reissue-continue','monitor-tick','completion-continue','c2r-recovery-continue') for call in calls))
                if continuation=='startup-reissue':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='startup-reissue-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('monitor-tick','completion-continue','c2r-recovery-continue') for call in calls))
                if continuation=='c2r':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='c2r-recovery-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0] in ('monitor-tick','completion-continue') for call in calls))
                if continuation=='c2':
                    self.assertTrue(any(isinstance(call,tuple) and call[0]=='completion-continue' for call in calls))
                    self.assertFalse(any(isinstance(call,tuple) and call[0]=='monitor-tick' for call in calls))
                output=journey.read(root/'external-accounting.json')
                self.assertEqual(output['transactions']['Claim']['transaction_id'],claim)
                self.assertEqual(output['transactions']['Claim']['principal_satoshis'],1000000)
                self.assertEqual(output['transactions']['Claim']['actual_fee_satoshis'],1000)
                if continuation=='operational':
                    original_rpc=value.core.rpc
                    for mutation in ('fund_wtxid','saved_block','fund_change','claim_input','fixture_parent','refund_reserve'):
                        def changed_rpc(method,args):
                            observed=copy.deepcopy(original_rpc(method,args))
                            if method=='getrawtransaction' and args[0]==fund:
                                if mutation=='fund_wtxid':observed['hash']='ff'*32
                                elif mutation=='saved_block':observed['blockhash']='different-block'
                                elif mutation=='fund_change':observed['vout'][1]['scriptPubKey']['hex']='other-owner'
                            if method=='getrawtransaction' and args[0]==claim and mutation=='claim_input':observed['vin'][1]['txid']='reserve'
                            if method=='getrawtransaction' and args[0]=='fund-input' and mutation=='fixture_parent':observed['hex']='replaced-parent'
                            if method=='gettxout' and mutation=='refund_reserve':observed['value']=99999
                            return observed
                        with self.subTest(accounting_mutation=mutation),mock.patch.object(journey,'ROOT',root),mock.patch.object(value.core,'rpc',side_effect=changed_rpc):
                            with self.assertRaises(RuntimeError):value.check_external_accounting(setup,output['external'])
                self.assertEqual([r['canonical_paid'] for r in output['external']['carol']['accounting']],[0,1000,0])
                self.assertIn(('getrawtransaction',(claim,'true')),calls)
                scope=journey.read(root/'recovery-metrics.json')['restore_interval_scope']
                self.assertEqual(scope,'current continuation monitor interval' if continuation else 'restore through monitor')
                if continuation:
                    self.assertIn('retained completed Carol Claim',output['external']['carol']['perspective']['scope'])
                    self.assertIn('current restored Bob',output['external']['bob']['perspective']['scope'])
                    # Even newly selected receipt bytes cannot change the original exact payout.
                    bad=copy.deepcopy(carol);bad['checked_delivery']['principal_sats']=999999
                    save('results/external-claim-delivery.json',dict(response=dict(status='observed',swap=bad)))
                    selected['context']['retained_files']['results/external-claim-delivery.json']=journey.sha(root/'results/external-claim-delivery.json')
                    with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_selection',return_value=selected),mock.patch.object(journey,'load_retained_completion_preflight',return_value=dict(transaction_id_hex='native-claim')),mock.patch.object(journey,'load_protected_claim_query',return_value=dict(transaction_id_hex='native-claim')):
                        with self.assertRaises(RuntimeError):value.retained_c1_carol_claim(journey.C1_TRADE)

    def execution_scaffold(self,root):
        save,supplement=self.scaffold(root)
        def pin(name):return dict(path=str(root/'objects'/name),sha256_hex=name)
        prior_roles={name:pin(name) for name in journey.WORKERS|{'helper'}}
        prior_roles['verifier']=pin(journey.C1_AUDITOR_SHA)
        prior=dict(context=dict(expected=supplement['expected']),roles=prior_roles)
        save(journey.C1_SELECTION,prior)
        supplement['selection_sha256']=journey.sha(root/journey.C1_SELECTION)
        save(journey.C1_SUPPLEMENT,supplement)
        save('runtime.json',dict(original=True));save('native/manifest.json',dict(original=True))
        epoch_path=root/journey.C1_EPOCH;epoch_path.parent.mkdir(parents=True,exist_ok=True)
        epoch_path.write_bytes(b'PNDR-NATIVE-ENROLLED-v1\n'+b'p'*32+(2).to_bytes(8,'big')+b's'*32+bytes(80)+bytes.fromhex(journey.C1_PRIMARY_SHA))
        epoch_sha=journey.sha(root/journey.C1_EPOCH)
        roles=copy.deepcopy(prior_roles);roles['wallet_test']=pin('corrected-sdk');roles['verifier']=pin(journey.C1_PRIMARY_SHA)
        roles['supplemental_verifier']=prior_roles['verifier']
        value=dict(schema='cec-swaps-s08-c1-execution-correction-v1',root=str(root),
            original_selection_sha256=journey.sha(root/journey.C1_SELECTION),supplement_sha256=journey.sha(root/journey.C1_SUPPLEMENT),
            original_runtime_sha256=journey.sha(root/'runtime.json'),native_manifest_sha256=journey.sha(root/'native/manifest.json'),
            context=dict(epoch_record_path=journey.C1_EPOCH,epoch_record_sha256=epoch_sha,
                epoch_identity_sha256=journey.c1_epoch_identity(epoch_path),retained_files={},stopped=dict(native_records=80)),
            runtime_build='unchanged-runtime',worker_build='corrected-sdk-build',roles=roles,supplemental_verifier=prior_roles['verifier'])
        return save,supplement,prior,value,epoch_sha

    def test_execution_correction_preserves_epoch_primary_and_requires_exact_supplemental(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,supplement,prior,value,epoch_sha=self.execution_scaffold(root)
            originals={name:(root/name).read_bytes() for name in (journey.C1_SELECTION,journey.C1_SUPPLEMENT,journey.C1_EPOCH)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C1_EPOCH_SHA',epoch_sha):
                journey.validate_c1_execution(value)
                for field in ('original_selection_sha256','supplement_sha256','original_runtime_sha256','native_manifest_sha256'):
                    bad=copy.deepcopy(value);bad[field]='crossed'
                    with self.subTest(field=field),self.assertRaises(RuntimeError):journey.validate_c1_execution(bad)
                for role,pin in [('verifier',prior['roles']['verifier']),('supplemental_verifier',value['roles']['verifier']),
                                 ('wallet_test',prior['roles']['wallet_test']),('provider',value['roles']['wallet_test'])]:
                    bad=copy.deepcopy(value);bad['roles'][role]=pin
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.validate_c1_execution(bad)
                bad=copy.deepcopy(value);del bad['roles']['supplemental_verifier']
                with self.assertRaises(RuntimeError):journey.validate_c1_execution(bad)
                for name,raw in originals.items():self.assertEqual((root/name).read_bytes(),raw)
                save(journey.C1_EPOCH,dict(epoch='changed'))
                with self.assertRaises(RuntimeError):journey.validate_c1_execution(value)

    def test_execution_epoch_identity_allows_only_live_floor_progress_after_consumption(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,supplement,prior,value,epoch_sha=self.execution_scaffold(root)
            save(journey.C1_EXECUTION,value)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C1_EPOCH_SHA',epoch_sha),\
                 mock.patch.object(journey,'c1_execution_stopped',return_value=value['context']['stopped']):
                journey.consume_c1_execution(value)
                path=root/journey.C1_EPOCH;raw=bytearray(path.read_bytes());at=len(b'PNDR-NATIVE-ENROLLED-v1\n')+72
                raw[at:at+8]=(1).to_bytes(8,'big');raw[at+8:at+40]=b'c'*32;path.write_bytes(raw)
                journey.validate_c1_execution(value,require_consumed=True)
                journey.c1_execution_selection()
                raw[-1]^=1;path.write_bytes(raw)
                with self.assertRaises(RuntimeError):journey.validate_c1_execution(value,require_consumed=True)

    def test_execution_consumes_once_under_original_clock_and_propagates_service_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,supplement,prior,value,epoch_sha=self.execution_scaffold(root)
            save(journey.C1_EXECUTION,value)
            marker_before=(root/journey.C1_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C1_EPOCH_SHA',epoch_sha),\
                 mock.patch.object(journey,'c1_execution_selection',return_value=value),\
                 mock.patch.object(journey,'c1_execution_stopped',return_value=value['context']['stopped']):
                journey.consume_c1_execution(value)
                with self.assertRaises(RuntimeError):journey.consume_c1_execution(value)
                journey.validate_c1_execution(value,require_consumed=True)
                manifest=dict(deadline_monotonic_ns=supplement['action_deadline_monotonic_ns'],
                    parent_sha256=journey.sha(root/journey.C1_SUPPLEMENT),execution_correction_sha256=journey.sha(root/journey.C1_EXECUTION))
                journey.require_service_selection(manifest)
                env=dict(CEC_SWAPS_S08_C1_SUPPLEMENT=str(root/journey.C1_SUPPLEMENT),
                    CEC_SWAPS_S08_C1_EXECUTION_CORRECTION=str(root/journey.C1_EXECUTION))
                journey.require_c1_env(env)
                for changed in ({**env,'CEC_SWAPS_S08_C1_EXECUTION_CORRECTION':str(root/'other')},
                                {'CEC_SWAPS_S08_C1_SUPPLEMENT':str(root/journey.C1_SUPPLEMENT)}):
                    with self.assertRaises(RuntimeError):journey.require_c1_env(changed)
                manifest['execution_correction_sha256']='crossed'
                with self.assertRaises(RuntimeError):journey.require_service_selection(manifest)
                used=journey.read(root/journey.C1_EXECUTION_CONSUMED);used['deadline_monotonic_ns']+=1
                save(journey.C1_EXECUTION_CONSUMED,used)
                with self.assertRaises(RuntimeError):journey.validate_c1_execution(value,require_consumed=True)
            self.assertEqual((root/journey.C1_SUPPLEMENT).read_bytes(),marker_before)

    def test_execution_build_changes_only_sdk_and_restores_epoch_primary(self):
        original_workers=dict(roles={name:dict(sha256=name) for name in journey.WORKERS})
        original_workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
        original=dict(workers=original_workers)
        runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME})
        prior=copy.deepcopy(original_workers);prior['roles']['verifier']=dict(sha256=journey.C1_AUDITOR_SHA)
        current=copy.deepcopy(original_workers);current['roles']['wallet_test']=dict(sha256='corrected-sdk')
        supplemental=dict(path='/objects/'+journey.C1_AUDITOR_SHA,sha256_hex=journey.C1_AUDITOR_SHA)
        journey.require_c1_execution_roles(original,runtime,prior,runtime,current,supplemental)
        for name in journey.WORKERS-{'wallet_test','verifier'}:
            altered=copy.deepcopy(current);altered['roles'][name]=dict(sha256='changed')
            with self.subTest(role=name),self.assertRaises(RuntimeError):
                journey.require_c1_execution_roles(original,runtime,prior,runtime,altered,supplemental)
        for name in journey.RUNTIME:
            altered=copy.deepcopy(runtime);altered['roles'][name]=dict(sha256='changed')
            with self.subTest(runtime=name),self.assertRaises(RuntimeError):
                journey.require_c1_execution_roles(original,runtime,prior,altered,current,supplemental)

    def test_execution_service_mounts_both_pinned_auditors_and_only_narrow_correction_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,supplement,prior,value,epoch_sha=self.execution_scaffold(root)
            save(journey.C1_EXECUTION,value)
            save(journey.C1_EXECUTION_CONSUMED,dict(schema='cec-swaps-s08-c1-execution-started-v1',
                correction_sha256=journey.sha(root/journey.C1_EXECUTION),original_selection_sha256=value['original_selection_sha256'],
                supplement_sha256=value['supplement_sha256'],current_stopped_verification=dict(native_records=80),
                **{key:supplement[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')}))
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'bounded-fixture');return path
            for role in value['roles'].values():file(Path(role['path']).relative_to(root))
            for name in ('owners.json','limits.json','original-owner-offline.json'):save(name,{})
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind'):file(name)
            core=type('Core',(),dict(TOOLS=root/'tools'))()
            originals={name:(root/name).read_bytes() for name in (journey.C1_SELECTION,journey.C1_SUPPLEMENT,journey.C1_EPOCH)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C1_EPOCH_SHA',epoch_sha),\
                 mock.patch.object(journey,'core_module',return_value=core):
                args,view=journey.service_mounts(value['roles'])
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                self.assertEqual(manifest['deadline_monotonic_ns'],supplement['action_deadline_monotonic_ns'])
                self.assertEqual(manifest['execution_correction_sha256'],journey.sha(root/journey.C1_EXECUTION))
                for name in (journey.C1_EXECUTION,journey.C1_EXECUTION_CONSUMED):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                for name in ('verifier','supplemental_verifier'):self.assertIn(value['roles'][name]['path'],args)
                for forbidden in ('w/bob','w/carol','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                self.assertFalse((view/'root/w').exists())
            for name,raw in originals.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_authority_correction_keeps_prior_records_clock_and_primary(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,parent,prior,execution,epoch_sha=self.execution_scaffold(root)
            save(journey.C1_EXECUTION,execution)
            save(journey.C1_EXECUTION_CONSUMED,dict(schema='cec-swaps-s08-c1-execution-started-v1',
                correction_sha256=journey.sha(root/journey.C1_EXECUTION),original_selection_sha256=execution['original_selection_sha256'],
                supplement_sha256=execution['supplement_sha256'],current_stopped_verification=dict(native_records=80),
                **{key:parent[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')}))
            roles=copy.deepcopy(execution['roles'])
            roles['wallet_test']=dict(path='/objects/current-sdk',sha256_hex='current-sdk')
            roles['supplemental_verifier']=dict(path='/objects/current-auditor',sha256_hex='current-auditor')
            value=dict(schema='cec-swaps-s08-c1-authority-correction-v1',root=str(root),
                **{key:execution[key] for key in ('original_selection_sha256','supplement_sha256','original_runtime_sha256','native_manifest_sha256')},
                execution_correction_sha256=journey.sha(root/journey.C1_EXECUTION),execution_consumed_sha256=journey.sha(root/journey.C1_EXECUTION_CONSUMED),
                context=dict(epoch_identity_sha256=execution['context']['epoch_identity_sha256'],retained_files={},stopped=dict(native_records=88)),
                roles=roles,supplemental_verifier=roles['supplemental_verifier'])
            save(journey.C1_AUTHORITY,value)
            original_bytes={name:(root/name).read_bytes() for name in (journey.C1_SELECTION,journey.C1_SUPPLEMENT,journey.C1_EXECUTION,journey.C1_EXECUTION_CONSUMED)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C1_EPOCH_SHA',epoch_sha),\
                 mock.patch.object(journey,'c1_authority_selection',return_value=value),\
                 mock.patch.object(journey,'c1_authority_stopped',return_value=value['context']['stopped']):
                journey.validate_c1_authority(value);journey.consume_c1_authority(value)
                journey.validate_c1_authority(value,require_consumed=True)
                with self.assertRaises(RuntimeError):journey.consume_c1_authority(value)
                for field in ('execution_correction_sha256','execution_consumed_sha256','supplement_sha256'):
                    bad=copy.deepcopy(value);bad[field]='crossed'
                    with self.subTest(field=field),self.assertRaises(RuntimeError):journey.validate_c1_authority(bad)
                for role in ('verifier','provider'):
                    bad=copy.deepcopy(value);bad['roles'][role]=roles['wallet_test']
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.validate_c1_authority(bad)
                env=dict(CEC_SWAPS_S08_C1_SUPPLEMENT=str(root/journey.C1_SUPPLEMENT),
                    CEC_SWAPS_S08_C1_EXECUTION_CORRECTION=str(root/journey.C1_EXECUTION),CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION=str(root/journey.C1_AUTHORITY))
                journey.require_c1_env(env)
                env['CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION']=str(root/'crossed')
                with self.assertRaises(RuntimeError):journey.require_c1_env(env)
            for name,raw in original_bytes.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_authority_build_only_changes_wallet_sdk_and_current_auditor(self):
        runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME})
        workers=dict(roles={name:dict(sha256=name) for name in journey.WORKERS})
        workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
        changed_runtime=copy.deepcopy(runtime);changed_runtime['roles']['wallet']=dict(sha256='current-cli')
        changed_workers=copy.deepcopy(workers);changed_workers['roles']['wallet_test']=dict(sha256='current-sdk')
        journey.require_c1_authority_roles(runtime,workers,changed_runtime,changed_workers)
        for role in journey.WORKERS-{'wallet_test'}:
            bad=copy.deepcopy(changed_workers);bad['roles'][role]=dict(sha256='crossed')
            with self.subTest(role=role),self.assertRaises(RuntimeError):journey.require_c1_authority_roles(runtime,workers,changed_runtime,bad)
        with self.assertRaises(RuntimeError):journey.require_c1_authority_roles(runtime,workers,runtime,changed_workers)

    def test_authority_forecast_uses_selected_s07_timings_and_refuses_insufficient_headroom(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,parent=self.scaffold(root);save(journey.C1_SUPPLEMENT,parent)
            save('clock-origin.json',dict(unix_seconds=int(journey.time.time())))
            save('limits.json',dict(funded_seconds=604800))
            value=object.__new__(journey.Journey);value.c1_authority=dict(context=dict(remaining_forecast=dict(total_seconds=3600,cleanup_seconds=600,action_seconds=3000)));value.total_deadline_ns=parent['deadline_monotonic_ns']
            value.height=lambda:400
            with mock.patch.object(journey,'ROOT',root):
                value.require_c1_tail_headroom()
            records=list(root.glob('s08-c1-headroom-*.json'));self.assertEqual(len(records),1)
            forecast=journey.read(records[0])['forecast']
            self.assertEqual(forecast['total_seconds'],3600)
            self.assertEqual(forecast['action_seconds'],3000)
            # At the last 2999 action seconds the unchanged measured tail refuses.
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-2999*10**9),\
                 mock.patch.object(journey.time,'time',return_value=parent['start_unix']+6600-2999):
                with self.assertRaises(RuntimeError):value.require_c1_tail_headroom()

    def test_authority_timing_readback_binds_all_eight_actual_phases_and_reuses_carol(self):
        with tempfile.TemporaryDirectory() as directory:
            captures=Path(directory)
            times={'s07-command-native-claim':735.38,'s07-snapshot-06':179.68,'s07-transfer-native-onward':536.92,
                's07-snapshot-07':180.12,'s07-snapshot-08':85.01,'s07-snapshot-09':86.91,
                's07-command-final-external-bob':92.14,'s07-command-final-external-carol':66.69}
            for phase,seconds in times.items():
                folder=captures/phase;folder.mkdir()
                (folder/'stdout').write_text(f'test result: ok. 1 passed; 0 failed; finished in {seconds:.2f}s\n')
                (folder/'wait.json').write_bytes(journey.base.encoded(dict(actual_exit=0,completed_without_native_ready=False,timed_out=False)))
                (folder/'process.json').write_bytes(b'{"retained":"process-identity"}')
            forecast=journey.c1_authority_forecast(captures)
            self.assertEqual(len(forecast['retained_files']),24)
            self.assertEqual(forecast['selected_remaining_phase_seconds'],1896.16)
            self.assertEqual(forecast['excluded_completed_carol_seconds'],66.69)
            self.assertEqual(forecast['contingency_seconds'],623.84)
            self.assertEqual(forecast['action_seconds'],3000)
            self.assertEqual(forecast['total_seconds'],3600)
            (captures/'s07-command-native-claim/wait.json').write_bytes(b'{"actual_exit":101}')
            with self.assertRaises(RuntimeError):journey.c1_authority_forecast(captures)

    def test_preproof_selection_preserves_chain_and_consumes_only_same_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,parent=self.scaffold(root)
            save(journey.C1_SUPPLEMENT,parent);save('runtime.json',{});save('native/manifest.json',{})
            roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
            roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
            save(journey.C1_AUTHORITY,dict(roles=roles))
            for name in (journey.C1_AUTHORITY_CONSUMED,journey.C1_EXECUTION,journey.C1_EXECUTION_CONSUMED):save(name,{'historical':True})
            selected=copy.deepcopy(roles);selected['wallet_test']=dict(path='/objects/fixed-sdk',sha256_hex='fixed-sdk')
            selected['supplemental_verifier']=dict(path='/objects/fixed-auditor',sha256_hex='fixed-auditor')
            value=dict(schema='cec-swaps-s08-c1-preproof-correction-v1',root=str(root),
                original_selection_sha256=journey.sha(root/journey.C1_SELECTION),supplement_sha256=journey.sha(root/journey.C1_SUPPLEMENT),
                original_runtime_sha256=journey.sha(root/'runtime.json'),native_manifest_sha256=journey.sha(root/'native/manifest.json'),
                authority_correction_sha256=journey.sha(root/journey.C1_AUTHORITY),authority_consumed_sha256=journey.sha(root/journey.C1_AUTHORITY_CONSUMED),
                execution_correction_sha256=journey.sha(root/journey.C1_EXECUTION),execution_consumed_sha256=journey.sha(root/journey.C1_EXECUTION_CONSUMED),
                roles=selected,supplemental_verifier=selected['supplemental_verifier'],
                context=dict(epoch_identity_sha256='immutable-epoch',stopped=dict(native_records=96)))
            save(journey.C1_PREPROOF,value)
            history={name:(root/name).read_bytes() for name in (journey.C1_SUPPLEMENT,journey.C1_AUTHORITY,journey.C1_AUTHORITY_CONSUMED)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_c1_authority'),\
                 mock.patch.object(journey,'c1_epoch_identity',return_value='immutable-epoch'),\
                 mock.patch.object(journey,'c1_preproof_selection',return_value=value),\
                 mock.patch.object(journey,'c1_preproof_stopped',return_value=value['context']['stopped']):
                journey.validate_c1_preproof(value);journey.consume_c1_preproof(value)
                journey.validate_c1_preproof(value,require_consumed=True)
                with self.assertRaises(RuntimeError):journey.consume_c1_preproof(value)
                for field in ('authority_correction_sha256','execution_consumed_sha256','supplement_sha256'):
                    altered=dict(value,**{field:'crossed'})
                    with self.subTest(field=field),self.assertRaises(RuntimeError):journey.validate_c1_preproof(altered)
                altered=copy.deepcopy(value);altered['roles']['verifier']=selected['wallet_test']
                with self.assertRaises(RuntimeError):journey.validate_c1_preproof(altered)
            for name,raw in history.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_preproof_reconciliation_requires_exact_activated_grant_and_signed_reveal_headroom(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,parent=self.scaffold(root);save(journey.C1_SUPPLEMENT,parent)
            save('c1-monitor-activation.json',dict(grant={'original':'grant'}))
            reconciled=dict(status='PASS',normal_owner_stop=True,financial_command_issued=False,grant_active_same_original=True,
                monitor=dict(successor={'original':'grant'},original_outbox_tx_hex=None,first_reveal_before_unix=parent['start_unix']+1200),
                original_status=dict(swap=dict(proof_dispatched=False,transaction_id_hex=None)))
            save('c1-s08-c1-monitor-reconcile-attempt-2.json',reconciled)
            save('clock-origin.json',dict(unix_seconds=parent['start_unix']));save('limits.json',dict(funded_seconds=604800))
            forecast=dict(total_seconds=3100,cleanup_seconds=600,action_seconds=2500,
                retained_phase_seconds={'s07-command-native-claim':735.38})
            value=object.__new__(journey.Journey);value.c1_authority={};value.c1_preproof=dict(context=dict(remaining_forecast=forecast))
            value.total_deadline_ns=parent['deadline_monotonic_ns'];value.height=lambda:400
            with mock.patch.object(journey,'ROOT',root):
                value.preproof_reconciliation=journey.require_c1_preproof_reconciliation(0)
                value.require_c1_tail_headroom()
                value.preproof_reconciliation['monitor']['first_reveal_before_unix']=int(journey.time.time())+900
                with self.assertRaises(RuntimeError):value.require_c1_tail_headroom()
                bad=copy.deepcopy(reconciled);bad['monitor']['successor']={'crossed':'grant'}
                save('c1-s08-c1-monitor-reconcile-attempt-2.json',bad)
                with self.assertRaises(RuntimeError):journey.require_c1_preproof_reconciliation(0)
                with self.assertRaises(RuntimeError):journey.require_c1_preproof_reconciliation(journey.time.time_ns()+10**9)

    def test_changed_roles_stay_explicit_and_unaffected_objects_frozen(self):
        runtime=dict(roles={name:{'sha256':name} for name in journey.RUNTIME})
        workers=dict(roles={name:{'sha256':name} for name in journey.WORKERS})
        changed=copy.deepcopy(workers);changed['roles']['wallet_test']={'sha256':'successor-fixture'}
        with self.assertRaises(RuntimeError):journey.require_c1_roles(runtime,workers,runtime,changed)
        changed['roles']['verifier']={'sha256':'successor-aware-archive-auditor'}
        wallet=copy.deepcopy(runtime);wallet['roles']['wallet']={'sha256':'successor-wallet'}
        journey.require_c1_roles(runtime,workers,wallet,changed)
        journey.require_corrected_fixture_roles(workers['roles'],changed['roles'],True)
        with self.assertRaises(RuntimeError):journey.require_corrected_fixture_roles(workers['roles'],changed['roles'],False)
        sdk_only=copy.deepcopy(workers);sdk_only['roles']['wallet_test']=changed['roles']['wallet_test']
        journey.require_corrected_fixture_roles(workers['roles'],sdk_only['roles'],False)
        with self.assertRaises(RuntimeError):journey.require_corrected_fixture_roles(workers['roles'],sdk_only['roles'],True)
        for role in journey.RUNTIME-{'wallet'}:
            other=copy.deepcopy(wallet);other['roles'][role]={'sha256':'changed'}
            with self.subTest(role=role),self.assertRaises(RuntimeError):journey.require_c1_roles(runtime,workers,other,changed)
        for role in journey.WORKERS-{'wallet_test','verifier'}:
            other=copy.deepcopy(changed);other['roles'][role]={'sha256':'changed'}
            with self.subTest(role=role),self.assertRaises(RuntimeError):journey.require_c1_roles(runtime,workers,wallet,other)


class S08C2Tests(unittest.TestCase):
    def scaffold(self,root):
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
        expected=dict(trade_id_hex=journey.C1_TRADE,command_id_hex=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,
            condition_hex='04'*32,escrow_hex='05'*32,consumption_hex='06'*32)
        # An expired C1 record remains selected historical lineage, never active.
        save(journey.C1_SELECTION,{'historical':'C1-selection'});save(journey.C1_SUPPLEMENT,{'expired':'C1-clock'})
        save('controller-parent.json',{'historical':'original-parent'})
        save('recovery-inputs/monitor-policy.json',{'expired':'captured-enrollment'})
        authority={'wallet':[1]*32,'pair':[2]*32,'generation':2,'session':[3]*32}
        save('c1-monitor-activation.json',dict(grant=dict(authority=authority)))
        now=journey.time.monotonic_ns();unix=int(journey.time.time())
        selected=dict(schema='cec-swaps-s08-c2-selection-v1',offline_complete=True,
            context=dict(expected=expected,stopped=dict(native_records=104),signed_first_reveal_before_unix=unix-1,
                remaining_forecast=dict(action_seconds=2500,cleanup_seconds=600,retained_phase_seconds={'s07-command-native-claim':735.38})))
        save(journey.C2_SELECTION,selected)
        parent=dict(schema='cec-swaps-s08-c2-local-supplement-v1',root=str(root),restored_owner=str(root/'restored/bob'),
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=now,start_unix=unix,
            deadline_monotonic_ns=now+7200*10**9,action_deadline_monotonic_ns=now+6600*10**9,
            deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
            selection_sha256=journey.sha(root/journey.C2_SELECTION),original_selection_sha256=journey.sha(root/journey.C1_SELECTION),
            previous_supplement_sha256=journey.sha(root/journey.C1_SUPPLEMENT),original_parent_sha256=journey.sha(root/'controller-parent.json'),
            captured_policy_sha256=journey.sha(root/'recovery-inputs/monitor-policy.json'),prior_activation_sha256=journey.sha(root/'c1-monitor-activation.json'),
            expected=expected,original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)
        save(journey.C2_SUPPLEMENT,parent)
        completion=dict(supplement=list(bytes.fromhex(journey.sha(root/journey.C2_SUPPLEMENT))),boot_id=parent['boot_id'],
            started_monotonic_ns=now,action_deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],
            bounds=dict(deadline_unix=parent['action_deadline_unix'],max_height=4095,max_ticks=64),authority=authority,
            c1_progress_digest=[7]*32,c1_grant_digest=[8]*32,request_digest=[9]*32,intent_digest=[10]*32,public_preimage_digest=[11]*32)
        eligibility=dict(classification='verified_public',fact_digest_hex='0b'*32,trade_id_hex=journey.C1_TRADE,
            native_command_hex=journey.C1_NATIVE_COMMAND,condition_hex='04'*32,escrow_hex='05'*32,consumption_hex='06'*32,
            first_reveal_before_unix=unix-1,new_disclosure=False,proof_dispatched=False,reveal_boundary_permits=True)
        monitor=dict(public_preimage_eligibility=eligibility,completion=completion,command_id=journey.C1_COMMAND,
            native_command_hex=journey.C1_NATIVE_COMMAND,ticks=4,original_ticks=3,issued=True,
            successor=dict(authority=authority),c1_progress_digest_hex='07'*32,c1_grant_digest_hex='08'*32,request_digest_hex='09'*32,intent_digest_hex='0a'*32)
        monitor['saved_policy_lifetimes']=dict(sender_until_unix=unix+4000,recipient_until_unix=[unix+4000],verified_at_unix=unix,valid=True)
        monitor['reservations_valid']=True;monitor['service_authority']=dict(service_credit_authorization_verified=True,required_until_unix=unix+604800,verified_at_unix=unix)
        report=dict(schema='cec-swaps-s08-c2-completion-authorization-v1',status='PASS',normal_owner_stop=True,
            financial_command_issued=False,selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.C2_SUPPLEMENT),
            monitor=monitor,checked_status=dict(status='observed',swap=dict(monitor=copy.deepcopy(monitor))),
            saved_policy_lifetimes=copy.deepcopy(monitor['saved_policy_lifetimes']),service_authority=copy.deepcopy(monitor['service_authority']),
            service_horizon_unix=unix+604800,reservations_valid=True,_retained_report_sha256='report-digest')
        return save,selected,parent,report

    def test_distinct_c2_clock_preserves_expired_c1_and_refuses_crossed_or_consumed_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            before={name:(root/name).read_bytes() for name in (journey.C1_SELECTION,journey.C1_SUPPLEMENT,'controller-parent.json')}
            with mock.patch.object(journey,'ROOT',root):
                self.assertEqual(journey.validate_c2_supplement(parent),(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns']))
                for field,value in [('boot_id','crossed'),('previous_supplement_sha256','crossed'),('effective_ticks',0),
                                    ('action_deadline_monotonic_ns',parent['deadline_monotonic_ns']),('selection_sha256','crossed')]:
                    altered=dict(parent,**{field:value})
                    with self.subTest(field=field),self.assertRaises(RuntimeError):journey.validate_c2_supplement(altered)
                with self.assertRaises(RuntimeError):journey.validate_c2_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                with mock.patch.object(journey,'c2_selection',return_value=selected),mock.patch.object(journey,'c2_stopped',return_value=selected['context']['stopped']):
                    with self.assertRaises(RuntimeError):journey.start_c2(selected)
                    (root/journey.C2_SUPPLEMENT).unlink()
                    actual=journey.start_c2(selected)
                    self.assertEqual(actual['effective_ticks'],4)
                    with self.assertRaises(RuntimeError):journey.start_c2(selected)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_verified_public_eligibility_survives_signed_cutoff_but_not_independent_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            value=object.__new__(journey.Journey);value.c2=selected;value.total_deadline_ns=parent['deadline_monotonic_ns']
            value.height=lambda:410;value.c2_authorization=report
            with mock.patch.object(journey,'ROOT',root):
                actual=journey.checked_c2_eligibility(report,parent,selected['context']['expected'])
                self.assertEqual(actual['classification'],'verified_public')
                self.assertLess(actual['first_reveal_before_unix'],journey.time.time())
                value.require_c2_tail_headroom()
                for key in ('sender_until_unix','recipient_until_unix'):
                    bad=copy.deepcopy(report);bad['saved_policy_lifetimes'][key]=int(journey.time.time())+1 if key=='sender_until_unix' else [int(journey.time.time())+1]
                    bad['monitor']['saved_policy_lifetimes']=copy.deepcopy(bad['saved_policy_lifetimes'])
                    bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                    value.c2_authorization=bad
                    with self.subTest(key=key),self.assertRaises(RuntimeError):value.require_c2_tail_headroom()
                value.c2_authorization=copy.deepcopy(report);value.c2_authorization['service_horizon_unix']=int(journey.time.time())+2000
                value.c2_authorization['service_authority']['required_until_unix']=value.c2_authorization['service_horizon_unix']
                value.c2_authorization['monitor']['service_authority']=copy.deepcopy(value.c2_authorization['service_authority'])
                value.c2_authorization['checked_status']['swap']['monitor']=copy.deepcopy(value.c2_authorization['monitor'])
                with self.assertRaises(RuntimeError):value.require_c2_tail_headroom()

    def test_public_fact_requires_matching_checked_native_classification_and_completion_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            expected=selected['context']['expected']
            with mock.patch.object(journey,'ROOT',root):
                for key,value in [('trade_id_hex','crossed'),('condition_hex','00'*32),('consumption_hex','00'*32),
                    ('fact_digest_hex','00'*32),('new_disclosure',True),('classification','possibly_exposed')]:
                    bad=copy.deepcopy(report);bad['monitor']['public_preimage_eligibility'][key]=value
                    bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.checked_c2_eligibility(bad,parent,expected)
                for field,value in [('service_authority',dict(service_credit_authorization_verified=False,verification='not_run')),('reservations_valid',False)]:
                    bad=copy.deepcopy(report);bad[field]=value;bad['monitor'][field]=copy.deepcopy(value)
                    bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                    with self.subTest(field=field),self.assertRaises(RuntimeError):journey.checked_c2_eligibility(bad,parent,expected)
                bad=copy.deepcopy(report);bad['saved_policy_lifetimes']['valid']=False
                bad['monitor']['saved_policy_lifetimes']=copy.deepcopy(bad['saved_policy_lifetimes'])
                bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                with self.assertRaises(RuntimeError):journey.checked_c2_eligibility(bad,parent,expected)
                bad=copy.deepcopy(report);bad['monitor']['completion']['request_digest']=[12]*32
                bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                with self.assertRaises(RuntimeError):journey.checked_c2_eligibility(bad,parent,expected)
                bad=copy.deepcopy(report);bad['monitor']['public_preimage_eligibility']['fact_digest_hex']='0c'*32
                with self.assertRaises(RuntimeError):journey.checked_c2_eligibility(bad,parent,expected)
                new=copy.deepcopy(report);new['monitor']['public_preimage_eligibility'].update(classification='new_disclosure',fact_digest_hex=None,new_disclosure=True)
                new['checked_status']['swap']['monitor']=copy.deepcopy(new['monitor'])
                with self.assertRaises(RuntimeError):journey.checked_c2_eligibility(new,parent,expected)
                value=object.__new__(journey.Journey);value.c2=selected;value.total_deadline_ns=parent['deadline_monotonic_ns']
                value.height=lambda:410;value.c2_authorization=new
                with self.assertRaises(RuntimeError):value.require_c2_tail_headroom()

    def test_c2_deadline_and_selection_reach_phases_and_core_without_using_expired_c1(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            captures=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**kwargs):
                    captures.append((label,env,kwargs));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_c1_supplement',side_effect=AssertionError('old-clock-used')):
                self.assertEqual(journey.selected_service_parent(),parent)
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.C2_SUPPLEMENT),
                    c2_selection_sha256=journey.sha(root/journey.C2_SELECTION))
                journey.require_service_selection(manifest)
                journey.phase(Capture(),dict(wallet_test=dict(path='/selected/c2-sdk')),'completion-continue',native_ready=lambda _:None)
                _,env,kwargs=captures[0];journey.require_c1_env(env)
                self.assertEqual(kwargs['native_ready_deadline_ns'],parent['action_deadline_monotonic_ns'])
                self.assertEqual(env['CEC_SWAPS_S08_C2_SUPPLEMENT'],str(root/journey.C2_SUPPLEMENT))
                self.assertFalse(any(key.startswith('CEC_SWAPS_S08_C1_') for key in env))
                for phase in ('monitor-tick','monitor-successor-activate','recovery-resume','package-activate'):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=phase))
                manifest['deadline_monotonic_ns']+=1
                with self.assertRaises(RuntimeError):journey.require_service_selection(manifest)

    def test_c2_source_denied_service_mounts_only_narrow_authority_and_keeps_c1_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):save(name,{})
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'bound-public-fixture');return path
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','roles/wallet_test','roles/primary','roles/current-auditor'):file(name)
            roles={name:dict(path=str(root/path),sha256_hex=journey.sha(root/path)) for name,path in
                [('wallet_test','roles/wallet_test'),('verifier','roles/primary'),('supplemental_verifier','roles/current-auditor')]}
            core=type('Core',(),dict(TOOLS=root/'tools'))()
            before=(root/journey.C1_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'core_module',return_value=core),                 mock.patch.object(journey,'validate_c1_supplement',side_effect=AssertionError('expired-C1-used')):
                args,view=journey.service_mounts(roles)
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                for name in (journey.C2_SELECTION,journey.C2_SUPPLEMENT):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                self.assertEqual(manifest['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                for name in ('verifier','supplemental_verifier'):self.assertIn(roles[name]['path'],args)
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                self.assertFalse((view/'root/w').exists())
            self.assertEqual((root/journey.C1_SUPPLEMENT).read_bytes(),before)

    def test_c2_constructor_selects_new_code_without_revalidating_expired_c1_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            old_runtime=dict(roles={name:dict(sha256='old-'+name) for name in journey.RUNTIME})
            old_workers=dict(roles={name:dict(sha256='old-'+name) for name in journey.WORKERS})
            old_workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
            new_runtime=copy.deepcopy(old_runtime);new_workers=copy.deepcopy(old_workers)
            new_runtime['roles']['wallet']=dict(sha256='current-wallet')
            new_workers['roles']['wallet_test']=dict(sha256='current-sdk')
            provenance=dict(source_files={},cargo_locks={});new_runtime['provenance']=provenance;new_workers['provenance']=provenance
            supplemental=dict(path='/objects/current-auditor',sha256_hex='current-auditor')
            selected.update(runtime_build='runtime-current',worker_build='workers-current',supplemental_build='auditor-current',supplemental_verifier=supplemental)
            selected['roles']={name:dict(path='/objects/'+value['sha256'],sha256_hex=value['sha256']) for name,value in new_workers['roles'].items()}
            selected['roles']['helper']=dict(path='/objects/old-helper',sha256_hex='old-helper')
            selected['roles']['supplemental_verifier']=supplemental
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            save(journey.C1_PREPROOF,dict(runtime_build='runtime-old',worker_build='workers-old'))
            rows={'runtime-current':new_runtime,'workers-current':new_workers,'runtime-old':old_runtime,'workers-old':old_workers,
                'auditor-current':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='current-auditor')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c2_selection',return_value=selected),                 mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),                 mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),                 mock.patch.object(journey.base.Journey,'__init__',base_init),                 mock.patch.object(journey,'c1_execution_selection',side_effect=AssertionError('expired execution reused')),                 mock.patch.object(journey,'c1_authority_selection',side_effect=AssertionError('expired authority reused')),                 mock.patch.object(journey,'c1_preproof_selection',side_effect=AssertionError('expired preproof reused')):
                value=journey.Journey()
                self.assertEqual(value.roles['wallet_test'],selected['roles']['wallet_test'])
                self.assertEqual(value.roles['verifier']['sha256_hex'],journey.C1_PRIMARY_SHA)
                self.assertEqual(value.roles['supplemental_verifier'],supplemental)
                self.assertIsNone(value.c1_execution)

    def test_c2_execution_correction_joins_original_selection_clock_and_only_changed_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
            roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
            selected['roles']=roles;save(journey.C2_SELECTION,selected)
            parent['selection_sha256']=journey.sha(root/journey.C2_SELECTION);save(journey.C2_SUPPLEMENT,parent)
            corrected=copy.deepcopy(roles)
            corrected['wallet_test']=dict(path='/objects/corrected-sdk',sha256_hex='corrected-sdk')
            corrected['supplemental_verifier']=dict(path='/objects/corrected-auditor',sha256_hex='corrected-auditor')
            value=dict(schema='cec-swaps-s08-c2-execution-correction-v1',root=str(root),
                original_selection_sha256=journey.sha(root/journey.C2_SELECTION),supplement_sha256=journey.sha(root/journey.C2_SUPPLEMENT),
                context=dict(retained_files={},stopped=dict(native_records=120),reason='same-grant metadata wait correction'),
                roles=corrected,supplemental_verifier=corrected['supplemental_verifier'])
            save(journey.C2_EXECUTION,value)
            originals={name:(root/name).read_bytes() for name in (journey.C2_SELECTION,journey.C2_SUPPLEMENT)}
            with mock.patch.object(journey,'ROOT',root):
                journey.validate_c2_execution(value)
                for key in ('original_selection_sha256','supplement_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_c2_execution(dict(value,**{key:'crossed'}))
                for role in ('verifier','provider','escrow'):
                    bad=copy.deepcopy(value);bad['roles'][role]=corrected['wallet_test']
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.validate_c2_execution(bad)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.validate_c2_execution(value)
                env=dict(CEC_SWAPS_S08_PHASE='completion-authorize',CEC_SWAPS_S08_C2_SELECTION=str(root/journey.C2_SELECTION),
                    CEC_SWAPS_S08_C2_SUPPLEMENT=str(root/journey.C2_SUPPLEMENT),CEC_SWAPS_S08_C2_EXECUTION_CORRECTION=str(root/journey.C2_EXECUTION))
                journey.require_c1_env(env)
                del env['CEC_SWAPS_S08_C2_EXECUTION_CORRECTION']
                with self.assertRaises(RuntimeError):journey.require_c1_env(env)
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.C2_SUPPLEMENT),
                    c2_selection_sha256=journey.sha(root/journey.C2_SELECTION),execution_correction_sha256=journey.sha(root/journey.C2_EXECUTION))
                journey.require_service_selection(manifest)
                manifest['execution_correction_sha256']='crossed'
                with self.assertRaises(RuntimeError):journey.require_service_selection(manifest)
                with mock.patch.object(journey,'c2_selection',return_value=selected),mock.patch.object(journey,'c2_stopped',return_value=dict(cleanup_sha256='new-stop',native_records=120)):
                    journey.retry_c2(selected)
                    retry=journey.read(root/'s08-c2-retry-new-stop.json')
                    self.assertEqual(retry['execution_correction_sha256'],journey.sha(root/journey.C2_EXECUTION))
                    self.assertEqual(retry['action_deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
            for name,raw in originals.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_c2_retry_reuses_same_marker_and_consumes_only_a_new_normal_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            stopped=dict(native_records=112,cleanup_sha256='unique-cleanup')
            before=(root/journey.C2_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c2_selection',return_value=selected),\
                 mock.patch.object(journey,'c2_stopped',return_value=stopped):
                self.assertEqual(journey.retry_c2(selected),parent)
                with self.assertRaises(RuntimeError):journey.retry_c2(selected)
            self.assertEqual((root/journey.C2_SUPPLEMENT).read_bytes(),before)


class S08C2RTests(unittest.TestCase):
    def scaffold(self,root):
        save,old_selection,old_parent,old_report=S08C2Tests.scaffold(self,root)
        save(journey.C2_EXECUTION,dict(historical='C2 execution correction'))
        save(journey.C2R_OWNER_DECISION,dict(schema='cec-swaps-s08-c2r-owner-decision-v1'))
        expected=old_selection['context']['expected'];old_monitor=copy.deepcopy(old_report['monitor'])
        old_monitor.update(proof_dispatched=True,original_outbox_tx_hex=None,escrow_winner_hex=None,
            original_request_exists=True,original_workflow_exists=True,reservations_valid=False)
        old_monitor['public_preimage_eligibility']['proof_dispatched']=True
        save(journey.C2R_FINAL_QUERY,dict(original_status=dict(monitor=old_monitor)))
        selected=dict(schema='cec-swaps-s08-c2r-selection-v1',offline_complete=True,
            previous_selection_sha256=journey.sha(root/journey.C2_SELECTION),previous_execution_sha256=journey.sha(root/journey.C2_EXECUTION),
            previous_supplement_sha256=journey.sha(root/journey.C2_SUPPLEMENT),owner_decision_sha256=journey.sha(root/journey.C2R_OWNER_DECISION),
            context=dict(root=str(root),restored_owner=str(root/'restored/bob'),retained_files={},stopped=dict(native_records=152),
                original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,epoch_identity_sha256='epoch',
                expected=expected,request_digest_hex='09'*32,intent_digest_hex='0a'*32,public_fact_digest_hex='0b'*32,
                signed_first_reveal_before_unix=old_selection['context']['signed_first_reveal_before_unix'],remaining_forecast=old_selection['context']['remaining_forecast']))
        save(journey.C2R_SELECTION,selected)
        parent={key:old_parent[key] for key in ('root','restored_owner','boot_id','started_monotonic_ns','start_unix',
            'deadline_monotonic_ns','action_deadline_monotonic_ns','deadline_unix','action_deadline_unix','budget_seconds','cleanup_reserve_seconds',
            'original_parent_sha256','captured_policy_sha256','expected','original_ticks','effective_ticks','max_ticks','maximum_height','monitor_max_height')}
        parent.update(schema='cec-swaps-s08-c2r-local-supplement-v1',selection_sha256=journey.sha(root/journey.C2R_SELECTION),
            **{key:selected[key] for key in ('previous_selection_sha256','previous_execution_sha256','previous_supplement_sha256','owner_decision_sha256')})
        save(journey.C2R_SUPPLEMENT,parent)
        grant=copy.deepcopy(old_monitor['completion']);grant['supplement']=list(bytes.fromhex(journey.sha(root/journey.C2R_SUPPLEMENT)))
        grant['boot_id']=parent['boot_id'];grant['started_monotonic_ns']=parent['started_monotonic_ns']
        grant['action_deadline_monotonic_ns']=parent['action_deadline_monotonic_ns'];grant['bounds']['deadline_unix']=parent['action_deadline_unix']
        binding=dict(command=list(bytes.fromhex(journey.C1_COMMAND)),native_command=list(bytes.fromhex(journey.C1_NATIVE_COMMAND)),source_head=[12]*32,preparation=[13]*32)
        monitor=dict(old_monitor,recovery_completion=grant,proof_recovery_binding=binding,recovery_reservations_valid=True,prior_completion_digest_hex='0e'*32)
        report=dict(schema='cec-swaps-s08-c2r-recovery-preflight-v1',status='PASS',source_bound=True,normal_owner_stop=True,financial_command_issued=False,
            selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),monitor=monitor,
            checked_status=dict(status='observed',swap=dict(monitor=copy.deepcopy(monitor),transaction_id_hex=None)),
            completion_authority=grant,prior_completion_digest_hex='0e'*32,recovery_binding=binding,recovery_reservations_valid=True,
            saved_policy_lifetimes=copy.deepcopy(monitor['saved_policy_lifetimes']),service_authority=copy.deepcopy(monitor['service_authority']),
            service_horizon_unix=monitor['service_authority']['required_until_unix'],_retained_report_sha256='report')
        return save,selected,parent,report

    def test_c2r_clock_is_separate_finite_one_use_and_preserves_old_c2(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            before={name:(root/name).read_bytes() for name in (journey.C2_SELECTION,journey.C2_EXECUTION,journey.C2_SUPPLEMENT)}
            with mock.patch.object(journey,'ROOT',root):
                self.assertEqual(journey.validate_c2r_supplement(parent),(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns']))
                for key,value in [('boot_id','crossed'),('previous_supplement_sha256','crossed'),('owner_decision_sha256','crossed'),
                                  ('effective_ticks',0),('deadline_monotonic_ns',parent['deadline_monotonic_ns']+1)]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_c2r_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.validate_c2r_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                with mock.patch.object(journey,'c2r_selection',return_value=selected),mock.patch.object(journey,'c2r_stopped',return_value=selected['context']['stopped']):
                    with self.assertRaises(RuntimeError):journey.start_c2r(selected)
                    (root/journey.C2R_SUPPLEMENT).unlink();journey.start_c2r(selected)
                    with self.assertRaises(RuntimeError):journey.start_c2r(selected)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_marked_original_uses_only_exact_owner_recovery_binding_not_reset_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root):
                self.assertEqual(journey.checked_c2r_authorization(report,parent,selected)['classification'],'verified_public')
                self.assertFalse(report['monitor']['reservations_valid'])
                self.assertTrue(report['recovery_reservations_valid'])
                for key,value in [('command',[0]*16),('native_command',[0]*32),('source_head',[0]*32),('preparation',[0]*32)]:
                    bad=copy.deepcopy(report);bad['recovery_binding'][key]=value
                    bad['monitor']['proof_recovery_binding']=copy.deepcopy(bad['recovery_binding'])
                    bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.checked_c2r_authorization(bad,parent,selected)
                for key,value in [('proof_dispatched',False),('original_outbox_tx_hex','existing-outbox'),('escrow_winner_hex','winner')]:
                    bad=copy.deepcopy(report);bad['monitor'][key]=value;bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.checked_c2r_authorization(bad,parent,selected)
                bad=copy.deepcopy(report);bad['recovery_reservations_valid']=False;bad['monitor']['recovery_reservations_valid']=False
                bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                with self.assertRaises(RuntimeError):journey.checked_c2r_authorization(bad,parent,selected)

    def test_c2r_headroom_keeps_independent_policy_service_and_public_fact_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            value=object.__new__(journey.Journey);value.c2r=selected;value.c2r_authorization=report
            value.total_deadline_ns=parent['deadline_monotonic_ns'];value.height=lambda:580
            with mock.patch.object(journey,'ROOT',root):
                value.require_c2r_tail_headroom()
                self.assertLess(report['monitor']['public_preimage_eligibility']['first_reveal_before_unix'],journey.time.time())
                bad=copy.deepcopy(report);bad['saved_policy_lifetimes']['sender_until_unix']=int(journey.time.time())+100
                bad['monitor']['saved_policy_lifetimes']=copy.deepcopy(bad['saved_policy_lifetimes']);bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor'])
                value.c2r_authorization=bad
                with self.assertRaises(RuntimeError):value.require_c2r_tail_headroom()
                bad=copy.deepcopy(report);bad['monitor']['public_preimage_eligibility']['fact_digest_hex']='ff'*32
                bad['checked_status']['swap']['monitor']=copy.deepcopy(bad['monitor']);value.c2r_authorization=bad
                with self.assertRaises(RuntimeError):value.require_c2r_tail_headroom()
                value.c2r_authorization=report
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-2499*10**9),\
                     mock.patch.object(journey.time,'time',return_value=parent['start_unix']+6600-2499):
                    with self.assertRaises(RuntimeError):value.require_c2r_tail_headroom()

    def test_c2r_constructor_selects_current_code_without_using_expired_c2_grants(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            previous_runtime=dict(roles={name:dict(sha256='previous-'+name) for name in journey.RUNTIME})
            previous_workers=dict(roles={name:dict(sha256='previous-'+name) for name in journey.WORKERS})
            previous_workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
            runtime=copy.deepcopy(previous_runtime);workers=copy.deepcopy(previous_workers)
            runtime['roles']['wallet']=dict(sha256='recovery-cli');workers['roles']['wallet_test']=dict(sha256='recovery-sdk')
            provenance=dict(source_files={},cargo_locks={});runtime['provenance']=provenance;workers['provenance']=provenance
            selected.update(runtime_build='runtime-recovery',worker_build='workers-recovery',supplemental_build='auditor-recovery',
                supplemental_verifier=dict(path='/objects/recovery-auditor',sha256_hex='recovery-auditor'))
            selected['roles']={name:dict(path='/objects/'+value['sha256'],sha256_hex=value['sha256']) for name,value in workers['roles'].items()}
            selected['roles']['helper']=dict(path='/objects/previous-helper',sha256_hex='previous-helper')
            selected['roles']['supplemental_verifier']=selected['supplemental_verifier']
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            save(journey.C2_EXECUTION,dict(runtime_build='runtime-previous',worker_build='workers-previous'))
            rows={'runtime-recovery':runtime,'workers-recovery':workers,'runtime-previous':previous_runtime,'workers-previous':previous_workers,
                'auditor-recovery':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='recovery-auditor')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c2r_selection',return_value=selected),                 mock.patch.object(journey,'c2_selection',side_effect=AssertionError('expired C2 reused')),                 mock.patch.object(journey,'c2_execution_selection',side_effect=AssertionError('expired correction reused')),                 mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),                 mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),                 mock.patch.object(journey.base.Journey,'__init__',base_init):
                value=journey.Journey()
                self.assertEqual(value.roles['wallet_test']['sha256_hex'],'recovery-sdk')
                self.assertEqual(value.roles['verifier']['sha256_hex'],journey.C1_PRIMARY_SHA)
                self.assertEqual(value.roles['supplemental_verifier']['sha256_hex'],'recovery-auditor')
                self.assertIsNone(value.c2_execution)

    def test_c2r_source_denied_mount_uses_new_clock_and_metadata_without_old_validators(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):save(name,{})
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'bound-public-fixture');return path
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','roles/wallet_test','roles/primary','roles/current-auditor'):file(name)
            roles={name:dict(path=str(root/path),sha256_hex=journey.sha(root/path)) for name,path in
                [('wallet_test','roles/wallet_test'),('verifier','roles/primary'),('supplemental_verifier','roles/current-auditor')]}
            core=type('Core',(),dict(TOOLS=root/'tools'))();before=(root/journey.C2_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'core_module',return_value=core),                 mock.patch.object(journey,'validate_c2_supplement',side_effect=AssertionError('old C2 clock used')),                 mock.patch.object(journey,'validate_c2_execution',side_effect=AssertionError('old correction clock used')):
                args,view=journey.service_mounts(roles)
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                for name in (journey.C2R_SELECTION,journey.C2R_SUPPLEMENT,journey.C2R_OWNER_DECISION):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                self.assertEqual(manifest['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                self.assertEqual(manifest['c2r_selection_sha256'],journey.sha(root/journey.C2R_SELECTION))
                for name in ('verifier','supplemental_verifier'):self.assertIn(roles[name]['path'],args)
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                self.assertFalse((view/'root/w').exists())
            self.assertEqual((root/journey.C2_SUPPLEMENT).read_bytes(),before)

    def test_c2r_same_clock_execution_correction_binds_code_and_preserves_old_selection_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
            roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
            selected['roles']=roles;save(journey.C2R_SELECTION,selected)
            parent['selection_sha256']=journey.sha(root/journey.C2R_SELECTION);save(journey.C2R_SUPPLEMENT,parent)
            corrected=copy.deepcopy(roles);corrected['wallet_test']=dict(path='/objects/ordered-history-sdk',sha256_hex='ordered-history-sdk')
            save('c2r-proof-recovery-grant.json',dict(original='unused-proof-grant'))
            value=dict(schema='cec-swaps-s08-c2r-execution-correction-v1',root=str(root),
                original_selection_sha256=journey.sha(root/journey.C2R_SELECTION),supplement_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),
                context=dict(reason='catch up genuine history before fresh binding',retained_files={
                    'c2r-proof-recovery-grant.json':journey.sha(root/'c2r-proof-recovery-grant.json')}),
                roles=corrected,supplemental_verifier=corrected['supplemental_verifier'])
            save(journey.C2R_EXECUTION,value)
            before={name:(root/name).read_bytes() for name in (journey.C2R_SELECTION,journey.C2R_SUPPLEMENT,'c2r-proof-recovery-grant.json')}
            with mock.patch.object(journey,'ROOT',root):
                journey.validate_c2r_execution(value)
                self.assertEqual(journey.c2r_execution_selection(),value)
                for key in ('original_selection_sha256','supplement_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_c2r_execution(dict(value,**{key:'crossed'}))
                for name in ('verifier','archive','escrow'):
                    bad=copy.deepcopy(value);bad['roles'][name]=corrected['wallet_test']
                    with self.subTest(role=name),self.assertRaises(RuntimeError):journey.validate_c2r_execution(bad)
                env=dict(CEC_SWAPS_S08_PHASE='c2r-recovery-continue',CEC_SWAPS_S08_C2R_SELECTION=str(root/journey.C2R_SELECTION),
                    CEC_SWAPS_S08_C2R_SUPPLEMENT=str(root/journey.C2R_SUPPLEMENT),CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION=str(root/journey.C2R_EXECUTION))
                journey.require_c1_env(env)
                del env['CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION']
                with self.assertRaises(RuntimeError):journey.require_c1_env(env)
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),
                    c2r_selection_sha256=journey.sha(root/journey.C2R_SELECTION),c2r_execution_correction_sha256=journey.sha(root/journey.C2R_EXECUTION))
                journey.require_service_selection(manifest)
                manifest['c2r_execution_correction_sha256']='crossed'
                with self.assertRaises(RuntimeError):journey.require_service_selection(manifest)
                with mock.patch.object(journey,'c2r_selection',return_value=selected),mock.patch.object(journey,'c2r_stopped',return_value=dict(cleanup_sha256='new-stop',native_records=160)):
                    journey.retry_c2r(selected)
                    retry=journey.read(root/'s08-c2r-retry-new-stop.json')
                    self.assertEqual(retry['execution_correction_sha256'],journey.sha(root/journey.C2R_EXECUTION))
                    self.assertEqual(retry['action_deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.validate_c2r_execution(value)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_c2r_execution_can_reuse_unchanged_cli_auditor_but_must_replace_only_sdk(self):
        runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME})
        workers=dict(roles={name:dict(sha256=name) for name in journey.WORKERS})
        workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
        corrected=copy.deepcopy(workers);corrected['roles']['wallet_test']=dict(sha256='ordered-history-sdk')
        journey.require_c2r_execution_roles(runtime,workers,runtime,corrected)
        new_cli=copy.deepcopy(runtime);new_cli['roles']['wallet']=dict(sha256='current-cli')
        journey.require_c2r_execution_roles(runtime,workers,new_cli,corrected)
        for role in journey.WORKERS-{'wallet_test'}:
            bad=copy.deepcopy(corrected);bad['roles'][role]=dict(sha256='crossed')
            with self.subTest(role=role),self.assertRaises(RuntimeError):journey.require_c2r_execution_roles(runtime,workers,runtime,bad)
        bad=copy.deepcopy(runtime);bad['roles']['node']=dict(sha256='crossed')
        with self.assertRaises(RuntimeError):journey.require_c2r_execution_roles(runtime,workers,bad,corrected)

    def test_query_selector_is_current_clock_observation_only_and_cannot_enter_recovery_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
            roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
            selected['roles']=roles;save(journey.C2R_SELECTION,selected)
            parent['selection_sha256']=journey.sha(root/journey.C2R_SELECTION);save(journey.C2R_SUPPLEMENT,parent)
            save(journey.C2R_EXECUTION,dict(historical='correction'))
            query_roles=copy.deepcopy(roles);query_roles['wallet_test']=dict(path='/objects/query-sdk',sha256_hex='query-sdk')
            query=dict(schema='cec-swaps-s08-c2r-query-selection-v1',root=str(root),original_selection_sha256=journey.sha(root/journey.C2R_SELECTION),
                supplement_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),execution_correction_sha256=journey.sha(root/journey.C2R_EXECUTION),
                roles=query_roles,supplemental_verifier=query_roles['supplemental_verifier'])
            save(journey.C2R_QUERY_SELECTION,query)
            captured=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**kwargs):
                    captured.append((env,kwargs));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            before=(root/journey.C2R_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_c2r_execution'):
                journey.validate_c2r_query_selection(query)
                env=dict(CEC_SWAPS_S08_C2R_QUERY_SELECTION=str(root/journey.C2R_QUERY_SELECTION))
                journey.phase(Capture(),query_roles,'c2r-consumption-reconcile',**env)
                self.assertIsNone(captured[0][1]['native_ready'])
                journey.require_c1_env(captured[0][0])
                for phase in ('c2r-recovery-preflight','c2r-recovery-continue','transfer'):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.phase(Capture(),query_roles,phase,**env)
                self.assertEqual(len(captured),1)
                with self.assertRaises(RuntimeError):journey.validate_c2r_query_selection(dict(query,supplement_sha256='crossed'))
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.validate_c2r_query_selection(query)
            self.assertEqual((root/journey.C2R_SUPPLEMENT).read_bytes(),before)

    def test_consumption_query_report_is_observation_not_new_recovery_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            query=dict(schema='cec-swaps-s08-c2r-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,
                owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,
                consumed_record={'historical':'already used'},consumed_record_sha256='0f'*32,
                original_outbox_tx_hex=None,transaction_id_hex=None,escrow_winner_hex=None)
            save('c2r-consumption-reconciliation-before.json',query)
            with mock.patch.object(journey,'ROOT',root):
                self.assertEqual(journey.load_c2r_consumption_reconciliation(0),query)
                with self.assertRaises(RuntimeError):journey.load_c2r_consumption_reconciliation(journey.time.time_ns()+10**9)
                bad=dict(query,owner_actor_started=True);save('c2r-consumption-reconciliation-before.json',bad)
                with self.assertRaises(RuntimeError):journey.load_c2r_consumption_reconciliation(0)

    def test_prospective_startup_reissue_helpers_refuse_absent_or_inferred_owner_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root)
            save(journey.C2R_EXECUTION,dict(historical='execution correction'))
            query=dict(schema='cec-swaps-s08-c2r-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,
                owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,
                consumed_record={'historical':'already used'},consumed_record_sha256='0f'*32,consumed_grant_digest_hex='10'*32)
            path=root/'c2r-consumption-reconciliation-before.json';save(path.name,query)
            before=(root/journey.C2R_SUPPLEMENT).read_bytes()
            with self.assertRaises(FileNotFoundError):journey.startup_reissue_prospective_bindings(root,path)
            decision=dict(schema='cec-swaps-s08-c2r-startup-reissue-owner-decision-v1',explicit_owner_approval=False,
                scope='S08-C2R-STARTUP-REISSUE',budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,
                user_authorization_quote='explicit future owner approval fixture',predecessor_supplement_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),
                predecessor_consumption_sha256=query['consumed_record_sha256'])
            save(journey.STARTUP_REISSUE_DECISION,decision)
            with self.assertRaises(RuntimeError):journey.startup_reissue_prospective_bindings(root,path)
            decision['explicit_owner_approval']=True;save(journey.STARTUP_REISSUE_DECISION,decision)
            result=journey.startup_reissue_prospective_bindings(root,path)
            self.assertEqual(result['predecessor_consumption_sha256'],query['consumed_record_sha256'])
            self.assertFalse((root/journey.STARTUP_REISSUE_SELECTION).exists())
            self.assertFalse((root/journey.STARTUP_REISSUE_SUPPLEMENT).exists())
            self.assertEqual((root/journey.C2R_SUPPLEMENT).read_bytes(),before)

    def test_c2r_phase_core_and_retry_use_new_parent_without_old_c2_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,parent,report=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**kwargs):
                    calls.append((env,kwargs));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_c2_supplement',side_effect=AssertionError('old C2 clock used')):
                self.assertEqual(journey.selected_service_parent(),parent)
                journey.phase(Capture(),dict(wallet_test=dict(path='/selected/c2r-sdk')),'c2r-recovery-continue',native_ready=lambda _:None)
                env,kwargs=calls[0];journey.require_c1_env(env)
                self.assertEqual(kwargs['native_ready_deadline_ns'],parent['action_deadline_monotonic_ns'])
                self.assertFalse(any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_')) for key in env))
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),
                    c2r_selection_sha256=journey.sha(root/journey.C2R_SELECTION));journey.require_service_selection(manifest)
                for phase in ('completion-authorize','monitor-tick','recovery-resume'):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=phase))
                with mock.patch.object(journey,'c2r_selection',return_value=selected),mock.patch.object(journey,'c2r_stopped',return_value=dict(native_records=160,cleanup_sha256='new-stop')):
                    before=(root/journey.C2R_SUPPLEMENT).read_bytes();journey.retry_c2r(selected)
                    with self.assertRaises(RuntimeError):journey.retry_c2r(selected)
                    self.assertEqual((root/journey.C2R_SUPPLEMENT).read_bytes(),before)


class StartupReissueControllerTests(unittest.TestCase):
    def scaffold(self,root,*,decision=True,selection=True):
        save,old_selected,old_parent,old_report=S08C2RTests.scaffold(self,root)
        # The predecessor clock may be expired; only its immutable bytes are
        # lineage under the future explicit decision.
        save(journey.C2R_SUPPLEMENT,dict(historical='expired consumed C2R clock'))
        save(journey.C2R_EXECUTION,dict(historical='old execution selection'))
        query=dict(schema='cec-swaps-s08-c2r-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,
            owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
            original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,
            consumed_record=dict(immutable='already consumed predecessor'),consumed_record_sha256='0f'*32,consumed_grant_digest_hex='10'*32,
            proof_dispatched=True,original_outbox_tx_hex=None,transaction_id_hex=None,escrow_winner_hex=None,original_fee_spent_by_hex=None,
            original_fee_lock_valid=True,accepted_root_and_input_witnesses_valid=True,unsigned_preparation_checked=True)
        query_name='c2r-consumption-reconciliation-before.json';save(query_name,query)
        owner=dict(schema='cec-swaps-s08-c2r-startup-reissue-owner-decision-v1',explicit_owner_approval=True,
            scope='S08-C2R-STARTUP-REISSUE',budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,
            user_authorization_quote='isolated fixture: explicit new prospective owner authority',
            predecessor_supplement_sha256=journey.sha(root/journey.C2R_SUPPLEMENT),predecessor_consumption_sha256=query['consumed_record_sha256'])
        if decision:save(journey.STARTUP_REISSUE_DECISION,owner)
        context=dict(old_selected['context'],startup_reissue=True,stopped=dict(native_records=184,cleanup_sha256='normal-new-stop'),predecessor_query_file=query_name,
            predecessor_consumption_sha256=query['consumed_record_sha256'],query_report_sha256=journey.sha(root/query_name),
            owner_decision_sha256=journey.sha(root/journey.STARTUP_REISSUE_DECISION) if decision else 'absent',
            predecessor_grant_digest_hex=query['consumed_grant_digest_hex'],retained_files={})
        if decision:
            bindings=journey.startup_reissue_prospective_bindings(root,root/query_name)
        else:bindings={}
        selected=dict(schema='cec-swaps-s08-c2r-startup-reissue-selection-v1',root=str(root),context=context,offline_complete=True,**bindings)
        if selection:save(journey.STARTUP_REISSUE_SELECTION,selected)
        return save,selected,owner,old_report

    def test_absent_or_inferred_decision_cannot_prepare_or_start_future_allowance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root,decision=False,selection=False)
            before=(root/journey.C2R_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root):
                with self.assertRaises(FileNotFoundError):journey.startup_reissue_context()
                save(journey.STARTUP_REISSUE_DECISION,dict(owner,explicit_owner_approval=False))
                with self.assertRaises(RuntimeError):journey.startup_reissue_context()
            self.assertFalse((root/journey.STARTUP_REISSUE_SELECTION).exists())
            self.assertFalse((root/journey.STARTUP_REISSUE_SUPPLEMENT).exists())
            self.assertEqual((root/journey.C2R_SUPPLEMENT).read_bytes(),before)

    def test_explicit_future_start_is_one_use_and_old_consumed_clock_is_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root)
            previous={name:(root/name).read_bytes() for name in (journey.C2R_SELECTION,journey.C2R_EXECUTION,journey.C2R_SUPPLEMENT)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),\
                 mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']):
                parent=journey.start_startup_reissue(selected)
                self.assertEqual(parent['deadline_monotonic_ns']-parent['started_monotonic_ns'],7200*10**9)
                self.assertEqual(parent['action_deadline_monotonic_ns']-parent['started_monotonic_ns'],6600*10**9)
                with self.assertRaises(RuntimeError):journey.start_startup_reissue(selected)
                for key,value in [('boot_id','crossed'),('predecessor_consumption_sha256','ff'*32),('previous_supplement_sha256','crossed'),
                                  ('deadline_monotonic_ns',parent['deadline_monotonic_ns']+1),('effective_ticks',0)]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_startup_reissue_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.validate_startup_reissue_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                journey.retry_startup_reissue(selected)
                with self.assertRaises(RuntimeError):journey.retry_startup_reissue(selected)
            for name,raw in previous.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_future_clock_reaches_phase_native_ready_and_core_without_old_temporal_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root);captured=[]
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),\
                 mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']):parent=journey.start_startup_reissue(selected)
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**kwargs):
                    captured.append((env,kwargs));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_c2r_supplement',side_effect=AssertionError('ancestor timer used')):
                self.assertEqual(journey.selected_service_parent(),parent)
                journey.phase(Capture(),dict(wallet_test=dict(path='/selected/new-startup-sdk')),'startup-reissue-continue',native_ready=lambda _:None)
                env,kwargs=captured[0];journey.require_c1_env(env)
                self.assertEqual(kwargs['native_ready_deadline_ns'],parent['action_deadline_monotonic_ns'])
                self.assertEqual(env['CEC_SWAPS_S08_C2R_SELECTION'],str(root/journey.C2R_SELECTION))
                self.assertFalse(any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_'))
                    and key!='CEC_SWAPS_S08_C2R_SELECTION' for key in env))
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
                    startup_reissue_selection_sha256=journey.sha(root/journey.STARTUP_REISSUE_SELECTION));journey.require_service_selection(manifest)
                for phase in ('c2r-recovery-continue','c2r-consumption-reconcile','monitor-tick','recovery-resume'):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=phase))

    def test_future_constructor_and_service_mounts_use_new_code_without_ancestor_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root)
            save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            old_runtime=dict(roles={name:dict(sha256='old-'+name) for name in journey.RUNTIME})
            old_workers=dict(roles={name:dict(sha256='old-'+name) for name in journey.WORKERS})
            old_workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
            runtime=copy.deepcopy(old_runtime);workers=copy.deepcopy(old_workers)
            workers['roles']['wallet_test']=dict(sha256='future-sdk');provenance=dict(source_files={},cargo_locks={})
            runtime['provenance']=provenance;workers['provenance']=provenance
            selected.update(runtime_build='future-runtime',worker_build='future-workers',supplemental_build='future-auditor',
                supplemental_verifier=dict(path='/objects/future-auditor',sha256_hex='future-auditor'))
            selected['roles']={name:dict(path='/objects/'+value['sha256'],sha256_hex=value['sha256']) for name,value in workers['roles'].items()}
            selected['roles']['helper']=dict(path='/objects/old-helper',sha256_hex='old-helper')
            selected['roles']['supplemental_verifier']=selected['supplemental_verifier']
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            save(journey.C2R_EXECUTION,dict(runtime_build='old-runtime',worker_build='old-workers'))
            rows={'future-runtime':runtime,'future-workers':workers,'old-runtime':old_runtime,'old-workers':old_workers,
                'future-auditor':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='future-auditor')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'startup_reissue_selection',return_value=selected),                 mock.patch.object(journey,'c2r_selection',side_effect=AssertionError('old C2R selected')),                 mock.patch.object(journey,'c2r_execution_selection',side_effect=AssertionError('old clock selected')),                 mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),                 mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),                 mock.patch.object(journey.base.Journey,'__init__',base_init):
                value=journey.Journey()
                self.assertEqual(value.roles['wallet_test']['sha256_hex'],'future-sdk')
                self.assertEqual(value.roles['verifier']['sha256_hex'],journey.C1_PRIMARY_SHA)
                self.assertIsNone(value.c2r_execution)

    def test_future_source_denied_mounts_keep_old_clock_as_passive_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),                 mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']):parent=journey.start_startup_reissue(selected)
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):save(name,{})
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'public-fixture');return path
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','roles/wallet_test','roles/primary','roles/current-auditor'):file(name)
            roles={name:dict(path=str(root/path),sha256_hex=journey.sha(root/path)) for name,path in
                [('wallet_test','roles/wallet_test'),('verifier','roles/primary'),('supplemental_verifier','roles/current-auditor')]}
            core=type('Core',(),dict(TOOLS=root/'tools'))();before=(root/journey.C2R_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'core_module',return_value=core),                 mock.patch.object(journey,'validate_c2r_supplement',side_effect=AssertionError('ancestor clock selected')),                 mock.patch.object(journey,'validate_c2r_execution',side_effect=AssertionError('ancestor correction selected')):
                args,view=journey.service_mounts(roles)
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                self.assertEqual(manifest['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                for name in (journey.STARTUP_REISSUE_SELECTION,journey.STARTUP_REISSUE_SUPPLEMENT,journey.STARTUP_REISSUE_DECISION):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                query_name=selected['context']['predecessor_query_file'];query_path=root/query_name
                self.assertEqual((view/'root'/query_name).read_bytes(),query_path.read_bytes())
                retained=query_path.read_bytes();query_path.write_bytes(b'crossed query')
                with self.assertRaisesRegex(RuntimeError,'S08_STARTUP_REISSUE_SELECTED_QUERY_COPY'):
                    journey.service_mounts(roles)
                query_path.write_bytes(retained)
                selected_path=root/journey.STARTUP_REISSUE_SELECTION;retained_selection=selected_path.read_bytes()
                crossed=journey.read(selected_path);crossed['context']['predecessor_query_file']='../w/bob/private'
                selected_path.write_bytes(journey.base.encoded(crossed))
                with self.assertRaisesRegex(RuntimeError,'S08_STARTUP_REISSUE_QUERY_SAFE_COPY'):
                    journey.service_mounts(roles)
                selected_path.write_bytes(retained_selection)
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                self.assertFalse((view/'root/w').exists())
            self.assertEqual((root/journey.C2R_SUPPLEMENT).read_bytes(),before)

    def test_same_startup_clock_execution_correction_preserves_selection_and_rejects_scope_crossing(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root)
            roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
            roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
            selected['roles']=roles;save(journey.STARTUP_REISSUE_SELECTION,selected)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),                 mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']):parent=journey.start_startup_reissue(selected)
            corrected=copy.deepcopy(roles);corrected['wallet_test']=dict(path='/objects/proposal-sdk',sha256_hex='proposal-sdk')
            save('failure-evidence.json',dict(financial_command_issued=False,proof_jobs=0))
            value=dict(schema='cec-swaps-s08-c2r-startup-reissue-execution-correction-v1',root=str(root),
                original_selection_sha256=journey.sha(root/journey.STARTUP_REISSUE_SELECTION),supplement_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
                owner_decision_sha256=journey.sha(root/journey.STARTUP_REISSUE_DECISION),
                context=dict(retained_files={'failure-evidence.json':journey.sha(root/'failure-evidence.json')},stopped=dict(native_records=192)),
                roles=corrected,supplemental_verifier=corrected['supplemental_verifier'])
            save(journey.STARTUP_REISSUE_EXECUTION,value)
            before={name:(root/name).read_bytes() for name in (journey.STARTUP_REISSUE_SELECTION,journey.STARTUP_REISSUE_SUPPLEMENT,journey.STARTUP_REISSUE_DECISION)}
            with mock.patch.object(journey,'ROOT',root):
                journey.validate_startup_reissue_execution(value)
                self.assertEqual(journey.startup_reissue_execution_selection(),value)
                for key in ('original_selection_sha256','supplement_sha256','owner_decision_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_startup_reissue_execution(dict(value,**{key:'crossed'}))
                for name in ('verifier','escrow','provider'):
                    bad=copy.deepcopy(value);bad['roles'][name]=corrected['wallet_test']
                    with self.subTest(role=name),self.assertRaises(RuntimeError):journey.validate_startup_reissue_execution(bad)
                env=dict(CEC_SWAPS_S08_PHASE='startup-reissue-preflight',CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION=str(root/journey.STARTUP_REISSUE_SELECTION),
                    CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT=str(root/journey.STARTUP_REISSUE_SUPPLEMENT),CEC_SWAPS_S08_C2R_SELECTION=str(root/journey.C2R_SELECTION),
                    CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION=str(root/journey.STARTUP_REISSUE_EXECUTION))
                journey.require_c1_env(env)
                del env['CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION']
                with self.assertRaises(RuntimeError):journey.require_c1_env(env)
                manifest=dict(deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],parent_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
                    startup_reissue_selection_sha256=journey.sha(root/journey.STARTUP_REISSUE_SELECTION),startup_reissue_execution_sha256=journey.sha(root/journey.STARTUP_REISSUE_EXECUTION))
                journey.require_service_selection(manifest)
                manifest['startup_reissue_execution_sha256']='crossed'
                with self.assertRaises(RuntimeError):journey.require_service_selection(manifest)
                with mock.patch.object(journey,'startup_reissue_selection',return_value=selected),                     mock.patch.object(journey,'startup_reissue_stopped',return_value=dict(cleanup_sha256='first-clock-normal-stop',native_records=192)):
                    journey.retry_startup_reissue(selected)
                    retry=journey.read(root/'s08-startup-reissue-retry-first-clock-normal-stop.json')
                    self.assertEqual(retry['execution_correction_sha256'],journey.sha(root/journey.STARTUP_REISSUE_EXECUTION))
                    self.assertEqual(retry['action_deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                    with self.assertRaises(RuntimeError):journey.retry_startup_reissue(selected)
                first_bytes=(root/journey.STARTUP_REISSUE_EXECUTION).read_bytes()
                second=copy.deepcopy(value);second.update(correction_number=2,
                    previous_execution_correction_sha256=journey.sha(root/journey.STARTUP_REISSUE_EXECUTION))
                second['roles']['wallet_test']=dict(path='/objects/reply-sdk',sha256_hex='reply-sdk')
                save(journey.STARTUP_REISSUE_EXECUTION_2,second)
                self.assertEqual(journey.startup_reissue_execution_selection(),second)
                self.assertEqual(journey.startup_reissue_execution_selection(first_only=True),value)
                for changes in ({'previous_execution_correction_sha256':'crossed'},{'correction_number':3},{'roles':value['roles']}):
                    with self.subTest(second=changes),self.assertRaises(RuntimeError):
                        journey.validate_startup_reissue_execution(dict(second,**changes))
                env['CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION']=str(root/journey.STARTUP_REISSUE_EXECUTION)
                with self.assertRaises(RuntimeError):journey.require_c1_env(env)
                env['CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION']=str(root/journey.STARTUP_REISSUE_EXECUTION_2)
                journey.require_c1_env(env)
                manifest['startup_reissue_execution_sha256']=journey.sha(root/journey.STARTUP_REISSUE_EXECUTION_2)
                journey.require_service_selection(manifest)
                with mock.patch.object(journey,'startup_reissue_selection',return_value=selected),mock.patch.object(journey,'startup_reissue_stopped',return_value=dict(cleanup_sha256='second-stop',native_records=200)):
                    journey.retry_startup_reissue(selected)
                    retry=journey.read(root/'s08-startup-reissue-retry-second-stop.json')
                    self.assertEqual(retry['execution_correction_sha256'],journey.sha(root/journey.STARTUP_REISSUE_EXECUTION_2))
                    self.assertEqual(retry['action_deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                with mock.patch.object(journey,'publish_selection') as publish:
                    with self.assertRaisesRegex(RuntimeError,'CORRECTION_LIMIT'):
                        journey.publish_startup_reissue_execution_correction(root/'unused-roles.json')
                    publish.assert_not_called()
                self.assertEqual((root/journey.STARTUP_REISSUE_EXECUTION).read_bytes(),first_bytes)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.validate_startup_reissue_execution(second)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_second_startup_execution_correction_requires_measured_exact_unknown_metadata_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def save(name,value):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
            capture='captures/s08-startup-reissue-preflight-02'
            save(capture+'/wait.json',dict(actual_exit=101,completed_without_native_ready=False,timed_out=False))
            save(capture+'/process.json',dict(pid=123))
            (root/capture/'stderr').write_text('SWAPS_S08_PHASE_FAIL class=S08_C2_ORIGINAL_SWAP_STATUS')
            prefix='core/service-view/root/s08-startup-reissue-preflight-attempt-1'
            save(prefix+'-actor.json',dict(outcome='stopped',proof_jobs_started=0,network_jobs_started=0))
            save(prefix+'-config.json',dict(configuration='pinned'))
            save('cleanup-1794315475014613848.json',dict(native_stop=True));save('query.json',dict(proof_dispatched=True))
            save(journey.STARTUP_REISSUE_SELECTION,dict(context=dict(predecessor_query_file='query.json',expected=dict(trade_id_hex=journey.C1_TRADE))))
            request='restored/bob/owner/client/12aa3d73b10bcc3340d3150bf4374933.request.json'
            receipt=request.replace('.request.json','.receipt.json');raw=prefix+'-after.json'
            asked=dict(schema='cec-wallet-runtime-client-request-v1',local_request_id='exact',request_sha256_hex='digest',
                request=dict(command=dict(operation=dict(op='monitor_recovery_check',trade_id_hex=journey.C1_TRADE))))
            reply=dict(status='unknown',error_code='QUERY_COMMAND',swap=None)
            save(request,asked);save(raw,reply)
            delivered=dict(local_request_id='exact',request_sha256_hex='digest',phase='delivery_attempted_unknown',response=reply)
            save(receipt,delivered)
            os.utime(root/request,ns=(10**12,10**12));os.utime(root/raw,ns=(1300006000000,1300006000000))
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'startup_reissue_selection'),mock.patch.object(journey,'validate_startup_reissue_supplement'),mock.patch.object(journey,'startup_reissue_execution_selection'),mock.patch.object(journey,'startup_reissue_stopped',return_value=dict(cleanup_file='cleanup-1794315475014613848.json',native_records=200)):
                save(journey.STARTUP_REISSUE_SUPPLEMENT,dict(clock='unchanged'))
                context=journey.startup_reissue_execution_context(second=True)
                self.assertEqual(context['measured_reply_wait_ns'],300006000000)
                self.assertIn(request,context['retained_files']);self.assertIn(receipt,context['retained_files'])
                for altered in (dict(asked,request=dict(command=dict(operation=dict(op='monitor_complete',trade_id_hex=journey.C1_TRADE)))),dict(asked,local_request_id='crossed')):
                    save(request,altered);os.utime(root/request,ns=(10**12,10**12))
                    with self.assertRaisesRegex(RuntimeError,'EXACT_300_SECOND_UNKNOWN'):journey.startup_reissue_execution_context(second=True)
                save(request,asked);os.utime(root/request,ns=(10**12,10**12));os.utime(root/raw,ns=(1180000000000,1180000000000))
                with self.assertRaisesRegex(RuntimeError,'EXACT_300_SECOND_UNKNOWN'):journey.startup_reissue_execution_context(second=True)

    def test_future_preflight_requires_new_child_unused_and_exact_predecessor(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner,report=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),\
                 mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']):parent=journey.start_startup_reissue(selected)
            report=copy.deepcopy(report);report.update(schema='cec-swaps-s08-c2r-startup-reissue-preflight-v1',
                selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
                predecessor_consumption_sha256=selected['context']['predecessor_consumption_sha256'],query_report_sha256=selected['context']['query_report_sha256'],
                owner_decision_sha256=selected['context']['owner_decision_sha256'],predecessor_grant_digest_hex=selected['context']['predecessor_grant_digest_hex'],
                proof_recovery_consumed=False)
            grant=report['completion_authority'];grant.update(supplement=list(bytes.fromhex(report['supplement_sha256'])),boot_id=parent['boot_id'],
                started_monotonic_ns=parent['started_monotonic_ns'],action_deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
            grant['bounds']['deadline_unix']=parent['action_deadline_unix'];report['monitor']['recovery_completion']=copy.deepcopy(grant)
            report['checked_status']['swap']['monitor']=copy.deepcopy(report['monitor'])
            with mock.patch.object(journey,'ROOT',root):
                journey.checked_startup_reissue_authorization(report,parent,selected)
                for key,value in [('proof_recovery_consumed',True),('predecessor_consumption_sha256','ff'*32),('query_report_sha256','crossed')]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.checked_startup_reissue_authorization(dict(report,**{key:value}),parent,selected)



class Unit2QueryControllerTests(unittest.TestCase):
    def scaffold(self,root):
        save,old,owner,report=StartupReissueControllerTests.scaffold(self,root)
        owner.update(user_authorization_quote='I authorize 3 more reissues',authorized_reissue_count=3,selected_reissue_ordinal=1)
        save(journey.STARTUP_REISSUE_DECISION,owner)
        old.update(journey.startup_reissue_prospective_bindings(root,root/old['context']['predecessor_query_file']))
        old['context']['owner_decision_sha256']=journey.sha(root/journey.STARTUP_REISSUE_DECISION)
        save(journey.STARTUP_REISSUE_SELECTION,old)
        save(journey.STARTUP_REISSUE_SUPPLEMENT,dict(historical='expired unit1 clock; consumed child and financial UNKNOWN'))
        roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
        roles['verifier']=dict(path='/objects/'+journey.C1_PRIMARY_SHA,sha256_hex=journey.C1_PRIMARY_SHA)
        original=dict(roles=roles,runtime_build='old-runtime',worker_build='old-workers')
        save(journey.STARTUP_REISSUE_EXECUTION_2,original)
        decision=dict(schema='cec-swaps-s08-unit2-owner-decision-v1',explicit_owner_approval=True,scope='S08-UNIT2-QUERY_ONLY',
            user_authorization_quote=owner['user_authorization_quote'],authorized_reissue_count=3,selected_reissue_ordinal=2,
            predecessor_supplement_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600)
        save(journey.UNIT2_DECISION,decision)
        context=dict(old['context'],scope='QUERY_ONLY',allowance_unit=2,stopped=dict(native_records=208,absent_pids=[123,124],closed_ports=[19467],cleanup_sha256='stopped'),retained_files={})
        corrected=copy.deepcopy(roles);corrected['wallet_test']=dict(path='/objects/query-sdk',sha256_hex='query-sdk')
        value=dict(schema='cec-swaps-s08-unit2-query-selection-v1',root=str(root),scope='QUERY_ONLY',allowance_unit=2,offline_complete=True,
            original_selection_sha256=journey.sha(root/journey.STARTUP_REISSUE_SELECTION),predecessor_supplement_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
            execution_correction_sha256=journey.sha(root/journey.STARTUP_REISSUE_EXECUTION_2),owner_decision_sha256=journey.sha(root/journey.UNIT2_DECISION),context=context,
            roles=corrected,supplemental_verifier=corrected['supplemental_verifier'])
        save(journey.UNIT2_QUERY_SELECTION,value)
        return save,value,decision

    def test_unit2_new_clock_is_one_use_with_expired_unit1_passive_and_exact_query_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root)
            before={name:(root/name).read_bytes() for name in (journey.STARTUP_REISSUE_SELECTION,journey.STARTUP_REISSUE_SUPPLEMENT,journey.STARTUP_REISSUE_DECISION,journey.STARTUP_REISSUE_EXECUTION_2)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('unit1 timer used')):
                journey.unit2_query_selection()
                parent=journey.start_unit2_query(selected)
                self.assertEqual(parent['deadline_monotonic_ns']-parent['started_monotonic_ns'],7200*10**9)
                self.assertEqual(parent['action_deadline_monotonic_ns']-parent['started_monotonic_ns'],6600*10**9)
                with self.assertRaises(RuntimeError):journey.start_unit2_query(selected)
                for key,value in [('boot_id','crossed'),('scope','FINANCIAL'),('selection_sha256','crossed'),('allowance_unit',3),('effective_ticks',0),('action_deadline_monotonic_ns',parent['action_deadline_monotonic_ns']+1)]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit2_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.validate_unit2_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                for key,value in [('explicit_owner_approval',False),('selected_reissue_ordinal',3),('user_authorization_quote','inferred')]:
                    save(journey.UNIT2_DECISION,dict(decision,**{key:value}))
                    with self.subTest(decision=key),self.assertRaises(RuntimeError):journey.unit2_decision()
                save(journey.UNIT2_DECISION,decision)
                bad=copy.deepcopy(selected);bad['roles']['verifier']=dict(path='/changed',sha256_hex='changed')
                with self.assertRaises(RuntimeError):journey.unit2_query_selection(bad)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_unit2_phase_core_and_executor_selection_cannot_enter_financial_or_old_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+60*10**9
                def call(self,label,argv,env,**options):
                    calls.append((argv,env,options));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('expired unit1 timer used')):
                journey.phase(Capture(),selected['roles'],'validate-profile')
                self.assertFalse((root/journey.UNIT2_SUPPLEMENT).exists())
                parent=journey.start_unit2_query(selected);capture=Capture();capture.deadline_ns=parent['action_deadline_monotonic_ns']
                journey.phase(capture,selected['roles'],journey.UNIT2_QUERY_PHASE)
                _,env,options=calls[-1];journey.require_c1_env(env)
                self.assertIsNone(options['native_ready']);self.assertEqual(journey.selected_service_parent(),parent)
                self.assertFalse(any(key.startswith('CEC_SWAPS_S08_STARTUP_REISSUE_') for key in env))
                manifest=dict(query_only=True,unit2_query_selection_sha256=journey.sha(root/journey.UNIT2_QUERY_SELECTION),
                    parent_sha256=journey.sha(root/journey.UNIT2_SUPPLEMENT),deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
                journey.require_service_selection(manifest)
                for phase in ('startup-reissue-continue','monitor-tick','completion-continue','command','transfer'):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=phase))
                for changes in ({'CEC_NAM_NATIVE_READY_NONCE':'forged'},{'CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT':str(root/journey.STARTUP_REISSUE_SUPPLEMENT)}, {'CEC_NAM_PHASE_DEADLINE_NS':str(parent['action_deadline_monotonic_ns']+1)}):
                    with self.subTest(changes=changes),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,**changes))
                with self.assertRaises(RuntimeError):journey.phase(capture,selected['roles'],journey.UNIT2_QUERY_PHASE,native_ready=lambda _:None)
                with self.assertRaisesRegex(RuntimeError,'EXPLICIT_QUERY_ACTION'):journey.Journey()

    def test_unit2_source_denied_service_mounts_select_new_clock_and_only_public_lineage(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root)
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'fixture');return path
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):save(name,{})
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config',
                         'sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','w/bob/private','w/carol/private'):file(name)
            prior=journey.read(root/journey.STARTUP_REISSUE_EXECUTION_2)
            for name,pin in selected['roles'].items():
                pin['path']=str(file('roles/'+name));prior['roles'][name]['path']=pin['path']
            prior['roles']['wallet_test']['path']=str(file('roles/old-sdk'))
            selected['supplemental_verifier']=selected['roles']['supplemental_verifier']
            save(journey.STARTUP_REISSUE_EXECUTION_2,prior)
            selected['execution_correction_sha256']=journey.sha(root/journey.STARTUP_REISSUE_EXECUTION_2)
            evidence=file('host-only-private-evidence.json')
            selected['context']['retained_files'][evidence.name]=journey.sha(evidence)
            save(journey.UNIT2_QUERY_SELECTION,selected)
            core=type('Core',(),dict(TOOLS=root/'tools'))()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'startup_reissue_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'core_module',return_value=core),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('old startup clock selected')),mock.patch.object(journey,'validate_startup_reissue_execution',side_effect=AssertionError('old execution clock selected')):
                parent=journey.start_unit2_query(selected)
                args,view=journey.service_mounts(selected['roles'],query_only=True)
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                self.assertEqual(manifest['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                self.assertEqual(manifest['wallet'],selected['roles']['wallet_test'])
                for name in (journey.UNIT2_QUERY_SELECTION,journey.UNIT2_SUPPLEMENT,journey.UNIT2_DECISION,journey.STARTUP_REISSUE_SUPPLEMENT):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in value for value in args),forbidden)
                self.assertFalse((view/'root/w').exists())
                self.assertFalse((view/'root'/evidence.name).exists())
                evidence.unlink()  # Simulate the intentionally source-denied guest.
                journey.require_service_selection(manifest)
                journey.require_c1_env(dict(CEC_SWAPS_S08_PHASE=journey.UNIT2_QUERY_PHASE,
                    CEC_SWAPS_S08_UNIT2_QUERY_SELECTION=str(root/journey.UNIT2_QUERY_SELECTION),
                    CEC_SWAPS_S08_UNIT2_SUPPLEMENT=str(root/journey.UNIT2_SUPPLEMENT),
                    CEC_NAM_PHASE_DEADLINE_NS=str(parent['action_deadline_monotonic_ns'])))
                with self.assertRaises(FileNotFoundError):journey.unit2_query_selection()

    def test_unit2_constructor_selects_current_roles_and_never_validates_expired_ancestor_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root)
            save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            provenance=dict(source_files={},cargo_locks={})
            old_runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME},provenance=provenance)
            old_workers=dict(roles={name:dict(sha256=selected['roles'][name]['sha256_hex']) for name in journey.WORKERS},provenance=provenance)
            old_workers['roles']['wallet_test']=dict(sha256='wallet_test')
            runtime=copy.deepcopy(old_runtime);workers=copy.deepcopy(old_workers);workers['roles']['wallet_test']=dict(sha256='query-sdk')
            selected.update(runtime_build='new-runtime',worker_build='new-workers',supplemental_build='new-auditor')
            save(journey.UNIT2_QUERY_SELECTION,selected)
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            rows={'new-runtime':runtime,'new-workers':workers,'old-runtime':old_runtime,'old-workers':old_workers,
                'new-auditor':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='supplemental_verifier')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'startup_reissue_execution_selection',side_effect=AssertionError('expired unit1 execution selected')),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('expired unit1 clock used')),mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),mock.patch.object(journey.base.Journey,'__init__',base_init):
                value=journey.Journey(unit2_query=True)
                self.assertTrue(value.query_only);self.assertIsNone(value.startup_execution)
                self.assertEqual(value.roles,selected['roles'])

    def test_unit2_query_report_retains_unknown_active_child_and_never_infers_financial_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root);save(journey.UNIT2_SUPPLEMENT,dict(clock='new'))
            report=dict(schema='cec-swaps-s08-unit2-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,
                owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
                selection_sha256=journey.sha(root/journey.UNIT2_QUERY_SELECTION),supplement_sha256=journey.sha(root/journey.UNIT2_SUPPLEMENT),
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,
                consumed_record={'consumed':'active child'},consumed_record_sha256='aa'*32,consumed_grant_digest_hex='bb'*32,
                active_child={'state':'consumed'},active_child_sha256='cc'*32,predecessor_original_consumption_sha256='dd'*32,
                private_preparation_matches_consumed=True,native_ticket_state='NOT_EXPOSED_BY_EXISTING_API',
                original_outbox_tx_hex='actual-outbox',transaction_id_hex=None,escrow_winner_hex=None,original_fee_spent_by_hex=None)
            save('core/service-view/root/unit2-consumption-reconciliation-before.json',report)
            save('core/service-view/root/unit2-unrelated-private.json',dict(private='not a selected report'))
            collector=journey.CoreService.__new__(journey.CoreService);collector.view=root/'core/service-view'
            with mock.patch.object(journey,'ROOT',root):
                with self.assertRaisesRegex(RuntimeError,'FRESH_QUERY_ONLY_REPORT_REQUIRED'):journey.load_unit2_reconciliation(0)
                collector.collect()
                self.assertEqual(journey.load_unit2_reconciliation(0),report)
                self.assertFalse((root/'unit2-unrelated-private.json').exists())
                collector.collect()  # Identical retained reports remain immutable.
                save('unit2-consumption-reconciliation-before.json',dict(report,financial_command_issued=True))
                with self.assertRaises(RuntimeError):journey.load_unit2_reconciliation(0)
                incomplete=dict(report);del incomplete['active_child_sha256'];save('unit2-consumption-reconciliation-before.json',incomplete)
                with self.assertRaises(RuntimeError):journey.load_unit2_reconciliation(0)


class Unit3AmendmentTests(unittest.TestCase):
    def scaffold(self,root):
        save,prior,decision=Unit2QueryControllerTests.scaffold(self,root)
        save(journey.STARTUP_REISSUE_SUPPLEMENT,dict(historical='expired unit1',deadline_monotonic_ns=1234))
        prior['predecessor_supplement_sha256']=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT)
        unit2_owner=journey.read(root/journey.UNIT2_DECISION);unit2_owner['predecessor_supplement_sha256']=prior['predecessor_supplement_sha256'];save(journey.UNIT2_DECISION,unit2_owner)
        prior['owner_decision_sha256']=journey.sha(root/journey.UNIT2_DECISION);save(journey.UNIT2_QUERY_SELECTION,prior)
        save(journey.UNIT2_SUPPLEMENT,dict(historical='expired unit2 query-only clock'))
        query=dict(active_child_sha256='15'*32,consumed_record_sha256='d7'*32,consumed_grant_digest_hex='f3'*32)
        save(journey.UNIT3_QUERY,query);save(journey.UNIT3_STOPPED,dict(historical='all216 native stopped'))
        owner=dict(schema='cec-swaps-s08-unit3-owner-decision-v1',explicit_owner_approval=True,scope='EXACT_ORIGINAL_AMENDMENT',
            allowance_unit=3,authorized_reissue_count=3,selected_reissue_ordinal=3,final_reserved_allowance=True,prior_financial_outcome='UNKNOWN',
            exact_original_only=True,user_authorization_quote='Authorize this exact-original amendment',authorization_context_question='Full explicit exact-original question',
            budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,query_report_sha256=journey.sha(root/journey.UNIT3_QUERY),
            stopped_state_sha256=journey.sha(root/journey.UNIT3_STOPPED),**query)
        save(journey.UNIT3_DECISION,owner)
        prefix='core/service-view/root/s08-c2r-original-continue-attempt-2'
        save(prefix+'-continue.json',dict(status='accepted'))
        save(prefix+'-startup.json',dict(runtime_start_returned=True,financial_command_issued_before_startup=False,original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND))
        save('captures/s08-startup-reissue-continue/wait.json',dict(actual_exit=143,native_ready_handoff=True,timed_out=False))
        save('captures/s08-startup-reissue-continue/stderr',dict(stage='unknown'))
        save('cleanup-1794319879508431155.json',dict(native_stop_complete=True,cleanup_overrun_seconds=0,original_parent_deadline_ns=1234))
        with mock.patch.object(journey,'ROOT',root):evidence=journey.publish_unit3_unknown_evidence()
        evidence_files={evidence[name+'_file']:evidence[name+'_sha256'] for name in ('accepted_continue','started_receipt','phase_wait','phase_stderr','cleanup')}
        evidence_files[journey.UNIT3_UNKNOWN_EVIDENCE]=journey.sha(root/journey.UNIT3_UNKNOWN_EVIDENCE)
        context=dict(prior['context'],scope=journey.UNIT3_SCOPE,allowance_unit=3,unit3_amendment=True,predecessor_query_file=journey.UNIT3_QUERY,
            query_report_sha256=journey.sha(root/journey.UNIT3_QUERY),owner_decision_sha256=journey.sha(root/journey.UNIT3_DECISION),
            unknown_evidence_sha256=journey.sha(root/journey.UNIT3_UNKNOWN_EVIDENCE),retained_files=evidence_files,stopped=dict(native_records=216,cleanup_sha256='fresh216'),**query)
        roles=copy.deepcopy(prior['roles']);roles['wallet_test']=dict(path='/objects/unit3-sdk',sha256_hex='unit3-sdk')
        selected=dict(schema='cec-swaps-s08-unit3-selection-v1',root=str(root),scope=journey.UNIT3_SCOPE,allowance_unit=3,offline_complete=True,
            original_selection_sha256=journey.sha(root/journey.STARTUP_REISSUE_SELECTION),predecessor_supplement_sha256=journey.sha(root/journey.STARTUP_REISSUE_SUPPLEMENT),
            unit2_selection_sha256=journey.sha(root/journey.UNIT2_QUERY_SELECTION),unit2_supplement_sha256=journey.sha(root/journey.UNIT2_SUPPLEMENT),
            query_report_sha256=journey.sha(root/journey.UNIT3_QUERY),stopped_state_sha256=journey.sha(root/journey.UNIT3_STOPPED),
            owner_decision_sha256=journey.sha(root/journey.UNIT3_DECISION),unknown_evidence_sha256=journey.sha(root/journey.UNIT3_UNKNOWN_EVIDENCE),context=context,roles=roles,supplemental_verifier=roles['supplemental_verifier'])
        save(journey.UNIT3_SELECTION,selected);return save,selected,owner

    def test_final_unit3_start_preserves_both_old_clocks_and_refuses_crossing_or_renewal(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root)
            old={name:(root/name).read_bytes() for name in (journey.STARTUP_REISSUE_SUPPLEMENT,journey.UNIT2_SUPPLEMENT,journey.UNIT2_QUERY_SELECTION)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit3_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit2_supplement',side_effect=AssertionError('oldclock used')):
                parent=journey.start_unit3(selected)
                self.assertEqual(parent['deadline_monotonic_ns']-parent['started_monotonic_ns'],7200*10**9)
                self.assertEqual(parent['action_deadline_monotonic_ns']-parent['started_monotonic_ns'],6600*10**9)
                for key in ('original_selection_sha256','unit2_selection_sha256','unit2_supplement_sha256','query_report_sha256','stopped_state_sha256','unknown_evidence_sha256'):
                    self.assertEqual(parent[key],selected[key])
                    with self.subTest(lineage=key),self.assertRaises(RuntimeError):journey.validate_unit3_supplement(dict(parent,**{key:'crossed'}))
                evidence=journey.publish_unit3_unknown_evidence()
                self.assertEqual(evidence['terminal_actor_report_status'],'MISSING_UNKNOWN_NOT_ZERO')
                evidence_bytes=(root/journey.UNIT3_UNKNOWN_EVIDENCE).read_bytes()
                save(evidence['terminal_actor_report_file'],dict(proof_jobs_started=0,network_jobs_started=0))
                with self.assertRaisesRegex(RuntimeError,'ACTUAL_UNKNOWN_NOT_ZERO'):journey.publish_unit3_unknown_evidence()
                (root/evidence['terminal_actor_report_file']).unlink()
                original_wait=journey.read(root/evidence['phase_wait_file']);save(evidence['phase_wait_file'],dict(original_wait,actual_exit=0))
                with self.assertRaisesRegex(RuntimeError,'ACTUAL_UNKNOWN_NOT_ZERO'):journey.publish_unit3_unknown_evidence()
                save(evidence['phase_wait_file'],original_wait)
                self.assertEqual((root/journey.UNIT3_UNKNOWN_EVIDENCE).read_bytes(),evidence_bytes)
                with self.assertRaises(RuntimeError):journey.start_unit3(selected)
                for key,value in [('boot_id','crossed'),('allowance_unit',4),('selection_sha256','crossed'),('unit3_amendment',False),('restored_owner','other'),('max_ticks',65)]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit3_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.validate_unit3_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                for key,value in [('prior_financial_outcome','zero workers'),('exact_original_only',False),('user_authorization_quote','inferred'),('consumed_record_sha256','crossed')]:
                    save(journey.UNIT3_DECISION,dict(owner,**{key:value}))
                    with self.subTest(decision=key),self.assertRaises(RuntimeError):journey.unit3_decision()
                save(journey.UNIT3_DECISION,owner)
            for name,value in old.items():self.assertEqual((root/name).read_bytes(),value)

    def test_unit3_phase_current_clock_preempts_query_only_and_old_startup_with_exact_tail_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+60*10**9
                def call(self,label,argv,env,**options):
                    calls.append((argv,env,options));folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit3_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit2_supplement',side_effect=AssertionError('oldunit2 timer')),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('oldunit1 timer')):
                journey.phase(Capture(),selected['roles'],'validate-profile');self.assertFalse((root/journey.UNIT3_SUPPLEMENT).exists())
                parent=journey.start_unit3(selected);capture=Capture();capture.deadline_ns=parent['action_deadline_monotonic_ns']
                journey.phase(capture,selected['roles'],'unit3-recovery-preflight')
                _,env,options=calls[-1];journey.require_c1_env(env);self.assertEqual(journey.selected_service_parent(),parent)
                self.assertFalse(any(key.startswith(('CEC_SWAPS_S08_UNIT2_','CEC_SWAPS_S08_STARTUP_REISSUE_')) for key in env))
                manifest=dict(unit3_selection_sha256=journey.sha(root/journey.UNIT3_SELECTION),parent_sha256=journey.sha(root/journey.UNIT3_SUPPLEMENT),deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
                journey.require_service_selection(manifest)
                for phase in ('monitor-tick','completion-authorize','startup-reissue-continue',journey.UNIT2_QUERY_PHASE):
                    with self.subTest(phase=phase),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=phase))
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_NAM_PHASE_DEADLINE_NS=str(parent['action_deadline_monotonic_ns']+1)))
                with self.assertRaisesRegex(RuntimeError,'REQUIRES_CORRECTION'):journey.retry_unit3(selected)
                with self.assertRaisesRegex(RuntimeError,'EXPLICIT_AMENDMENT_ACTION'):journey.Journey(unit2_query=True)
                request=dict(label='native-onward',owner=1,recipient=0,asset_hex=journey.CEC,amount=39,fee=1)
                journey.require_c1_request('transfer',request)
                with self.assertRaises(RuntimeError):journey.require_c1_request('transfer',dict(request,amount=38))

    def test_unit3_constructor_selects_final_software_without_revalidating_expired_unit1_or_unit2(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root)
            prior=journey.read(root/journey.UNIT2_QUERY_SELECTION);prior.update(runtime_build='prior-runtime',worker_build='prior-workers');save(journey.UNIT2_QUERY_SELECTION,prior)
            selected.update(unit2_selection_sha256=journey.sha(root/journey.UNIT2_QUERY_SELECTION),runtime_build='unit3-runtime',worker_build='unit3-workers',supplemental_build='unit3-auditor')
            save(journey.UNIT3_SELECTION,selected);save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            provenance=dict(source_files={},cargo_locks={});runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME},provenance=provenance)
            old_workers=dict(roles={name:dict(sha256=prior['roles'][name]['sha256_hex']) for name in journey.WORKERS},provenance=provenance)
            workers=copy.deepcopy(old_workers);workers['roles']['wallet_test']=dict(sha256='unit3-sdk')
            rows={'prior-runtime':runtime,'prior-workers':old_workers,'unit3-runtime':runtime,'unit3-workers':workers,
                'unit3-auditor':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='supplemental_verifier')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'startup_reissue_execution_selection',side_effect=AssertionError('expired unit1 execution selected')),mock.patch.object(journey,'validate_unit2_supplement',side_effect=AssertionError('unit2timerselected')),mock.patch.object(journey,'validate_startup_reissue_supplement',side_effect=AssertionError('unit1timerselected')),mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),mock.patch.object(journey.base.Journey,'__init__',base_init):
                value=journey.Journey(unit3=True)
                self.assertFalse(value.query_only);self.assertIsNone(value.unit2_query);self.assertIsNone(value.startup_execution)
                self.assertEqual(value.roles,selected['roles']);self.assertEqual(value.unit3,selected)

    def test_unit3_fresh_preflight_binds_unknown_predecessor_and_collector_exact_family(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit3_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit3(selected)
            # Reuse genuine-shaped checked C2R projection, updating only the
            # final prospective authority and immutable predecessor joins.
            with tempfile.TemporaryDirectory() as prior_directory:
                _,_,_,report=S08C2RTests.scaffold(self,Path(prior_directory))
            report=copy.deepcopy(report);report.update(schema='cec-swaps-s08-unit3-recovery-preflight-v1',prior_financial_outcome='UNKNOWN',
                proof_recovery_consumed=False,proof_jobs_started=0,network_jobs_started=0,selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.UNIT3_SUPPLEMENT),
                **{key:selected['context'][key] for key in ('query_report_sha256','owner_decision_sha256','active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')})
            grant=report['completion_authority'];grant.update(supplement=list(bytes.fromhex(report['supplement_sha256'])),boot_id=parent['boot_id'],started_monotonic_ns=parent['started_monotonic_ns'],action_deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
            grant['bounds'].update(start_unix=parent['start_unix'],deadline_unix=parent['action_deadline_unix'])
            # Both temporary fixtures describe this same signed cutoff, even
            # if their independent scaffold calls cross a wall-clock second.
            report['monitor']['public_preimage_eligibility']['first_reveal_before_unix']=selected['context']['signed_first_reveal_before_unix']
            old_completion=journey.read(root/journey.C2R_FINAL_QUERY)['original_status']['monitor']['completion']
            report['monitor']['completion']=copy.deepcopy(old_completion);grant['authority']=copy.deepcopy(old_completion['authority'])
            report['monitor']['recovery_completion']=copy.deepcopy(grant);report['checked_status']['swap']['monitor']=copy.deepcopy(report['monitor'])
            save('core/service-view/root/unit3-recovery-preflight.json',report)
            collector=journey.CoreService.__new__(journey.CoreService);collector.view=root/'core/service-view'
            with mock.patch.object(journey,'ROOT',root):
                collector.collect();journey.checked_unit3_authorization(report,parent,selected)
                self.assertEqual(journey.load_unit3_preflight(0,selected)['consumed_record_sha256'],selected['context']['consumed_record_sha256'])
                for changes in ({'consumed_record_sha256':'crossed'},{'prior_financial_outcome':'zero workers'},{'proof_recovery_consumed':True},{'proof_jobs_started':1}):
                    with self.subTest(changes=changes),self.assertRaises(RuntimeError):journey.checked_unit3_authorization(dict(report,**changes),parent,selected)


class Unit4ContinuationTests(unittest.TestCase):
    def scaffold(self,root):
        save,prior,_=Unit3AmendmentTests.scaffold(self,root)
        save(journey.UNIT3_SUPPLEMENT,dict(historical='expired unit3 consumed UNKNOWN',deadline_monotonic_ns=1000))
        grant_file='core/service-view/root/unit3-proof-recovery-grant.json';save(grant_file,dict(original='actual Unit3 grant'))
        prefix='core/service-view/root/s08-c2r-original-continue-attempt-3';digest='50'*32
        save(prefix+'-continue.json',dict(status='accepted'));save(prefix+'-startup.json',dict(runtime_start_returned=True,financial_command_issued_before_startup=False,
            original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,grant_digest_hex=digest))
        save('captures/s08-unit3-recovery-continue/wait.json',dict(actual_exit=143,native_ready_handoff=True,timed_out=False));save('captures/s08-unit3-recovery-continue/stderr',dict(stage='UNKNOWN'))
        save('unit3-cleanup.json',dict(native_stop_complete=True,cleanup_overrun_seconds=0,original_parent_deadline_ns=1000))
        stopped=dict(native_records=232,absent_pids=[],closed_ports=[],cleanup_file='unit3-cleanup.json',cleanup_sha256=journey.sha(root/'unit3-cleanup.json'),process_records_sha256='records')
        save(journey.UNIT4_STOPPED,dict(status='PASS',financial_outcome='UNKNOWN',terminal_actor_report='MISSING_UNKNOWN_NOT_ZERO',retained_files_unchanged=True,stopped=stopped))
        owner=dict(schema='cec-swaps-s08-unit4-owner-decision-v1',explicit_owner_approval=True,scope='EXACT_ORIGINAL_CONTINUATION',allowance_unit=4,
            additional_allowances_authorized=1,additional_reissues_authorized=1,prior_financial_outcome='UNKNOWN',exact_original_only=True,
            user_authorization_quote='Authorize one additional exact-original continuation',authorization_context_question='Full exact new question',budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,
            predecessor_selection_sha256=journey.sha(root/journey.UNIT3_SELECTION),predecessor_supplement_sha256=journey.sha(root/journey.UNIT3_SUPPLEMENT),stopped_state_sha256=journey.sha(root/journey.UNIT4_STOPPED),
            predecessor_grant_file=grant_file,predecessor_grant_file_sha256=journey.sha(root/grant_file),predecessor_grant_digest_hex=digest)
        save(journey.UNIT4_DECISION,owner)
        with mock.patch.object(journey,'ROOT',root):evidence=journey.publish_unit4_unknown()
        files={evidence[key+'_file']:evidence[key+'_sha256'] for key in ('accepted_continue','started_receipt','phase_wait','phase_stderr','cleanup')}
        files[grant_file]=owner['predecessor_grant_file_sha256'];files[journey.UNIT4_UNKNOWN]=journey.sha(root/journey.UNIT4_UNKNOWN)
        context=dict(prior['context'],scope=journey.UNIT4_SCOPE,allowance_unit=4,unit4_continuation=True,stopped=stopped,predecessor_grant_digest_hex=digest,retained_files=files)
        for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex','query_report_sha256','predecessor_query_file'):context.pop(key,None)
        roles=copy.deepcopy(prior['roles']);roles['wallet_test']=dict(path='/objects/unit4-sdk',sha256_hex='unit4-sdk');roles['supplemental_verifier']=dict(path='/objects/unit4-auditor',sha256_hex='unit4-auditor')
        selected=dict(schema='cec-swaps-s08-unit4-selection-v1',root=str(root),scope=journey.UNIT4_SCOPE,allowance_unit=4,offline_complete=True,context=context,
            **{key:journey.sha(root/name) for key,name in journey.UNIT4_LINEAGE.items()},predecessor_grant_file_sha256=owner['predecessor_grant_file_sha256'],predecessor_grant_digest_hex=digest,
            roles=roles,supplemental_verifier=roles['supplemental_verifier'])
        save(journey.UNIT4_SELECTION,selected);return save,selected,owner

    def test_unit4_new_clock_is_one_use_and_preserves_expired_unit3_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root)
            old=(root/journey.UNIT3_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit3_supplement',side_effect=AssertionError('expiredunit3 selected')):
                parent=journey.start_unit4(selected);self.assertEqual(parent['deadline_monotonic_ns']-parent['started_monotonic_ns'],7200*10**9)
                self.assertEqual(parent['action_deadline_monotonic_ns']-parent['started_monotonic_ns'],6600*10**9)
                for key in journey.UNIT4_LINEAGE:
                    self.assertEqual(parent[key],selected[key])
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit4_supplement(dict(parent,**{key:'crossed'}))
                for key,value in [('allowance_unit',5),('boot_id','other'),('max_ticks',65),('predecessor_grant_digest_hex','wrong')]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit4_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.start_unit4(selected)
                with self.assertRaises(RuntimeError):journey.validate_unit4_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                save(journey.UNIT4_DECISION,dict(owner,additional_reissues_authorized=2))
                with self.assertRaises(RuntimeError):journey.unit4_decision()
            self.assertEqual((root/journey.UNIT3_SUPPLEMENT).read_bytes(),old)

    def test_unit4_phase_core_and_source_denied_metadata_select_current_clock_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,owner=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+60*10**9
                def call(self,label,argv,env,**options):
                    calls.append((env,options));folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit3_supplement',side_effect=AssertionError('oldtimer')):
                journey.phase(Capture(),selected['roles'],'validate-profile');self.assertFalse((root/journey.UNIT4_SUPPLEMENT).exists())
                parent=journey.start_unit4(selected);capture=Capture();capture.deadline_ns=parent['action_deadline_monotonic_ns']
                journey.phase(capture,selected['roles'],'unit4-recovery-preflight');env,_=calls[-1];journey.require_c1_env(env)
                self.assertEqual(journey.selected_service_parent(),parent)
                self.assertFalse(any(key.startswith('CEC_SWAPS_S08_UNIT3_') for key in env))
                manifest=dict(unit4_selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),parent_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
                journey.require_service_selection(manifest)
                for name in ('unit3-recovery-continue','monitor-tick','recovery-resume',journey.UNIT2_QUERY_PHASE):
                    with self.subTest(name=name),self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_PHASE=name))
                # A guest validates copied immutable metadata, without a host
                # alias to the retained private Unit3 grant file.
                (root/owner['predecessor_grant_file']).unlink();journey.require_c1_env(env)
                with self.assertRaises(FileNotFoundError):journey.unit4_selection()

    def test_unit4_software_correction_routes_only_new_software_and_retry_preserves_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit4(selected)
            roles=copy.deepcopy(selected['roles']);roles['wallet_test']=dict(path='/objects/fixed-sdk',sha256_hex='fixed-sdk');roles['supplemental_verifier']=dict(path='/objects/fixed-auditor',sha256_hex='fixed-auditor')
            save('metadata-failure.json',dict(scope='new metadata actor only',proof_jobs_started=0,prior_financial_outcome='UNKNOWN'))
            stopped=dict(native_records=240,cleanup_sha256='normal-metadata-stop')
            value=dict(schema='cec-swaps-s08-unit4-execution-correction-v1',root=str(root),original_selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),
                supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),owner_decision_sha256=journey.sha(root/journey.UNIT4_DECISION),
                context=dict(stopped=stopped,retained_files={'metadata-failure.json':journey.sha(root/'metadata-failure.json')}),roles=roles,supplemental_verifier=roles['supplemental_verifier'])
            save(journey.UNIT4_EXECUTION,value);original_clock=(root/journey.UNIT4_SUPPLEMENT).read_bytes();calls=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**options):
                    calls.append(env);folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_retry_stopped',return_value=stopped):
                journey.unit4_execution();journey.phase(Capture(),roles,'unit4-recovery-preflight');env=calls[-1];journey.require_c1_env(env)
                self.assertEqual(env['CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION'],str(root/journey.UNIT4_EXECUTION))
                manifest=dict(unit4_selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),parent_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),
                    deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],unit4_execution_sha256=journey.sha(root/journey.UNIT4_EXECUTION))
                journey.require_service_selection(manifest)
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(manifest,unit4_execution_sha256='crossed'))
                for key in ('original_selection_sha256','supplement_sha256','owner_decision_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.unit4_execution(dict(value,**{key:'crossed'}))
                for role in ('verifier','provider','escrow'):
                    bad=copy.deepcopy(value);bad['roles'][role]=roles['wallet_test']
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.unit4_execution(bad)
                self.assertEqual(journey.retry_unit4(selected),parent)
                retry=journey.read(root/'s08-unit4-retry-normal-metadata-stop.json');self.assertEqual(retry['started_monotonic_ns'],parent['started_monotonic_ns']);self.assertEqual(retry['action_deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])
                with self.assertRaises(FileExistsError):journey.retry_unit4(selected)
                with mock.patch.object(journey,'publish_selection') as publish:
                    with self.assertRaisesRegex(RuntimeError,'ONE_SOFTWARE_CORRECTION'):journey.publish_unit4_execution(root/'unused.json')
                    publish.assert_not_called()
                (root/'metadata-failure.json').unlink();journey.require_c1_env(env)
                with self.assertRaises(FileNotFoundError):journey.unit4_execution()
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.unit4_execution(check_retained=False)
            self.assertEqual((root/journey.UNIT4_SUPPLEMENT).read_bytes(),original_clock)

    def test_unit4_retry_inventory_includes_controller_and_private_sdk_from_retained_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit4(selected)
            save(journey.UNIT4_FIRST_STOPPED,dict(absent_owned_pids=[90000001,90000002]))
            save('cleanup-new-metadata.json',dict(scope='S08-UNIT4-CONTINUATION',cleanup_finished_monotonic_ns=1,native_stop_complete=True,success=False,cleanup_overrun_seconds=0,
                original_parent_deadline_ns=parent['deadline_monotonic_ns'],owned_children=[]))
            baseline=dict(absent_pids=[],native_records=240,closed_ports=[])
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit3_stopped',return_value=baseline):
                result=journey.unit4_retry_stopped();self.assertEqual(result['absent_pids'],[90000001,90000002])

    def test_unit4_correction_requires_actual_metadata_unknown_normal_zero_job_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit4(selected)
            prefix='core/service-view/root/s08-unit4-recovery-preflight';capture='captures/s08-unit4-recovery-preflight'
            actor=dict(outcome='stopped',proof_jobs_started=0,network_jobs_started=0);save(prefix+'-actor.json',actor);save(prefix+'-config.json',dict(pinned=True))
            request='restored/bob/owner/client/e0515b49a804c5874085b6553c55eec6.request.json';delivery=request.replace('.request.json','.receipt.json')
            asked=dict(local_request_id='exact',request_sha256_hex='request-sha',request=dict(command=dict(operation=dict(op='monitor_recovery_check',trade_id_hex=journey.C1_TRADE))))
            reply=dict(status='unknown',error_code='QUERY_COMMAND',swap=None);save(request,asked);save(prefix+'-after.json',reply)
            save(delivery,dict(local_request_id='exact',request_sha256_hex='request-sha',phase='delivery_attempted_unknown',response=reply))
            os.utime(root/request,ns=(10**12,10**12));os.utime(root/(prefix+'-after.json'),ns=(1420020000000,1420020000000))
            save(capture+'/wait.json',dict(actual_exit=101,completed_without_native_ready=False,timed_out=False))
            for name in ('stderr','stdout','process.json'):save(capture+'/'+name,dict(retained='actual phase'))
            save('stop.json',dict(normal=True));stopped=dict(native_records=240,absent_pids=[],closed_ports=[],cleanup_file='stop.json',cleanup_sha256=journey.sha(root/'stop.json'))
            save(journey.UNIT4_FIRST_STOPPED,dict(schema='cec-swaps-s08-unit4-first-preflight-stopped-v1',status='PASS',selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),
                retained_files_unchanged=True,financial_outcome='UNKNOWN_PRIOR_UNIT3',unit4_financial_command_issued=False,unit4_reissue_consumption='NOT_REACHED_PREFLIGHT_FAILED',
                native_records=240,absent_owned_pids=[],closed_ports=[],owner_endpoints_absent=True,cleanup_file='stop.json',cleanup_sha256=stopped['cleanup_sha256'],metadata_actor_sha256=journey.sha(root/(prefix+'-actor.json'))))
            save('core/service-view/root/unit4-consumption-reconciliation.json',dict(selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),source_bound=True,owner_actor_started=False,
                financial_command_issued=False,consumed_grant_digest_hex=selected['predecessor_grant_digest_hex'],original_outbox_tx_hex=None,escrow_winner_hex=None,original_fee_spent_by_hex=None))
            save('.local/CEC-SWAPS/S08/build/c2r/run-unit4-continuation-01-result.json',dict(actual_exit=1))
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'C',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_retry_stopped',return_value=stopped):
                context=journey.unit4_execution_context();self.assertEqual(context['metadata_reply_limit_seconds'],420);self.assertEqual(context['measured_reply_wait_ns'],420020000000)
                self.assertEqual(context['prior_financial_outcome'],'UNKNOWN');self.assertIn(str(root/'.local/CEC-SWAPS/S08/build/c2r/run-unit4-continuation-01-result.json'),context['retained_files'])
                save(prefix+'-actor.json',dict(actor,proof_jobs_started=1))
                with self.assertRaises(RuntimeError):journey.unit4_execution_context()
                save(prefix+'-actor.json',actor);save('unit4-proof-recovery-grant.json',dict(unused='routing file only'))
                with self.assertRaisesRegex(RuntimeError,'NO_EMITTED_GRANT_OR_CONTINUE'):journey.unit4_execution_context()

    def test_unit4_preflight_requires_fresh_actual_unit3_query_before_new_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit4(selected)
            query=dict(schema='cec-swaps-s08-unit4-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),
                consumed_grant_digest_hex=selected['predecessor_grant_digest_hex'],active_child_sha256='aa'*32,consumed_record_sha256='bb'*32,original_outbox_tx_hex=None,escrow_winner_hex=None,original_fee_spent_by_hex=None,
                private_preparation_matches_consumed=True,original_fee_lock_valid=True,original_reservations_valid=True,accepted_root_and_input_witnesses_valid=True,saved_policy_lifetimes=dict(valid=True))
            save('unit4-consumption-reconciliation.json',query)
            report=dict(query_report_file='unit4-consumption-reconciliation.json',query_report_sha256=journey.sha(root/'unit4-consumption-reconciliation.json'),prior_financial_outcome='UNKNOWN',proof_recovery_consumed=False,
                proof_jobs_started=0,network_jobs_started=0,unknown_evidence_sha256=selected['unknown_evidence_sha256'],monitor=dict(public_preimage_eligibility={'classification':'verified_public'}),
                **{key:query[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')})
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'checked_c2r_authorization'):
                journey.checked_unit4_authorization(report,parent,selected)
                for key,value in [('original_outbox_tx_hex','existing'),('escrow_winner_hex','spent'),('private_preparation_matches_consumed',False),('consumed_grant_digest_hex','oldUnit1digest')]:
                    save('unit4-consumption-reconciliation.json',dict(query,**{key:value}));changed=dict(report,query_report_sha256=journey.sha(root/'unit4-consumption-reconciliation.json'))
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.checked_unit4_authorization(changed,parent,selected)



class Unit4CompletionAllowanceTests(unittest.TestCase):
    def scaffold(self,root):
        save,original,_=Unit4ContinuationTests.scaffold(self,root)
        save(journey.UNIT4_SUPPLEMENT,dict(historical='expired Unit4 clock unchanged',deadline_monotonic_ns=1234))
        prior_roles=copy.deepcopy(original['roles']);prior_roles['wallet_test']=dict(path='/objects/corrected-old-sdk',sha256_hex='corrected-old-sdk');prior_roles['supplemental_verifier']=dict(path='/objects/corrected-old-auditor',sha256_hex='corrected-old-auditor')
        save(journey.UNIT4_EXECUTION,dict(original_selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),owner_decision_sha256=journey.sha(root/journey.UNIT4_DECISION),roles=prior_roles,runtime_build='time-prior-runtime',worker_build='time-prior-workers',context=dict(retained_files={})))
        stopped=dict(native_records=248,absent_pids=[],closed_ports=[],cleanup_file='new-stop.json',cleanup_sha256='stopped')
        save(journey.UNIT4_COMPLETION_STOPPED,dict(status='PASS',unit4_grant_consumption='NOT_REACHED_QUERY_SAVE_FAILED'))
        save(journey.UNIT4_COMPLETION_REPLAY,dict(status='VERIFIED_SIGNED_FULL_REPLAY',height=1704,signed_follow_on_height=1705,original_C_present=True,original_N_spent=False,original_Bob_fee_spent=False,prior_worker_execution='UNKNOWN_UNCHANGED'))
        decision=dict(schema='cec-swaps-s08-unit4-completion-allowance-owner-decision-v1',explicit_owner_approval=True,scope=journey.UNIT4_COMPLETION_SCOPE,financial_slot=4,existing_unit4_slot_only=True,new_financial_children_authorized=0,
            user_authorization_quote='I authorize a new allowance',completion_authorization_quote='And I authorize whatever you need to complete the task',authorization_context_question='Actual new prospective time-only question',budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,
            unit4_selection_sha256=journey.sha(root/journey.UNIT4_SELECTION),prior_supplement_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT),unit4_execution_sha256=journey.sha(root/journey.UNIT4_EXECUTION),financial_owner_decision_sha256=journey.sha(root/journey.UNIT4_DECISION),
            stopped_state_sha256=journey.sha(root/journey.UNIT4_COMPLETION_STOPPED),replay_reconciliation_sha256=journey.sha(root/journey.UNIT4_COMPLETION_REPLAY),predecessor_grant_digest_hex=original['predecessor_grant_digest_hex'])
        save(journey.UNIT4_COMPLETION_DECISION,decision)
        context=dict(original['context'],scope=journey.UNIT4_COMPLETION_SCOPE,unit4_completion_allowance=True,stopped=stopped)
        roles=copy.deepcopy(prior_roles);roles['wallet_test']=dict(path='/objects/current-time-sdk',sha256_hex='current-time-sdk');roles['supplemental_verifier']=dict(path='/objects/current-time-auditor',sha256_hex='current-time-auditor')
        selected=dict(original);selected.update(schema='cec-swaps-s08-unit4-completion-allowance-selection-v1',scope=journey.UNIT4_COMPLETION_SCOPE,financial_slot=4,existing_unit4_slot_only=True,
            **{key:journey.sha(root/name) for key,name in journey.UNIT4_COMPLETION_LINEAGE.items()},financial_owner_decision_sha256=decision['financial_owner_decision_sha256'],context=context,roles=roles,supplemental_verifier=roles['supplemental_verifier'])
        save(journey.UNIT4_COMPLETION_SELECTION,selected);return save,selected,decision

    def test_time_only_start_keeps_financial_slot_and_old_clock_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,decision=self.scaffold(root)
            old={name:(root/name).read_bytes() for name in (journey.UNIT4_SELECTION,journey.UNIT4_SUPPLEMENT,journey.UNIT4_DECISION,journey.UNIT4_EXECUTION)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_completion_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit4_supplement',side_effect=AssertionError('expiredclockselected')),mock.patch.object(journey,'unit4_execution',side_effect=AssertionError('oldcorrectioncurrent')):
                parent=journey.start_unit4_completion(selected)
                self.assertEqual(parent['deadline_monotonic_ns']-parent['started_monotonic_ns'],7200*10**9);self.assertEqual(parent['action_deadline_monotonic_ns']-parent['started_monotonic_ns'],6600*10**9)
                self.assertEqual(parent['financial_slot'],4);self.assertEqual(parent['owner_decision_sha256'],selected['financial_owner_decision_sha256'])
                self.assertEqual(parent['time_owner_decision_sha256'],journey.sha(root/journey.UNIT4_COMPLETION_DECISION))
                for key in journey.UNIT4_COMPLETION_LINEAGE:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit4_completion_supplement(dict(parent,**{key:'crossed'}))
                for key,value in [('financial_slot',5),('existing_unit4_slot_only',False),('boot_id','wrong'),('owner_decision_sha256',parent['time_owner_decision_sha256'])]:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_unit4_completion_supplement(dict(parent,**{key:value}))
                with self.assertRaises(RuntimeError):journey.start_unit4_completion(selected)
                with self.assertRaises(RuntimeError):journey.validate_unit4_completion_supplement(parent,now=parent['action_deadline_monotonic_ns'])
                save(journey.UNIT4_COMPLETION_DECISION,dict(decision,new_financial_children_authorized=1))
                with self.assertRaises(RuntimeError):journey.unit4_completion_decision()
            for name,contents in old.items():self.assertEqual((root/name).read_bytes(),contents)

    def test_new_time_reaches_phase_core_and_guest_without_old_temporal_gates(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+60*10**9
                def call(self,label,argv,env,**options):
                    calls.append((env,options));folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_completion_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit4_supplement',side_effect=AssertionError('oldclockcurrent')),mock.patch.object(journey,'unit4_execution',side_effect=AssertionError('oldcorrectioncurrent')):
                journey.phase(Capture(),selected['roles'],'validate-profile');self.assertFalse((root/journey.UNIT4_COMPLETION_SUPPLEMENT).exists())
                parent=journey.start_unit4_completion(selected);capture=Capture();capture.deadline_ns=parent['action_deadline_monotonic_ns']
                journey.phase(capture,selected['roles'],'unit4-recovery-preflight');env,_=calls[-1];journey.require_c1_env(env)
                self.assertEqual(journey.selected_service_parent(),parent);self.assertNotIn('CEC_SWAPS_S08_UNIT4_SUPPLEMENT',env);self.assertNotIn('CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION',env)
                manifest=dict(unit4_completion_selection_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SELECTION),parent_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SUPPLEMENT),deadline_monotonic_ns=parent['action_deadline_monotonic_ns'])
                journey.require_service_selection(manifest)
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_UNIT4_SUPPLEMENT=str(root/journey.UNIT4_SUPPLEMENT)))
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(manifest,parent_sha256=journey.sha(root/journey.UNIT4_SUPPLEMENT)))
                with self.assertRaisesRegex(RuntimeError,'EXPLICIT_TIME_ACTION'):journey.Journey(unit4=True)
                private_grant=root/journey.read(root/journey.UNIT4_DECISION)['predecessor_grant_file'];private_grant.unlink()
                journey.require_c1_env(env)
                with self.assertRaises(FileNotFoundError):journey.unit4_completion_selection()

    def test_completion_constructor_selects_current_software_without_old_correction_timer(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            selected.update(runtime_build='time-runtime',worker_build='time-workers',supplemental_build='time-auditor');save(journey.UNIT4_COMPLETION_SELECTION,selected)
            save('reviewed-plan.json',journey.default_plan());save('artifact-bindings.json',{})
            save('runtime.json',dict(schema='cec-swaps-s08-runtime-v1',escrow_worker=selected['roles']['escrow']))
            prior=journey.read(root/journey.UNIT4_EXECUTION);provenance=dict(source_files={},cargo_locks={})
            runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME},provenance=provenance)
            old_workers=dict(roles={name:dict(sha256=prior['roles'][name]['sha256_hex']) for name in journey.WORKERS},provenance=provenance)
            workers=copy.deepcopy(old_workers);workers['roles']['wallet_test']=dict(sha256='current-time-sdk')
            rows={'time-prior-runtime':runtime,'time-prior-workers':old_workers,'time-runtime':runtime,'time-workers':workers,
                'time-auditor':dict(provenance=provenance,roles=dict(supplemental_verifier=dict(sha256='current-time-auditor')))}
            class Store:
                def __init__(self,**unused):pass
                def object(self,digest):return Path('/objects')/digest
            def base_init(value):value.capture=type('Capture',(),{})()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_execution',side_effect=AssertionError('expiredcorrectiontimer')),mock.patch.object(journey,'validate_unit4_supplement',side_effect=AssertionError('expiredunit4clock')),mock.patch.object(journey,'module',return_value=type('Artifacts',(),dict(Store=Store))()),mock.patch.object(journey.base,'validated_build_selection',side_effect=lambda store,key:(None,rows[key])),mock.patch.object(journey.base.Journey,'__init__',base_init):
                value=journey.Journey(unit4_completion=True)
                self.assertTrue(value.unit4);self.assertTrue(value.unit4_completion);self.assertIsNone(value.unit3_correction)
                self.assertEqual(value.roles,selected['roles']);self.assertFalse((root/journey.UNIT4_COMPLETION_SUPPLEMENT).exists())

    def test_preflight_requires_new_time_decision_and_fresh_query_under_same_financial_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'c1_epoch_identity',return_value='epoch'),mock.patch.object(journey,'unit4_completion_stopped',return_value=selected['context']['stopped']):parent=journey.start_unit4_completion(selected)
            query=dict(schema='cec-swaps-s08-unit4-consumption-reconciliation-v1',source_bound=True,normal_owner_stop=True,owner_actor_started=False,financial_command_issued=False,proof_jobs_started=0,network_jobs_started=0,
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,selection_sha256=parent['selection_sha256'],supplement_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SUPPLEMENT),time_owner_decision_sha256=parent['time_owner_decision_sha256'],
                consumed_grant_digest_hex=selected['predecessor_grant_digest_hex'],active_child_sha256='aa'*32,consumed_record_sha256='bb'*32,original_outbox_tx_hex=None,escrow_winner_hex=None,original_fee_spent_by_hex=None,private_preparation_matches_consumed=True,original_fee_lock_valid=True,original_reservations_valid=True,accepted_root_and_input_witnesses_valid=True,saved_policy_lifetimes=dict(valid=True))
            save('unit4-consumption-reconciliation-attempt-1.json',query)
            report=dict(query_report_file='unit4-consumption-reconciliation-attempt-1.json',query_report_sha256=journey.sha(root/'unit4-consumption-reconciliation-attempt-1.json'),prior_financial_outcome='UNKNOWN',proof_recovery_consumed=False,proof_jobs_started=0,network_jobs_started=0,
                unknown_evidence_sha256=selected['unknown_evidence_sha256'],monitor=dict(public_preimage_eligibility={'classification':'verified_public'}),time_owner_decision_sha256=parent['time_owner_decision_sha256'],**{key:query[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')})
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'checked_c2r_authorization') as check:
                journey.checked_unit4_authorization(report,parent,selected);self.assertEqual(check.call_args.kwargs['supplement_file'],journey.UNIT4_COMPLETION_SUPPLEMENT)
                with self.assertRaisesRegex(RuntimeError,'PREFLIGHT_TIME_AUTHORITY'):journey.checked_unit4_authorization(dict(report,time_owner_decision_sha256=selected['owner_decision_sha256']),parent,selected)


class Unit4PostproofTests(unittest.TestCase):
    def scaffold(self,root):
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value))
        roles={name:dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','supplemental_verifier'}}
        roles['verifier']=dict(path='/objects/primary',sha256_hex=journey.C1_PRIMARY_SHA)
        context=dict(root=str(root),restored_owner=str(root/'restored/bob'),expected=dict(command_id_hex=journey.C1_COMMAND),remaining_forecast=dict(action_seconds=2500,cleanup_seconds=600),retained_files={})
        original=dict(context=context,roles=roles,financial_owner_decision_sha256='11'*32,time_owner_decision_sha256='22'*32)
        save(journey.UNIT4_COMPLETION_SELECTION,original)
        parent=dict(started_monotonic_ns=10,action_deadline_monotonic_ns=6600*10**9,deadline_monotonic_ns=7200*10**9)
        save(journey.UNIT4_COMPLETION_SUPPLEMENT,parent);save(journey.UNIT4_POSTPROOF_STOPPED,{'retained':'actual normal stop'})
        selected=dict(schema='cec-swaps-s08-unit4-postproof-execution-selection-v1',root=str(root),mode=journey.UNIT4_POSTPROOF_MODE,offline_complete=True,
            original_selection_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SELECTION),supplement_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SUPPLEMENT),
            financial_owner_decision_sha256=original['financial_owner_decision_sha256'],time_owner_decision_sha256=original['time_owner_decision_sha256'],stopped_state_sha256=journey.sha(root/journey.UNIT4_POSTPROOF_STOPPED),
            expected_consumed_grant_digest_hex='33'*32,context=context,roles=copy.deepcopy(roles),supplemental_verifier=roles['supplemental_verifier'])
        selected['roles']['wallet_test']=dict(path='/objects/retained-sdk',sha256_hex='new-sdk')
        save(journey.UNIT4_POSTPROOF_SELECTION,selected)
        return save,original,parent,selected

    def test_postproof_selection_is_software_only_same_clock_and_frozen_primary(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,parent,selected=self.scaffold(root)
            before=(root/journey.UNIT4_COMPLETION_SUPPLEMENT).read_bytes()
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'validate_unit4_completion_supplement',return_value=(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])):
                journey.unit4_postproof_selection()
                for key in ('original_selection_sha256','supplement_sha256','time_owner_decision_sha256','stopped_state_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.unit4_postproof_selection(dict(selected,**{key:'crossed'}))
                bad=copy.deepcopy(selected);bad['context']['native_funding']={'changed':'financial context'}
                with self.assertRaises(RuntimeError):journey.unit4_postproof_selection(bad)
                for role in ('verifier','escrow','provider'):
                    bad=copy.deepcopy(selected);bad['roles'][role]=selected['roles']['wallet_test']
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.unit4_postproof_selection(bad)
                with self.assertRaisesRegex(RuntimeError,'EXPLICIT_ACTION'):journey.Journey(unit4_completion=True)
            self.assertEqual(before,(root/journey.UNIT4_COMPLETION_SUPPLEMENT).read_bytes())

    def test_postproof_phase_and_core_preserve_current_clock_and_deny_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,parent,selected=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**options):
                    calls.append((argv,env));folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'validate_unit4_completion_supplement',return_value=(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])),mock.patch.object(journey.time,'monotonic_ns',return_value=100):
                save('original-owner-offline.json',{})
                journey.phase(Capture(),selected['roles'],'retained-completion-continue')
                argv,env=calls[-1];self.assertEqual(argv[-1],'_core-exec')
                self.assertEqual(env['CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION'],str(root/journey.UNIT4_POSTPROOF_SELECTION))
                self.assertEqual(env['CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT'],str(root/journey.UNIT4_COMPLETION_SUPPLEMENT))
                self.assertFalse(any(key.startswith('CEC_SWAPS_S08_UNIT3_') for key in env));journey.require_c1_env(env)
                with self.assertRaises(RuntimeError):journey.phase(Capture(),selected['roles'],'unit4-recovery-continue')
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION=str(root/'crossed')))
                manifest=dict(unit4_completion_selection_sha256=selected['original_selection_sha256'],parent_sha256=selected['supplement_sha256'],deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],unit4_postproof_selection_sha256=journey.sha(root/journey.UNIT4_POSTPROOF_SELECTION))
                journey.require_service_selection(manifest)
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(manifest,unit4_postproof_selection_sha256='crossed'))

    def test_postproof_receipt_collector_pins_actual_candidate_and_refuses_release_or_missing_outbox(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,parent,selected=self.scaffold(root);tree=root/'core/service-view/root';(tree/'results').mkdir(parents=True)
            report=dict(schema='cec-swaps-s08-retained-completion-preflight-v1',status='PASS',source_bound=True,selection_sha256=journey.sha(root/journey.UNIT4_POSTPROOF_SELECTION),
                **{key:selected[key] for key in ('original_selection_sha256','supplement_sha256','financial_owner_decision_sha256','time_owner_decision_sha256')},
                consumed_grant_digest_hex=selected['expected_consumed_grant_digest_hex'],normal_owner_stop=True,financial_command_issued=False,owner_actor_started=False,proof_jobs_started=0,network_jobs_started=0,
                original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,outbox_present=True,intent_is_proved=True,candidate_identity_verified=True,signed_stage_verified=True,initial_protection=False,
                escrow_winner_hex=None,original_fee_spent_by_hex=None,transaction_id_hex='44'*32,candidate_sha256='55'*32,proof_sha256='66'*32,query_file='retained-candidate-reconciliation.json')
            (tree/report['query_file']).write_bytes(b'{"actual":"authenticated retained outbox"}');report['query_sha256']=journey.sha(tree/report['query_file'])
            name='retained-completion-preflight.json';(tree/name).write_bytes(journey.base.encoded(report))
            collector=object.__new__(journey.CoreService);collector.view=tree.parent
            with mock.patch.object(journey,'ROOT',root):
                collector.collect();journey.load_retained_completion_preflight(0,selected)
                for key,value in [('outbox_present',False),('initial_protection',True),('signed_stage_verified',False),('consumed_grant_digest_hex','99'*32),('query_file','../escape.json')]:
                    save(name,dict(report,**{key:value}))
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.load_retained_completion_preflight(0,selected)

    def test_postproof_forecast_keeps_query_actor_and_full_tail_before_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,parent,selected=self.scaffold(root);value=object.__new__(journey.Journey)
            value.postproof=selected;value.total_deadline_ns=parent['deadline_monotonic_ns'];value.height=lambda:2000
            save('clock-origin.json',dict(unix_seconds=0));save('limits.json',dict(funded_seconds=100000))
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_unit4_completion_supplement',return_value=(value.total_deadline_ns,parent['action_deadline_monotonic_ns'])),mock.patch.object(journey.time,'time',return_value=100):
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3301*10**9):value.require_postproof_headroom(startup=True)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3300*10**9):
                    with self.assertRaises(RuntimeError):value.require_postproof_headroom(startup=True)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-2951*10**9):value.require_postproof_headroom()
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-2950*10**9):
                    with self.assertRaises(RuntimeError):value.require_postproof_headroom()


class RetainedCompletionTimeTests(unittest.TestCase):
    def scaffold(self,root):
        save,original,old,selected=Unit4PostproofTests.scaffold(self,root)
        save(journey.UNIT4_DECISION,{'retained':'financial owner'})
        save(journey.UNIT4_COMPLETION_DECISION,dict(authorization_context_question='Actual previous question unchanged'))
        original['financial_owner_decision_sha256']=journey.sha(root/journey.UNIT4_DECISION)
        original['time_owner_decision_sha256']=journey.sha(root/journey.UNIT4_COMPLETION_DECISION)
        save(journey.UNIT4_COMPLETION_SELECTION,original)
        save(journey.UNIT4_COMPLETION_SUPPLEMENT,dict(old,expired=True,deadline_monotonic_ns=2))
        receipt='retained-completion-headroom-refusal.json'
        save(receipt,dict(required_pre_start_seconds=3300,remaining_action_seconds=3135.9,native_services_started=False,owner_actor_started=False,financial_command_issued=False,new_clock_started=False))
        decision=dict(schema='cec-swaps-s08-retained-completion-owner-decision-v1',explicit_owner_approval=True,authorization_basis='CONTINUING_COMPLETION_AUTHORITY',new_independent_user_reply=False,
            scope=journey.RETAINED_COMPLETION_SCOPE,financial_slot=4,existing_unit4_slot_only=True,new_financial_children_authorized=0,new_proofs_authorized=0,
            user_authorization_quote='I authorize a new allowance',completion_quote='And I authorize whatever you need to complete the task',authorization_context_question='Actual previous question unchanged',
            budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,original_selection_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SELECTION),prior_supplement_sha256=journey.sha(root/journey.UNIT4_COMPLETION_SUPPLEMENT),
            financial_owner_decision_sha256=original['financial_owner_decision_sha256'],prior_time_owner_decision_sha256=original['time_owner_decision_sha256'],stopped_state_sha256=journey.sha(root/journey.UNIT4_POSTPROOF_STOPPED),
            headroom_refusal_file=receipt,headroom_refusal_sha256=journey.sha(root/receipt),consumed_grant_digest_hex=selected['expected_consumed_grant_digest_hex'])
        save(journey.RETAINED_COMPLETION_DECISION,decision)
        selected.update(schema='cec-swaps-s08-retained-completion-selection-v1',scope=journey.RETAINED_COMPLETION_SCOPE,
            original_selection_sha256=decision['original_selection_sha256'],prior_supplement_sha256=decision['prior_supplement_sha256'],financial_owner_decision_sha256=decision['financial_owner_decision_sha256'],
            prior_time_owner_decision_sha256=decision['prior_time_owner_decision_sha256'],owner_decision_sha256=journey.sha(root/journey.RETAINED_COMPLETION_DECISION),time_owner_decision_sha256=journey.sha(root/journey.RETAINED_COMPLETION_DECISION),stopped_state_file=journey.UNIT4_POSTPROOF_STOPPED)
        selected['roles']['wallet']=dict(path='/objects/current-cli',sha256_hex='current-cli')
        selected.pop('supplement_sha256');selected['context']=copy.deepcopy(selected['context'])
        selected['context'].update(scope=journey.RETAINED_COMPLETION_SCOPE,retained_completion=True,stopped=dict(native_records=256,absent_pids=[],closed_ports=[]),stopped_state_file=journey.UNIT4_POSTPROOF_STOPPED)
        save(journey.RETAINED_COMPLETION_SELECTION,selected);(root/journey.UNIT4_POSTPROOF_SELECTION).unlink()
        return save,original,selected,decision

    def test_prospective_time_starts_once_preserving_consumed_authority_and_expired_clock(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,decision=self.scaffold(root)
            old={name:(root/name).read_bytes() for name in (journey.UNIT4_COMPLETION_SELECTION,journey.UNIT4_COMPLETION_SUPPLEMENT,journey.UNIT4_DECISION)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'unit4_postproof_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit4_completion_supplement',side_effect=AssertionError('old expired clock selected')):
                marker=journey.start_retained_completion(selected)
                self.assertEqual(marker['action_deadline_monotonic_ns']-marker['started_monotonic_ns'],6600*10**9)
                self.assertEqual(marker['deadline_monotonic_ns']-marker['action_deadline_monotonic_ns'],600*10**9)
                for key in journey.RETAINED_COMPLETION_JOINS:self.assertEqual(marker[key],selected[key])
                self.assertEqual(marker['expected_consumed_grant_digest_hex'],decision['consumed_grant_digest_hex'])
                self.assertEqual(marker['new_financial_children_authorized'],0);self.assertEqual(marker['new_proofs_authorized'],0)
                for key in journey.RETAINED_COMPLETION_JOINS:
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.validate_retained_completion_supplement(dict(marker,**{key:'crossed'}))
                with self.assertRaises(RuntimeError):journey.validate_retained_completion_supplement(marker,now=marker['action_deadline_monotonic_ns'])
                with self.assertRaises(RuntimeError):journey.validate_retained_completion_supplement(dict(marker,boot_id='crossed'))
                with self.assertRaises(RuntimeError):journey.start_retained_completion(selected)
            for name,raw in old.items():self.assertEqual((root/name).read_bytes(),raw)
            self.assertFalse((root/journey.UNIT4_POSTPROOF_SELECTION).exists())

    def test_new_time_env_core_and_profile_do_not_select_old_temporal_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,_=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+1800*10**9
                def call(self,label,argv,env,**options):
                    calls.append(env);folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'unit4_postproof_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_unit4_completion_supplement',side_effect=AssertionError('old clock')):
                capture=Capture();journey.phase(capture,selected['roles'],'validate-profile')
                self.assertFalse((root/journey.RETAINED_COMPLETION_SUPPLEMENT).exists())
                with self.assertRaises(RuntimeError):journey.phase(capture,selected['roles'],'retained-completion-continue')
                marker=journey.start_retained_completion(selected);capture.deadline_ns=marker['action_deadline_monotonic_ns']
                journey.phase(capture,selected['roles'],'retained-completion-continue');env=calls[-1];journey.require_c1_env(env)
                self.assertEqual(journey.selected_service_parent(),marker)
                self.assertFalse(any(key.startswith('CEC_SWAPS_S08_UNIT') for key in env))
                self.assertEqual(env['CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT'],str(root/journey.RETAINED_COMPLETION_SUPPLEMENT))
                manifest=dict(retained_completion_selection_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SELECTION),parent_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SUPPLEMENT),deadline_monotonic_ns=marker['action_deadline_monotonic_ns'])
                journey.require_service_selection(manifest)
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(manifest,parent_sha256=selected['prior_supplement_sha256']))
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT=str(root/journey.UNIT4_COMPLETION_SUPPLEMENT)))
                with self.assertRaises(RuntimeError):journey.phase(capture,selected['roles'],'unit4-recovery-continue')

    def test_prospective_cli_pin_may_change_but_old_same_clock_selector_rejects_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,_=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original):
                journey.retained_completion_selection()
                selected['roles']['wallet']=dict(path='/objects/other-current-cli',sha256_hex='other-current-cli')
                journey.retained_completion_selection(selected)
                bad=copy.deepcopy(selected);bad['roles']['provider']=bad['roles']['wallet']
                with self.assertRaises(RuntimeError):journey.retained_completion_selection(bad)
                runtime=dict(roles={name:dict(sha256=name) for name in journey.RUNTIME})
                workers=dict(roles={name:dict(sha256=name) for name in journey.WORKERS});workers['roles']['verifier']=dict(sha256=journey.C1_PRIMARY_SHA)
                current_runtime=copy.deepcopy(runtime);current_runtime['roles']['wallet']=dict(sha256='new-cli')
                current_workers=copy.deepcopy(workers);current_workers['roles']['wallet_test']=dict(sha256='new-sdk')
                journey.require_c2r_execution_roles(runtime,workers,current_runtime,current_workers)
                journey.require_c2r_execution_roles(runtime,workers,runtime,current_workers)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,parent,selected=Unit4PostproofTests.scaffold(self,root)
            selected['roles']['wallet']=dict(path='/objects/new-cli',sha256_hex='new-cli')
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'validate_unit4_completion_supplement',return_value=(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])):
                with self.assertRaises(RuntimeError):journey.unit4_postproof_selection(selected)

    def test_continuing_decision_cannot_add_proof_or_financial_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,decision=self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original):
                journey.retained_completion_selection()
                for key,value in [('new_independent_user_reply',True),('new_proofs_authorized',1),('new_financial_children_authorized',1),('financial_slot',5),('completion_quote','invented reply')]:
                    save(journey.RETAINED_COMPLETION_DECISION,dict(decision,**{key:value}))
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.retained_completion_decision()


class RetainedExecutionTests(unittest.TestCase):
    def scaffold(self,root):
        save,original,selected,decision=RetainedCompletionTimeTests.scaffold(self,root)
        with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'unit4_postproof_stopped',return_value=selected['context']['stopped']):parent=journey.start_retained_completion(selected)
        files={}
        for name in (journey.RETAINED_EXECUTION_STOPPED,'retained-candidate-reconciliation.json','retained-completion-preflight.json'):
            save(name,dict(retained='actual failure metadata'));files[name]=journey.sha(root/name)
        correction=dict(schema='cec-swaps-s08-retained-completion-execution-correction-v1',root=str(root),original_selection_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SELECTION),supplement_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SUPPLEMENT),owner_decision_sha256=selected['owner_decision_sha256'],
            context=dict(retained_files=files,stopped=dict(native_records=264,absent_pids=[],closed_ports=[]),pre_effect_forecast=dict(required_pre_start_seconds=3750,financial_tail_seconds=2500,pre_effect_query_and_actor_seconds=900)),roles=copy.deepcopy(selected['roles']),supplemental_verifier=selected['supplemental_verifier'])
        correction['roles']['wallet_test']=dict(path='/objects/query-first-sdk',sha256_hex='query-first-sdk');save(journey.RETAINED_EXECUTION,correction)
        return save,original,selected,parent,correction

    def test_fixed_execution_is_sdk_only_same_clock_and_binds_failure_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,parent,correction=self.scaffold(root)
            before={name:(root/name).read_bytes() for name in (journey.RETAINED_COMPLETION_SELECTION,journey.RETAINED_COMPLETION_SUPPLEMENT,journey.RETAINED_COMPLETION_DECISION)}
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original):
                journey.retained_execution_selection()
                for key in ('original_selection_sha256','supplement_sha256','owner_decision_sha256'):
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.retained_execution_selection(dict(correction,**{key:'crossed'}))
                for role in ('wallet','verifier','supplemental_verifier','provider'):
                    bad=copy.deepcopy(correction);bad['roles'][role]=bad['roles']['wallet_test']
                    with self.subTest(role=role),self.assertRaises(RuntimeError):journey.retained_execution_selection(bad)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']):
                    with self.assertRaises(RuntimeError):journey.retained_execution_selection()
                save('retained-candidate-reconciliation.json',dict(changed=True))
                with self.assertRaises(RuntimeError):journey.retained_execution_selection(check_retained=False)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_corrected_phase_and_core_bind_extra_software_without_changing_financial_selector(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,parent,correction=self.scaffold(root);calls=[]
            class Capture:
                deadline_ns=parent['action_deadline_monotonic_ns']
                def call(self,label,argv,env,**options):
                    calls.append(env);folder=root/'capture';folder.mkdir(exist_ok=True);(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS');return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original):
                journey.phase(Capture(),correction['roles'],'retained-completion-continue');env=calls[-1];journey.require_c1_env(env)
                self.assertEqual(env['CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION'],str(root/journey.RETAINED_COMPLETION_SELECTION))
                self.assertEqual(env['CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION'],str(root/journey.RETAINED_EXECUTION))
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION=str(root/'crossed')))
                manifest=dict(retained_completion_selection_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SELECTION),parent_sha256=journey.sha(root/journey.RETAINED_COMPLETION_SUPPLEMENT),deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],retained_execution_sha256=journey.sha(root/journey.RETAINED_EXECUTION))
                journey.require_service_selection(manifest)
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(manifest,retained_execution_sha256='crossed'))

    def test_retry_measured_query_budget_preserves_full_tail_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,original,selected,parent,correction=self.scaffold(root);value=object.__new__(journey.Journey)
            value.postproof=selected;value.postproof_correction=correction;value.total_deadline_ns=parent['deadline_monotonic_ns']
            value.height=lambda:2000;save('clock-origin.json',dict(unix_seconds=0));save('limits.json',dict(funded_seconds=100000))
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'unit4_completion_selection',return_value=original),mock.patch.object(journey,'validate_retained_completion_supplement',return_value=(parent['deadline_monotonic_ns'],parent['action_deadline_monotonic_ns'])),mock.patch.object(journey.time,'time',return_value=100):
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3751*10**9):value.require_postproof_headroom(startup=True)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3750*10**9):
                    with self.assertRaises(RuntimeError):value.require_postproof_headroom(startup=True)
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3401*10**9):value.require_postproof_headroom()
                with mock.patch.object(journey.time,'monotonic_ns',return_value=parent['action_deadline_monotonic_ns']-3400*10**9):
                    with self.assertRaises(RuntimeError):value.require_postproof_headroom()


class ProtectedClaimControllerTests(unittest.TestCase):
    def scaffold(self, root):
        save, _, prior, _, correction = RetainedExecutionTests.scaffold(self, root)
        save(journey.PROTECTED_STOPPED, dict(native_records=272))
        save(journey.PROTECTED_RECONCILIATION, dict(checked_height=2311, signed_successor=2312))
        decision = dict(schema='cec-swaps-s08-protected-claim-owner-decision-v1', scope=journey.PROTECTED_SCOPE,
                        mode=journey.PROTECTED_MODE, explicit_owner_approval=True, authorization_basis='CONTINUING_COMPLETION_AUTHORITY',
                        new_independent_user_reply=False, financial_slot=4, existing_unit4_slot_only=True,
                        new_proofs_authorized=0, new_financial_children_authorized=0, budget_seconds=7200, action_seconds=6600, cleanup_reserve_seconds=600,
                        expected_consumed_grant_digest_hex=prior['expected_consumed_grant_digest_hex'])
        previous = journey.read(root/journey.RETAINED_COMPLETION_DECISION)
        for key in ('user_authorization_quote', 'completion_quote', 'authorization_context_question'):
            decision[key] = previous[key]
        decision.update({key: journey.sha(root/name) for key, name in journey.PROTECTED_LINEAGE.items()})
        save(journey.PROTECTED_DECISION, decision)
        context = dict(prior['context'], scope=journey.PROTECTED_SCOPE, protected_claim=True, stopped=dict(native_records=272),
                       stopped_state_file=journey.PROTECTED_STOPPED, retained_files=dict(correction['context']['retained_files']),
                       remaining_forecast=dict(action_seconds=3400,cleanup_seconds=600),
                       candidate_identity=dict(transaction_id_hex='11'*32,candidate_sha256='22'*32,proof_sha256='33'*32))
        roles = copy.deepcopy(correction['roles'])
        roles['wallet_test'] = dict(path='/objects/protected-sdk',sha256_hex='protected-sdk')
        selected = dict(schema='cec-swaps-s08-protected-claim-selection-v1', root=str(root), scope=journey.PROTECTED_SCOPE, mode=journey.PROTECTED_MODE,
                        offline_complete=True, context=context, roles=roles, supplemental_verifier=roles['supplemental_verifier'],
                        **{key: decision[key] for key in journey.PROTECTED_JOINS if key != 'time_owner_decision_sha256'},
                        time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_DECISION))
        save(journey.PROTECTED_SELECTION, selected)
        return save, prior, selected

    def test_new_protected_clock_does_not_select_the_previous_clock_or_unprotected_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,prior,selected=self.scaffold(root)
            old=(root/journey.RETAINED_COMPLETION_SUPPLEMENT).read_bytes()
            calls=[]
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+1800*10**9
                def call(self,label,argv,env,**options):
                    calls.append(env)
                    folder=root/'capture';folder.mkdir(exist_ok=True)
                    (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS')
                    return folder
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'retained_completion_selection',return_value=prior),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']),mock.patch.object(journey,'validate_retained_completion_supplement',side_effect=AssertionError('previous clock selected')):
                capture=Capture();journey.phase(capture,selected['roles'],'validate-profile')
                self.assertFalse((root/journey.PROTECTED_CLOCK).exists())
                with self.assertRaises(RuntimeError):journey.phase(capture,selected['roles'],'protected-claim-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE)
                marker=journey.start_protected_claim(selected)
                capture.deadline_ns=marker['action_deadline_monotonic_ns']
                self.assertEqual(marker['action_deadline_monotonic_ns']-marker['started_monotonic_ns'],6600*10**9)
                self.assertEqual(marker['deadline_monotonic_ns']-marker['action_deadline_monotonic_ns'],600*10**9)
                for key in journey.PROTECTED_JOINS:self.assertEqual(marker[key],selected[key])
                journey.phase(capture,selected['roles'],'protected-claim-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE)
                env=calls[-1];journey.require_c1_env(env);self.assertEqual(journey.selected_service_parent(),marker)
                self.assertNotIn('CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT',env)
                with self.assertRaises(RuntimeError):journey.phase(capture,selected['roles'],'retained-completion-continue')
                with self.assertRaises(RuntimeError):journey.require_c1_env(dict(env,CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT=str(root/journey.RETAINED_COMPLETION_SUPPLEMENT)))
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(marker,now=marker['action_deadline_monotonic_ns'])
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(marker,previous_clock_sha256='crossed'))
                core=dict(protected_claim_selection_sha256=journey.sha(root/journey.PROTECTED_SELECTION),parent_sha256=journey.sha(root/journey.PROTECTED_CLOCK),deadline_monotonic_ns=marker['action_deadline_monotonic_ns'])
                journey.require_service_selection(core)
                with self.assertRaises(RuntimeError):journey.require_service_selection(dict(core,parent_sha256=selected['previous_clock_sha256']))
            self.assertEqual((root/journey.RETAINED_COMPLETION_SUPPLEMENT).read_bytes(),old)

    def test_query_and_onward_require_the_same_protected_candidate_and_exact_payout(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,prior,selected=self.scaffold(root)
            save(journey.PROTECTED_CLOCK,dict(test='protected clock'))
            query=dict(schema='cec-swaps-s08-protected-claim-query-v1',status='PASS',source_bound=True,signed_stage_verified=True,initial_protection=True,
                       protected_time_installed=True,retained_time_installed=True,financial_command_issued=False,owner_actor_started=False,
                       proof_jobs_started=0,network_jobs_started=0,selection_sha256=journey.sha(root/journey.PROTECTED_SELECTION),supplement_sha256=journey.sha(root/journey.PROTECTED_CLOCK),
                       time_owner_decision_sha256=selected['time_owner_decision_sha256'],consumed_grant_digest_hex=selected['expected_consumed_grant_digest_hex'],
                       original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,**selected['context']['candidate_identity'])
            save(journey.PROTECTED_QUERY,query)
            note=dict(origin=query['transaction_id_hex'],asset=journey.CEC,amount=40,index=0,eligible=True,spent=False,nullifier='exact payout')
            save('s08-native-payout-reopened-owner-1-snapshot.json',dict(notes=[note]))
            with mock.patch.object(journey,'ROOT',root):
                journey.load_protected_claim_query(0,selected)
                onward=dict(label='native-onward',owner=1,recipient=0,asset_hex=journey.CEC,amount=39,fee=1,required_input='exact payout')
                journey.require_protected_tail_request('transfer',onward)
                with self.assertRaises(RuntimeError):journey.require_protected_tail_request('transfer',dict(onward,required_input='different forty'))
                with self.assertRaises(RuntimeError):journey.require_protected_tail_request('transfer',dict(onward,owner=2))
                abort=dict(label='other-label',owner=1,operation=dict(op='external',trade_id_hex=journey.C1_TRADE,operation=dict(operation='abort')))
                with self.assertRaises(RuntimeError):journey.require_protected_tail_request('command',abort)
                for key,value in [('initial_protection',False),('protected_time_installed',False),('proof_sha256','44'*32),('transaction_id_hex','55'*32)]:
                    save(journey.PROTECTED_QUERY,dict(query,**{key:value}))
                    with self.subTest(key=key),self.assertRaises(RuntimeError):journey.load_protected_claim_query(0,selected)


    def test_readiness_correction_requires_explicit_new_clock_and_previous_consumption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save, retained, previous = self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root), mock.patch.object(journey.time,'monotonic_ns',return_value=1), mock.patch.object(journey.time,'time',return_value=1):
                previous_clock = journey.new_bounded_retained_clock(previous, journey.PROTECTED_SELECTION,
                    'cec-swaps-s08-protected-claim-clock-v1', journey.PROTECTED_JOINS)
            save(journey.PROTECTED_CLOCK, previous_clock)
            save(journey.PROTECTED_QUERY, dict(retained='previous query'))
            save(journey.PREVIOUS_PROTECTED_PIN, dict(retained='previous pin'))
            (root/journey.PREVIOUS_PROTECTED_USED).write_text(journey.sha(root/journey.PREVIOUS_PROTECTED_PIN))
            save(journey.PROTECTED_READINESS_STOPPED, dict(native_records=280))
            save(journey.PROTECTED_READINESS_RECONCILIATION, dict(checked_height=2670,signed_successor=2671))
            decision = dict(journey.read(root/journey.PROTECTED_DECISION),
                schema='cec-swaps-s08-protected-claim-readiness-owner-decision-v1',readiness_correction=True)
            decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_READINESS_LINEAGE.items()})
            save(journey.PROTECTED_READINESS_DECISION, decision)
            files = dict(previous['context']['retained_files'])
            for name in (*journey.PROTECTED_READINESS_LINEAGE.values(),journey.PROTECTED_READINESS_DECISION):
                files[name] = journey.sha(root/name)
            selected = dict(previous,readiness_correction=True,
                time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_READINESS_DECISION),
                **{key:decision[key] for key in journey.PROTECTED_READINESS_JOINS if key!='time_owner_decision_sha256'})
            selected['context'] = dict(previous['context'],readiness_correction=True,stopped=dict(native_records=280),
                stopped_state_file=journey.PROTECTED_READINESS_STOPPED,retained_files=files)
            selected['roles'] = dict(previous['roles'],wallet_test=dict(path='/objects/readiness-sdk',sha256_hex='readiness-sdk'))
            save(journey.PROTECTED_READINESS_SELECTION, selected)
            originals = {name:(root/name).read_bytes() for name in (journey.PROTECTED_SELECTION,journey.PROTECTED_CLOCK,
                journey.PROTECTED_DECISION,journey.PROTECTED_QUERY,journey.PREVIOUS_PROTECTED_PIN,journey.PREVIOUS_PROTECTED_USED)}
            with mock.patch.object(journey,'ROOT',root), mock.patch.object(journey,'retained_completion_selection',return_value=retained),\
                 mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                with self.assertRaisesRegex(RuntimeError,'S08_PROTECTED_READINESS_EXPLICIT_ACTION'):
                    journey.Journey(unit4_completion=True,postproof=True,protected=True)
                profile = dict(CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION=str(root/journey.PROTECTED_READINESS_SELECTION),
                               CEC_SWAPS_S08_PHASE='validate-profile')
                journey.require_protected_claim_env(profile,profile=True)
                self.assertFalse((root/journey.PROTECTED_READINESS_CLOCK).exists())
                with self.assertRaises(RuntimeError):
                    journey.require_protected_claim_env(dict(profile,CEC_SWAPS_S08_PHASE='protected-claim-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE),profile=True)
                marker = journey.start_protected_claim(selected)
                self.assertEqual(marker['previous_protected_clock_sha256'],journey.sha(root/journey.PROTECTED_CLOCK))
                self.assertEqual(marker['action_deadline_monotonic_ns']-marker['started_monotonic_ns'],6600*10**9)
                self.assertEqual(marker['deadline_monotonic_ns']-marker['action_deadline_monotonic_ns'],600*10**9)
                self.assertEqual(journey.selected_service_parent(),marker)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(previous_clock)
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                with self.assertRaises(RuntimeError):journey.load_protected_claim_query(0,selected)
                crossed = copy.deepcopy(selected)
                crossed['context']['candidate_identity']['proof_sha256'] = '44'*32
                with self.assertRaises(RuntimeError):journey.protected_claim_selection(crossed,readiness=True)
            for name, raw in originals.items():
                self.assertEqual((root/name).read_bytes(),raw)


    def test_readiness_startup_preopens_only_original_nodes_and_requires_exact_adoption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            native = root/'native'
            native.mkdir()
            (native/'processes.json').write_text('{}')
            stopped = dict(native_records=0,process_records_sha256=journey.sha(native/'processes.json'))
            events = []
            class Run:
                path = native
                manifest = dict(validators=[dict(operator_id=f'v{n:03}',abci_address=f'127.0.0.1:{32000+n}') for n in range(4)])
                def __init__(self): self.records = []
                def lock(self): return journey.contextlib.nullcontext()
                def require_reference_signing(self): events.append('reference-signing')
                def enforce_workload_envelope(self): events.append('envelope')
                def processes(self): return self.records
                def check_process(self,record): return not record.get('terminal')
                def native_preflight(self,operator): events.append(('preflight',operator['operator_id']))
                def spawn(self,operator,kind,records):
                    events.append(('spawn',kind,operator['operator_id']))
                    record = dict(operator=operator['operator_id'],kind=kind,pid=100+len(records),start_ticks='1')
                    records.append(record)
                    return record
            run = Run()
            with mock.patch.object(journey,'ROOT',root), mock.patch.object(journey.socket,'create_connection',return_value=journey.contextlib.nullcontext()) as connect:
                with self.assertRaisesRegex(RuntimeError,'PREOPEN_DEADLINE'):
                    journey.preopen_protected_readiness_nodes(run,stopped,journey.time.monotonic_ns())
                self.assertEqual(events,[])
                nodes = journey.preopen_protected_readiness_nodes(run,stopped,journey.time.monotonic_ns()+60*10**9)
                operators = [operator['operator_id'] for operator in run.manifest['validators']]
                self.assertEqual(events,['reference-signing','envelope']+[('preflight',name) for name in operators]+[('spawn','node',name) for name in operators])
                self.assertEqual([call.args[0] for call in connect.call_args_list],[('127.0.0.1',32000+n) for n in range(4)])
                self.assertTrue(all(0 < call.kwargs['timeout'] <= .2 for call in connect.call_args_list))
                run.records += [dict(operator=name,kind='engine',pid=200+n,start_ticks='1') for n,name in enumerate(operators)]
                journey.require_protected_readiness_adoption(run,stopped,nodes)
                run.records[0] = dict(run.records[0],pid=999)
                with self.assertRaisesRegex(RuntimeError,'EXACT_NODE_ADOPTION'):
                    journey.require_protected_readiness_adoption(run,stopped,nodes)


if __name__=='__main__':unittest.main()
