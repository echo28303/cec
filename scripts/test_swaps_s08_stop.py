#!/usr/bin/env python3
"""Closed Stop routing through the real broker/guest and a disposable actor."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


def controller():
    spec = importlib.util.spec_from_file_location('s08_stop', Path(__file__).with_name('swaps-s08.py'))
    value = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {}, clear=True):
        spec.loader.exec_module(value)
    return value


class StopTests(unittest.TestCase):
    def test_control_frame_cannot_select_another_command_or_path(self):
        s = controller()
        for request in ({'operation':'status'}, {'operation':'owner_stop','path':'/another/socket'}):
            with self.subTest(request=request):
                client, guest = socket.socketpair()
                try:
                    s.send_message(client, request)
                    with self.assertRaisesRegex(RuntimeError, 'CLOSED_OWNER_STOP_FRAME'):
                        s.receive_owner_stop(guest)
                finally:client.close();guest.close()

    def test_stop_helper_uses_only_selected_executor_and_fixed_phase(self):
        s = controller()
        with mock.patch.object(s.subprocess, 'run', return_value=mock.Mock(
                returncode=0, stdout=b'SWAPS_S08_PHASE_PASS')) as run:
            s.stop_serving_owner(dict(path='/selected/executor'), dict(CEC_SWAPS_S08_ACTOR_SESSION='ab'*16, CEC_SWAPS_S08_ACTOR_PHASE='snapshot', CEC_SWAPS_S08_ACTOR_OWNER='0'))
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], '/selected/executor')
        self.assertEqual(run.call_args.kwargs['env']['CEC_SWAPS_S08_PHASE'], 'owner-stop')
        self.assertEqual(set(run.call_args.kwargs['env']),
                         {'PATH', 'RAYON_NUM_THREADS', 'RUST_TEST_THREADS', 'CEC_SWAPS_S08_ROOT', 'CEC_SWAPS_S08_PHASE', *s.OWNER_ACTOR_FIELDS})
        self.assertEqual(run.call_args.kwargs['timeout'], 14)

    def test_stop_refusal_and_unknown_do_not_claim_terminal_success(self):
        s = controller()
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);s.ROOT=Path(temporary.name)
        for result in (mock.Mock(returncode=1, stdout=b'',stderr=b'refused'), mock.Mock(returncode=0, stdout=b'UNKNOWN',stderr=b'unknown')):
            with self.subTest(result=result.returncode), mock.patch.object(s.subprocess, 'run', return_value=result):
                with self.assertRaisesRegex(RuntimeError, 'STOP_REFUSED_OR_UNKNOWN'):
                    s.stop_serving_owner(dict(path='/selected/executor'), dict(CEC_SWAPS_S08_ACTOR_SESSION=os.urandom(16).hex(), CEC_SWAPS_S08_ACTOR_PHASE='snapshot', CEC_SWAPS_S08_ACTOR_OWNER='0'))

    def test_near_expired_action_still_allows_one_finite_terminal_cleanup(self):
        s = controller()
        with tempfile.TemporaryDirectory(prefix='s08-stop-deadline-') as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            s.ROOT = root
            finished = root/'stop-complete'
            executable = root/'no-wallet-child'
            executable.write_text('#!'+sys.executable+'\nimport pathlib,time\np=pathlib.Path('+repr(str(finished))+')\n'
                                  'while not p.exists():time.sleep(.005)\nprint("terminal report")\n')
            executable.chmod(0o700)
            client, guest = socket.socketpair()
            def stop(_wallet, _context, **_options):
                # Current action time expires during necessary Stop handling.
                time.sleep(.15)
                finished.write_bytes(b'nonfinancial terminal')
            s.send_message(client, s.OWNER_STOP_REQUEST)
            s.send_message(client, s.OWNER_STOP_REQUEST)  # Does not dispatch another Stop or reset grace.
            try:
                with mock.patch.object(s, 'stop_serving_owner', side_effect=stop) as stopping:
                    result = s.execute_bounded_wallet(dict(path=str(executable)),
                        dict(CEC_SWAPS_S08_PHASE='snapshot', CEC_SWAPS_S08_OWNER='0', CEC_SWAPS_S08_LABEL='native-onward-received'), [], .05, guest)
                self.assertEqual(result['code'], 0)
                self.assertIn(b'terminal report', base64.b64decode(result['stdout']))
                stopping.assert_called_once()
            finally:
                client.close();guest.close()

    def test_unfinished_stop_is_finite_and_fail_closed(self):
        s = controller()
        with tempfile.TemporaryDirectory(prefix='s08-stop-unfinished-') as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            s.ROOT = root
            executable = root/'nonterminating-no-wallet-child'
            pid = root/'child-pid'
            executable.write_text('#!'+sys.executable+'\nimport os,pathlib,time\n'
                                  'pathlib.Path('+repr(str(pid))+').write_text(str(os.getpid()))\ntime.sleep(60)\n')
            executable.chmod(0o700)
            started = time.monotonic()
            client, guest = socket.socketpair()
            try:
                with mock.patch.object(s, 'stop_serving_owner') as stopping, mock.patch.object(s, 'OWNER_STOP_GRACE_SECONDS', .1):
                    with self.assertRaisesRegex(RuntimeError, 'OWNER_STOP_TERMINAL_TIMEOUT'):
                        s.execute_bounded_wallet(dict(path=str(executable)), dict(CEC_SWAPS_S08_PHASE='snapshot', CEC_SWAPS_S08_OWNER='0', CEC_SWAPS_S08_LABEL='native-onward-received'), [], .05, guest)
            finally:client.close();guest.close()
            self.assertLess(time.monotonic()-started, 2)
            stopping.assert_called_once()
            self.assertTrue(pid.is_file())
            self.assertFalse(Path('/proc', pid.read_text()).exists())

    def test_broker_near_expired_action_waits_for_terminal_cleanup_reply(self):
        s = controller()
        with tempfile.TemporaryDirectory(prefix='s08-stop-broker-') as temporary:
            s.ROOT = Path(temporary)
            deadline = time.monotonic_ns()+5*10**9
            parent_record = s.ROOT/'controller-parent.json'
            parent_record.write_bytes(s.base.encoded(dict(deadline_monotonic_ns=deadline)))
            selection = dict(deadline_monotonic_ns=deadline, parent_sha256=s.sha(parent_record))
            request = dict(env=dict(CEC_SWAPS_S08_ROOT=str(s.ROOT), CEC_SWAPS_S08_PHASE='snapshot',
                                   CEC_SWAPS_S08_OWNER='1', CEC_NAM_PHASE_DEADLINE_NS=str(deadline)), timeout=.05)
            client, broker = socket.socketpair()
            parent, guest = socket.socketpair()
            errors = []
            def finish():
                try:
                    s.receive_executor_request(guest)
                    s.receive_owner_stop(guest)
                    time.sleep(.15)
                    s.send_message(guest, dict(code=0, stdout='', stderr=''))
                except BaseException as error:errors.append(error)
            worker = threading.Thread(target=finish)
            try:
                worker.start()
                s.send_executor_request(client, request, [])
                s.send_message(client, s.OWNER_STOP_REQUEST)
                s.broker_executor_request(selection, broker, parent, .05)
                self.assertEqual(s.read_message(client)['code'], 0)
                worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
            finally:
                for channel in (client, broker, parent, guest):channel.close()
                worker.join(2)

    def test_natural_terminal_completion_racing_stop_keeps_actual_result(self):
        s = controller()
        with tempfile.TemporaryDirectory(prefix='s08-stop-terminal-race-') as temporary:
            s.ROOT = Path(temporary)
            child = s.ROOT/'already-finishing-no-wallet-child'
            child.write_text('#!'+sys.executable+'\nprint("actual terminal report")\n')
            child.chmod(0o700)
            client, guest = socket.socketpair()
            def raced_stop(_wallet, _context, **_options):
                time.sleep(.1)
                raise RuntimeError('S08_OWNER_STOP_REFUSED_OR_UNKNOWN')
            try:
                s.send_message(client, s.OWNER_STOP_REQUEST)
                with mock.patch.object(s, 'stop_serving_owner', side_effect=raced_stop):
                    result = s.execute_bounded_wallet(dict(path=str(child)),
                        dict(CEC_SWAPS_S08_PHASE='snapshot', CEC_SWAPS_S08_OWNER='0', CEC_SWAPS_S08_LABEL='native-onward-received'), [], 2, guest)
                self.assertEqual(result['code'], 0)
                self.assertIn(b'actual terminal report', base64.b64decode(result['stdout']))
            finally:client.close();guest.close()

    def test_actual_namespace_long_path_stop_retains_available_result_and_report(self):
        executable = os.environ.get('CEC_S08_STOP_TEST_BINARY')
        if not executable:
            self.skipTest('CEC_S08_STOP_TEST_BINARY not selected: actual actor rehearsal NOT_RUN')
        self.assertTrue(Path(executable).is_absolute())
        self.assertTrue(Path(executable).is_file())
        self.assertIsNotNone(shutil.which('bwrap'), 'actual namespace rehearsal requires bwrap')
        s = controller()
        fixture = 'runtime_actor::shutdown_race_tests::namespace_stop_rehearsal'
        with tempfile.TemporaryDirectory(prefix='s08-stop-') as temporary:
            root = Path(temporary)/('long-logical-path-'*5)/('private-control-'*5)
            root.mkdir(parents=True, mode=0o700)
            root.chmod(0o700)
            (root/'nonfinancial-fixture').write_bytes(b'S08_STOP_DISPOSABLE')
            self.assertGreater(len(os.fsencode(root/'owner-0.sock.control')), 108)
            s.ROOT = root
            s.SELECTOR = fixture
            deadline = time.monotonic_ns()+30*10**9
            parent_record = root/'controller-parent.json'
            parent_record.write_bytes(s.base.encoded(dict(deadline_monotonic_ns=deadline)))
            selection = dict(wallet=dict(path=executable, sha256_hex=s.sha(Path(executable))),
                             deadline_monotonic_ns=deadline, parent_sha256=s.sha(parent_record))
            request = dict(env=dict(CEC_SWAPS_S08_ROOT=str(root), CEC_SWAPS_S08_PHASE='snapshot',
                                    CEC_SWAPS_S08_OWNER='0', CEC_SWAPS_S08_LABEL='native-onward-received',
                                    CEC_NAM_PHASE_DEADLINE_NS=str(time.monotonic_ns()+2*10**9)), timeout=2)
            parent, child = socket.socketpair()
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            for channel in (parent, child, server):
                channel.settimeout(25)
            errors, observations = [], []
            guest = worker = frontend = None
            try:
                control_directory = root/'core/service-view/control'
                control_directory.mkdir(parents=True, mode=0o700)
                s.bind_control_socket(server, control_directory)
                server.listen(1)
                # Only Core startup is omitted. This is the production guest
                # receiver and bounded wallet executor with its real namespace,
                # anonymous FD3 transport, selected executable and IPC server.
                code = '''
import importlib.util, os, socket
from pathlib import Path
spec=importlib.util.spec_from_file_location('s08_guest',os.environ['CONTROLLER'])
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
s.ROOT=Path(os.environ['FIXTURE_ROOT']);s.SELECTOR=os.environ['FIXTURE_SELECTOR']
channel=socket.socket(fileno=3)
selection=s.read_message(channel)
s.need(s.sha(Path(selection['wallet']['path']))==selection['wallet']['sha256_hex'],'S08_EXECUTOR_EXACT_SOFTWARE_SELECTION')
request,fds=s.receive_executor_request(channel)
try:s.send_message(channel,s.execute_wallet_request(selection,request,fds,channel))
finally:
    for fd in fds:os.close(fd)
    channel.close()
'''
                argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user', '--unshare-pid',
                        '--as-pid-1', '--die-with-parent', '--proc', '/proc', '--dev', '/dev',
                        '--bind', str(root), str(root)]
                retained = Path(__file__).resolve().parents[1]/'.local/CEC-SWAPS/S08/r2'
                if retained.is_dir():
                    argv += ['--tmpfs', str(retained)]
                argv += [sys.executable, '-B', '-c', code]
                def guest_fd():
                    if child.fileno() != 3:
                        os.dup2(child.fileno(), 3)
                    os.set_inheritable(3, True)
                guest = subprocess.Popen(argv, env=dict(PATH='/usr/bin:/bin',
                    CONTROLLER=str(Path(__file__).with_name('swaps-s08.py').resolve()),
                    FIXTURE_ROOT=str(root), FIXTURE_SELECTOR=fixture), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
                    pass_fds=tuple({3, child.fileno()}), preexec_fn=guest_fd)
                child.close()
                s.send_message(parent, selection)
                def supervise():
                    try:
                        connection, _ = server.accept()
                        with connection:
                            connection.settimeout(25)
                            s.broker_executor_request(selection, connection, parent, 20)
                            observations.append(dict(report_before_teardown=(root/'actor-report.json').is_file()))
                    except BaseException as error:
                        errors.append(error)
                worker = threading.Thread(target=supervise)
                worker.start()
                frontend_code = '''
import importlib.util, os
from pathlib import Path
spec=importlib.util.spec_from_file_location('s08_frontend',os.environ['CONTROLLER'])
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
s.ROOT=Path(os.environ['CEC_SWAPS_S08_ROOT']);s.supervised_exec()
'''
                frontend = subprocess.Popen([sys.executable, '-B', '-c', frontend_code],
                    env=dict(PATH='/usr/bin:/bin', CONTROLLER=str(Path(__file__).with_name('swaps-s08.py').resolve()),
                             **request['env']), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                until = time.monotonic()+8
                while not (root/'actor-ready').is_file():
                    self.assertIsNone(guest.poll(), 'guest exited before actor-ready')
                    self.assertLess(time.monotonic(), until, 'actor-ready deadline')
                    time.sleep(.005)
                # A same-UID host client has kernel PID zero from the private
                # server's perspective. The unchanged real IPC refuses it.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wrong:
                    wrong.settimeout(2)
                    with s.contextlib.chdir(root):
                        wrong.connect('owner-0.sock.control')
                    # Authentication refuses before accepting any command
                    # bytes; avoid an unread-input reset hiding that refusal.
                    wrong.shutdown(socket.SHUT_WR)
                    header = wrong.recv(4)
                    size = int.from_bytes(header, 'big')
                    payload = bytearray()
                    while len(payload) < size:
                        part = wrong.recv(size-len(payload))
                        self.assertTrue(part)
                        payload.extend(part)
                    refusal = json.loads(payload)
                self.assertEqual(refusal['error_code'], 'UNAUTHORIZED_PEER')
                self.assertFalse((root/'actor-report.json').exists())
                # The broker/guest action deadline triggers Stop during active intake.
                # The worker is blocked until that authenticated Stop is admitted.
                frontend_stdout, frontend_stderr = frontend.communicate(timeout=20)
                worker.join(5)
                self.assertFalse(worker.is_alive())
                if errors and guest.poll() is not None:
                    guest_error=guest.stderr.read().decode()
                else:guest_error=''
                self.assertEqual(errors, [], guest_error+'\nfrontend:'+frontend_stderr.decode()+'\nStop:'+''.join(path.read_text() for path in root.glob('executor-stderr/owner-stop-*.stderr')))
                self.assertEqual(frontend.returncode, 0, frontend_stderr.decode())
                self.assertIn(b'SWAPS_S08_PHASE_PASS', frontend_stdout)
                report = s.read(root/'actor-report.json')
                self.assertTrue(report['healthy'])
                self.assertEqual(report['owner'], 0)
                self.assertTrue(report['active_intake_at_cutoff'])
                self.assertTrue(report['wrong_owner_refused'])
                self.assertTrue(report['stale_session_refused'])
                self.assertEqual(report['proof_jobs_started'], 0)
                self.assertEqual(report['network_jobs_started'], 1)  # Synthetic u8 receive job.
                self.assertEqual(report['worker_failures'], 0)
                self.assertEqual(report['unfinished_workers'], 0)
                self.assertEqual(report['emergency_commands'], 1)
                self.assertEqual(report['deferred_results_retained'], 1)
                self.assertEqual((root/'synthetic.completed').read_bytes(), b'\x01')
                self.assertEqual(observations, [dict(report_before_teardown=True)])
                stdout, stderr = guest.communicate(timeout=5)
                self.assertEqual(guest.returncode, 0, stderr.decode())
                self.assertEqual(s.sha(Path(executable)), selection['wallet']['sha256_hex'])
                print(json.dumps(dict(scope='DISPOSABLE_NONFINANCIAL_PRIVATE_PID_STOP',
                    logical_path_bytes=len(os.fsencode(root/'owner-0.sock.control')),
                    wrong_peer='UNAUTHORIZED_PEER', report_before_teardown=True,
                    executor=selection['wallet'], report=report)), flush=True)
            finally:
                for channel in (child, parent, server):
                    channel.close()
                if frontend is not None:
                    if frontend.poll() is None:
                        frontend.terminate()
                        try:frontend.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            frontend.kill();frontend.wait(timeout=3)
                    frontend.stdout.close();frontend.stderr.close()
                if guest is not None:
                    if guest.poll() is None:
                        guest.terminate()
                        try:guest.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            guest.kill();guest.wait(timeout=3)
                    guest.stdout.close();guest.stderr.close()
                if worker is not None:
                    worker.join(5)


if __name__ == '__main__':
    unittest.main()
