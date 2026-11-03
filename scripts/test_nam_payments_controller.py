#!/usr/bin/env python3
"""Focused supervisor checks; no financial worker or native network is launched."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import signal
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('nam_payments_controller', Path(__file__).with_name('nam-payments.py'))
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class ControllerChecks(unittest.TestCase):
    def test_query_only_terminal_does_not_start_native(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = controller.Capture(root/'captures')
            callbacks = []
            folder = capture.call('query', [sys.executable, '-c', 'pass'], timeout=5,
                                  native_ready=lambda deadline: callbacks.append(deadline),
                                  completed_without_ready=True)
            self.assertEqual(callbacks, [])
            self.assertTrue(controller.read(folder/'wait.json')['completed_without_native_ready'])
            capture.stop()

    def test_failed_query_cannot_complete_without_ready(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = controller.Capture(root/'captures')
            with self.assertRaisesRegex(RuntimeError, 'NATIVE_READY'):
                capture.call('failed', [sys.executable, '-c', 'raise SystemExit(2)'], timeout=5,
                             native_ready=lambda _: self.fail('failed query started native'),
                             completed_without_ready=True)
            self.assertEqual(controller.read(root/'captures/failed/wait.json')['actual_exit'], 2)
            capture.stop()

    def test_ready_handoff_still_requires_actual_go(self):
        script = ('import os,socket; s=socket.socket(fileno=int(os.environ["CEC_NAM_NATIVE_READY_FD"])); '
                  's.sendall(b"R"); assert s.recv(1)==b"G"')
        with tempfile.TemporaryDirectory() as temporary:
            capture = controller.Capture(Path(temporary)/'captures')
            callbacks = []
            folder = capture.call('ready', [sys.executable, '-c', script], timeout=5,
                                  native_ready=lambda deadline: callbacks.append(deadline))
            self.assertEqual(len(callbacks), 1)
            self.assertFalse(controller.read(folder/'wait.json')['completed_without_native_ready'])
            capture.stop()

    def test_original_controller_pin_is_validated_once_and_source_mismatch_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            main = Path(temporary)
            (main/'scripts').mkdir()
            driver = main/'scripts/cec-lab'
            helper = main/'scripts/cec_artifacts.py'
            driver.write_bytes(b'original driver')
            helper.write_bytes(b'original artifact helper')
            digest = controller.sha(driver)
            store_root = main/'.local/artifact-store'
            store_root.mkdir(parents=True)
            native = main/'native'
            native.mkdir()
            (native/'manifest.json').write_text(json.dumps({'binaries': {'driver': {'sha256': digest}}}))
            build = {'roles': {'driver': {'sha256': digest},
                               'artifact_helper': {'sha256': controller.sha(helper)}}}
            selected = []
            class Store:
                root = store_root
                def select(self, build_id):
                    selected.append(build_id)
                    return build_id, build
                def object(self, value):
                    return self.root/'objects'/value
            runtime = {'runtime_build': 'b'*64, 'native_directory': str(native),
                       'validated': True}  # A serialized flag confers no trust.
            with patch.object(controller, 'C', main), patch.object(controller, 'MAIN', main), \
                 patch.object(controller, 'ROOT', main), patch.object(controller, 'RECOVERY_ROOT', main), \
                 patch.object(controller, '_VALIDATED_BUILDS', {}), \
                 patch.object(controller, 'module', return_value=SimpleNamespace(Store=Store)):
                self.assertEqual(controller.select_controller(runtime, None)[2], store_root/'objects'/digest)
                controller.select_controller(runtime, None)
                self.assertEqual(selected, ['b'*64])
                driver.write_bytes(b'changed driver')
                with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_EXECUTING_CONTROLLER_SOURCE_REQUIRED'):
                    controller.select_controller(runtime, None)

    def test_phase_worker_and_supervisor_receive_same_remaining_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            controller.save(root/'runtime.json', {'native_directory': str(root/'native')})
            folder = root/'capture'
            folder.mkdir()
            (folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored\nNAM_S07_PHASE_PASS\n')
            controller.save(folder/'wait.json', {'actual_exit': 0})
            parent = time.monotonic_ns()+1_000_000_000
            seen = []
            class Capture:
                deadline_ns = parent
                def call(self, label, argv, env, timeout, **options):
                    seen.append((env['CEC_NAM_PHASE_DEADLINE_NS'], options['native_ready_deadline_ns']))
                    return folder
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'RECOVERY_ROOT', root):
                controller.phase(Capture(), {'wallet_test': {'path': '/frozen/worker', 'sha256_hex': 'a'*64}},
                                 'recovery-preflight')
            self.assertEqual(seen, [(str(parent), parent)])
            self.assertEqual(controller.read(folder/'phase-result.json')['deadline_monotonic_ns'], parent)

    def test_native_start_inherits_remaining_absolute_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'captures').mkdir()
            journey = controller.Journey.__new__(controller.Journey)
            journey.run = SimpleNamespace(start=lambda: time.sleep(2))
            journey.lab = SimpleNamespace(LabError=KeyError)
            original_handler = signal.getsignal(signal.SIGALRM)
            with patch.object(controller, 'ROOT', root):
                started = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, 'INHERITED_NATIVE_STARTUP_PARENT_EXPIRED'):
                    journey.lifecycle('bounded-start', 'start', deadline_ns=time.monotonic_ns()+30_000_000)
                self.assertLess(time.monotonic()-started, 1)
            self.assertEqual(signal.getsignal(signal.SIGALRM), original_handler)
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)
            self.assertFalse(controller.read(root/'captures/bounded-start/lifecycle.json')['success'])

    def test_restore_boundary_denies_private_state_and_host_alias(self):
        with tempfile.TemporaryDirectory(prefix='cec-controller-boundary-') as temporary:
            main = Path(temporary)/'main'
            root = main/'.local/CEC-NAM/S09/run-01'
            root.mkdir(parents=True, mode=0o700)
            for directory in ('saved-recovery', 'native/profile', 'restored', 'recovery/q', 'w/q', 'history'):
                (root/directory).mkdir(parents=True, mode=0o700)
            for name in ('runtime.json', 'recovery-kit-check.json', 'clock',
                         'saved-recovery/bob-original-kit', 'saved-recovery/bob-original-card.json',
                         'native/manifest.json', 'native/engine-genesis.json',
                         'native/pndr-local-authorization.json', 'recovery/q/enrollment'):
                (root/name).write_bytes(b'original')
            secret = root/'w/q/donor'
            secret.write_bytes(b'private')
            (root/'history/oracle').write_bytes(b'private')
            worker = main/'.local/artifact-store/objects/sha256'/('a'*64)
            worker.parent.mkdir(parents=True)
            worker.write_bytes(b'public frozen worker')
            journey = controller.Journey.__new__(controller.Journey)
            journey.roles = {'archive': {'path': str(worker), 'sha256_hex': 'a'*64}}
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(str(root/'recovery/q/c.sock'))
            left, right = socket.socketpair()
            alias = Path('/proc')/str(os.getpid())/'root'/str(secret).lstrip('/')
            script = ('import os,socket,struct,sys\n'
                      'pid,uid,gid=struct.unpack("3i",socket.socket(fileno=0).getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))\n'
                      'assert pid>0 and uid==os.getuid()\n'
                      'assert open(sys.argv[1],"rb").read()==b"original"\n'
                      'for name in sys.argv[2:]:\n'
                      ' try: fd=os.open(name,os.O_RDONLY)\n'
                      ' except (PermissionError,FileNotFoundError): continue\n'
                      ' os.close(fd); raise AssertionError(name)\n')
            try:
                with patch.object(controller, 'MAIN', main), patch.object(controller, 'ROOT', root):
                    argv = journey.recovery_restore_sandbox([sys.executable, '-c', script,
                        root/'saved-recovery/bob-original-kit', secret, root/'history/oracle', alias])
                    result = subprocess.run(argv, stdin=right, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
            finally:
                left.close()
                right.close()
                listener.close()


if __name__ == '__main__':
    unittest.main()
