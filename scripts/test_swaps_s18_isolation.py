"""Inert mount/descriptor/clock checks; no S18 runtime or financial actor."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('s18_isolation', Path(__file__).with_name('swaps_s18_isolation.py'))
isolation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(isolation)


class RecoveryViewChecks(unittest.TestCase):
    def continuation_fixture(self, root):
        isolation.directory(root / 'recovery-view/public-root')
        records = {
            'original-owner-offline.json': dict(schema='cec-swaps-s18-device-loss-v1', root=str(root)),
            'recovery-view/prepared.json': dict(schema='cec-swaps-s18-recovery-view-v1',
                root=str(root), public_root=str(root / 'recovery-view/public-root')),
        }
        selection = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=5,
            stage='captured-inactive-recovery', root=str(root))
        for (relative, value), field in zip(records.items(),
                ('original_owner_offline_sha256', 'recovery_view_prepared_sha256')):
            raw = json.dumps(value).encode()
            (root / relative).write_bytes(raw)
            selection[field] = hashlib.sha256(raw).hexdigest()
        return selection

    def test_exact_fifth_recovery_view_preserves_old_view_and_no_clobber(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-selector-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            original = (root / 'recovery-view/prepared.json').read_bytes()
            with patch.object(isolation, 'ROOT', root):
                self.assertEqual(isolation.selected_view_directory(root), root / 'recovery-view')
                selected = isolation.selected_view_directory(root, selection)
                self.assertEqual(selected, root / 'recovery-view-primary-05')
                self.assertFalse(selected.exists())
                isolation.directory(selected)
                (selected / 'retained').write_bytes(b'keep')
                with patch.object(isolation, 'namespace_context', return_value=({}, False)):
                    for choice in (None, selection):
                        with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                            isolation.RecoveryView(root, continuation_selection=choice)
            self.assertEqual((root / 'recovery-view/prepared.json').read_bytes(), original)
            self.assertEqual((selected / 'retained').read_bytes(), b'keep')

    def test_recovery_view_continuation_refuses_other_scope_or_changed_public_pin(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-refusals-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            with patch.object(isolation, 'ROOT', root):
                for field, value in (('sequence', 4), ('sequence', True),
                        ('stage', 'funded-resume'), ('schema', 'other'), ('root', str(root / 'other')),
                        ('original_owner_offline_sha256', '0' * 64),
                        ('recovery_view_prepared_sha256', 'A' * 64)):
                    with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                        isolation.selected_view_directory(root, {**selection, field: value})
                (root / 'recovery-view/prepared.json').write_bytes(b'changed')
                with self.assertRaisesRegex(RuntimeError, 'S18_VIEW_CONTINUATION_RECORD_CHANGED'):
                    isolation.selected_view_directory(root, selection)

    def test_recovery_view_slots_are_bounded_at_ten(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-slots-') as temporary:
            root = Path(temporary)
            selection = self.continuation_fixture(root)
            with patch.object(isolation, 'ROOT', root):
                for sequence in range(5, 11):
                    self.assertEqual(isolation.selected_view_directory(root,
                        {**selection, 'sequence': sequence}), root / f'recovery-view-primary-{sequence:02}')
                for sequence in (4, 11, True, 10.0, '10'):
                    with self.subTest(sequence=sequence), self.assertRaisesRegex(RuntimeError,
                            'S18_VIEW_EXACT_RECOVERY_CONTINUATION'):
                        isolation.selected_view_directory(root, {**selection, 'sequence': sequence})

    def test_tenth_recovery_view_cannot_overwrite_any_retained_view(self):
        with tempfile.TemporaryDirectory(prefix='s18-view-tenth-') as temporary:
            root = Path(temporary)
            selection = {**self.continuation_fixture(root), 'sequence': 10}
            for sequence in range(5, 11):
                path = root / f'recovery-view-primary-{sequence:02}'
                isolation.directory(path)
                (path / 'retained').write_bytes(bytes([sequence]))
            with patch.object(isolation, 'ROOT', root), \
                    patch.object(isolation, 'namespace_context', return_value=({}, False)), \
                    self.assertRaisesRegex(RuntimeError, 'S18_VIEW_NEVER_REPLACE_RETAINED_VIEW'):
                isolation.RecoveryView(root, continuation_selection=selection)
            for sequence in range(5, 11):
                self.assertEqual((root / f'recovery-view-primary-{sequence:02}/retained').read_bytes(),
                                 bytes([sequence]))

    def test_primary_window_metadata_is_exact_and_only_for_approved_slots(self):
        root = isolation.ROOT
        window = root / 'primary-continuations/window-0002.json'
        authorization = root / 'primary-continuations/authorization-window-0002.json'
        selected = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=8,
            operational_window=str(window), operational_authorization=str(authorization),
            operational_authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256,
            reset_operational_window=True)
        active = dict(path=str(window), sha256='a' * 64,
            window=dict(authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256))
        with patch.object(isolation, '_primary_window_reader', return_value=active) as reader:
            self.assertEqual(isolation.primary_window_metadata(root, None), ())
            self.assertEqual(isolation.primary_window_metadata(root, dict(sequence=7)), ())
            self.assertEqual(isolation.primary_window_metadata(root, selected),
                ('primary-continuations/authorization-window-0002.json',
                 'primary-continuations/window-0002.json'))
            for sequence in (9, 10):
                current = {**selected, 'sequence': sequence, 'reset_operational_window': False,
                           'operational_window_sha256': active['sha256']}
                self.assertEqual(len(isolation.primary_window_metadata(root, current)), 2)
            self.assertEqual(reader.call_count, 3)

    def test_primary_window_metadata_refuses_reset_cycles_changed_pins_and_other_paths(self):
        root = isolation.ROOT
        window = root / 'primary-continuations/window-0002.json'
        selected = dict(schema='cec-swaps-s18-recovery-continuation-v1', sequence=8,
            operational_window=str(window),
            operational_authorization=str(root / 'primary-continuations/authorization-window-0002.json'),
            operational_authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256,
            reset_operational_window=True)
        active = dict(path=str(window), sha256='a' * 64,
            window=dict(authorization_sha256=isolation.PRIMARY_WINDOW_AUTHORIZATION_SHA256))
        with patch.object(isolation, '_primary_window_reader', return_value=active):
            for changed in (dict(sequence=7), dict(sequence=11), dict(reset_operational_window=1),
                    dict(operational_window=str(root / 'continuations/window-0002.json')),
                    dict(operational_authorization_sha256='0' * 64),
                    dict(operational_window_sha256=active['sha256']),
                    dict(sequence=9, reset_operational_window=False, operational_window_sha256='0' * 64)):
                with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                    isolation.primary_window_metadata(root, {**selected, **changed})
        with patch.object(isolation, '_primary_window_reader', return_value=None), self.assertRaises(RuntimeError):
            isolation.primary_window_metadata(root, selected)

    def test_shared_s18_clock_uses_in_place_updates(self):
        selected = importlib.util.spec_from_file_location('s18_shared_clock', Path(__file__).with_name('nam-payments.py'))
        shared = importlib.util.module_from_spec(selected)
        selected.loader.exec_module(shared)
        development = isolation.ROOT.parent / 'development'
        development.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='isolation-clock-', dir=development) as temporary:
            root = Path(temporary)
            (root / 'limits.json').write_text(json.dumps(dict(funded_seconds=604800)))
            journey = shared.Journey.__new__(shared.Journey)
            journey.stop_clock = threading.Event()
            journey.clock_error = None
            observed = []
            original = os.pwrite
            def write(descriptor, raw, offset):
                observed.append((os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino))
                return original(descriptor, raw, offset)
            with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)), \
                    patch.object(os, 'pwrite', write), patch.object(os, 'replace', side_effect=AssertionError('clock inode replaced')):
                try:
                    journey.clock()
                    self.assertGreaterEqual(len(observed), 1)
                    info = (root / 'clock').stat()
                    self.assertEqual(set(observed), {(info.st_dev, info.st_ino)})
                    self.assertEqual(info.st_size, 8)
                finally:
                    journey.stop_clock.set()
                    journey.clock_thread.join(timeout=2)
            self.assertFalse(journey.clock_thread.is_alive())

    def test_saved_view_denies_originals_proc_and_fds_and_keeps_clock_live(self):
        development = isolation.ROOT.parent / 'development'
        development.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.assertFalse(isolation.ROOT.exists())
        with tempfile.TemporaryDirectory(prefix='isolation-inert-', dir=development) as temporary:
            root = Path(temporary) / 'shadow-root'
            isolation.directory(root)
            for relative in isolation.PUBLIC_FILES:
                target = root / relative
                isolation.directory(target.parent)
                target.write_bytes(b'inert-public')
                target.chmod(0o600)
            for relative in ('history', 'recovery-inputs', 'checkpoints'):
                isolation.directory(root / relative)
                (root / relative / 'saved').write_bytes(b'inert-saved-material')
            bundle = b'PNDRS08B\x02\x00\x20' + b'a' * 32
            for owner in ('p', 'q', 'r'):
                target = root / 'public-contacts' / owner
                isolation.directory(target)
                for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher', 'change-key.cipher'):
                    (target / name).write_bytes(bundle)
            route_digest = hashlib.sha256((root / 'public-contacts/p/receive-key.cipher').read_bytes()).hexdigest()
            self.assertNotEqual(route_digest, bundle[11:43].hex())
            enrollment = root / 'q/routes' / route_digest / 'enrollment'
            isolation.directory(enrollment.parent)
            enrollment.write_bytes(b'inert-route')
            originals = list(isolation.DENIED) + ['q/sa/key', 'q/sa/database',
                'q/ra/key', 'q/ra/database', 'q/rb/key', 'q/rb/database',
                'core/data/regtest/wallets/private']
            for relative in originals:
                target = root / relative
                isolation.directory(target.parent)
                if relative in isolation.DENIED and not relative.endswith('.json'):
                    isolation.directory(target)
                    (target / 'private-source').write_bytes(b'inert-private-source')
                else:
                    target.write_bytes(b'inert-private-source')
                    target.chmod(0o600)
            (root / 'clock').write_bytes((1).to_bytes(8, 'big'))
            sources = []
            source_fd = os.open(root / 'w/q', os.O_RDONLY)
            try:
                for relative in isolation.PUBLIC_SOCKETS:
                    target = root / relative
                    isolation.directory(target.parent)
                    descriptor = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        channel = socket.socket(socket.AF_UNIX)
                        channel.bind(f'/proc/self/fd/{descriptor}/{target.name}')
                        sources.append(channel)
                    finally:
                        os.close(descriptor)
                view = isolation.RecoveryView(root)
                self.assertEqual(view.alice_digest, route_digest)
                code = '''import json,os,time,subprocess
from pathlib import Path
root=Path(os.environ['S18_INERT_ROOT'])
for name in json.loads(os.environ['S18_INERT_DENIED']):
 assert not (root/name).exists(),name
for process in Path('/proc').iterdir():
 if not process.name.isdigit():continue
 for name in json.loads(os.environ['S18_INERT_DENIED']):
  assert not (process/'root'/str(root/name).lstrip('/')).exists(),name
 try:entries=list((process/'fd').iterdir())
 except (FileNotFoundError,PermissionError):continue
 for entry in entries:
  try:target=os.readlink(entry)
  except FileNotFoundError:continue
  assert not any(target.startswith(str(root/name)) for name in json.loads(os.environ['S18_INERT_DENIED'])),target
assert os.geteuid()==int(os.environ['S18_INERT_UID'])
assert os.readlink('/proc/self/ns/pid')!=os.environ['S18_INERT_PARENT_PIDNS']
parent=Path('/proc',os.environ['S18_INERT_PARENT_PID'])
assert not parent.exists() or os.readlink(parent/'ns/pid')!=os.environ['S18_INERT_PARENT_PIDNS']
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert all(int(status[name],16)==0 for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert int(status['NoNewPrivs'])==1
assert (root/'recovery-inputs/saved').read_bytes()==b'inert-saved-material'
assert (root/'checkpoints/saved').read_bytes()==b'inert-saved-material'
assert (root/'public-contacts/p/receive-bundle').read_bytes().startswith(b'PNDRS08B\\x02')
for name in ('q/c.sock','q/sa/m.sock','q/sb/m.sock','q/ra/m.sock','q/rb/m.sock'):assert (root/name).is_socket()
for name in ('q/own-receive-enrollment','q/own-receive-original','q/sender-original','q/ra/config','q/rb/config'):
 assert (root/name).read_bytes()==b'inert-public'
assert subprocess.check_output(['stat','-f','-c','%t',str(root/'q')]).strip()==b'1021994'
assert (root/'q/routes'/os.environ['S18_INERT_ROUTE']/'enrollment').read_bytes()==b'inert-route'
for name in ('runtime.json','controller-parent.json','recovery-inputs/saved','core/data/bitcoin.conf',
             'q/own-receive-enrollment','q/own-receive-original','q/sender-original','q/ra/config','q/rb/config'):
 try:(root/name).write_bytes(b'refused')
 except OSError:pass
 else:raise AssertionError('readonly '+name)
(root/'recovery-results/ready').write_text('ready')
end=time.monotonic()+5
while int.from_bytes((root/'clock').read_bytes(),'big')!=2:
 assert time.monotonic()<end,'clock did not advance'
 time.sleep(.01)
(root/'q/current-scratch').write_text('private guest scratch')
(root/'recovery-inputs/native-check/check').write_text('allowed scratch')
print(json.dumps(dict(status='PASS',private_pid=True,source_denied=True,clock_advanced=True)))
'''
                environment = {**os.environ, 'S18_INERT_ROOT': str(root), 'S18_INERT_DENIED': json.dumps(originals),
                    'S18_INERT_UID': str(os.geteuid()), 'S18_INERT_PARENT_PID': str(os.getpid()),
                    'S18_INERT_PARENT_PIDNS': os.readlink('/proc/self/ns/pid'), 'S18_INERT_ROUTE': route_digest}
                process = subprocess.Popen(view.wrapper([sys.executable, '-c', code]), env=environment,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, pass_fds=(source_fd,),
                    start_new_session=True, cwd=root / 'w/q')
                try:
                    end = time.monotonic() + 5
                    while not (root / 'recovery-results/ready').exists() and process.poll() is None:
                        self.assertLess(time.monotonic(), end)
                        time.sleep(.01)
                    with (root / 'clock').open('r+b', buffering=0) as stream:
                        self.assertEqual(os.pwrite(stream.fileno(), (2).to_bytes(8, 'big'), 0), 8)
                        os.fsync(stream.fileno())
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertEqual(json.loads(stdout)['status'], 'PASS')
                    self.assertFalse((root / 'q/current-scratch').exists())
                    self.assertFalse((view.public_root / 'q/current-scratch').exists())
                    selected = importlib.util.spec_from_file_location('s18_shared_capture', Path(__file__).with_name('nam-payments.py'))
                    shared = importlib.util.module_from_spec(selected)
                    selected.loader.exec_module(shared)
                    capture = shared.Capture(root / 'captures')
                    capture.deadline_ns = time.monotonic_ns() + 5 * 10**9
                    callbacks = []
                    probe = '''import os,socket,struct
s=socket.socket(fileno=int(os.environ['CEC_NAM_NATIVE_READY_FD']))
pid,uid,gid=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
assert pid==0 and uid==os.geteuid()
assert os.environ['CEC_NAM_NATIVE_READY_LAUNCHER']=='bwrap-private-pid'
n=bytes.fromhex(os.environ['CEC_NAM_NATIVE_READY_NONCE'])
s.sendall(b'R'+n+bytes([1]));reply=b''
while len(reply)<34:reply+=s.recv(34-len(reply))
assert reply==b'G'+n+bytes([1])
s.close()
'''
                    env = {**environment, 'CEC_SWAPS_S18_ROOT': str(root), 'CEC_NAM_NATIVE_READY_NONCE': 'ab' * 32}
                    try:
                        with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)):
                            capture.call('inert-private-pid-ready', view.wrapper([sys.executable, '-c', probe]),
                                env, timeout=5, native_ready=callbacks.append,
                                native_ready_deadline_ns=capture.deadline_ns)
                        self.assertEqual(callbacks, [capture.deadline_ns / 1e9])
                        if view.same_userns:
                            shim = Path(isolation.__file__).with_name('swaps_s18_cap_drop.py')
                            analogue = subprocess.Popen([sys.executable, '-B', str(shim), '--', '/usr/bin/sleep', '15'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                            descriptors = []
                            try:
                                end = time.monotonic() + 2
                                while os.readlink(f'/proc/{analogue.pid}/exe') != '/usr/bin/sleep':
                                    self.assertLess(time.monotonic(), end)
                                    self.assertIsNone(analogue.poll())
                                    time.sleep(.01)
                                for kind in ('cmdline', 'stat', 'exe'):
                                    flags = os.O_PATH if kind == 'exe' else os.O_RDONLY
                                    descriptors.append(os.open(f'/proc/{analogue.pid}/{kind}', flags | os.O_NOFOLLOW | os.O_CLOEXEC))
                                core_env = {**env, **dict(zip(isolation.CORE_FDS, map(str, descriptors)))}
                                core_probe = '''import os
from pathlib import Path
cmd=int(os.environ['CEC_SWAPS_S18_CORE_CMDLINE_FD'])
st=int(os.environ['CEC_SWAPS_S18_CORE_STAT_FD'])
exe=int(os.environ['CEC_SWAPS_S18_CORE_EXE_FD'])
assert os.pread(cmd,4096,0).startswith(b'/usr/bin/sleep\\0')
assert b'(sleep)' in os.pread(st,4096,0)
assert os.readlink('',dir_fd=exe)=='/usr/bin/sleep'
assert os.readlink('/proc/self/ns/user')==os.environ['CEC_SWAPS_S18_SAME_USERNS']
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert all(int(status[name],16)==0 for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert int(status['NoNewPrivs'])==1
'''
                                with patch.object(shared, 'ROOT', root), patch.object(shared, 'SWAPS_S18_ROOTS', (root,)):
                                    capture.call('inert-current-kernel-files', view.wrapper([sys.executable, '-c', core_probe]),
                                        core_env, timeout=5, inherited_fds=tuple(descriptors))
                                    with self.assertRaisesRegex(RuntimeError, 'S18_EXACT_CORE_KERNEL_DESCRIPTORS'):
                                        capture.call('inert-crossed-fds', view.wrapper([sys.executable, '-c', 'pass']),
                                            core_env, timeout=5, inherited_fds=tuple(reversed(descriptors)))
                            finally:
                                for descriptor in descriptors:
                                    os.close(descriptor)
                                analogue.terminate()
                                analogue.communicate(timeout=5)
                    finally:
                        rows = capture.stop()
                    report = view.cleanup(rows)
                    self.assertTrue(report.is_file())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            finally:
                os.close(source_fd)
                for source in sources:
                    source.close()
        self.assertFalse(isolation.ROOT.exists())


if __name__ == '__main__':
    unittest.main()
