"""Real same-PID namespace entry followed by the actual retained exec adapter.

Only public Python images/children and real owned namespace descriptors are used.
No CEC native images, keys, wallets, or network routes are involved.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def worker(directory, stage, descriptor=None):
    directory = Path(directory)
    K = load('entry_real_coordinator', ROOT / 'scripts/ironwood-concurrent-namespace.py')
    K.bootstrap()
    image, unshare = directory / 'python', directory / 'unshare'
    if stage == 'before':
        for source, target in ((Path(sys.executable).resolve(), image), (Path('/usr/bin/unshare'), unshare)):
            shutil.copyfile(source, target)
            target.chmod(0o500)
        E = load('entry_real_adapter', ROOT / 'scripts/cec-net-exec.py')
        until = time.monotonic() + 5
        ufd, _ = E.verified_executable(unshare, hashlib.sha256(unshare.read_bytes()).hexdigest(), until)
        pfd, _ = E.verified_executable(image, K.B.PYTHON_EXECUTABLE_SHA, until)
        K.replace_with_namespace(ufd, pfd, unshare, Path(__file__).resolve(),
                                 ['--after', str(directory), str(pfd)])
        raise AssertionError('EXEC_RETURNED')
    F = load('entry_public_lifecycle', ROOT / 'crates/cec-lab/tests/namespace_lifecycle_accounting.py')
    fixture = directory / 'public-fixture'
    fixture.mkdir(mode=0o700)
    join = F.PublicJoin(fixture)
    join.S.PLAN['input'] = {'tool_images': {'python': {'path': str(image),
        'sha256': K.B.PYTHON_EXECUTABLE_SHA, 'bytes': image.stat().st_size}}}
    if (directory / 'wrong-pin').exists():
        join.S.PLAN['input']['tool_images']['python']['sha256'] = '0' * 64
    result = {'entry_descriptor_is_current_image': os.path.samestat(os.fstat(descriptor), os.stat('/proc/self/exe')),
              'sys_executable_uses_entry_descriptor': sys.executable == f'/proc/self/fd/{descriptor}',
              'exit': None, 'error_type': None, 'errno': None}
    net = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    user = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
    with join.A.LifecycleAccounting() as accounting, join.S.driver_signal_policy(join.C):
        try:
            code = ('import os,json,time\nimage=os.stat("/proc/self/exe");held=[]\n'
                    'for name in os.listdir("/proc/self/fd"):\n'
                    ' try:\n'
                    '  if os.path.samestat(os.fstat(int(name)),image):held.append(int(name))\n'
                    ' except OSError:pass\n'
                    'print(json.dumps({"held_image_descriptors":len(held)}),flush=True)\n'
                    'time.sleep(.1)\nraise SystemExit(7)')
            item = join.S.start_exec('public-exec-after-entry', net, user,
                [str(image), '-I', '-B', '-c', code],
                K.B.PYTHON_EXECUTABLE_SHA)
            result['exit'] = join.S.reap(item, time.monotonic() + 3)
            result['handshake'] = item['record']['exec_handshake']['status']
            result['target'] = json.loads(join.S.read_output(item, 4096))
        except BaseException as error:
            result['error_type'], result['errno'] = type(error).__name__, getattr(error, 'errno', None)
        finally:
            rows = join.cleanup()
            os.close(net)
            os.close(user)
        final = accounting.finish()
        result.update(accounting_complete=final['complete'], accounting_reasons=final['reason_codes'],
                      closed_children=len(rows), all_absent=all(row['identity_absent'] for row in rows),
                      remaining=sorted(join.A.direct_children()))
    os.close(descriptor)
    print(json.dumps(result), flush=True)


class EntryLaunch(unittest.TestCase):
    def test_real_exec_after_descriptor_backed_namespace_entry(self):
        with tempfile.TemporaryDirectory(prefix='public-entry-launch-', dir=ROOT / '.local') as directory:
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--before', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout)
            print('PUBLIC_ENTRY_LAUNCH', json.dumps(value), flush=True)
            self.assertTrue(value['entry_descriptor_is_current_image'])
            self.assertTrue(value['sys_executable_uses_entry_descriptor'])
            self.assertIsNone(value['error_type'], value)
            self.assertEqual(value['exit'], 7)
            self.assertEqual(value['handshake'], 'READY_TO_EXEC')
            self.assertEqual(value['target'], {'held_image_descriptors': 0})
            self.assertTrue(value['accounting_complete'], value)
            self.assertEqual(value['closed_children'], 1)
            self.assertTrue(value['all_absent'])
            self.assertEqual(value['remaining'], [])

    def test_changed_interpreter_pin_refuses_before_any_launch(self):
        with tempfile.TemporaryDirectory(prefix='public-entry-pin-', dir=ROOT / '.local') as directory:
            (Path(directory) / 'wrong-pin').touch()
            result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                     '--before', directory], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            value = json.loads(result.stdout)
            self.assertTrue(value['entry_descriptor_is_current_image'])
            self.assertTrue(value['sys_executable_uses_entry_descriptor'])
            self.assertEqual(value['error_type'], 'ExecFailure')
            self.assertIsNone(value['exit'])
            self.assertTrue(value['accounting_complete'], value)
            self.assertEqual(value['closed_children'], 0)
            self.assertEqual(value['remaining'], [])


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--before':
        worker(sys.argv[2], 'before')
    elif len(sys.argv) == 4 and sys.argv[1] == '--after':
        worker(sys.argv[2], 'after', int(sys.argv[3]))
    else:
        unittest.main(verbosity=2)
