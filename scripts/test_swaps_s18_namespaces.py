"""Inert shared-userNS composition; no retained state or financial binaries."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location('s18_execution_namespace', HERE.with_name('swaps_s18_namespace.py'))
namespace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(namespace)


def clean():
    value = namespace.snapshot()
    assert value['uid'] == value['gid'] == 1000
    assert value['no_new_privs'] == 1 and set(value['caps'].values()) == {0}
    for entry in Path('/proc/self/fd').iterdir():
        try:
            assert not os.readlink(entry).startswith('user:['), 'namespace launch FD leaked'
        except FileNotFoundError:
            pass
    return value


def worker():
    before = clean()
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
        '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', sys.executable, str(HERE), '--snapshot']
    completed = subprocess.run(command, capture_output=True, text=True, timeout=3)
    assert completed.returncode == 0, completed.stderr
    after = json.loads(completed.stdout)
    assert after['uid'] == 1000 and set(after['caps'].values()) == {0} and after['no_new_privs'] == 1
    for name in ('user', 'pid', 'net'):
        assert after['namespaces'][name] != os.readlink('/proc/self/ns/' + name)
    return dict(before=before, worker=after)


def recovered(arguments, view_root=None):
    cmd, stat_fd, exe, ready, core_pid = map(int, arguments)
    value = worker()
    assert os.pread(cmd, 4096, 0) and os.pread(stat_fd, 4096, 0)
    assert os.readlink('', dir_fd=exe) == str(Path(sys.executable).resolve())
    assert not Path('/tmp/s18-inert-source').exists()
    for process in Path('/proc').iterdir():
        if process.name.isdigit():
            assert not (process / 'root/tmp/s18-inert-source').exists()
            try:
                entries = list((process / 'fd').iterdir())
            except (PermissionError, FileNotFoundError):
                continue
            for entry in entries:
                try:
                    assert os.readlink(entry) != '/tmp/s18-inert-source'
                except FileNotFoundError:
                    pass
    if ready < 0:
        ready = int(os.environ['CEC_NAM_NATIVE_READY_FD'])
        nonce = bytes.fromhex(os.environ['CEC_NAM_NATIVE_READY_NONCE'])
    else:
        nonce = None
    channel = socket.socket(fileno=ready)
    peer = struct.unpack('3i', channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    assert peer == (0, 1000, 1000), peer
    request, expected = (b'R', b'G') if nonce is None else (b'R' + nonce + b'\x01', b'G' + nonce + b'\x01')
    channel.sendall(request)
    response = b''
    while len(response) < len(expected):
        response += channel.recv(len(expected) - len(response))
    assert response == expected
    channel.close()
    value.update(core_live_executable=True, private_original_denied=True, peer=peer)
    if view_root is not None:
        for name in ('w/p', 'w/q', 'w/r', 'w/validator3', 'fixture-inputs', 'service-inputs',
                     'core/actors', 'identities.json', 'trade.json', 'requests', 'results'):
            assert not (view_root / name).exists()
            for process in Path('/proc').iterdir():
                if process.name.isdigit():
                    assert not (process / 'root' / str(view_root / name).lstrip('/')).exists()
        assert (view_root / 'recovery-inputs/saved').read_bytes() == b'public-inert-saved'
        assert subprocess.check_output(['stat', '-f', '-c', '%t', str(view_root / 'q')]).strip() == b'1021994'
        value.update(actual_recovery_view=True, q_tmpfs=True)
    return value


def actual_view(execution, files, core_pid):
    def load(name, filename):
        selected = importlib.util.spec_from_file_location(name, HERE.with_name(filename))
        value = importlib.util.module_from_spec(selected)
        selected.loader.exec_module(value)
        return value
    isolation = load('s18_composed_view', 'swaps_s18_isolation.py')
    capture_module = load('s18_composed_capture', 'nam-payments.py')
    with tempfile.TemporaryDirectory(prefix='s18-public-shadow-') as temporary:
        root = Path(temporary) / 'root'
        isolation.directory(root)
        for relative in isolation.PUBLIC_FILES:
            target = root / relative
            isolation.directory(target.parent)
            target.write_bytes(b'public-inert-component')
            target.chmod(0o600)
        for relative in ('history', 'recovery-inputs', 'checkpoints'):
            isolation.directory(root / relative)
            (root / relative / 'saved').write_bytes(b'public-inert-saved')
        for owner in ('p', 'q', 'r'):
            directory = root / 'public-contacts' / owner
            isolation.directory(directory)
            for name in ('receive-bundle', 'change-bundle', 'receive-key.cipher', 'change-key.cipher'):
                (directory / name).write_bytes(b'public-inert-contact')
        digest = hashlib.sha256((root / 'public-contacts/p/receive-key.cipher').read_bytes()).hexdigest()
        route = root / 'q/routes' / digest / 'enrollment'
        isolation.directory(route.parent)
        route.write_bytes(b'public-inert-route')
        for relative in isolation.DENIED:
            target = root / relative
            isolation.directory(target.parent)
            target.write_bytes(b'public-inert-original')
        (root / 'clock').write_bytes(int(time.time()).to_bytes(8, 'big'))
        isolation.directory(root / 'ipc')
        channels = []
        view = capture = None
        try:
            for relative in isolation.PUBLIC_SOCKETS:
                target = root / relative
                isolation.directory(target.parent)
                channel = socket.socket(socket.AF_UNIX)
                channel.bind(str(target))
                channels.append(channel)
            view = isolation.RecoveryView(root, execution)
            capture_module.ROOT = root
            capture_module.SWAPS_S18_ROOTS = (root,)
            capture = capture_module.Capture(root / 'captures')
            capture.deadline_ns = time.monotonic_ns() + 5 * 10**9
            environment = {**os.environ, 'CEC_SWAPS_S18_ROOT': str(root), 'CEC_NAM_NATIVE_READY_NONCE': 'ab' * 32,
                **dict(zip(isolation.CORE_FDS, map(str, files)))}
            callbacks = []
            folder = capture.call('public-inert-composed-view', view.wrapper([sys.executable, str(HERE),
                '--view-recovered', *map(str, files), '-1', str(core_pid), str(root)]),
                environment, timeout=5, native_ready=callbacks.append,
                native_ready_deadline_ns=capture.deadline_ns, inherited_fds=tuple(files),
                s18_userns_fd=execution.descriptor)
            assert len(callbacks) == 1
            value = json.loads((folder / 'stdout').read_text())
            value['actual_capture'] = True
            return value
        finally:
            rows = [] if capture is None else capture.stop()
            if view is not None:
                view.cleanup(rows)
            for channel in channels:
                channel.close()


def inside():
    execution = namespace.SharedNamespace()
    core = process = None
    files = []
    parent = child = None
    result = dict(context=execution.context)
    try:
        source = subprocess.run(execution.command([sys.executable, str(HERE), '--source']),
            pass_fds=(execution.descriptor,), capture_output=True, text=True, timeout=5)
        assert source.returncode == 0, source.stderr
        result['source'] = json.loads(source.stdout)
        assert result['source']['before']['user_namespace'] == execution.user_namespace
        core = subprocess.Popen(execution.command([sys.executable, str(HERE), '--core']),
            pass_fds=(execution.descriptor,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        assert select.select([core.stdout], [], [], 3)[0]
        raw = core.stdout.readline(4097)
        assert raw, core.stderr.read()
        metadata = json.loads(raw)
        assert metadata['pid'] == core.pid
        assert metadata['state']['user_namespace'] == execution.user_namespace
        assert Path(f'/proc/{core.pid}/stat').read_text().rsplit(')', 1)[1].split()[19] == metadata['start_ticks']
        result['core_same_pid'] = True
        for kind in ('cmdline', 'stat', 'exe'):
            flags = os.O_PATH if kind == 'exe' else os.O_RDONLY
            files.append(os.open(f'/proc/{core.pid}/{kind}', flags | os.O_NOFOLLOW | os.O_CLOEXEC))
        Path('/tmp/s18-inert-source').write_bytes(b'public-inert-probe')
        result['recovered'] = actual_view(execution, files, core.pid)
        assert result['recovered']['before']['user_namespace'] == execution.user_namespace
        result['status'] = 'PASS'
        return result
    finally:
        for owned in (process, core):
            if owned is not None and owned.poll() is None:
                owned.kill()
                owned.communicate(timeout=3)
        for descriptor in files:
            os.close(descriptor)
        for channel in (parent, child):
            if channel is not None:
                channel.close()
        execution.close()


class SharedNamespaceChecks(unittest.TestCase):
    def test_source_and_recovered_workers_share_clean_nonzero_namespace(self):
        command = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user', '--uid', '0', '--gid', '0',
            '--unshare-pid', '--unshare-net', '--die-with-parent', '--proc', '/proc', '--dev', '/dev',
            '--tmpfs', '/tmp', '--cap-drop', 'ALL', '--cap-add', 'CAP_SYS_ADMIN', '--cap-add', 'CAP_SETPCAP',
            '--cap-add', 'CAP_SETFCAP', sys.executable, '-B', str(HERE), '--inside']
        completed = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        value = json.loads(completed.stdout)
        self.assertEqual(value['status'], 'PASS')
        self.assertEqual(set(value['context']['controller_before']['caps'].values()), {0x80200100})
        self.assertEqual(set(value['context']['controller_after']['caps'].values()), {0x200100})
        self.assertEqual(value['recovered']['peer'], [0, 1000, 1000])
        self.assertTrue(value['core_same_pid'])
        self.assertTrue(value['recovered']['core_live_executable'])
        self.assertTrue(value['recovered']['private_original_denied'])
        self.assertTrue(value['recovered']['actual_capture'])
        self.assertTrue(value['recovered']['actual_recovery_view'])
        self.assertTrue(value['recovered']['q_tmpfs'])
        print('S18_SHARED_NAMESPACE_PASS uid=1000 map=1000:0:1 source_and_recovered_workers=fresh '
              'wallet_cap_sets=0 no_new_privs=1 current_core_exe=verified peer=0:1000:1000')


if __name__ == '__main__':
    if sys.argv[1:] == ['--inside']:
        print(json.dumps(inside()))
    elif sys.argv[1:] == ['--snapshot']:
        value = namespace.snapshot()
        value['namespaces'] = {name: os.readlink('/proc/self/ns/' + name) for name in ('user', 'pid', 'net')}
        print(json.dumps(value))
    elif sys.argv[1:] == ['--source']:
        print(json.dumps(worker()))
    elif sys.argv[1:] == ['--core']:
        value = clean()
        ticks = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]
        print(json.dumps(dict(pid=os.getpid(), state=value, start_ticks=ticks)), flush=True)
        assert select.select([sys.stdin], [], [], 10)[0]
        sys.stdin.buffer.read(1)
    elif sys.argv[1:2] == ['--recovered']:
        print(json.dumps(recovered(sys.argv[2:])))
    elif sys.argv[1:2] == ['--view-recovered']:
        print(json.dumps(recovered(sys.argv[2:7], Path(sys.argv[7]))))
    else:
        unittest.main()
