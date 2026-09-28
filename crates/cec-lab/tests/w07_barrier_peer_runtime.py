#!/usr/bin/env python3
"""Finite real-process W07 IPC regression; no CEC genesis, keys or payments.

Invoke through cec-dev.py fixtures barrier-command: a finite owned user service
with unshare --user --net --map-current-user --keep-caps. The fixture retains
all process records under ignored .local/ and asserts no zero-swap policy.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import sys
import time
import types
import uuid

ROOT = Path(__file__).resolve().parents[3]
SELF = Path(__file__).resolve()
READY_SHA = 'a' * 64


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': pid, 'uid': os.geteuid(), 'start_ticks': int(fields[19]),
            'executable_sha256': digest(f'/proc/{pid}/exe'),
            'pid_namespace_inode': Path(f'/proc/{pid}/ns/pid').stat().st_ino,
            'time_namespace_inode': Path(f'/proc/{pid}/ns/time').stat().st_ino}


def caps(pid):
    values = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
    return {key: values[key].strip() for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb', 'CapBnd', 'NoNewPrivs', 'VmSwap')}


def configure(directory):
    S = load('w07_runtime_base', ROOT/'scripts/ironwood-native-namespace-smoke.py')
    S.load_modules(ROOT/'scripts')
    B = load('w07_runtime_supervisor', ROOT/'scripts/cec-bench-concurrent.py')
    Q = load('w07_runtime_peer', ROOT/'scripts/cec-w07-barrier-peer.py')
    S.DIRECTORY = directory/'evidence'
    S.CONTRACT = S.RuntimeContract('concurrent', extra_sources={
        name: digest(ROOT/'scripts'/name) for name in S.RuntimeContract.CONCURRENT_SOURCES})
    deadline = json.loads((directory/'fixture.json').read_text())['deadline_ns']
    python = directory/'python'
    S.PLAN = {'input': {'run': str(directory), 'tool_images': {'python': {
        'path': str(python), 'sha256': digest(python)}}}, 'clock': S.clock(),
        'resources': {'cgroup': S.mod('exec').cgroup()},
        'work_deadline_ns': deadline, 'stop_deadline_ns': deadline + 5 * 10**9,
        'plan_sha256': 'b' * 64}
    S.inner_args = lambda mode: [str(python), '-I', '-B', str(SELF), mode, str(directory)]
    S.install_signals()
    return S, B, Q


def driver(directory):
    """Apply the same live kernel identity joins as the unchanged Rust peer gate."""
    expected = json.loads((directory/'peer.json').read_text())
    own = identity(os.getpid())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.settimeout(10)
        listener.bind(str(directory/'w07.sock'))
        (directory/'w07.sock').chmod(0o600)
        listener.listen(1)
        with (directory/'driver-ready.pending').open('x') as out:
            json.dump(own, out)
        (directory/'driver-ready.pending').rename(directory/'driver-ready.json')
        stream, _ = listener.accept()
        with stream:
            stream.settimeout(10)
            credentials = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            def authenticate():
                assert credentials[:2] == (expected['pid'], os.geteuid())
                actual = identity(credentials[0])
                assert all(actual[key] == expected[key] for key in ('pid', 'start_ticks', 'executable_sha256'))
                assert all(actual[key] == own[key] for key in ('pid_namespace_inode', 'time_namespace_inode'))
            authenticate()
            stream.sendall(json.dumps({'schema': 'cec-w07-driver-ready-notice-v1',
                                       'ready_sha256': READY_SHA}).encode() + b'\n')
            data = b''
            while True:
                block = stream.recv(4097-len(data))
                if not block:
                    break
                data += block
                assert len(data) <= 4096
            assert data.endswith(b'\n') and data.count(b'\n') == 1
            command = json.loads(data)
            assert set(command) == {'schema', 'command', 'ready_sha256', 'start_monotonic_ns'}
            assert command['schema'] == 'cec-w07-driver-barrier-v1'
            assert command['command'] == 'release' and command['ready_sha256'] == READY_SHA
            time.sleep(3.2) # Exceed the generic control channel's default idle wait.
            authenticate() # The helper must remain alive after transmitting release.
    with (directory/'driver-pass.json').open('x') as out:
        json.dump({'live_peer_checks': 2, 'credentials': caps(os.getpid()),
                   'command': command}, out)


def parent():
    directory = ROOT/'.local'/('w07-peer-probe-' + uuid.uuid4().hex[:8])
    directory.mkdir(mode=0o700)
    (directory/'evidence').mkdir(mode=0o700)
    python = directory/'python'
    shutil.copyfile(Path(sys.executable).resolve(), python)
    python.chmod(0o500)
    with (directory/'fixture.json').open('x') as out:
        json.dump({'deadline_ns': time.monotonic_ns() + 60 * 10**9}, out)
    S, B, Q = configure(directory)
    assert S.mod('exec').small('/proc/self/uid_map').split() == [str(os.getuid()).encode()] * 2 + [b'1']
    assert int(caps(os.getpid())['CapPrm'], 16) > 0
    peer = None
    try:
        peer = Q.Peer(S, B, types.SimpleNamespace(path=directory), S.PLAN['work_deadline_ns'])
        time.sleep(3.2) # Preparation/warmup must not be capped by a short IPC timeout.
        peer.check()
        with (directory/'peer.json').open('x') as out:
            json.dump(peer.identity, out)
        item = S.retain('w07-synthetic-driver', [str(python), '-I', '-B', str(SELF), '--driver', str(directory)],
                        drop_caps=True)
        until = time.monotonic() + 10
        while not (directory/'driver-ready.json').exists():
            assert time.monotonic() < until and item['child'].returncode is None
            time.sleep(0.01)
        ready = json.loads((directory/'driver-ready.json').read_text())
        peer_caps, driver_caps = caps(peer.identity['pid']), caps(item['child'].pid)
        for row in (peer_caps, driver_caps):
            assert all(int(row[key], 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
            assert row['NoNewPrivs'] == '1' and row['VmSwap'].split()[0] == '0'
        assert int(peer_caps['CapBnd'], 16) == 0
        actual = peer.connect(ready, READY_SHA, 10)
        assert actual[:2] == (item['child'].pid, os.geteuid())
        command = {'schema': 'cec-w07-driver-barrier-v1', 'command': 'release',
                   'ready_sha256': READY_SHA, 'start_monotonic_ns': time.monotonic_ns() + 100_000_000}
        sent = peer.release(command, 10)
        assert sent['sent_monotonic_ns'] <= sent['finished_monotonic_ns'] <= time.monotonic_ns()
        assert S.reap(item, time.monotonic() + 10) == 0
        peer.check()
        checked = json.loads((directory/'driver-pass.json').read_text())
        assert checked['live_peer_checks'] == 2 and checked['command'] == command
        peer.close()
        peer.close()
        print(json.dumps({'schema': 'cec-w07-synthetic-peer-runtime-v1', 'status': 'PASS',
                          'fixture_only': True, 'native_cec_initializations': 0,
                          'live_peer_checks': 2, 'peer_credentials': peer_caps,
                          'driver_credentials': driver_caps, 'evidence': str(directory)}), flush=True)
    finally:
        S.begin_cleanup()
        try:
            if peer is not None:
                peer.close()
        finally:
            rows = S.close_all()
            assert rows and all(row.get('reaped') and row.get('identity_absent')
                                and not row.get('cleanup_error') for row in rows)
            print(json.dumps({'owned_children': len(rows), 'all_reaped_and_absent': True}), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['--parent']:
        parent()
    elif len(sys.argv) == 3 and sys.argv[1] == '--driver':
        driver(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == '--w07-barrier-peer':
        base, supervisor, helper = configure(Path(sys.argv[2]))
        base.AUXILIARY = True
        raise SystemExit(helper.serve(base, supervisor))
    else:
        raise SystemExit('W07_SYNTHETIC_ARGUMENTS')
