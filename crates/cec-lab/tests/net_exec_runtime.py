#!/usr/bin/env python3
"""Finite public ELF/credential probe for the namespace exec adapter.

Run only inside the allocated CEC RAM-only service. This creates disposable
unnamed user/network namespaces and a private filesystem Unix socket, never
host links/routes or CEC keys. It is not a native payment/network benchmark.
"""
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[3]
SELF = Path(__file__).resolve()
ADAPTER = ROOT / 'scripts/cec-net-exec.py'
TOPOLOGY = ROOT / 'scripts/cec-net-topology.py'
OWNED = []
DIRECTORY = None


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ex = load('cec_exec_runtime_adapter', ADAPTER)
top = load('cec_exec_runtime_cleanup', TOPOLOGY)
require = ex.require


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def retain(argv, **kwargs):
    require(len(OWNED) < 4, 'PROBE_CHILD_BOUND')
    require(len(os.listdir('/proc/self/task')) == 1, 'PROBE_SINGLE_THREAD')
    child = subprocess.Popen(argv, preexec_fn=top.parent_death(os.getpid()), **kwargs)
    row = {'child': child, 'pidfd': None, 'record': {'pid': child.pid, 'argv': list(argv)}}
    OWNED.append(row)  # Retain the Popen before any identity/descriptor read.
    row['pidfd'] = os.pidfd_open(child.pid)
    row['record'].update(ex.process_identity(child.pid))
    top.new_json(DIRECTORY / f'process-{os.getpid()}-{child.pid}.json', row['record'])
    return row


def close_all():
    rows = []
    with top.CleanupSignals() as signals:
        for item in reversed(OWNED):
            child, fd = item['child'], item['pidfd']
            row = dict(item['record'])
            try:
                if fd is None:
                    # A retained direct child has not been reaped elsewhere.
                    child.kill()
                    child.wait(timeout=1)
                else:
                    top.stop_child(child, fd)
                row.update(exit_code=child.returncode, reaped=True,
                           lineage_absent=not Path(f'/proc/{child.pid}').exists())
            except BaseException as error:
                row.update(reaped=False, error=type(error).__name__)
            finally:
                for pipe in (child.stdin, child.stdout, child.stderr):
                    if pipe is not None:
                        pipe.close()
                if fd is not None:
                    os.close(fd)
            rows.append(row)
        if signals.pending:
            rows.append({'reaped': False, 'cause': 'PROBE_CLEANUP_INTERRUPTED'})
    return rows


def bounded_output(item, timeout=3):
    child = item['child']
    deadline = time.monotonic() + timeout
    streams = {child.stdout.fileno(): bytearray(), child.stderr.fileno(): bytearray()}
    pending = set(streams)
    try:
        while pending:
            left = deadline - time.monotonic()
            require(left > 0, 'PROBE_COMMAND_DEADLINE')
            ready = select.select(list(pending), [], [], left)[0]
            require(ready, 'PROBE_COMMAND_DEADLINE')
            for fd in ready:
                raw = os.read(fd, min(4096, 8193 - sum(map(len, streams.values()))))
                if raw:
                    streams[fd].extend(raw)
                    require(sum(map(len, streams.values())) <= 8192, 'PROBE_OUTPUT_BOUND')
                else:
                    pending.remove(fd)
        child.wait(timeout=max(0.001, deadline - time.monotonic()))
    finally:
        output, error = bytes(streams[child.stdout.fileno()]), bytes(streams[child.stderr.fileno()])
        top.new_json(DIRECTORY / f'output-{os.getpid()}-{child.pid}.json', {
            'exit_code': child.returncode, 'stream_eof': not pending,
            'stdout': output.decode('utf-8', 'replace'), 'stderr': error.decode('utf-8', 'replace')})
    require(child.returncode == 0, 'PROBE_COMMAND_REJECTED')
    return output, error


def present(record):
    try:
        return ex.process_identity(record['pid'])['start_ticks'] == record['start_ticks']
    except FileNotFoundError:
        return False


def new_net_holder():
    require(len(os.listdir('/proc/self/task')) == 1, 'HOLDER_SINGLE_THREAD')
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.unshare(ex.CLONE_NEWNET) == 0, 'HOLDER_NEW_NETNS')
    row = {'pid': os.getpid(), 'net': Path('/proc/self/ns/net').stat().st_ino,
           'user': Path('/proc/self/ns/user').stat().st_ino}
    os.write(1, (json.dumps(row) + '\n').encode())
    require(select.select([0], [], [], 15)[0] and os.read(0, 2) == b'X', 'HOLDER_STOP')


def coordinator(directory, directory_fd):
    global DIRECTORY
    DIRECTORY = directory
    os.umask(0o077)
    plan = top.private_json(directory / 'plan.json')
    require(directory.resolve() == directory and directory.parent == ROOT / '.local', 'PROBE_DIRECTORY')
    info = os.fstat(directory_fd)
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.getuid() and os.path.samestat(info, directory.stat()), 'PROBE_DIRECTORY_FD')
    require(plan['source_sha256'] == {str(p): digest(p) for p in (SELF, ADAPTER, TOPOLOGY)}, 'PROBE_SOURCE_CHANGED')
    require(os.getuid() == plan['uid'] and os.getgid() == plan['gid'], 'PROBE_UID_CHANGED')
    maps = {name: ex.small(f'/proc/self/{name}_map').split() for name in ('uid', 'gid')}
    require(maps == {'uid': [str(plan['uid']).encode()] * 2 + [b'1'],
                     'gid': [str(plan['gid']).encode()] * 2 + [b'1']}, 'PROBE_ID_MAP')
    namespaces = {kind: Path(f'/proc/self/ns/{kind}').stat().st_ino for kind in ('net', 'user')}
    require(all(namespaces[k] != plan['parent_namespaces'][k] for k in namespaces), 'PROBE_ISOLATION')
    cgroup = ex.cgroup()
    require(cgroup == plan['cgroup'], 'PROBE_CGROUP_CHANGED')
    result = {'schema': 'cec-exec-runtime-isolated-v1', 'status': 'FAIL',
              'namespace': namespaces, 'uid': os.getuid(), 'gid': os.getgid(), 'cgroup': cgroup}
    net_fd = user_fd = None
    launch = None
    try:
        # New connection after unshare: credentials must identify this child,
        # not the creator cached on an inherited pre-unshare socketpair.
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(3)
            peer.connect(f'/proc/self/fd/{directory_fd}/peer.sock')
            seen = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(list(seen) == [plan['parent_pid'], plan['uid'], plan['gid']], 'PROBE_PARENT_PEER_CREDENTIALS')
            peer.sendall(b'CEC_PUBLIC_IDENTITY_PROBE')
            require(peer.recv(64) == b'CEC_PUBLIC_IDENTITY_ACCEPTED', 'PROBE_PEER_ACK')
            result['parent_peer_credentials'] = list(seen)
        unit = Path(cgroup).name
        query = retain(['/usr/bin/systemctl', '--user', 'show', unit,
                        '--property=Id,ActiveState,MemorySwapMax'],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output, error = bounded_output(query)
        props = dict(line.split('=', 1) for line in output.decode('ascii').splitlines())
        require(props == {'Id': unit, 'ActiveState': 'active', 'MemorySwapMax': '0'}
                and not error, 'PROBE_USER_MANAGER_READBACK')
        result['user_manager_readback'] = props
        holder = retain([sys.executable, '-B', str(SELF), '--holder'],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        require(select.select([holder['child'].stdout], [], [], 3)[0], 'PROBE_HOLDER_DEADLINE')
        raw = os.read(holder['child'].stdout.fileno(), 2049)
        require(len(raw) <= 2048 and raw.endswith(b'\n') and raw.count(b'\n') == 1, 'PROBE_HOLDER_MESSAGE')
        identity = json.loads(raw)
        require(identity['pid'] == holder['child'].pid and identity['net'] != namespaces['net']
                and identity['user'] == namespaces['user'], 'PROBE_HOLDER_IDENTITY')
        net_fd = os.open(f'/proc/{holder["child"].pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
        user_fd = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
        ex.namespace_identity(net_fd, 'net', identity['net'])
        launch = ex.NamespaceLaunch(net_fd, user_fd, [str(directory / 'public-sleep'), '2'],
                                    plan['image_sha256'], cgroup)
        leaf = retain(launch.argv, pass_fds=launch.pass_fds, stdin=subprocess.DEVNULL,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ready = launch.wait_exec(leaf['child'], timeout=3)
        current = ex.process_identity(leaf['child'].pid)
        require(current['start_ticks'] == ready['start_ticks'], 'PROBE_LEAF_REPLACED')
        require(Path(f'/proc/{leaf["child"].pid}/ns/net').stat().st_ino == identity['net']
                and Path(f'/proc/{leaf["child"].pid}/ns/user').stat().st_ino == namespaces['user'],
                'PROBE_LEAF_NAMESPACE')
        status = dict(line.split(':', 1) for line in ex.small(f'/proc/{leaf["child"].pid}/status').decode().splitlines() if ':' in line)
        require(all(int(status[k], 16) == 0 for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
                and status['NoNewPrivs'].strip() == '1', 'PROBE_LEAF_PRIVILEGES')
        require(status['Uid'].split() == [str(plan['uid'])] * 4
                and status['Gid'].split() == [str(plan['gid'])] * 4, 'PROBE_LEAF_CREDENTIALS')
        result['exec_handshake'] = ready
        result['leaf_capabilities_zero'] = True
        result['leaf_no_new_privileges'] = True
        output, error = bounded_output(leaf, timeout=3)
        require(not output and not error, 'PROBE_PUBLIC_ELF_OUTPUT')
        os.write(holder['child'].stdin.fileno(), b'X')
        output, error = bounded_output(holder, timeout=2)
        require(not output and not error, 'PROBE_HOLDER_TERMINAL')
        result['status'] = 'PASS'
    except BaseException as error:
        result['cause'] = str(error) if isinstance(error, ex.ExecFailure) else type(error).__name__
    finally:
        if launch is not None:
            launch.close()
        for fd in (net_fd, user_fd):
            if fd is not None:
                os.close(fd)
        result['cleanup'] = close_all()
        if not all(x.get('reaped') and x.get('lineage_absent') for x in result['cleanup']):
            result.update(status='FAIL', cause='PROBE_CHILD_CLEANUP')
        top.new_json(directory / 'isolated-result.json', result)
    return 0 if result['status'] == 'PASS' else 1


def run():
    global DIRECTORY
    os.umask(0o077)
    started = time.monotonic()
    require(len(os.listdir('/proc/self/task')) == 1, 'PROBE_SINGLE_THREAD')
    cgroup = ex.cgroup()
    private_base = ROOT / '.local'
    private_base.mkdir(mode=0o700, exist_ok=True)
    info = private_base.stat()
    require(private_base.resolve() == private_base and stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(), 'PROBE_PRIVATE_BASE')
    DIRECTORY = ROOT / '.local' / ('net-exec-runtime-' + uuid.uuid4().hex)
    DIRECTORY.mkdir(mode=0o700)
    require(DIRECTORY.resolve() == DIRECTORY, 'PROBE_CANONICAL_PATH')
    source = Path('/usr/bin/sleep')
    with source.open('rb') as stream:
        raw = stream.read(1024**2 + 1)
    require(4 <= len(raw) <= 1024**2 and raw.startswith(b'\x7fELF'), 'PROBE_PUBLIC_IMAGE')
    image = DIRECTORY / 'public-sleep'
    with image.open('xb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    image.chmod(0o500)
    plan = {'schema': 'cec-exec-runtime-plan-v1', 'parent_pid': os.getpid(), 'uid': os.getuid(), 'gid': os.getgid(),
            'parent_namespaces': {k: Path(f'/proc/self/ns/{k}').stat().st_ino for k in ('net', 'user')},
            'cgroup': cgroup, 'source_sha256': {str(p): digest(p) for p in (SELF, ADAPTER, TOPOLOGY)},
            'image_origin': str(source), 'image_sha256': hashlib.sha256(raw).hexdigest(),
            'unshare_sha256': digest('/usr/bin/unshare'), 'systemctl_sha256': digest('/usr/bin/systemctl'),
            'python_sha256': digest(sys.executable), 'work_seconds': 15,
            'native_payment_or_keys': False, 'host_network_changes': False}
    top.new_json(DIRECTORY / 'plan.json', plan)
    top.new_json(DIRECTORY / 'PROBE-SENTINEL.json', {'canonical_path': str(DIRECTORY), 'id': DIRECTORY.name})
    directory_fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    result = {'schema': 'cec-exec-runtime-result-v1', 'status': 'FAIL', 'directory': str(DIRECTORY),
              'plan_sha256': digest(DIRECTORY / 'plan.json')}
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    child = None
    try:
        listener.bind(f'/proc/self/fd/{directory_fd}/peer.sock')
        listener.listen(1)
        listener.settimeout(5)
        child = retain(['/usr/bin/unshare', '--user', '--net', '--map-current-user', '--keep-caps', '--',
                        sys.executable, '-B', str(SELF), '--coordinator', str(DIRECTORY), str(directory_fd)],
                       pass_fds=(directory_fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with listener.accept()[0] as peer:
            peer.settimeout(2)
            seen = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(list(seen) == [child['child'].pid, os.getuid(), os.getgid()], 'PROBE_CHILD_PEER_CREDENTIALS')
            require(peer.recv(64) == b'CEC_PUBLIC_IDENTITY_PROBE', 'PROBE_PEER_MESSAGE')
            peer.sendall(b'CEC_PUBLIC_IDENTITY_ACCEPTED')
            result['child_peer_credentials'] = list(seen)
        output, error = bounded_output(child, timeout=max(0.001, 15 - (time.monotonic() - started)))
        require(not output and not error, 'PROBE_COORDINATOR_OUTPUT')
        isolated = top.private_json(DIRECTORY / 'isolated-result.json')
        require(isolated['status'] == 'PASS', 'PROBE_ISOLATED_RESULT')
        result.update(status='PASS', isolated_result_sha256=digest(DIRECTORY / 'isolated-result.json'))
    except BaseException as error:
        result['cause'] = str(error) if isinstance(error, ex.ExecFailure) else type(error).__name__
        if (child is not None and child['child'].poll() is not None
                and not (DIRECTORY / f'output-{os.getpid()}-{child["child"].pid}.json').exists()):
            try:
                bounded_output(child, timeout=0.2)
            except BaseException:
                pass  # The first failure stays authoritative; bounded output is retained.
    finally:
        listener.close()
        os.close(directory_fd)
        result['cleanup'] = close_all()
        result['parent_namespaces_unchanged'] = plan['parent_namespaces'] == {
            k: Path(f'/proc/self/ns/{k}').stat().st_ino for k in ('net', 'user')}
        result['source_unchanged'] = plan['source_sha256'] == {str(p): digest(p) for p in (SELF, ADAPTER, TOPOLOGY)}
        result['public_image_unchanged'] = digest(image) == plan['image_sha256']
        all_records = [top.private_json(p) for p in DIRECTORY.glob('process-*.json')]
        deadline = time.monotonic() + 1
        while any(present(p) for p in all_records) and time.monotonic() < deadline:
            time.sleep(0.01)
        result['all_recorded_lineages_absent'] = all(not present(p) for p in all_records)
        result['elapsed_seconds'] = time.monotonic() - started
        if not (all(x.get('reaped') and x.get('lineage_absent') for x in result['cleanup'])
                and result['parent_namespaces_unchanged'] and result['source_unchanged']
                and result['public_image_unchanged'] and result['all_recorded_lineages_absent']
                and result['elapsed_seconds'] <= 15):
            result.update(status='FAIL', cause='PROBE_FINAL_READBACK')
        top.new_json(DIRECTORY / 'result.json', result)
    print(json.dumps({'status': result['status'], 'cause': result.get('cause'),
                      'private_result': str(DIRECTORY / 'result.json'),
                      'result_sha256': digest(DIRECTORY / 'result.json'),
                      'elapsed_seconds': result['elapsed_seconds'],
                      'all_recorded_lineages_absent': result['all_recorded_lineages_absent']}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


def main():
    def stop(_number, _frame):
        raise InterruptedError()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if sys.argv[1:] == ['--holder']:
        new_net_holder()
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == '--coordinator':
        return coordinator(Path(sys.argv[2]), int(sys.argv[3]))
    require(sys.argv[1:] == ['--run'], 'PROBE_EXPECTED_RUN')
    return run()


if __name__ == '__main__':
    sys.exit(main())
