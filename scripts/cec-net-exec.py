#!/usr/bin/env python3
"""Exec-only namespace adapter with a bounded parent/child handshake.

Only a fresh single-threaded helper enters a retained network namespace. The
caller must retain its Popen handle before awaiting the handshake, then apply
its unchanged application /proc identity check. This module is not a process
manager and never signals or adopts a process.
"""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import sys
import time


CLONE_NEWNET = 0x40000000
CLONE_NEWUSER = 0x10000000
MAX_HANDSHAKE = 2048
MAX_EXECUTABLE = 1024**3
MAX_EXEC_SECONDS = 10
SELF = Path(__file__).resolve()


class ExecFailure(Exception):
    pass


def require(value, code):
    if not value:
        raise ExecFailure(code)


def small(path, maximum=65536):
    with open(path, 'rb') as source:
        value = source.read(maximum + 1)
    require(len(value) <= maximum, 'NAMESPACE_KERNEL_READ_BOUND')
    return value


def process_identity(pid):
    fields = small(f'/proc/{pid}/stat').rsplit(b')', 1)[1].split()
    require(len(fields) >= 20, 'NAMESPACE_PROCESS_STAT')
    return {'pid': pid, 'start_ticks': int(fields[19]), 'parent_pid': int(fields[1]),
            'state': fields[0].decode('ascii')}


def namespace_identity(fd, kind, expected=None):
    inode = os.fstat(fd).st_ino
    number = {'net': CLONE_NEWNET, 'user': CLONE_NEWUSER}[kind]
    require(fcntl.ioctl(fd, 0xB703) == number
            and os.readlink(f'/proc/self/fd/{fd}') == f'{kind}:[{inode}]'
            and (expected is None or inode == expected), 'NAMESPACE_DESCRIPTOR_IDENTITY')
    return inode


def cgroup():
    raw = small('/proc/self/cgroup', 4096).decode('ascii').strip()
    require(raw.count('\n') == 0 and raw.startswith('0::/'), 'NAMESPACE_UNIFIED_CGROUP')
    value = raw[3:]
    require('..' not in Path(value).parts
            and re.fullmatch(r'cec-(?:ram|bench-concurrent)-[a-z0-9-]+\.service', Path(value).name),
            'NAMESPACE_CEC_SERVICE_REQUIRED')
    return value



ARTIFACT_HELPER_SHA256 = "b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e"
CANONICAL_ARTIFACT_STORE = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store")

def artifact_store():
    """Load authenticated maintained helper bytes for executable aliases only."""
    import types
    path = Path(__file__).resolve().parent / "cec_artifacts.py"
    require(path.resolve(strict=True) == path, "NAMESPACE_ARTIFACT_HELPER_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    def version(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink == 1 and not before.st_mode & 0o022
                and 0 < before.st_size <= 1024**2, "NAMESPACE_ARTIFACT_HELPER_METADATA")
        raw = stream.read(1024**2 + 1)
        require(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
                == version(path.lstat()) and hashlib.sha256(raw).hexdigest() == ARTIFACT_HELPER_SHA256,
                "NAMESPACE_ARTIFACT_HELPER_CHANGED")
    module = types.ModuleType("cec_namespace_artifacts")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.Store(root=os.environ.get("CEC_ARTIFACT_STORE", str(CANONICAL_ARTIFACT_STORE)), create=False)

def verified_executable(path, expected_hash, deadline):
    require(time.monotonic() < deadline, 'NAMESPACE_EXEC_DEADLINE')
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and re.fullmatch('[0-9a-f]{64}', expected_hash), 'NAMESPACE_EXECUTABLE_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        first = os.fstat(fd)
        require(stat.S_ISREG(first.st_mode) and stat.S_IMODE(first.st_mode) == 0o500
                and first.st_uid == os.getuid()
                and 4 <= first.st_size <= MAX_EXECUTABLE, 'NAMESPACE_EXECUTABLE_FILE')
        obj = None
        if first.st_nlink != 1:
            obj = artifact_store().verify(expected_hash, size=first.st_size, deadline=deadline)
            require(os.path.samestat(first, obj.lstat()), 'NAMESPACE_SHARED_EXECUTABLE_BINDING')
        digest, count = hashlib.sha256(), 0
        while True:
            require(time.monotonic() < deadline, 'NAMESPACE_EXEC_DEADLINE')
            block = os.read(fd, min(1024**2, MAX_EXECUTABLE + 1 - count))
            if not block:
                break
            if count == 0:
                require(block.startswith(b'\x7fELF'), 'NAMESPACE_NATIVE_ELF_REQUIRED')
            count += len(block)
            require(count <= MAX_EXECUTABLE, 'NAMESPACE_EXECUTABLE_BOUND')
            digest.update(block)
        last = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(all(getattr(first, key) == getattr(last, key) for key in fields)
                and all(getattr(first, key) == getattr(os.stat(path, follow_symlinks=False), key) for key in fields)
                and path.resolve(strict=True) == path
                and (obj is None or all(getattr(first, key) == getattr(obj.lstat(), key) for key in fields))
                and count == last.st_size and digest.hexdigest() == expected_hash,
                'NAMESPACE_EXECUTABLE_CHANGED')
        return fd, {'device': last.st_dev, 'inode': last.st_ino, 'sha256': expected_hash}
    except BaseException:
        os.close(fd)
        raise


def drop_namespace_capabilities(libc):
    # The coordinator keeps its own namespace capabilities. Native children
    # need none after entering their namespace, including on native self-exec.
    require(libc.prctl(47, 4, 0, 0, 0) == 0, 'NAMESPACE_AMBIENT_CLEAR')
    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]
    class Data(ctypes.Structure):
        _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32),
                    ('inheritable', ctypes.c_uint32)]
    header, data = Header(0x20080522, 0), (Data * 2)()
    require(libc.capset(ctypes.byref(header), ctypes.byref(data)) == 0, 'NAMESPACE_CAPABILITY_CLEAR')
    values = dict(line.split(':', 1) for line in small('/proc/self/status').decode().splitlines() if ':' in line)
    require(all(int(values[key].strip(), 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')),
            'NAMESPACE_CAPABILITIES_REMAIN')


def child_main(args):
    deadline = time.monotonic() + MAX_EXEC_SECONDS
    require(len(os.listdir('/proc/self/task')) == 1, 'NAMESPACE_SINGLE_THREAD_REQUIRED')
    parent = process_identity(args.parent_pid)
    require(os.getppid() == args.parent_pid and parent['start_ticks'] == args.parent_start,
            'NAMESPACE_PARENT_CHANGED')
    require(args.cgroup == cgroup(), 'NAMESPACE_CGROUP_CHANGED')
    # Preserve the outer user identity for user-systemd/Unix peer credentials.
    # The bootstrap is unshare --map-current-user --keep-caps, never a root-ID
    # remap or a broader UID/GID map.
    require(small('/proc/self/uid_map').split() == [str(os.getuid()).encode()] * 2 + [b'1']
            and small('/proc/self/gid_map').split() == [str(os.getgid()).encode()] * 2 + [b'1'],
            'NAMESPACE_IDENTITY_MAPPING_REQUIRED')
    require(os.getuid() == os.geteuid() and os.getgid() == os.getegid(), 'NAMESPACE_CREDENTIALS')
    net = namespace_identity(args.net_fd, 'net', args.net_inode)
    user = namespace_identity(args.user_fd, 'user', args.user_inode)
    current_user = os.open('/proc/self/ns/user', os.O_RDONLY | os.O_CLOEXEC)
    owner = fcntl.ioctl(args.net_fd, 0xB701)
    try:
        require(namespace_identity(current_user, 'user') == user
                and namespace_identity(owner, 'user') == user, 'NAMESPACE_OWNER_CHANGED')
    finally:
        os.close(current_user)
        os.close(owner)
    require(len(args.command) > 0 and len(args.command) <= 128
            and sum(len(item.encode()) + 1 for item in args.command) <= 65536, 'NAMESPACE_ARGV_BOUND')
    executable, image = verified_executable(args.command[0], args.executable_sha256, deadline)
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == args.parent_pid,
            'NAMESPACE_PARENT_DEATH_GUARD')
    require(libc.setns(args.net_fd, CLONE_NEWNET) == 0, 'NAMESPACE_ENTRY_REFUSED')
    current_net = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    try:
        require(namespace_identity(current_net, 'net') == net, 'NAMESPACE_ENTRY_IDENTITY')
    finally:
        os.close(current_net)
    require(args.cgroup == cgroup() and os.getppid() == args.parent_pid
            and process_identity(args.parent_pid)['start_ticks'] == args.parent_start,
            'NAMESPACE_PARENT_OR_CGROUP_CHANGED')
    require(libc.prctl(38, 1, 0, 0, 0) == 0, 'NAMESPACE_NO_NEW_PRIVILEGES')
    drop_namespace_capabilities(libc)
    for fd in (args.net_fd, args.user_fd, args.ack_fd, executable):
        os.set_inheritable(fd, False)
    record = {'status': 'READY_TO_EXEC', 'pid': os.getpid(),
              'start_ticks': process_identity(os.getpid())['start_ticks'],
              'net_inode': net, 'user_inode': user, 'image': image}
    raw = (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()
    require(len(raw) <= MAX_HANDSHAKE and os.write(args.ack_fd, raw) == len(raw), 'NAMESPACE_HANDSHAKE_WRITE')
    require(time.monotonic() < deadline, 'NAMESPACE_EXEC_DEADLINE')
    # Descriptor-backed exec prevents a path replacement after hashing. ELF
    # argv[0] remains the exact existing application path in its owned record.
    os.execve(executable, args.command, os.environ)


class NamespaceLaunch:
    """Prepare only. Caller owns/records the child immediately after Popen."""
    def __init__(self, net_fd, user_fd, argv, executable_sha256, service_cgroup):
        self.fds, self.reader, self.writer = [], None, None
        self.close_error = None
        try:
            self.net_fd = os.dup(net_fd)
            self.fds.append(self.net_fd)
            self.user_fd = os.dup(user_fd)
            self.fds.append(self.user_fd)
            self.reader, self.writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
            self.fds.extend((self.reader, self.writer))
            parent = process_identity(os.getpid())
            self.expected = {'net_inode': namespace_identity(self.net_fd, 'net'),
                             'user_inode': namespace_identity(self.user_fd, 'user'),
                             'executable_sha256': executable_sha256, 'argv': list(argv)}
            self.argv = [sys.executable, '-B', str(SELF), '--net-fd', str(self.net_fd),
                         '--user-fd', str(self.user_fd), '--net-inode', str(self.expected['net_inode']),
                         '--user-inode', str(self.expected['user_inode']), '--parent-pid', str(os.getpid()),
                         '--parent-start', str(parent['start_ticks']), '--cgroup', service_cgroup,
                         '--ack-fd', str(self.writer), '--executable-sha256', executable_sha256,
                         '--', *argv]
            self.pass_fds = (self.net_fd, self.user_fd, self.writer)
        except BaseException as primary:
            try:
                self.close()
            except BaseException as error:
                if error is not primary:
                    primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
            raise

    def wait_exec(self, process, timeout=MAX_EXEC_SECONDS):
        require(0 < timeout <= MAX_EXEC_SECONDS, 'NAMESPACE_HANDSHAKE_DEADLINE')
        require(self.writer is not None, 'NAMESPACE_HANDSHAKE_ONCE')
        self._close_descriptors((self.net_fd, self.user_fd, self.writer))
        deadline, raw = time.monotonic() + timeout, bytearray()
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'NAMESPACE_HANDSHAKE_DEADLINE')
            ready = select.select([self.reader], [], [], remaining)[0]
            require(ready, 'NAMESPACE_HANDSHAKE_DEADLINE')
            block = os.read(self.reader, min(4096, MAX_HANDSHAKE + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
            require(len(raw) <= MAX_HANDSHAKE, 'NAMESPACE_HANDSHAKE_BOUND')
        try:
            require(raw.count(b'\n') == 1 and raw.endswith(b'\n'), 'NAMESPACE_HANDSHAKE_FRAME')
            row = json.loads(raw)
            require(type(row) is dict and set(row) == {'status', 'pid', 'start_ticks', 'net_inode', 'user_inode', 'image'}
                    and row['status'] == 'READY_TO_EXEC' and row['pid'] == process.pid
                    and row['net_inode'] == self.expected['net_inode'] and row['user_inode'] == self.expected['user_inode']
                    and type(row['image']) is dict and set(row['image']) == {'device', 'inode', 'sha256'}
                    and row['image']['sha256'] == self.expected['executable_sha256'], 'NAMESPACE_HANDSHAKE_CONTEXT')
            expected_command = b'\0'.join(item.encode() for item in self.expected['argv']) + b'\0'
            while True:
                require(time.monotonic() < deadline, 'NAMESPACE_HANDSHAKE_DEADLINE')
                actual = process_identity(process.pid)
                require(actual['parent_pid'] == os.getpid() and actual['start_ticks'] == row['start_ticks']
                        and actual['state'] not in ('Z', 'X'), 'NAMESPACE_EXEC_CHILD_EXITED')
                image = os.stat(f'/proc/{process.pid}/exe')
                require((image.st_dev, image.st_ino) == (row['image']['device'], row['image']['inode'])
                        and os.readlink(f'/proc/{process.pid}/exe') == self.expected['argv'][0],
                        'NAMESPACE_EXEC_IMAGE_MISMATCH')
                command = small(f'/proc/{process.pid}/cmdline')
                # Linux closes CLOEXEC descriptors before completing the new
                # argv memory ranges. Only empty argv is transient here; a
                # different nonempty command/image is a refusal. Never reset
                # the original handshake deadline while awaiting completion.
                require(command in (b'', expected_command), 'NAMESPACE_EXEC_IMAGE_MISMATCH')
                require(time.monotonic() < deadline, 'NAMESPACE_HANDSHAKE_DEADLINE')
                if command == expected_command:
                    return row
                time.sleep(min(0.005, max(0, deadline - time.monotonic())))
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise ExecFailure('NAMESPACE_HANDSHAKE_ENCODING') from None

    def _close_descriptors(self, descriptors):
        # Relinquish raw-number authority before close: even an error may have
        # consumed it. Deduplicate aliases, never retry an ambiguous number.
        owned = tuple(dict.fromkeys(descriptors))
        self.fds = [fd for fd in self.fds if fd not in owned]
        for name in ('net_fd', 'user_fd', 'reader', 'writer'):
            if getattr(self, name, None) in owned:
                setattr(self, name, None)
        self.pass_fds = tuple(fd for fd in getattr(self, 'pass_fds', ()) if fd not in owned)
        for fd in owned:
            try:
                os.close(fd)
            except BaseException as error:
                if self.close_error is None:
                    self.close_error = error
                elif error is not self.close_error:
                    self.close_error.cec_secondary_errors = (
                        *getattr(self.close_error, 'cec_secondary_errors', ()), error)[:8]
        if self.close_error is not None:
            raise self.close_error

    def close(self):
        self._close_descriptors(self.fds)


def main():
    parser = argparse.ArgumentParser()
    for flag in ('net-fd', 'user-fd', 'net-inode', 'user-inode', 'parent-pid', 'parent-start', 'ack-fd'):
        parser.add_argument('--' + flag, type=int, required=True)
    parser.add_argument('--cgroup', required=True)
    parser.add_argument('--executable-sha256', required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command[:1] == ['--']:
        args.command = args.command[1:]
    try:
        child_main(args)
    except BaseException:
        # No arbitrary exception string, argv, environment, path or payload.
        try:
            os.write(args.ack_fd, b'{"error":"NAMESPACE_EXEC_PRECHECK_FAILED"}\n')
        except OSError:
            pass
        return 125


if __name__ == '__main__':
    sys.exit(main())
