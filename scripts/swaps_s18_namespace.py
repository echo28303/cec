#!/usr/bin/env python3
"""One shared nonzero execution user namespace for the exact S18 launcher.

The controller retains the namespace FD. Every consumer closes that launch
capability and drops all capability sets before its final executable runs.
"""
from __future__ import annotations

import ctypes
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import select
import subprocess
import sys

UID = GID = 1000
CONTROLLER_CAPS = (1 << 21) | (1 << 8)
BOOTSTRAP_CAPS = CONTROLLER_CAPS | (1 << 31)
CAP_FIELDS = ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')
FILE = Path(__file__).resolve()


def need(value, code):
    if not value:
        raise RuntimeError(code)


def snapshot():
    fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    return dict(uid=os.geteuid(), gid=os.getegid(), user_namespace=os.readlink('/proc/self/ns/user'),
        uid_map=Path('/proc/self/uid_map').read_text(), gid_map=Path('/proc/self/gid_map').read_text(),
        caps={name: int(fields[name], 16) for name in CAP_FIELDS}, no_new_privs=int(fields['NoNewPrivs']))


def mapping(raw, inside, outside=None):
    rows = [list(map(int, line.split())) for line in raw.splitlines()]
    return (len(rows) == 1 and len(rows[0]) == 3 and rows[0][0] == inside
            and rows[0][2] == 1 and (rows[0][1] > 0 if outside is None else rows[0][1] == outside))


def controller(mask):
    value = snapshot()
    need(value['uid'] == value['gid'] == 0 and value['no_new_privs'] == 1
         and set(value['caps'].values()) == {mask}
         and mapping(value['uid_map'], 0) and mapping(value['gid_map'], 0), 'S18_NAMESPACE_CONTROLLER_CONTEXT')
    return value


def namespace_identity(descriptor):
    need(type(descriptor) is int and descriptor > 2
         and fcntl.ioctl(descriptor, 0xb703) == 0x10000000, 'S18_NAMESPACE_USER_DESCRIPTOR')
    return os.readlink(f'/proc/self/fd/{descriptor}')


def validate_descriptor(descriptor):
    return namespace_identity(descriptor)


def drop_bootstrap_capability():
    """Permanently remove SETFCAP after the one child mapping is established."""
    controller(BOOTSTRAP_CAPS)
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(47, 3, 31, 0, 0) == 0 and libc.prctl(24, 31, 0, 0, 0) == 0,
         'S18_NAMESPACE_BOOTSTRAP_CAP_DROP')

    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint), ('pid', ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [('effective', ctypes.c_uint), ('permitted', ctypes.c_uint), ('inheritable', ctypes.c_uint)]

    header, data = Header(0x20080522, 0), (Data * 2)()
    data[0] = Data(CONTROLLER_CAPS, CONTROLLER_CAPS, CONTROLLER_CAPS)
    need(libc.capset(ctypes.byref(header), ctypes.byref(data)) == 0, 'S18_NAMESPACE_CONTROLLER_CAPSET')
    return controller(CONTROLLER_CAPS)


class SharedNamespace:
    def __init__(self):
        before = controller(BOOTSTRAP_CAPS)
        self.descriptor = None
        process = None
        try:
            process = subprocess.Popen(['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user',
                '--uid', str(UID), '--gid', str(GID), '--cap-drop', 'ALL', '--die-with-parent',
                sys.executable, '-B', str(FILE), '--hold'], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            need(select.select([process.stdout], [], [], 3)[0], 'S18_NAMESPACE_HELPER_TIMEOUT')
            raw = process.stdout.readline(4097)
            need(0 < len(raw) <= 4096, 'S18_NAMESPACE_HELPER_RECORD')
            value = json.loads(raw)
            pid = value['pid']
            need(type(pid) is int and pid > 1, 'S18_NAMESPACE_HELPER_PID')
            status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line)
            need(int(status['PPid']) == process.pid, 'S18_NAMESPACE_OWNED_HELPER')
            self.descriptor = os.open(f'/proc/{pid}/ns/user', os.O_RDONLY | os.O_CLOEXEC)
            self.user_namespace = namespace_identity(self.descriptor)
            parent = fcntl.ioctl(self.descriptor, 0xb702)
            try:
                need(os.readlink(f'/proc/self/fd/{parent}') == before['user_namespace'],
                     'S18_NAMESPACE_DIRECT_CHILD')
            finally:
                os.close(parent)
            need(value['state']['user_namespace'] == self.user_namespace
                 and mapping(value['state']['uid_map'], UID, 0)
                 and mapping(value['state']['gid_map'], GID, 0), 'S18_NAMESPACE_EXECUTION_MAP')
            need(Path(f'/proc/{pid}/uid_map').read_text() == value['state']['uid_map']
                 and Path(f'/proc/{pid}/gid_map').read_text() == value['state']['gid_map'],
                 'S18_NAMESPACE_CURRENT_KERNEL_MAP')
            process.communicate(b'', timeout=3)
            need(process.returncode == 0, 'S18_NAMESPACE_HELPER_EXIT')
            self.context = dict(controller_before=before, execution=value['state'])
        except BaseException:
            self.close()
            raise
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.communicate(timeout=3)
            # This grant is only for creating B, even if that setup refuses.
            self.controller = drop_bootstrap_capability()
        self.context['controller_after'] = self.controller

    def check(self):
        need(self.descriptor is not None and controller(CONTROLLER_CAPS) == self.controller
             and namespace_identity(self.descriptor) == self.user_namespace, 'S18_NAMESPACE_CHANGED')

    def command(self, argv):
        self.check()
        need(argv and os.path.isabs(str(argv[0])), 'S18_NAMESPACE_ABSOLUTE_EXECUTABLE')
        return [sys.executable, '-B', str(FILE), '--exec-in-userns', str(self.descriptor), '--', *map(str, argv)]

    def drop_command(self, argv):
        self.check()
        need(argv and os.path.isabs(str(argv[0])), 'S18_NAMESPACE_ABSOLUTE_EXECUTABLE')
        return [sys.executable, '-B', str(FILE), '--exec-selected-userns', str(self.descriptor), '--', *map(str, argv)]

    def bwrap_args(self):
        self.check()
        return ['--userns', str(self.descriptor), '--uid', str(UID), '--gid', str(GID),
                '--cap-drop', 'ALL', '--cap-add', 'CAP_SETPCAP']

    def close(self):
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None


def assert_execution(clean=False):
    value = snapshot()
    need(value['uid'] == UID and value['gid'] == GID and value['no_new_privs'] == 1
         and mapping(value['uid_map'], UID, 0) and mapping(value['gid_map'], GID, 0),
         'S18_NAMESPACE_EXECUTION_CONTEXT')
    if clean:
        need(set(value['caps'].values()) == {0}, 'S18_NAMESPACE_EXECUTION_CAPABILITIES')
    return value


def execute(descriptor, argv, join):
    target = namespace_identity(descriptor)
    if join:
        controller(CONTROLLER_CAPS)
        libc = ctypes.CDLL(None, use_errno=True)
        need(libc.setns(descriptor, 0x10000000) == 0, 'S18_NAMESPACE_SETNS')
    need(os.readlink('/proc/self/ns/user') == target, 'S18_NAMESPACE_SELECTED_EXECUTION')
    assert_execution()
    os.close(descriptor)
    # Call in this process: execing a separate shim first would clear nonroot
    # effective SETPCAP before its still-present bounding bits can be dropped.
    spec = importlib.util.spec_from_file_location('s18_final_cap_drop', FILE.with_name('swaps_s18_cap_drop.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.drop_all_capabilities()
    assert_execution(clean=True)
    os.execvpe(argv[0], argv, os.environ)


if __name__ == '__main__':
    if sys.argv[1:] == ['--hold']:
        value = assert_execution(clean=True)
        print(json.dumps(dict(pid=os.getpid(), state=value)), flush=True)
        need(select.select([sys.stdin], [], [], 5)[0], 'S18_NAMESPACE_HELPER_PARENT_TIMEOUT')
        sys.stdin.buffer.read(1)
    else:
        need(len(sys.argv) >= 5 and sys.argv[1] in ('--exec-in-userns', '--exec-selected-userns')
             and sys.argv[3] == '--' and os.path.isabs(sys.argv[4]), 'S18_NAMESPACE_EXEC_ARGUMENTS')
        execute(int(sys.argv[2]), sys.argv[4:], sys.argv[1] == '--exec-in-userns')
