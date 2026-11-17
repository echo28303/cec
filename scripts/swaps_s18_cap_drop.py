#!/usr/bin/env python3
"""Drop the nested S18 sandbox's final namespace capability before exec.

The trusted launcher owns namespace selection, source mounts and inherited FD
selection. This shim preserves those FDs and the current user namespace. It
grants no capability or wallet authority, and fails closed before exec.
"""

import ctypes
import os
import sys


def drop_all_capabilities():
    before = os.readlink('/proc/self/ns/user')
    libc = ctypes.CDLL(None, use_errno=True)
    with open('/proc/sys/kernel/cap_last_cap', 'rb') as stream:
        raw = stream.read(33)
    if len(raw) > 32 or not raw.endswith(b'\n') or not raw[:-1].isdigit():
        raise RuntimeError('CAPABILITY_BOUND')
    last = int(raw[:-1])
    if not 0 <= last <= 63:
        raise RuntimeError('CAPABILITY_BOUND')

    # NNP and an empty bounding set prevent namespace UID0 from reacquiring a
    # capability at the final executable boundary. SETPCAP is retained only
    # until the last present bounding bit is dropped.
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise RuntimeError('NO_NEW_PRIVILEGES')
    for capability in range(last + 1):
        present = libc.prctl(23, capability, 0, 0, 0)  # PR_CAPBSET_READ
        if present not in (0, 1):
            raise RuntimeError('BOUNDING_READ')
        if present and libc.prctl(24, capability, 0, 0, 0) != 0:  # PR_CAPBSET_DROP
            raise RuntimeError('BOUNDING_DROP')
    if libc.prctl(47, 4, 0, 0, 0) != 0:  # PR_CAP_AMBIENT, CLEAR_ALL
        raise RuntimeError('AMBIENT_DROP')

    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint), ('pid', ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [('effective', ctypes.c_uint), ('permitted', ctypes.c_uint),
                    ('inheritable', ctypes.c_uint)]

    header = Header(0x20080522, 0)  # Linux capability ABI v3, current process.
    data = (Data * 2)()
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0:
        raise RuntimeError('CAPABILITY_DROP')

    # Re-read actual kernel state, rather than passing a serialized checked flag
    # to the consumer. The normal Core-process capability authenticates its own
    # selected kernel descriptors on every use.
    with open('/proc/self/status', 'rb') as stream:
        status = stream.read(32769)
    if len(status) > 32768:
        raise RuntimeError('STATUS_BOUND')
    fields = dict(line.split(b':', 1) for line in status.splitlines() if b':' in line)
    for name in (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb'):
        if int(fields[name].strip(), 16) != 0:
            raise RuntimeError('CAPABILITY_REMAINS')
    if fields[b'NoNewPrivs'].strip() != b'1' or os.readlink('/proc/self/ns/user') != before:
        raise RuntimeError('EXEC_CONTEXT_CHANGED')


def main(argv):
    if len(argv) < 2 or argv[0] != '--' or not os.path.isabs(argv[1]):
        raise RuntimeError('EXEC_ARGUMENTS')
    drop_all_capabilities()
    os.execvpe(argv[1], argv[1:], os.environ)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception:
        # A closed diagnostic must not print a command, environment or FD data.
        print('S18_FINAL_CAPABILITY_DROP_FAILED', file=sys.stderr)
        raise SystemExit(77)
