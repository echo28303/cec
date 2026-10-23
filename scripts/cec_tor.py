#!/usr/bin/env python3
"""Finite, isolated real-Tor prerequisite; no CEC state or public network access.

Run through the PNDR protected capture. All Chutney output and generated addresses
are private. The namespace has loopback only, positive filesystem mounts, no host
resolver, no exits, and no fallback directories. This is not wallet qualification.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import threading
import time

C = Path(__file__).resolve().parent.parent
TOOLS = C / '.local/tools/s23-acquisition'
RUN = Path('/run/s23')
EXECUTABLES = {
    'tor': ('tor-0.4.9.14/src/app/tor',
            '211049982b69084a30fd53ba758005cc12ea8df3174bf2d363345689421a4833'),
    'tor-gencert': ('tor-0.4.9.14/src/tools/tor-gencert',
                    '8f799436eae94e2e4d0d7d741d0e1517aaacd55cff90d0e1c9af27b1fe764fac'),
}
REPAIR_ROOT = C.parent / 'cec-support/programs/CEC-PNDR/conformance/s23'
REPAIR_PIN = REPAIR_ROOT / 'rescue-tor-repair-01.json'
REPAIR_EVIDENCE = {
    'patch_sha256': 'tor-expired-descriptor-intro.patch',
    'review_sha256': 'rescue-tor-repair-review-01.json',
    'regression_sha256': 'rescue-tor-repair-regression-01.json',
}
REPAIR_SCHEMA = 'cec-pndr-s23-tor-repair-pin-v1'
REPAIR_PROFILE = 'S23_RETAINED_SAME_CONTEXT'
REPAIR_NAME = 'EXPIRED_DESCRIPTOR_INTRO_CIRCUIT_EVICTION'
REPAIR_SELECTOR = 'hs_client/close_intro_circuits_expired_desc'
REPAIR_SOURCE_FILES = ['src/feature/hs/hs_cache.c', 'src/test/test_hs_client.c']
REPAIR_CONTROLS = ('hs_client/close_intro_circuits_new_desc',
                   'hs_client/close_intro_circuits_cache_clean', 'hs_cache/..')


def repair_input(path, maximum, executable=False):
    """Read one canonical owner-controlled input with a bounded stable identity."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'TOR_REPAIR_INPUT_PATH')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and not before.st_mode & 0o022 and 0 < before.st_size <= maximum
                and (not executable or (stat.S_IMODE(before.st_mode) == 0o500
                                        and before.st_nlink == 1)),
                'TOR_REPAIR_INPUT_METADATA')
        raw = source.read(maximum + 1)
        after, named = os.fstat(source.fileno()), path.lstat()
        identity = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                 info.st_gid, info.st_nlink, info.st_size,
                                 info.st_mtime_ns, info.st_ctime_ns)
        require(len(raw) == before.st_size
                and identity(before) == identity(after) == identity(named),
                'TOR_REPAIR_INPUT_CHANGED')
    return raw


def repair_json(raw):
    def unique(rows):
        result = {}
        for name, value in rows:
            require(name not in result, 'TOR_REPAIR_DUPLICATE_FIELD')
            result[name] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict, 'TOR_REPAIR_RECORD')
    return value


def repair_digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def repair_evidence_base(value, record, schema, extra):
    fields = {'schema', 'status', 'patch_sha256', 'original_tor_sha256',
              'original_gencert_sha256'}
    require(set(value) == fields | extra and value['schema'] == schema
            and value['status'] == 'PASS'
            and all(repair_digest(value[name]) and value[name] == record[name]
                    for name in ('patch_sha256', 'original_tor_sha256',
                                 'original_gencert_sha256')), 'TOR_REPAIR_EVIDENCE_BINDING')


def repair_review(value, record):
    flags = {'independent_review_resolved', 'configuration_unchanged',
             'protocol_unchanged', 'privacy_contract_unchanged'}
    repair_evidence_base(value, record, 'cec-pndr-s23-tor-repair-review-v1',
                         flags | {'source_files'})
    require(value['source_files'] == REPAIR_SOURCE_FILES
            and all(value[name] is True for name in flags), 'TOR_REPAIR_REVIEW')


def repair_regression(value, record):
    repair_evidence_base(value, record, 'cec-pndr-s23-tor-repair-regression-v1',
                         {'selector', 'baseline', 'patched', 'affected_controls',
                          'total_selected', 'total_passed', 'total_failed'})
    require(value['selector'] == REPAIR_SELECTOR, 'TOR_REPAIR_REGRESSION_SELECTOR')
    for label, exit_code in (('baseline', 1), ('patched', 0)):
        row = value[label]
        expected = {'command': f'rescue-tor-repair-{label}-test-02',
                    'status': 'FAIL' if exit_code else 'PASS', 'exit_code': exit_code,
                    'selected': 1, 'passed': 0 if exit_code else 1, 'failed': exit_code}
        if label == 'baseline':
            expected['expected_failure'] = 'OLD_INTRO_CIRCUIT_NOT_RETIRED'
        require(type(row) is dict and set(row) == set(expected) | {
                    'public_report_sha256', 'outcome_sha256'}
                and all(row[name] == item for name, item in expected.items())
                and all(type(row[name]) is int for name in ('exit_code', 'selected', 'passed', 'failed'))
                and repair_digest(row['public_report_sha256'])
                and repair_digest(row['outcome_sha256']), 'TOR_REPAIR_REGRESSION_RESULT')
        raw = repair_input(REPAIR_ROOT / (expected['command'] + '.json'), 65536)
        require(hashlib.sha256(raw).hexdigest() == row['public_report_sha256'],
                'TOR_REPAIR_REGRESSION_REPORT_HASH')
        command = repair_json(raw).get('command')
        require(type(command) is dict
                and command.get('command_terminal') is True
                and command.get('command_sources_unchanged') is True
                and command.get('command_cleanup_complete') is True
                and type(command.get('command_remaining_owned')) is int
                and command['command_remaining_owned'] == 0
                and type(command.get('command_exit_code')) is int
                and command['command_exit_code'] == exit_code
                and command.get('command_success') is (exit_code == 0)
                and command.get('timed_out') is False
                and command.get('command_signal') is None
                and command.get('complete') is True, 'TOR_REPAIR_REGRESSION_REPORT')
        # The private outcome hash and assertion/count extraction are delegated
        # to the protected primary producer; this consumer reads no private data.
    controls = value['affected_controls']
    require(type(controls) is list and len(controls) == len(REPAIR_CONTROLS),
            'TOR_REPAIR_REGRESSION_CONTROLS')
    for index, (row, selector) in enumerate(zip(controls, REPAIR_CONTROLS)):
        require(type(row) is dict and set(row) == {'selector', 'selected', 'passed', 'failed'}
                and row['selector'] == selector
                and all(type(row[name]) is int for name in ('selected', 'passed', 'failed'))
                and 1 <= row['selected'] <= (128 if index == 2 else 1)
                and row['passed'] == row['selected'] and row['failed'] == 0,
                'TOR_REPAIR_REGRESSION_CONTROLS')
    selected = 1 + sum(row['selected'] for row in controls)
    require(all(type(value[name]) is int for name in (
                    'total_selected', 'total_passed', 'total_failed'))
            and value['total_selected'] == value['total_passed'] == selected
            and value['total_failed'] == 0, 'TOR_REPAIR_REGRESSION_TOTALS')


def repair_executable(pin):
    """Select only the explicitly reviewed S23 repair, never a CLI binary path."""
    require(Path(pin) == REPAIR_PIN, 'TOR_REPAIR_PIN_PATH')
    record = repair_json(repair_input(pin, 16384))
    keys = {'schema', 'status', 'profile', 'repair', 'original_tor_sha256',
            'original_gencert_sha256', 'patch_sha256', 'binary_sha256',
            'binary_bytes', 'build_id', 'review_sha256', 'regression_sha256'}
    require(set(record) == keys and record['schema'] == REPAIR_SCHEMA
            and record['status'] == 'PASS' and record['profile'] == REPAIR_PROFILE
            and record['repair'] == REPAIR_NAME
            and record['original_tor_sha256'] == EXECUTABLES['tor'][1]
            and record['original_gencert_sha256'] == EXECUTABLES['tor-gencert'][1],
            'TOR_REPAIR_RECORD')
    for name in ('original_tor_sha256', 'original_gencert_sha256', 'patch_sha256',
                 'binary_sha256', 'build_id', 'review_sha256', 'regression_sha256'):
        require(repair_digest(record[name]), 'TOR_REPAIR_DIGEST')
    require(type(record['binary_bytes']) is int and 0 < record['binary_bytes'] <= 128 * 1024**2
            and record['binary_sha256'] != EXECUTABLES['tor'][1], 'TOR_REPAIR_BINARY')
    for name, filename in REPAIR_EVIDENCE.items():
        raw = repair_input(REPAIR_ROOT / filename, 4 * 1024**2)
        require(hashlib.sha256(raw).hexdigest() == record[name], 'TOR_REPAIR_EVIDENCE')
        if name == 'review_sha256':
            repair_review(repair_json(raw), record)
        elif name == 'regression_sha256':
            repair_regression(repair_json(raw), record)
    store = C / '.local/artifact-store'
    build = repair_json(repair_input(store / 'builds' / (record['build_id'] + '.json'), 65536))
    canonical = (json.dumps(build, sort_keys=True, separators=(',', ':')) + '\n').encode()
    provenance = {'schema': 'cec-pndr-s23-tor-repair-build-v1',
                  **{name: record[name] for name in ('original_tor_sha256', 'patch_sha256',
                                                   'review_sha256', 'regression_sha256')}}
    require(hashlib.sha256(canonical).hexdigest() == record['build_id']
            and build == {'schema': 'cec-artifact-build-v1',
                         'roles': {'tor': {'sha256': record['binary_sha256'],
                                           'bytes': record['binary_bytes']}},
                         'provenance': provenance}, 'TOR_REPAIR_BUILD_PROVENANCE')
    binary = store / 'objects/sha256' / record['binary_sha256']
    raw = repair_input(binary, 128 * 1024**2, executable=True)
    require(len(raw) == record['binary_bytes']
            and hashlib.sha256(raw).hexdigest() == record['binary_sha256'],
            'TOR_REPAIR_EXECUTABLE_PIN')
    return binary


def require(value, code):
    if not value:
        raise RuntimeError(code)


def require_unavailable_unix(path):
    """A stopped Tor may retain its socket inode; prove refusal, not absence."""
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(2)
        try:
            stream.connect(str(path))
        except OSError as error:
            require(error.errno in (errno.ENOENT, errno.ECONNREFUSED), 'TOR_UNAVAILABLE_UNCONFIRMED')
            return
    raise RuntimeError('TOR_SOCKET_STILL_AVAILABLE')


def private_directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, 'TOR_PRIVATE_DIRECTORY')


def namespace_command(state, tor_repair_pin=None):
    state = state.absolute()
    require(state.resolve() == state, 'TOR_STATE_ALIAS')
    private_directory(state)
    repaired = repair_executable(tor_repair_pin) if tor_repair_pin is not None else None
    command = ['/usr/bin/bwrap', '--die-with-parent', '--new-session',
               '--unshare-user', '--unshare-net', '--unshare-pid', '--unshare-ipc',
               '--unshare-uts', '--cap-drop', 'ALL', '--clearenv',
               '--setenv', 'PATH', '/usr/bin', '--setenv', 'HOME', '/nonexistent',
               '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
               '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
               '--dir', '/etc', '--ro-bind', '/etc/ld.so.cache', '/etc/ld.so.cache',
               '--ro-bind', str(TOOLS), '/tools', '--bind', str(state), str(RUN),
               '--ro-bind', str(Path(__file__).resolve()), '/cec_tor.py']
    for name, (relative, digest) in EXECUTABLES.items():
        frozen = TOOLS / 'frozen' / name
        info = frozen.lstat()
        require(frozen.resolve() == frozen and stat.S_ISREG(info.st_mode)
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o500
                and hashlib.sha256(frozen.read_bytes()).hexdigest() == digest,
                'TOR_EXECUTABLE_PIN')
        # Keep Chutney's retained executable names, with immutable exact bytes
        # positively mounted over the mutable build outputs inside its namespace.
        selected = repaired if name == 'tor' and repaired is not None else frozen
        command += ['--ro-bind', str(selected), '/tools/' + relative]
    return command


def host(state):
    command = namespace_command(state)
    command += ['/usr/bin/python3', '/cec_tor.py', '--inside']
    return subprocess.run(command, timeout=720, check=False).returncode


def read_exact(stream, size):
    out = bytearray()
    while len(out) < size:
        part = stream.recv(size - len(out))
        require(part, 'TOR_PROBE_EOF')
        out.extend(part)
    return bytes(out)


def roundtrip(hostname):
    # Harmless protocol prerequisite only. Product connector is checked separately.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(45)
        stream.connect(str(RUN / 'socks'))
        stream.sendall(b'\x05\x01\x02')
        require(read_exact(stream, 2) == b'\x05\x02', 'TOR_PROBE_AUTH_METHOD')
        user, password = os.urandom(16), os.urandom(16)
        stream.sendall(b'\x01\x10' + user + b'\x10' + password)
        require(read_exact(stream, 2) == b'\x01\x00', 'TOR_PROBE_AUTH')
        encoded = hostname.encode('ascii')
        stream.sendall(b'\x05\x01\x00\x03' + bytes([len(encoded)]) + encoded + b'\x00\x50')
        header = read_exact(stream, 4)
        require(header[:3] == b'\x05\x00\x00', 'TOR_PROBE_CONNECT')
        require(header[3] in (1, 3, 4), 'TOR_PROBE_ADDRESS_TYPE')
        size = {1: 4, 4: 16}.get(header[3])
        if size is None:
            size = read_exact(stream, 1)[0]
        read_exact(stream, size + 2)
        stream.sendall(b'CEC-S23-HARMLESS-ONION-PROBE\n')
        require(read_exact(stream, 7) == b'REAL_OK', 'TOR_PROBE_RESPONSE')



GATED_FRESH_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/c23g01')
S25_FRESH_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline')


def qualification_root(root):
    """Bounded disposable names only; never an original runtime root."""
    root = Path(root)
    require(root == S25_FRESH_ROOT or root == GATED_FRESH_ROOT or (root.parent == GATED_FRESH_ROOT.parent
            and re.fullmatch(r'c23g[0-9]{2}', root.name) is not None),
            'TOR_GATED_CONFIGURE_SCOPE')
    return root


def fresh_origin(path, expected_sha256):
    raw = repair_input(path, 4096)
    info = path.lstat()
    require(repair_digest(expected_sha256) and hashlib.sha256(raw).hexdigest() == expected_sha256
            and info.st_nlink == 1 and info.st_mode & 0o077 == 0, 'TOR_GATED_CONFIGURE_ORIGIN')
    record = repair_json(raw)
    root = qualification_root(record.get('root', ''))
    schema = ('cec-pndr-s25-disposable-origin-v1' if root == S25_FRESH_ROOT
              else 'cec-pndr-s23-gated-disposable-origin-v1')
    require(record.get('created_before_tor') is True
            and record == {'schema': schema,
            'root': str(root), 'created_before_tor': True}, 'TOR_GATED_CONFIGURE_ORIGIN')
    return Path(record['root'])


def configure_fresh(state, origin_sha256):
    """Prepare a fresh bounded disposable root; service start remains fenced."""
    root = qualification_root(state.parent)
    require(state == root / 't' and state.resolve(strict=True) == state,
            'TOR_GATED_CONFIGURE_SCOPE')
    private_directory(root)
    private_directory(state)
    origin = root / 'origin.json'
    require(fresh_origin(origin, origin_sha256) == root, 'TOR_GATED_CONFIGURE_ORIGIN')
    require(not any(state.iterdir()), 'TOR_GATED_CONFIGURE_NOT_FRESH')
    command = namespace_command(state, REPAIR_PIN)
    command += ['--ro-bind', str(origin), '/gated-origin.json',
                '/usr/bin/python3', '/cec_tor.py', '--inside', '--gated-configure-only',
                '--origin-sha256', origin_sha256]
    return subprocess.run(command, timeout=720, check=False).returncode


def configure(chutney):
    """Shared configuration/verification only: never start or probe a service."""
    topology = RUN / 'topology.py'
    config_pins = RUN / 'reviewed-config.json'
    if not (RUN / 'net/nodes').exists():
        # Upstream hs-v3-min: four authorities, three non-exit relays, client, HS.
        upstream = Path('/tools/chutney/networks/hs-v3-min').read_text()
        require('Authority.getN(4) + NonExitRelay.getN(3)' in upstream,
                'TOR_UPSTREAM_TOPOLOGY')
        topology.write_text(upstream)
        chutney('init', '--net-from-script-path', str(topology),
                '--tor', '/tools/tor-0.4.9.14/src/app/tor',
                '--tor-gencert', '/tools/tor-0.4.9.14/src/tools/tor-gencert',
                '--dns-conf', '/dev/null', '--tor-sandbox', '1')
        chutney('configure')
        for torrc in sorted((RUN / 'net/nodes').glob('*/torrc')):
            raw = torrc.read_text()
            # Keep upstream protocol topology; replace only exposed application endpoints.
            rows = [row for row in raw.splitlines()
                    if not row.startswith(('SocksPort ', 'HiddenServicePort '))]
            socks = ('SocksPort unix:/run/s23/socks OnionTrafficOnly IsolateSOCKSAuth'
                     if torrc.parent.name.endswith('c') else 'SocksPort 0')
            rows += [socks, 'UseDefaultFallbackDirs 0',
                     'ServerDNSResolvConfFile /dev/null', 'ServerDNSDetectHijacking 0',
                     'ServerDNSTestAddresses', 'SafeSocks 1', 'TestSocks 1',
                     'ExitPolicy reject *:*']
            if torrc.parent.name.endswith('h'):
                rows += ['HiddenServicePort 80 unix:/run/s23/backend.sock']
            torrc.write_text('\n'.join(rows) + '\n')
        paths = [topology, *sorted((RUN / 'net/nodes').glob('*/torrc'))]
        require(not config_pins.exists(), 'TOR_CONFIG_PIN_EXISTS')
        config_pins.write_text(json.dumps({str(p.relative_to(RUN)):
            hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}, sort_keys=True) + '\n')
    torrcs = sorted((RUN / 'net/nodes').glob('*/torrc'))
    require(len(torrcs) == 9, 'TOR_TOPOLOGY_SIZE')
    expected = json.loads(config_pins.read_text())
    actual = {str(p.relative_to(RUN)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in [topology, *torrcs]}
    require(expected == actual, 'TOR_REVIEWED_CONFIG_CHANGED')
    for torrc in torrcs:
        raw = torrc.read_text()
        require('Sandbox 1' in raw and 'UseDefaultFallbackDirs 0' in raw
                and 'ServerDNSResolvConfFile /dev/null' in raw
                and 'HiddenServiceNonAnonymousMode 1' not in raw
                and 'HiddenServiceSingleHopMode 1' not in raw
                and 'ExitRelay 1' not in raw, 'TOR_CONFIGURATION')
        subprocess.run(['/tools/tor-0.4.9.14/src/app/tor', '--verify-config', '-f', str(torrc)],
                       check=True, timeout=20)


def inside(configure_only=False, origin_sha256=None):
    os.umask(0o077)
    require(socket.if_nameindex() == [(1, 'lo')], 'TOR_NAMESPACE_INTERFACES')
    require(len(Path('/proc/net/route').read_text().splitlines()) == 1,
            'TOR_NAMESPACE_ROUTE')
    require(not Path('/etc/resolv.conf').exists(), 'TOR_HOST_RESOLVER')
    # Verify the confinement rather than merely trusting a namespace option.
    denied = 0
    for family, destination in ((socket.AF_INET, ('192.0.2.1', 9)),
                                (socket.AF_INET6, ('2001:db8::1', 9))):
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(destination)
            except OSError:
                denied += 1
    require(denied == 2, 'TOR_NAMESPACE_EGRESS')
    env = {'PATH': '/usr/bin', 'HOME': '/nonexistent',
           'PYTHONPATH': '/tools/chutney/lib', 'PYTHONDONTWRITEBYTECODE': '1'}
    base = ['/tools/venv/bin/python', '-m', 'chutney.main', '--data-dir', str(RUN / 'net')]

    def chutney(*args, seconds=120):
        subprocess.run(base + list(args), env=env, check=True, timeout=seconds)

    if configure_only:
        require(origin_sha256 is not None, 'TOR_GATED_CONFIGURE_ARGUMENTS')
        fresh_origin(Path('/gated-origin.json'), origin_sha256)
        require(not any(RUN.iterdir()), 'TOR_GATED_CONFIGURE_NOT_FRESH')
    configure(chutney)
    if configure_only:
        return 0
    backend = RUN / 'backend.sock'
    require(not backend.exists(), 'TOR_BACKEND_EXISTS')
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(backend))
    server.listen(1)
    server.settimeout(550)
    errors = []

    def echo():
        try:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(30)
                expected = b'CEC-S23-HARMLESS-ONION-PROBE\n'
                require(read_exact(connection, len(expected)) == expected,
                        'TOR_PROBE_PAYLOAD')
                connection.sendall(b'REAL_OK')
        except BaseException as error:
            errors.append(type(error).__name__)

    worker = threading.Thread(target=echo, daemon=True)
    worker.start()
    try:
        chutney('start', '--launch-phase', '1')
        chutney('wait_for_bootstrap', '--launch-phase', '1', seconds=180)
        chutney('start', '--launch-phase', '2')
        chutney('wait_for_bootstrap', '--launch-phase', '2', seconds=240)
        names = list((RUN / 'net/nodes').glob('*h/hidden_service/hostname'))
        require(len(names) == 1, 'TOR_HOSTNAME_SCOPE')
        hostname = names[0].read_text().strip()
        roundtrip(hostname)
        worker.join(5)
        require(not worker.is_alive() and not errors, 'TOR_BACKEND_COMPLETION')
        (RUN / 'roundtrip.json').write_text(json.dumps({
            'actual_onion_roundtrip': True, 'tor_processes': 9,
            'namespace_ipv4_ipv6_external_denials': denied,
            'no_host_resolver': True, 'wallet_qualification': False}) + '\n')
    finally:
        server.close()
        try:
            chutney('stop', seconds=45)
        finally:
            backend.unlink(missing_ok=True)
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--state', type=Path)
    parser.add_argument('--inside', action='store_true')
    parser.add_argument('--gated-configure-only', action='store_true')
    parser.add_argument('--origin-sha256')
    args = parser.parse_args()
    require(args.gated_configure_only == (args.origin_sha256 is not None),
            'TOR_GATED_CONFIGURE_ARGUMENTS')
    if args.inside:
        require(args.state is None, 'TOR_GATED_CONFIGURE_ARGUMENTS')
        raise SystemExit(inside(args.gated_configure_only, args.origin_sha256))
    require(args.state is not None, 'TOR_STATE_REQUIRED')
    raise SystemExit(configure_fresh(args.state, args.origin_sha256) if args.gated_configure_only
                     else host(args.state))
