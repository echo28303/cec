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


def namespace_command(state):
    state = state.absolute()
    require(state.resolve() == state, 'TOR_STATE_ALIAS')
    private_directory(state)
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
        command += ['--ro-bind', str(frozen), '/tools/' + relative]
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


def inside():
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
    args = parser.parse_args()
    if args.inside:
        raise SystemExit(inside())
    require(args.state is not None, 'TOR_STATE_REQUIRED')
    raise SystemExit(host(args.state))
