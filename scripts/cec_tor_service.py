#!/usr/bin/env python3
"""Finite S23 service lifecycle on the retained, isolated Chutney topology.

Only exact public-service Unix sockets enter this namespace. The owner controls
stop/restart through a bounded private file protocol; no wallet secrets or generic
forwarding service are mounted. Run only through the maintained private capture.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import time

import cec_tor as tor

PORTS = tuple(range(81, 87))
MAX_SECONDS = 14400
RETAINED_SECONDS = 25200
# This opt-in belongs to one retained workstation identity, including inside
# the namespace where __file__ and tor.C deliberately have different paths.
RETAINED_ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01')
RETAINED_CONFIG = RETAINED_ROOT / 'control/runtime-rescue-completion-09.json'
RETAINED_SELECTION = RETAINED_ROOT / 'control/native-runtime-rescue-completion-09.json'
RETAINED_REPAIR = RETAINED_ROOT.parents[5] / 'cec-support/programs/CEC-PNDR/conformance/s23/rescue-tor-repair-01.json'
FRESH_SELECTION = tor.C / '.local/CEC-PNDR/S23/tor-launcher-closure-01/selection.json'
FRESH_ROOTS = tuple(tor.C / '.local/CEC-PNDR/S23/attempt-01' / name
                    for name in ('c23t01', 'c23t02'))
FRESH_PROFILE = 'S23_FRESH_DISPOSABLE_ONLY'
S25_ROOT = tor.S25_FRESH_ROOT
FRESH_TOR_SHA256 = 'bbf2cf4171afaf4d5732d767cda142cc1437f65e85bdeb86bc1ee99d655e3b1a'
REFRESH_SECONDS = 180
TOR_BINARY = Path('/tools/tor-0.4.9.14/src/app/tor')
CONSENSUS_KEY = b'dir/status-vote/current/consensus-microdesc'
REFRESH_CODES = frozenset('TOR_REFRESH_' + name for name in (
    'INPUT', 'PROCESS', 'DEADLINE', 'CONTROL', 'CONSENSUS', 'BOOTSTRAP', 'STOP',
    'TOPOLOGY', 'OTHER_PROCESS', 'RETAINED_STATE', 'ARGUMENTS', 'CONTROL_IO',
    'CONVERGENCE', 'CONFIGURATION', 'NETWORK_LOAD', 'START', 'UNKNOWN',
    'STOP_WAIT', 'STOP_REAP', 'STOP_DIAGNOSTIC'))


class RefreshDeadline(RuntimeError):
    def __init__(self, last_stage):
        super().__init__('TOR_REFRESH_DEADLINE')
        self.last_stage = last_stage


def retained_file(path, maximum):
    """Bounded, owner-only retained input; never export its bytes."""
    path = Path(path)
    tor.require(not path.is_symlink(), 'TOR_REFRESH_INPUT')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        metadata = os.fstat(source.fileno())
        tor.require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid()
                    and metadata.st_mode & 0o077 == 0 and metadata.st_nlink == 1
                    and metadata.st_size <= maximum, 'TOR_REFRESH_INPUT')
        raw = source.read(maximum + 1)
        tor.require(len(raw) == metadata.st_size, 'TOR_REFRESH_INPUT')
        return raw


def node_identity(node):
    """Chutney pid files alone do not establish process ownership."""
    pid = node._controller.getPid()
    tor.require(type(pid) is int and pid > 1, 'TOR_REFRESH_PROCESS')
    process = Path('/proc') / str(pid)
    before = (process / 'stat').read_text().rsplit(')', 1)[1].split()
    arguments = [os.fsencode(TOR_BINARY), b'-f', os.fsencode(node.torrc_path)]
    if getattr(node, '_s23_initial_publication_fence', False):
        tor.require(node.is_hs, 'TOR_REFRESH_PROCESS')
        arguments += [b'--PublishHidServDescriptors', b'0']
    tor.require(before[0] != 'Z' and process.stat().st_uid == os.getuid()
                and (process / 'exe').resolve(strict=True) == TOR_BINARY
                and (process / 'cmdline').read_bytes().split(b'\0') == arguments + [b''],
                'TOR_REFRESH_PROCESS')
    after = (process / 'stat').read_text().rsplit(')', 1)[1].split()
    tor.require(before[19] == after[19], 'TOR_REFRESH_PROCESS')
    return pid, before[19]


def control_reply(stream, command, deadline, shutdown_eof=False):
    """One bounded synchronous command, no events, with an absolute deadline."""
    remaining = deadline - time.monotonic()
    tor.require(remaining > 0, 'TOR_REFRESH_DEADLINE')
    stream.settimeout(min(2, remaining))
    stream.sendall(command + b'\r\n')
    raw = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        tor.require(remaining > 0, 'TOR_REFRESH_DEADLINE')
        stream.settimeout(min(2, remaining))
        part = stream.recv(65536)
        # Tor documents that a shutdown reply may not reach the controller.
        # This narrow EOF exception never establishes exit; the caller must
        # separately observe its identity-bound pidfd and complete reaping.
        if not part and shutdown_eof and b'250 OK\r\n'.startswith(raw):
            return b''
        tor.require(part and len(raw) + len(part) <= 2 * 1024 * 1024,
                    'TOR_REFRESH_CONTROL')
        raw.extend(part)
        tor.require(raw[:3] == b'250'[:min(len(raw), 3)], 'TOR_REFRESH_CONTROL')
        if raw == b'250 OK\r\n' or raw.endswith(b'\r\n250 OK\r\n'):
            return bytes(raw)
        if command == b'GETCONF PublishHidServDescriptors' and re.fullmatch(
                rb'250 PublishHidServDescriptors=[01]\r\n', raw):
            return bytes(raw)


def consensus_stamp(raw, now):
    """Freshness/consistency DATA, not a replacement for Tor signature checks."""
    text = raw.replace(b'\r\n', b'\n')
    tor.require(text.startswith(b'network-status-version 3 microdesc\n'),
                'TOR_REFRESH_CONSENSUS')
    times = []
    for name in (b'valid-after', b'fresh-until', b'valid-until'):
        values = re.findall(rb'^' + name + rb' (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)$',
                            text, re.M)
        tor.require(len(values) == 1, 'TOR_REFRESH_CONSENSUS')
        times.append(datetime.strptime(values[0].decode('ascii'), '%Y-%m-%d %H:%M:%S')
                     .replace(tzinfo=timezone.utc).timestamp())
    tor.require(times[0] <= now < times[1] <= times[2], 'TOR_REFRESH_CONSENSUS')
    # Signature ordering can differ; compare all signed content, including SRVs,
    # router flags, consensus parameters and timing. Tor owns authentication.
    body, separator, _ = text.partition(b'\ndirectory-signature ')
    tor.require(separator, 'TOR_REFRESH_CONSENSUS')
    return tuple(times), hashlib.sha256(body).digest()


@contextmanager
def authenticated_control(node, identity, deadline):
    tor.require(node_identity(node) == identity, 'TOR_REFRESH_PROCESS')
    endpoint = node.controlsocket
    tor.require(endpoint == node.dir / 'control', 'TOR_REFRESH_CONTROL')
    metadata = endpoint.lstat()
    tor.require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid()
                and metadata.st_mode & 0o077 == 0, 'TOR_REFRESH_CONTROL')
    cookie = retained_file(node.dir / 'control_auth_cookie', 32)
    tor.require(len(cookie) == 32, 'TOR_REFRESH_CONTROL')
    with socket.socket(socket.AF_UNIX) as stream:
        remaining = deadline - time.monotonic()
        tor.require(remaining > 0, 'TOR_REFRESH_DEADLINE')
        stream.settimeout(min(2, remaining))
        stream.connect(str(endpoint))
        peer = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        tor.require(peer[0] == identity[0] and peer[1] == os.getuid(), 'TOR_REFRESH_CONTROL')
        tor.require(control_reply(stream, b'AUTHENTICATE ' + cookie.hex().encode(), deadline)
                    == b'250 OK\r\n', 'TOR_REFRESH_CONTROL')
        tor.require(node_identity(node) == identity, 'TOR_REFRESH_PROCESS')
        yield stream


def authenticated_consensus(node, deadline):
    identity = node_identity(node)
    with authenticated_control(node, identity, deadline) as stream:
        bootstrap = control_reply(stream, b'GETINFO status/bootstrap-phase', deadline)
        tor.require(re.fullmatch(rb'250-status/bootstrap-phase=[^\r\n]*\bPROGRESS=100\b[^\r\n]*'
                                 rb'\r\n250 OK\r\n', bootstrap), 'TOR_REFRESH_BOOTSTRAP')
        tor.require(control_reply(stream, b'GETINFO status/enough-dir-info', deadline)
                    == b'250-status/enough-dir-info=1\r\n250 OK\r\n', 'TOR_REFRESH_BOOTSTRAP')
        reply = control_reply(stream, b'GETINFO ' + CONSENSUS_KEY, deadline)
    prefix = b'250+' + CONSENSUS_KEY + b'=\r\n'
    suffix = b'\r\n.\r\n250 OK\r\n'
    tor.require(reply.startswith(prefix) and reply.endswith(suffix), 'TOR_REFRESH_CONTROL')
    consensus = reply[len(prefix):-len(suffix)].replace(b'\r\n..', b'\r\n.') + b'\n'
    now = time.time()
    stamp = consensus_stamp(consensus, now)
    # GETINFO reads Tor's cache. Also bind the exact retained restart input.
    # Neither a file timestamp nor an unauthenticated file alone is readiness:
    # require the owned Tor's authenticated, fully bootstrapped control state.
    tor.require(stamp == consensus_stamp(
        retained_file(node.dir / 'cached-microdesc-consensus', 2 * 1024 * 1024), now)
                and node_identity(node) == identity, 'TOR_REFRESH_CONSENSUS')
    return stamp


def fresh_pair(service, client, deadline):
    last_stage = 'TOR_REFRESH_CONVERGENCE'
    while True:
        if time.monotonic() >= deadline:
            raise RefreshDeadline(last_stage)
        try:
            if authenticated_consensus(service, deadline) == authenticated_consensus(client, deadline):
                return
            last_stage = 'TOR_REFRESH_CONVERGENCE'
        except (OSError, RuntimeError, ValueError) as error:
            # Startup/control/cache convergence may be transient; no process is
            # signaled until both owned Tor instances satisfy all checks.
            code = str(error)
            last_stage = code if code in REFRESH_CODES else 'TOR_REFRESH_CONTROL_IO'
        time.sleep(min(.2, max(0, deadline - time.monotonic())))


def fresh_directories(nodes, deadline):
    """Do not start phase2 downloaders against retained stale directories."""
    tor.require(len(nodes) == 7 and sorted(node.tag for node in nodes) == ['a'] * 4 + ['r'] * 3,
                'TOR_REFRESH_TOPOLOGY')
    last_stage = 'TOR_REFRESH_CONVERGENCE'
    while True:
        if time.monotonic() >= deadline:
            raise RefreshDeadline(last_stage)
        try:
            stamps = [authenticated_consensus(node, deadline) for node in nodes]
            if all(stamp == stamps[0] for stamp in stamps[1:]):
                return
            last_stage = 'TOR_REFRESH_CONVERGENCE'
        except (OSError, RuntimeError, ValueError) as error:
            code = str(error)
            last_stage = code if code in REFRESH_CODES else 'TOR_REFRESH_CONTROL_IO'
        time.sleep(min(.2, max(0, deadline - time.monotonic())))


def shutdown_state(identity):
    """Only typed stop diagnostics; never retain status text or signal masks."""
    process = Path('/proc') / str(identity[0])
    try:
        with (process / 'stat').open('rb') as source:
            fields = source.read(8193).rsplit(b')', 1)[1].split()
        if len(fields) < 20 or fields[19].decode('ascii') != identity[1]:
            return {'state': 'IDENTITY_CHANGED', 'sigint_blocked': None}
        state = fields[0].decode('ascii')
        if state not in ('R', 'S', 'D', 'Z', 'T', 't', 'X', 'x', 'K', 'W', 'P', 'I'):
            state = 'UNKNOWN'
        with (process / 'status').open('rb') as source:
            raw = source.read(8193)
        masks = re.findall(rb'^SigBlk:\s*([0-9a-fA-F]{1,16})$', raw, re.M)
        blocked = bool(int(masks[0], 16) & (1 << (signal.SIGINT - 1))) if len(masks) == 1 else None
        return {'state': state, 'sigint_blocked': blocked}
    except FileNotFoundError:
        return {'state': 'ABSENT', 'sigint_blocked': None}
    except (OSError, ValueError, IndexError):
        return {'state': 'UNKNOWN', 'sigint_blocked': None}


def stop_one_service(node, identity, deadline, evidence):
    # Upstream SIGNAL SHUTDOWN activates the graceful SIGINT callback directly
    # in Tor's event loop. No OS-signal, kill or timeout-escalation fallback.
    fd = os.pidfd_open(identity[0])
    before = {'state': 'UNKNOWN', 'sigint_blocked': None}
    try:
        tor.require(node_identity(node) == identity, 'TOR_REFRESH_PROCESS')
        before = shutdown_state(identity)
        stop_deadline = min(deadline, time.monotonic() + 15)
        with authenticated_control(node, identity, stop_deadline) as stream:
            reply = control_reply(stream, b'SIGNAL SHUTDOWN', stop_deadline, shutdown_eof=True)
            tor.require(reply in (b'', b'250 OK\r\n'), 'TOR_REFRESH_CONTROL')
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        while True:
            events = poller.poll(100)
            if events:
                tor.require(any(descriptor == fd and flags & select.POLLIN
                                for descriptor, flags in events), 'TOR_REFRESH_STOP_WAIT')
                break
            tor.require(time.monotonic() < stop_deadline, 'TOR_REFRESH_STOP_WAIT')
        # Let the existing namespace init reap it before Chutney's cleanup.
        while (Path('/proc') / str(identity[0])).exists():
            tor.require(time.monotonic() < stop_deadline, 'TOR_REFRESH_STOP_REAP')
            time.sleep(.05)
    except BaseException as error:
        code = str(error)
        value = {'schema': 'cec-tor-service-stop-diagnostic-v1',
                 'stage': code if code in REFRESH_CODES else 'TOR_REFRESH_STOP_DIAGNOSTIC',
                 'before': before, 'after': shutdown_state(identity)}
        with (evidence / 'shutdown-failure.json').open('x') as output:
            json.dump(value, output, sort_keys=True)
            output.write('\n')
        if code not in REFRESH_CODES:
            raise RuntimeError('TOR_REFRESH_STOP_DIAGNOSTIC') from None
        raise
    finally:
        os.close(fd)
    node._controller.cleanupRunFiles()


def restart_fresh_service(network, deadline, evidence):
    """Exactly one HS restart per full start; never reset caches or identities."""
    nodes = list(network.nodes)
    expected = set((tor.RUN / 'net/nodes').glob('*/torrc'))
    tor.require(len(nodes) == len(expected) == 9
                and {node.torrc_path for node in nodes} == {p.resolve() for p in expected}
                and sorted(node.tag for node in nodes) == ['a'] * 4 + ['c', 'h'] + ['r'] * 3
                and all(node.config.backend.name == 'TOR'
                        and node.config.launcher_backend.name == 'LOCAL'
                        and Path(node.config.tor) == TOR_BINARY for node in nodes),
                'TOR_REFRESH_TOPOLOGY')
    services = [node for node in nodes if node.is_hs]
    clients = [node for node in nodes if node.is_client and not node.is_hs]
    tor.require(len(services) == len(clients) == 1, 'TOR_REFRESH_TOPOLOGY')
    service, client = services[0], clients[0]
    originals = {node.torrc_path: retained_file(node.torrc_path, 65536) for node in nodes}
    onion = retained_file(service.dir / 'hidden_service/hostname', 128)
    before = {node.torrc_path: node_identity(node) for node in nodes}
    fenced = getattr(service, '_s23_initial_publication_fence', False)
    if fenced:
        while True:
            tor.require(time.monotonic() < deadline, 'TOR_REFRESH_DEADLINE')
            try:
                publication_setting(service, False, deadline)
                break
            except OSError:
                # Initial control socket/cookie readiness only; the exact
                # argv already forbids publication throughout this interval.
                time.sleep(min(.05, max(0, deadline - time.monotonic())))
    fresh_pair(service, client, deadline)
    if fenced:
        publication_setting(service, False, deadline)
    evidence.mkdir(mode=0o700)
    # Chutney's launcher normally truncates these on every start. Preserve this
    # startup's bounded diagnostics and PID bookkeeping before its extra restart.
    def preserve(name, maximum):
        path = service.dir / name
        if path.exists():
            raw = retained_file(path, maximum)
            with (evidence / name).open('xb') as saved:
                saved.write(raw)
    for name in ('pid', 'pid.old'):
        preserve(name, 32)
    stop_one_service(service, before[service.torrc_path], deadline, evidence)
    for name in ('tor.stdout', 'tor.stderr'):
        preserve(name, 1024 * 1024)
    tor.require(all(node_identity(node) == before[node.torrc_path]
                    for node in nodes if node is not service), 'TOR_REFRESH_OTHER_PROCESS')
    try:
        service._controller.start()
    except Exception:
        raise RuntimeError('TOR_REFRESH_START') from None
    if fenced:
        service._s23_initial_publication_fence = False
    tor.require(node_identity(service) != before[service.torrc_path], 'TOR_REFRESH_PROCESS')
    fresh_pair(service, client, deadline)
    if fenced:
        publication_setting(service, True, deadline)
    tor.require(all(retained_file(node.torrc_path, 65536) == originals[node.torrc_path]
                    and (node is service or node_identity(node) == before[node.torrc_path])
                    for node in nodes)
                and retained_file(service.dir / 'hidden_service/hostname', 128) == onion,
                'TOR_REFRESH_RETAINED_STATE')
    if fenced:
        with (evidence / 'publication-fence.json').open('x') as output:
            json.dump({'schema': 'cec-tor-fresh-publication-fence-v1',
                       'initial_publication_disabled': True,
                       'fresh_consensus_before_restart': True,
                       'replacement_publication_enabled': True,
                       'service_restarts': 1, 'configuration_and_hostname_preserved': True},
                      output, sort_keys=True)
            output.write('\n')


def publication_setting(node, enabled, deadline):
    """Read one fixed authenticated value; never manipulate publication here."""
    identity = node_identity(node)
    with authenticated_control(node, identity, deadline) as stream:
        expected = b'250 PublishHidServDescriptors=' + (b'1' if enabled else b'0') + b'\r\n'
        tor.require(control_reply(stream, b'GETCONF PublishHidServDescriptors', deadline)
                    == expected, 'TOR_REFRESH_CONFIGURATION')
    tor.require(node_identity(node) == identity, 'TOR_REFRESH_PROCESS')


def start_fenced_service(network, deadline, evidence, known_bin):
    """Fresh fixtures only: publish nothing from the HS incarnation we retire.

    The one existing refresh restart still occurs, after authenticated fresh
    consensus. The replacement starts with publication enabled and retained
    fresh consensus/keys, without inheriting suppressed upload scheduling.
    """
    nodes = list(network.nodes)
    expected = set((tor.RUN / 'net/nodes').glob('*/torrc'))
    tor.require(len(nodes) == len(expected) == 9
                and {node.torrc_path for node in nodes} == {p.resolve() for p in expected}
                and sorted(node.tag for node in nodes) == ['a'] * 4 + ['c', 'h'] + ['r'] * 3
                and all(node.config.backend.name == 'TOR'
                        and node.config.launcher_backend.name == 'LOCAL'
                        and Path(node.config.tor) == TOR_BINARY for node in nodes),
                'TOR_REFRESH_TOPOLOGY')
    services = [node for node in nodes if node.is_hs]
    clients = [node for node in nodes if node.is_client and not node.is_hs]
    tor.require(len(services) == len(clients) == 1, 'TOR_REFRESH_TOPOLOGY')
    service, client = services[0], clients[0]
    tor.require(all(node.config.launch_phase == (2 if node in (service, client) else 1)
                    for node in nodes)
                and not service._controller.isRunning() and not client._controller.isRunning(),
                'TOR_REFRESH_PROCESS')
    directories = [node for node in nodes if node not in (service, client)]
    for node in directories:
        node_identity(node)
    # Bootstrap completion can use an expired retained consensus. Require all
    # existing directory sources to agree on fresh authenticated RAM/cache
    # content before either phase2 downloader can accrue stale-response backoff.
    # This consumes the existing refresh deadline; it adds no retry allowance.
    fresh_directories(directories, deadline)
    tor.require(time.monotonic() < deadline, 'TOR_REFRESH_DEADLINE')
    service._s23_initial_publication_fence = True
    try:
        client._controller.start()
        service._controller._launcher.launch_detached(
            cmd=TOR_BINARY,
            args=['-f', str(service.torrc_path), '--PublishHidServDescriptors', '0'],
            known_bin=known_bin, stdout_path=service.dir / 'tor.stdout',
            stderr_path=service.dir / 'tor.stderr', pid_path=service.pidfile)
    except Exception:
        raise RuntimeError('TOR_REFRESH_START') from None
    # This performs the same bounded stop/reap/restart as the retained path.
    # Failures propagate to the namespace owner's existing finally-stop path.
    restart_fresh_service(network, deadline, evidence)


def mapping(path, live, live_ports=PORTS):
    tor.require(path.is_absolute() and path.resolve() == path, 'TOR_MAPPING_PATH')
    info = path.lstat()
    tor.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0 and info.st_size <= 8192, 'TOR_MAPPING_FILE')
    rows = json.loads(path.read_bytes())
    tor.require(type(rows) is dict and set(rows) == {str(p) for p in PORTS}, 'TOR_MAPPING_PORTS')
    result = {}
    for port in PORTS:
        value = rows[str(port)]
        tor.require(type(value) is str, 'TOR_BACKEND_PATH')
        endpoint = Path(value)
        tor.require(endpoint.is_absolute() and endpoint.resolve() == endpoint
                    and len(os.fsencode(endpoint)) < 108, 'TOR_BACKEND_PATH')
        if live and port in live_ports:
            metadata = endpoint.lstat()
            tor.require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid()
                        and metadata.st_mode & 0o077 == 0, 'TOR_BACKEND_SOCKET')
        result[port] = endpoint
    tor.require(len(set(result.values())) == len(PORTS), 'TOR_BACKEND_ALIAS')
    return result


def endpoint_export(root, port):
    tor.require(port in (81, 83), 'TOR_ENDPOINT_PORT')
    return Path(root) / 'endpoints' / str(port)


def checked_endpoint_export(root, port, source):
    """Only one owner socket alias enters Tor, never a provider database."""
    directory = endpoint_export(root, port)
    info = directory.lstat()
    tor.require(directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
                and set(directory.iterdir()) == {directory / 'm.sock'}, 'TOR_ENDPOINT_DIRECTORY')
    original, alias = source.lstat(), (directory / 'm.sock').lstat()
    tor.require(stat.S_ISSOCK(original.st_mode) and stat.S_ISSOCK(alias.st_mode)
                and original.st_uid == alias.st_uid == os.getuid()
                and stat.S_IMODE(original.st_mode) == stat.S_IMODE(alias.st_mode) == 0o600
                and (original.st_dev, original.st_ino) == (alias.st_dev, alias.st_ino)
                and original.st_nlink == alias.st_nlink == 2, 'TOR_ENDPOINT_IDENTITY')
    return directory


def retained_runtime_selection(path):
    """Allow only the historical pair and this original context's renewed pair."""
    if path == RETAINED_CONFIG:
        return RETAINED_SELECTION, 'runtime-selection-review-09.json'
    bindings = {
        RETAINED_ROOT / 'control/runtime-rescue-renewed-01.json':
            (RETAINED_ROOT / 'control/native-runtime-rescue-renewed-01.json',
             'runtime-selection-review-renewed-01.json'),
        RETAINED_ROOT / 'control/runtime-rescue-renewed-02.json':
            (RETAINED_ROOT / 'control/native-runtime-rescue-renewed-02.json',
             'runtime-selection-review-renewed-02.json'),
        RETAINED_ROOT / 'control/runtime-rescue-renewed-03.json':
            (RETAINED_ROOT / 'control/native-runtime-rescue-renewed-03.json',
             'runtime-selection-review-renewed-03.json'),
        RETAINED_ROOT / 'control/runtime-rescue-renewed-04.json':
            (RETAINED_ROOT / 'control/native-runtime-rescue-renewed-04.json',
             'runtime-selection-review-renewed-04.json'),
        RETAINED_ROOT / 'control/runtime-rescue-renewed-05.json':
            (RETAINED_ROOT / 'control/native-runtime-rescue-renewed-05.json',
             'runtime-selection-review-renewed-05.json'),
    }
    tor.require(path in bindings, 'TOR_RETAINED_RUNTIME_SCOPE')
    return bindings[path]


def retained_runtime(path, expected_sha256):
    """Recheck the exact controller-pinned opt-in on both namespace sides."""
    selection_path, reviewed_selection = retained_runtime_selection(path)
    tor.require(path.resolve(strict=True) == path
                and all(p.resolve(strict=True) == p for p in (selection_path, RETAINED_REPAIR))
                and type(expected_sha256) is str
                and re.fullmatch(r'[0-9a-f]{64}', expected_sha256) is not None,
                'TOR_RETAINED_RUNTIME_SCOPE')
    raw = retained_file(path, 32768)
    tor.require(hashlib.sha256(raw).hexdigest() == expected_sha256, 'TOR_RETAINED_RUNTIME_PIN')
    config = json.loads(raw)
    tor.require(type(config) is dict
                and config.get('schema') == 'cec-pndr-s23-rescue-runtime-v1'
                and config.get('root') == str(RETAINED_ROOT)
                and config.get('run') == str(RETAINED_ROOT / 'n')
                and config.get('private_api_root') == str(RETAINED_ROOT / 'a')
                and config.get('mapping_generation') == 9
                and config.get('runtime_selection') == str(selection_path)
                and type(config.get('runtime_selection_sha256')) is str
                and re.fullmatch(r'[0-9a-f]{64}', config['runtime_selection_sha256']) is not None
                and config.get('tor_repair_pin') == str(RETAINED_REPAIR),
                'TOR_RETAINED_RUNTIME_BINDING')
    selection_raw = retained_file(selection_path, 32768)
    selection = json.loads(selection_raw)
    repair_raw = retained_file(RETAINED_REPAIR, 16384)
    tor.require(hashlib.sha256(selection_raw).hexdigest() == config['runtime_selection_sha256']
                and type(selection) is dict
                and selection.get('schema') == 'cec-pndr-s23-executable-selection-v1'
                and selection.get('run') == config['run']
                and selection.get('reviewed_selection_file') == reviewed_selection
                and hashlib.sha256(repair_raw).hexdigest() == config.get('tor_repair_pin_sha256'),
                'TOR_RETAINED_RUNTIME_BINDING')
    return config


def fresh_selection_file(path, maximum):
    """Stable canonical public binding, still restricted to the local owner."""
    raw = tor.repair_input(path, maximum)
    metadata = path.lstat()
    tor.require(metadata.st_mode & 0o077 == 0 and metadata.st_nlink == 1,
                'TOR_FRESH_SELECTION_METADATA')
    return raw


def fresh_repair_selection(path, state, endpoints):
    """Authenticate only the two enumerated synthetic roots; no retained grant.

    The preparation owner exclusively creates each root and origin record before
    Tor initialization. The unchanged repair consumer authenticates the existing
    reviewed source, regression evidence, build provenance and executable bytes.
    No selection data or additional private paths enter the namespace.
    """
    tor.require(path == FRESH_SELECTION, 'TOR_FRESH_SELECTION_PATH')
    record = tor.repair_json(fresh_selection_file(path, 16384))
    fixed = {'schema': 'cec-pndr-s23-fresh-tor-repair-selection-v1',
             'profile': FRESH_PROFILE, 'tor_repair_pin': str(tor.REPAIR_PIN),
             'repaired_tor_sha256': FRESH_TOR_SHA256, 'mapping_generation': 1,
             'config_generation': 3, 'control_name': 'service-control-01'}
    tor.require(set(record) == set(fixed) | {'tor_repair_pin_sha256', 'fixtures'}
                and all(record[name] == value for name, value in fixed.items())
                and all(type(record[name]) is int for name in (
                    'mapping_generation', 'config_generation'))
                and tor.repair_digest(record['tor_repair_pin_sha256']),
                'TOR_FRESH_SELECTION_BINDING')
    rows = record['fixtures']
    tor.require(type(rows) is list and len(rows) == len(FRESH_ROOTS),
                'TOR_FRESH_SELECTION_ROOTS')
    selected = None
    for root, row in zip(FRESH_ROOTS, rows):
        expected = {'root': str(root), 'state': str(root / 't'),
                    'backends_file': str(root / 'mapping.json'),
                    'origin_file': str(root / 'fresh-origin.json')}
        tor.require(type(row) is dict
                    and set(row) == set(expected) | {'backends_sha256', 'origin_sha256'}
                    and all(row[name] == value for name, value in expected.items())
                    and all(tor.repair_digest(row[name]) for name in (
                        'backends_sha256', 'origin_sha256')), 'TOR_FRESH_SELECTION_ROOTS')
        if state == root / 't' and endpoints == root / 'mapping.json':
            selected = row
    tor.require(selected is not None, 'TOR_FRESH_SELECTION_SCOPE')
    root = Path(selected['root'])
    tor.require(root.resolve(strict=True) == root
                and state.resolve(strict=True) == state, 'TOR_FRESH_SELECTION_SCOPE')
    tor.private_directory(root)
    tor.private_directory(state)
    origin = fresh_selection_file(root / 'fresh-origin.json', 4096)
    origin_record = tor.repair_json(origin)
    tor.require(hashlib.sha256(origin).hexdigest() == selected['origin_sha256']
                and origin_record.get('created_before_tor') is True
                and origin_record == {
                    'schema': 'cec-pndr-s23-fresh-tor-root-v1', 'profile': FRESH_PROFILE,
                    'root': str(root), 'state': str(state), 'created_before_tor': True},
                'TOR_FRESH_SELECTION_ORIGIN')
    backend = fresh_selection_file(endpoints, 8192)
    tor.require(hashlib.sha256(backend).hexdigest() == selected['backends_sha256'],
                'TOR_FRESH_SELECTION_BACKENDS')
    backend_rows = tor.repair_json(backend)
    tor.require(set(backend_rows) == {str(port) for port in PORTS}
                and all(type(value) is str and Path(value).is_relative_to(root)
                        and Path(value).resolve() == Path(value)
                        for value in backend_rows.values()), 'TOR_FRESH_SELECTION_BACKENDS')
    repair = tor.repair_input(tor.REPAIR_PIN, 16384)
    tor.require(hashlib.sha256(repair).hexdigest() == record['tor_repair_pin_sha256'],
                'TOR_FRESH_SELECTION_REPAIR_PIN')
    binary = tor.repair_executable(tor.REPAIR_PIN)
    tor.require(binary.name == FRESH_TOR_SHA256, 'TOR_FRESH_SELECTION_EXECUTABLE')
    return tor.REPAIR_PIN


def s25_retained_identity(state, control_name):
    """Exact closed S25 predecessor and unchanged private HS identity DATA.

    A terminal deadline reaches the same finally-close path as STOP; no STOP
    completion is inferred or required. Identity bytes/digests never leave this
    process or enter the control evidence. No provisioning is permitted here.
    """
    predecessors = {
        'service-control-02': ('service-control-01',),
        'service-control-03': ('service-control-01', 'service-control-02'),
        'service-control-04': ('service-control-01', 'service-control-02',
                               'service-control-03'),
        'service-control-05': ('service-control-01', 'service-control-02',
                               'service-control-03', 'service-control-04'),
        'service-control-06': ('service-control-01', 'service-control-02',
                               'service-control-03', 'service-control-04',
                               'service-control-05'),
        'service-control-07': ('service-control-01', 'service-control-02',
                               'service-control-03', 'service-control-04',
                               'service-control-05', 'service-control-06'),
        'service-control-08': ('service-control-01', 'service-control-02',
                               'service-control-03', 'service-control-04',
                               'service-control-05', 'service-control-06',
                               'service-control-07'),
    }
    tor.require(control_name in predecessors, 'TOR_S25_RETAINED_PROFILE')
    predecessors = predecessors[control_name]
    for name in predecessors:
        predecessor = state / name
        tor.private_directory(predecessor)
        tor.require(retained_file(predecessor / 'closed', 64) == b'TOR_SERVICE_CLOSED\n'
                    and not os.path.lexists(predecessor / 'ready'),
                    'TOR_S25_RETAINED_PREDECESSOR')
    onion = retained_file(state / 'onion', 128)
    tor.require(re.fullmatch(rb'[a-z2-7]{56}\.onion\n', onion) is not None,
                'TOR_S25_RETAINED_HOSTNAME')
    nodes = state / 'net/nodes'
    if state != tor.RUN:
        # Chutney retains a namespace-absolute symlink. Translate only its
        # exact reviewed namespace basename into this same host state; resolving
        # the host symlink directly would follow the unrelated /run hierarchy.
        tor.require(state == S25_ROOT / 't', 'TOR_S25_RETAINED_NODES')
        tor.private_directory(state / 'net')
        metadata = nodes.lstat()
        tor.require(stat.S_ISLNK(metadata.st_mode) and metadata.st_uid == os.getuid(),
                    'TOR_S25_RETAINED_NODES')
        target = os.readlink(nodes)
        selected = re.fullmatch(r'/run/s23/net/(nodes\.[0-9]{1,20})', target)
        tor.require(selected is not None, 'TOR_S25_RETAINED_NODES')
        nodes = state / 'net' / selected[1]
        tor.require(nodes.resolve(strict=True) == nodes, 'TOR_S25_RETAINED_NODES')
        tor.private_directory(nodes)
    hostnames = list(nodes.glob('*h/hidden_service/hostname'))
    tor.require(len(hostnames) == 1 and retained_file(hostnames[0], 128) == onion,
                'TOR_S25_RETAINED_HOSTNAME')
    hidden = hostnames[0].parent
    tor.private_directory(hidden)
    identities = []
    for name in ('hs_ed25519_secret_key', 'hs_ed25519_public_key'):
        raw = retained_file(hidden / name, 128)
        tor.require(bool(raw), 'TOR_S25_RETAINED_IDENTITY')
        identities.append(hashlib.sha256(raw).digest())
    return onion, tuple(identities)


def checked_lifetime(seconds, prepare, control_name, mapping_generation, config_generation,
                     runtime_config=None, runtime_sha256=None, *, state=None, endpoints=None,
                     tor_repair_pin=None, inside_namespace=False, fresh_selection=None,
                     s25_fresh=False, s25_retained=False):
    tor.require(not (s25_fresh and s25_retained), 'TOR_S25_PROFILE_CONFLICT')
    if s25_fresh or s25_retained:
        tor.require(runtime_config is None and runtime_sha256 is None
                    and tor_repair_pin is None and fresh_selection is None
                    and type(seconds) is int and type(prepare) is bool
                    and seconds == (60 if prepare else 1800)
                    and (not s25_retained or not prepare
                         or (control_name == 'service-control-07' and config_generation == 4))
                    and type(mapping_generation) is int and mapping_generation == 1
                    and type(config_generation) is int
                    and ((s25_retained and control_name in ('service-control-07', 'service-control-08')
                          and config_generation == 4)
                         or (config_generation == 3
                             and (control_name in ('service-control-02', 'service-control-03',
                                                   'service-control-04', 'service-control-05',
                                                   'service-control-06') if s25_retained
                                  else control_name == 'service-control-01'))),
                    'TOR_S25_RETAINED_PROFILE' if s25_retained else 'TOR_S25_FRESH_PROFILE')
        if inside_namespace:
            tor.require(state is None and endpoints is None, 'TOR_S25_FRESH_HOST_ONLY')
            if s25_retained:
                s25_retained_identity(tor.RUN, control_name)
            return
        tor.require(state == S25_ROOT / 't' and endpoints == S25_ROOT / 'mapping.json'
                    and state.resolve(strict=True) == state, 'TOR_S25_FRESH_SCOPE')
        tor.private_directory(S25_ROOT)
        tor.private_directory(state)
        origin = fresh_selection_file(S25_ROOT / 'origin.json', 4096)
        tor.require(tor.repair_json(origin) == {
            'schema': 'cec-pndr-s25-disposable-origin-v1', 'root': str(S25_ROOT),
            'created_before_tor': True}, 'TOR_S25_FRESH_ORIGIN')
        selected = tor.repair_json(fresh_selection_file(endpoints, 8192))
        tor.require(selected == {str(81 + slot): str(S25_ROOT / 'p' / name / 'm.sock')
                    for slot, name in enumerate(('sa', 'ra', 'sb', 'rb', 'qa', 'qb'))},
                    'TOR_S25_FRESH_BACKENDS')
        executable = tor.repair_executable(tor.REPAIR_PIN)
        tor.require(executable.name == FRESH_TOR_SHA256, 'TOR_S25_FRESH_EXECUTABLE')
        if s25_retained:
            s25_retained_identity(state, control_name)
            successor = state / control_name
            tor.private_directory(successor)
            tor.require(not any(successor.iterdir()), 'TOR_CONTROL_GENERATION_NOT_EMPTY')
        return tor.REPAIR_PIN
    if fresh_selection is not None:
        tor.require(not inside_namespace and tor_repair_pin is None,
                    'TOR_FRESH_SELECTION_HOST_ONLY')
        tor.require(runtime_config is None and runtime_sha256 is None,
                    'TOR_FRESH_SELECTION_RETAINED_CONFLICT')
        tor.require(type(seconds) is int and seconds == (60 if prepare else 1800)
                    and type(prepare) is bool and mapping_generation == 1
                    and type(mapping_generation) is int and config_generation == 3
                    and type(config_generation) is int and control_name == 'service-control-01',
                    'TOR_FRESH_SELECTION_PROFILE')
        return fresh_repair_selection(fresh_selection, state, endpoints)
    opted_in = runtime_config is not None or runtime_sha256 is not None
    if not opted_in:
        tor.require(type(seconds) is int and 1 <= seconds <= MAX_SECONDS, 'TOR_SERVICE_TIMEOUT')
        return
    tor.require(type(seconds) is int and seconds == RETAINED_SECONDS and not prepare
                and mapping_generation == 9 and config_generation == 3
                and re.fullmatch(r'service-control-[0-9]{2}', control_name) is not None
                and int(control_name.rsplit('-', 1)[1]) >= 46, 'TOR_RETAINED_RUNTIME_PROFILE')
    config = retained_runtime(runtime_config, runtime_sha256)
    if inside_namespace:
        # The outer host validated the repaired executable and mounted only
        # these three pinned DATA inputs; the repair flag remains host-only.
        tor.require(tor_repair_pin is None and state is None and endpoints is None,
                    'TOR_REPAIR_HOST_ONLY')
    else:
        tor.require(state is not None and endpoints is not None
                    and str(state) == config.get('tor_state')
                    and str(endpoints) == config.get('tor_backends_file')
                    and endpoints.parent == RETAINED_ROOT / 'control'
                    and tor_repair_pin == RETAINED_REPAIR, 'TOR_RETAINED_RUNTIME_PROFILE')


def checked_outer_mapping(state, generation, exact):
    """Read the immutable outer pin before admission or namespace startup."""
    state = Path(state).absolute()
    tor.require(state.resolve() == state, 'TOR_STATE_ALIAS')
    tor.private_directory(state)
    tor.require(type(generation) is int and 1 <= generation <= 99, 'TOR_MAPPING_GENERATION')
    pin = state / ('service-backends.json' if generation == 1
                   else f'service-backends-v{generation}.json')
    tor.require(tor.repair_json(tor.repair_input(pin, 8192)) == exact,
                'TOR_BACKEND_MAPPING_CHANGED')
    return pin


def host(state, endpoints, seconds, prepare, control_name='service-control-01', mapping_generation=1,
         config_generation=1, tor_repair_pin=None, runtime_config=None, runtime_sha256=None,
         fresh_selection=None, gated_selection=None, gated_sha256=None, s25_fresh=False,
         s25_retained=False):
    os.umask(0o077)
    started = time.monotonic()
    gated = None
    if gated_selection is not None or gated_sha256 is not None:
        import cec_s23_gated_tor as gate
        tor.require(all(value is None for value in (tor_repair_pin, runtime_config,
                    runtime_sha256, fresh_selection)) and not s25_fresh and not s25_retained,
                    'TOR_GATED_PROFILE_CONFLICT')
        gated = gate.admit(gated_selection, gated_sha256)
        gate.arguments(gated, seconds, prepare, control_name, mapping_generation,
                       config_generation, state, endpoints)
        fresh_pin = Path(gated['tor_repair_pin'])
    else:
        fresh_pin = checked_lifetime(seconds, prepare, control_name, mapping_generation, config_generation,
                     runtime_config, runtime_sha256, state=state, endpoints=endpoints,
                     tor_repair_pin=tor_repair_pin, fresh_selection=fresh_selection,
                     s25_fresh=s25_fresh, s25_retained=s25_retained)
    # Explicit repaired selection may continue on the retained topology. Each
    # mapping still needs an exact immutable pin and each control directory must
    # be empty; a generation number is not an execution or financial grant.
    repaired_control = re.fullmatch(r'service-control-([0-9]{2,})', control_name)
    tor.require(tor_repair_pin is None
                or (not prepare and 9 <= mapping_generation <= 99 and config_generation == 3
                    and repaired_control is not None and int(repaired_control[1]) >= 46),
                'TOR_REPAIR_SERVICE_PROFILE')
    selected = mapping(endpoints, live=not prepare,
                       live_ports=gated['ports'] if gated else PORTS)
    state = state.absolute()
    tor.require(state.resolve() == state, 'TOR_STATE_ALIAS')
    tor.private_directory(state)
    tor.require(1 <= mapping_generation <= 99, 'TOR_MAPPING_GENERATION')
    outer_pin = state / ('service-backends.json' if mapping_generation == 1
                         else f'service-backends-v{mapping_generation}.json')
    exact = {str(port): str(path) for port, path in selected.items()}
    if prepare and not outer_pin.exists():
        with outer_pin.open('x') as output:
            json.dump(exact, output, sort_keys=True)
            output.write('\n')
    checked_outer_mapping(state, mapping_generation, exact)
    command = tor.namespace_command(state, fresh_pin or tor_repair_pin)
    command += ['--ro-bind', str(Path(__file__).resolve()), '/cec_tor_service.py',
                '--dir', '/backends']
    if not prepare:
        for port, path in selected.items():
            if gated and port not in gated['ports']:
                continue
            if gated and gated['phase'] == 'qualification':
                directory = checked_endpoint_export(gated['root'], port, path)
                command += ['--ro-bind', str(directory), f'/backends/p{port}',
                            '--symlink', f'p{port}/m.sock', f'/backends/p{port}.sock']
            else:
                command += ['--ro-bind', str(path), f'/backends/p{port}.sock']
    if gated:
        command += ['--ro-bind', str(Path(gate.__file__).resolve()), '/cec_s23_gated_tor.py']
        for path in (gated_selection, endpoints, Path(gated['runtime_config']),
                     Path(gated['runtime_selection']), Path(gated['tor_repair_pin'])):
            command += ['--ro-bind', str(path), str(path)]
        if gated['phase'] in gate.FINANCIAL:
            for name in ('authority_file', 'controller_file'):
                command += ['--ro-bind', gated[name], gated[name]]
        if 'authority_selector_file' in gated:
            command += ['--ro-bind', gated['authority_selector_file'], '/gated_completion_authority.py']
            if gated['phase'] not in gate.FINANCIAL:
                command += ['--ro-bind', gated['authority_file'], gated['authority_file']]
    if runtime_config is not None:
        selection_path, _ = retained_runtime_selection(runtime_config)
        for path in (runtime_config, selection_path, RETAINED_REPAIR):
            command += ['--ro-bind', str(path), str(path)]
    command += ['/usr/bin/python3', '/cec_tor_service.py', '--inside',
                '--seconds', str(seconds), '--control-name', control_name,
                '--mapping-generation', str(mapping_generation),
                '--config-generation', str(config_generation)]
    if runtime_config is not None:
        command += ['--retained-runtime-config', str(runtime_config),
                    '--retained-runtime-sha256', runtime_sha256]
    if prepare:
        command += ['--prepare']
    elif fresh_selection is not None or s25_fresh:
        command += ['--fresh-publication-fence']
    if s25_fresh:
        command += ['--s25-fresh-service']
    if s25_retained:
        command += ['--s25-retained-service']
    if gated:
        command += ['--gated-selection', str(gated_selection), '--gated-sha256', gated_sha256,
                    '--gated-deadline', str(started + seconds)]
    return subprocess.run(command, check=False,
                          timeout=max(.001, started + seconds - time.monotonic())
                          if gated else seconds + 700).returncode


def pinned_configuration(prepare, generation=1, *, s25_stable_prepare=False):
    root = tor.RUN
    nodes = root / 'net/nodes'
    paths = [root / 'topology.py', *sorted(nodes.glob('*/torrc'))]
    tor.require(len(paths) == 10, 'TOR_RETAINED_TOPOLOGY')
    current = lambda: {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                       for p in paths}
    pin = root / 'service-config.json'
    if prepare and not pin.exists():
        original = json.loads((root / 'reviewed-config.json').read_bytes())
        tor.require(current() == original, 'TOR_ORIGINAL_CONFIGURATION')
        services = list(nodes.glob('*h/torrc'))
        tor.require(len(services) == 1, 'TOR_SERVICE_COUNT')
        service = services[0]
        raw = service.read_text()
        tor.require(raw.count('HiddenServicePort ') == 1
                    and 'HiddenServicePort 80 unix:/run/s23/backend.sock' in raw,
                    'TOR_ORIGINAL_SERVICE')
        # Preserve the original configuration bytes as private historical evidence.
        with (root / 'prerequisite-service-torrc').open('x') as saved:
            saved.write(raw)
        raw += ''.join(f'HiddenServicePort {p} unix:/backends/p{p}.sock\n' for p in PORTS)
        service.write_text(raw)
        with pin.open('x') as output:
            json.dump(current(), output, sort_keys=True)
            output.write('\n')
    if generation >= 2:
        next_pin = root / 'service-config-v2.json'
        if prepare and not next_pin.exists():
            tor.require(json.loads(pin.read_bytes()) == current(), 'TOR_SERVICE_CONFIG_CHANGED')
            clients = list(nodes.glob('*c/torrc'))
            tor.require(len(clients) == 1, 'TOR_CLIENT_COUNT')
            client = clients[0]
            old = 'SocksPort unix:/run/s23/socks OnionTrafficOnly IsolateSOCKSAuth'
            raw = client.read_text()
            tor.require(raw.count(old) == 1, 'TOR_ORIGINAL_SOCKS')
            saved_path = root / 'service-v1-client-torrc'
            if saved_path.exists():
                tor.require(retained_file(saved_path, 65536) == raw.encode(),
                            'TOR_ORIGINAL_SOCKS_SNAPSHOT')
            else:
                with saved_path.open('x') as saved:
                    saved.write(raw)
            client_directory = root / 'client'
            client_directory.mkdir(mode=0o700, exist_ok=True)
            tor.private_directory(client_directory)
            tor.require(not any(client_directory.iterdir()), 'TOR_PREPARE_CLIENT_NOT_EMPTY')
            client.write_text(raw.replace(old, old.replace('/socks ', '/client/socks ')))
            with next_pin.open('x') as output:
                json.dump(current(), output, sort_keys=True)
                output.write('\n')
        pin = next_pin
        tor.private_directory(root / 'client')
    if generation >= 3:
        next_pin = root / 'service-config-v3.json'
        if prepare and not next_pin.exists():
            tor.require(json.loads(pin.read_bytes()) == current(), 'TOR_SERVICE_CONFIG_CHANGED')
            authorities = list(sorted(nodes.glob('*a/torrc')))
            tor.require(len(authorities) == 4, 'TOR_AUTHORITY_COUNT')
            saved = root / 'service-v2-authority-config'
            saved.mkdir(mode=0o700)
            for index, authority in enumerate(authorities):
                raw = authority.read_text()
                tor.require('TestingTorNetwork 1' in raw and 'AssumeReachable 1' in raw
                            and 'AuthDirTestReachability ' not in raw, 'TOR_TEST_AUTHORITY_CONFIG')
                with (saved / f'{index:02}.torrc').open('x') as output:
                    output.write(raw)
                # Tor 0.4.9 separates authority reachability from the relay's
                # AssumeReachable. Match upstream Chutney's stated isolated
                # rapid-bootstrap intent, retaining all genuine Tor protocols.
                authority.write_text(raw + 'AuthDirTestReachability 0\n')
            with next_pin.open('x') as output:
                json.dump(current(), output, sort_keys=True)
                output.write('\n')
        pin = next_pin
    if generation == 4:
        next_pin = root / 'service-config-v4.json'
        saved = root / 'service-v3-authority-config'
        authorities = list(sorted(nodes.glob('*a/torrc')))
        tor.require(len(authorities) == 4, 'TOR_AUTHORITY_COUNT')
        if prepare:
            tor.require(s25_stable_prepare, 'TOR_S25_STABLE_PROFILE')
        if prepare and not next_pin.exists():
            tor.require(json.loads(pin.read_bytes()) == current(), 'TOR_SERVICE_CONFIG_CHANGED')
            originals = {authority: authority.read_text() for authority in authorities}
            tor.require(all('TestingTorNetwork 1\n' in raw
                            and 'AuthDirTestReachability 0\n' in raw
                            and 'AuthDirVoteStableGuaranteeMinUptime 0\n' in raw
                            and 'AuthDirVoteStableGuaranteeMTBF ' not in raw
                            for raw in originals.values()), 'TOR_TEST_AUTHORITY_CONFIG')
            saved.mkdir(mode=0o700)
            # Preserve all four gen3 inputs before changing any authority.
            for index, authority in enumerate(authorities):
                fd = os.open(saved / f'{index:02}.torrc', os.O_WRONLY | os.O_CREAT
                             | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                with os.fdopen(fd, 'w') as output:
                    output.write(originals[authority])
            for authority in authorities:
                # Tor0.4.9.14 voteflags.c87-103 switches after retained MTBF
                # history matures (rephist.c921:4h). Chutney's MinUptime0 only
                # covers the earlier branch; the supported MTBF0 option keeps
                # its laboratory all-Stable intent (dirauth_options.inc93).
                authority.write_text(originals[authority] + 'AuthDirVoteStableGuaranteeMTBF 0\n')
            with next_pin.open('x') as output:
                json.dump(current(), output, sort_keys=True)
                output.write('\n')
        old_pins = json.loads(pin.read_bytes())
        tor.private_directory(saved)
        for index, authority in enumerate(authorities):
            old = retained_file(saved / f'{index:02}.torrc', 65536)
            tor.require(hashlib.sha256(old).hexdigest()
                        == old_pins[str(authority.relative_to(root))]
                        and authority.read_bytes() == old + b'AuthDirVoteStableGuaranteeMTBF 0\n',
                        'TOR_SERVICE_CONFIG_CHANGED')
        pin = next_pin
    tor.require(generation in (1, 2, 3, 4), 'TOR_CONFIG_GENERATION')
    tor.require(json.loads(pin.read_bytes()) == current(), 'TOR_SERVICE_CONFIG_CHANGED')
    for path in paths[1:]:
        raw = path.read_text()
        tor.require('Sandbox 1' in raw and 'UseDefaultFallbackDirs 0' in raw
                    and 'ServerDNSResolvConfFile /dev/null' in raw
                    and 'ExitRelay 1' not in raw
                    and 'HiddenServiceSingleHopMode 1' not in raw
                    and 'HiddenServiceNonAnonymousMode 1' not in raw,
                    'TOR_SERVICE_CONFIGURATION')
        subprocess.run(['/tools/tor-0.4.9.14/src/app/tor', '--verify-config', '-f', str(path)],
                       check=True, timeout=20)


def retire_previous_namespace_pids(control):
    """Preserve PID files which cannot identify processes in this new namespace.

    Chutney's PID-only running check can mistake a recycled namespace PID for
    a Tor process. This runs once before launching anything, never on RESUME.
    Keys, Tor state, caches, configuration and logs remain in place.
    """
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal():
            continue
        try:
            executable = os.readlink(process / 'exe')
        except (FileNotFoundError, ProcessLookupError):
            continue
        tor.require(Path(executable).name != 'tor', 'TOR_NAMESPACE_ALREADY_RUNNING')
    saved = control / 'previous-namespace-pids'
    saved.mkdir(mode=0o700)
    nodes = tor.RUN / 'net/nodes'
    for index, config in enumerate(sorted(nodes.glob('*/torrc'))):
        # Pinned Chutney TorNet.Node.pidfile is node.dir / 'pid'; Tor itself
        # deliberately does not own a PidFile (RunAsDaemon 0).
        path = config.parent / 'pid'
        if path.exists():
            info = path.lstat()
            tor.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_size <= 32 and info.st_mode & 0o077 == 0,
                        'TOR_PID_FILE')
            path.rename(saved / f'{index:02}.pid')


def start_log_identity(info):
    # Rename may change ctime; every other relevant property must survive.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_nlink, info.st_size, info.st_mtime_ns)


def require_no_log_writer(fd):
    """Nonwaiting owner lease probe, in this single-threaded service helper.

    Detect existing write opens even when unrelated /proc descriptors cannot
    be inspected. Ownership/stop exclusion remains required after lease release.
    """
    tor.require(len(list(Path('/proc/self/task').iterdir())) == 1,
                'TOR_START_LOG_PROBE_THREADS')
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})
    leased = False
    preexisting = signal.SIGIO in signal.sigpending()
    broken = False
    try:
        tor.require(not preexisting, 'TOR_START_LOG_PROBE_SIGNAL')
        try:
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
            leased = True
            tor.require(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_RDLCK,
                        'TOR_START_LOG_WRITER')
        except OSError:
            raise RuntimeError('TOR_START_LOG_WRITER_OR_UNSUPPORTED_LEASE') from None
    finally:
        try:
            if leased:
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        finally:
            try:
                if not preexisting:
                    broken = signal.sigtimedwait({signal.SIGIO}, 0) is not None
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
    tor.require(not broken, 'TOR_START_LOG_WRITER')


def stopped_start_log_inventory(control, sequence, *, nodes=None, deadline=None):
    """Shared metadata-only preflight. Caller holds ownership and proves stop.

    ``nodes`` permits the host caller's exact namespace-to-host translation.
    No log body is read, and no size bound intended for parsers applies here.
    """
    deadline = time.monotonic() + 30 if deadline is None else deadline
    tor.require(time.monotonic() < deadline, 'TOR_START_LOG_DEADLINE')
    tor.require(sequence in (1, 2), 'TOR_START_LOG_SEQUENCE')
    tor.private_directory(control)
    tor.require(control.resolve() == control.absolute(), 'TOR_START_LOG_ALIAS')
    nodes = tor.RUN / 'net/nodes' if nodes is None else nodes
    # Chutney's one selected nodes symlink is intentional; its target must
    # remain a direct child of the exact net directory, with no ancestor alias.
    tor.require(nodes.parent.resolve() == nodes.parent.absolute(), 'TOR_START_LOG_ALIAS')
    selected = nodes.resolve(strict=True)
    tor.require(selected.parent == nodes.parent.absolute()
                and (selected == nodes.absolute() or selected.name.startswith('nodes.')),
                'TOR_START_LOG_ALIAS')
    tor.private_directory(selected)
    configs = sorted(nodes.glob('*/torrc'))
    tor.require(len(configs) == 9, 'TOR_START_LOG_TOPOLOGY')
    saved = control / f'start-{sequence:02}-logs'
    tor.require(not os.path.lexists(saved), 'TOR_START_LOG_ARCHIVE')
    device = control.stat().st_dev
    space = os.statvfs(control)
    tor.require(space.f_bavail * space.f_frsize >= 1024 * 1024
                and space.f_favail >= 2, 'TOR_START_LOG_HEADROOM')
    inputs = []
    for index, config in enumerate(configs):
        tor.require(time.monotonic() < deadline, 'TOR_START_LOG_DEADLINE')
        tor.private_directory(config.parent)
        tor.require(config.parent.stat().st_dev == device, 'TOR_START_LOG_FILESYSTEM')
        for name in ('notice.log', 'info.log', 'tor.stdout', 'tor.stderr'):
            path = config.parent / name
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            tor.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_nlink == 1 and info.st_mode & 0o077 == 0,
                        'TOR_START_LOG_INPUT')
            tor.require(info.st_dev == device, 'TOR_START_LOG_FILESYSTEM')
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                tor.require(start_log_identity(os.fstat(fd)) == start_log_identity(info),
                            'TOR_START_LOG_CHANGED')
                require_no_log_writer(fd)
                tor.require(start_log_identity(path.lstat()) == start_log_identity(info),
                            'TOR_START_LOG_CHANGED')
            finally:
                os.close(fd)
            inputs.append((path, saved / f'{index:02}-{name}', start_log_identity(info)))
    return saved, inputs


def preserve_stopped_start_logs(control, sequence, *, deadline=None):
    """Preserve stopped logs before fresh bootstrap, retaining partial progress.

    This runs under the existing ownership lock in the private PID namespace.
    Any failure leaves the archive in place and forbids automatic reentry.
    """
    deadline = time.monotonic() + 30 if deadline is None else deadline
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal():
            continue
        try:
            executable = os.readlink(process / 'exe')
        except (FileNotFoundError, ProcessLookupError):
            continue
        tor.require(Path(executable).name != 'tor', 'TOR_NAMESPACE_ALREADY_RUNNING')
    saved, inputs = stopped_start_log_inventory(control, sequence, deadline=deadline)

    def sync_directory(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    saved.mkdir(mode=0o700)
    sync_directory(control)
    # Bounded metadata journal identifies every intended move even if a later
    # rename/fsync fails. A missing completion line is never permission to retry.
    journal = os.open(saved / 'inventory.jsonl', os.O_WRONLY | os.O_CREAT | os.O_EXCL
                      | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        def record(value):
            raw = (json.dumps(value, sort_keys=True) + '\n').encode()
            with os.fdopen(os.dup(journal), 'ab', closefd=True) as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        record({'inputs': [{'source': str(source), 'destination': destination.name,
                            'identity': identity} for source, destination, identity in inputs]})
        sync_directory(saved)
        for source, destination, identity in inputs:
            tor.require(time.monotonic() < deadline, 'TOR_START_LOG_DEADLINE')
            fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                tor.require(start_log_identity(os.fstat(fd)) == identity
                            == start_log_identity(source.lstat()), 'TOR_START_LOG_CHANGED')
                require_no_log_writer(fd)
                tor.require(not os.path.lexists(destination), 'TOR_START_LOG_ARCHIVE')
                source.rename(destination)
                tor.require(start_log_identity(destination.lstat()) == identity
                            == start_log_identity(os.fstat(fd)), 'TOR_START_LOG_CHANGED')
                os.fsync(fd)
                sync_directory(source.parent)
                sync_directory(saved)
                record({'moved': destination.name})
            finally:
                os.close(fd)
        record({'complete': True})
    finally:
        os.close(journal)


def inside(seconds, prepare, control_name, generation=1, fresh_publication_fence=False,
           gated=None, gated_deadline=None, gated_binding=None, s25_fresh=False,
           s25_retained=False):
    os.umask(0o077)
    tor.require(socket.if_nameindex() == [(1, 'lo')]
                and len(Path('/proc/net/route').read_text().splitlines()) == 1
                and not Path('/etc/resolv.conf').exists(), 'TOR_SERVICE_EGRESS_BOUNDARY')
    retained_identity = s25_retained_identity(tor.RUN, control_name) if s25_retained else None
    pinned_configuration(prepare, generation,
        s25_stable_prepare=s25_retained and control_name == 'service-control-07' and generation == 4)
    if prepare:
        return 0
    env = {'PATH': '/usr/bin', 'HOME': '/nonexistent',
           'PYTHONPATH': '/tools/chutney/lib', 'PYTHONDONTWRITEBYTECODE': '1'}
    base = ['/tools/venv/bin/python', '-m', 'chutney.main', '--data-dir', str(tor.RUN / 'net')]

    def chutney(*args, limit=120):
        if gated:
            limit = min(limit, (gated_deadline if args == ('stop',) else deadline)
                        - time.monotonic())
            tor.require(limit > 0, 'TOR_SERVICE_DEADLINE')
        subprocess.run(base + list(args), check=True, timeout=limit, env=env)

    refresh_sequence = 0

    def start():
        nonlocal refresh_sequence
        if s25_retained:
            tor.require(s25_retained_identity(tor.RUN, control_name) == retained_identity,
                        'TOR_S25_RETAINED_IDENTITY_CHANGED')
        preserve_stopped_start_logs(control, refresh_sequence + 1, deadline=deadline)
        # Pinned Chutney uses a 300s internal per-phase bootstrap ceiling.
        # Let it produce its own terminal result before the outer process guard.
        for phase, limit in ((1, 330), (2, 330)):
            if phase == 2 and (fresh_publication_fence or gated):
                remaining = min(REFRESH_SECONDS, int(deadline - time.monotonic()))
                tor.require(remaining > 0, 'TOR_REFRESH_DEADLINE')
                refresh_sequence += 1
                tor.require(refresh_sequence <= (gated['full_starts'] if gated else 2),
                            'TOR_REFRESH_START')
                refresh_command = ['/tools/venv/bin/python', '/cec_tor_service.py',
                                '--start-fenced-service', '--seconds', str(remaining),
                                '--refresh-evidence', str(control / f'refresh-{refresh_sequence:02}'),
                                '--config-generation', str(generation)]
                if gated:
                    tor.require(type(gated_binding) is tuple and len(gated_binding) == 2,
                                'TOR_GATED_REFRESH_BINDING')
                    refresh_command += ['--gated-refresh-control', control_name,
                                        '--gated-selection', str(gated_binding[0]),
                                        '--gated-sha256', gated_binding[1]]
                subprocess.run(refresh_command, check=True,
                               timeout=min(remaining + 5, deadline - time.monotonic())
                               if gated else remaining + 5, env=env)
            else:
                chutney('start', '--launch-phase', str(phase))
            try:
                chutney('wait_for_bootstrap', '--launch-phase', str(phase), limit=limit)
            except subprocess.CalledProcessError:
                # Retain public directory votes locally before stopping the
                # failed namespace. Never print identities or vote contents.
                diagnosis = control / f'bootstrap-phase-{phase}-votes'
                diagnosis.mkdir(mode=0o700)
                for index, config in enumerate(sorted((tor.RUN / 'net/nodes').glob('*a/torrc'))):
                    ports = re.findall(r'^DirPort (?:127\.0\.0\.1:)?([0-9]+)$',
                                       config.read_text(), re.M)
                    tor.require(len(ports) == 1, 'TOR_DIAGNOSTIC_DIRECTORY_PORT')
                    with socket.socket(socket.AF_INET) as stream:
                        stream.settimeout(5)
                        stream.connect(('127.0.0.1', int(ports[0])))
                        stream.sendall(b'GET /tor/status-vote/current/authority HTTP/1.0\r\n\r\n')
                        raw = bytearray()
                        while part := stream.recv(65536):
                            raw.extend(part)
                            tor.require(len(raw) <= 2 * 1024 * 1024, 'TOR_DIAGNOSTIC_VOTE_BOUND')
                    with (diagnosis / f'{index:02}.vote').open('xb') as output:
                        output.write(raw)
                raise
        if fresh_publication_fence or gated:
            tor.require((tor.RUN / 'client/socks').is_socket(), 'TOR_SERVICE_SOCKS')
            return
        # Bootstrap can succeed using a retained, reasonably-live but expired
        # consensus. Restart only the HS once its own authenticated Tor control
        # and the client's agree on fresh consensus, so initial descriptors are
        # rebuilt for current periods without changing keys/configuration.
        remaining = min(REFRESH_SECONDS, int(deadline - time.monotonic()))
        tor.require(remaining > 0, 'TOR_REFRESH_DEADLINE')
        refresh_sequence += 1
        tor.require(refresh_sequence <= 2, 'TOR_REFRESH_START')
        subprocess.run(['/tools/venv/bin/python', '/cec_tor_service.py',
                        '--restart-fresh-service', '--seconds', str(remaining),
                        '--refresh-evidence', str(control / f'refresh-{refresh_sequence:02}'),
                        '--config-generation', str(generation)],
                       check=True, timeout=remaining + 5, env=env)
        tor.require((tor.RUN / ('client/socks' if generation >= 2 else 'socks')).is_socket(),
                    'TOR_SERVICE_SOCKS')
        if s25_retained:
            tor.require(s25_retained_identity(tor.RUN, control_name) == retained_identity,
                        'TOR_S25_RETAINED_IDENTITY_CHANGED')

    control = tor.RUN / control_name
    tor.private_directory(control)
    tor.require(not any(control.iterdir()), 'TOR_CONTROL_GENERATION_NOT_EMPTY')
    retire_previous_namespace_pids(control)
    if gated:
        tor.require(type(gated_deadline) is float and time.monotonic() < gated_deadline
                    <= time.monotonic() + seconds, 'TOR_GATED_DEADLINE')
        # One unchanged 45s shutdown allowance comes out of the whole session.
        deadline = gated_deadline - 45
    else:
        deadline = time.monotonic() + seconds
    running = False
    stopped_once = False
    restarted_once = False
    try:
        start()
        running = True
        if s25_fresh:
            hostnames = list((tor.RUN / 'net/nodes').glob('*h/hidden_service/hostname'))
            tor.require(len(hostnames) == 1, 'TOR_S25_FRESH_HOSTNAME')
            onion = retained_file(hostnames[0], 128)
            tor.require(re.fullmatch(rb'[a-z2-7]{56}\.onion\n', onion) is not None,
                        'TOR_S25_FRESH_HOSTNAME')
            with (tor.RUN / 'onion').open('xb') as output:
                output.write(onion)
        (control / 'ready').write_bytes(b'TOR_READY\n')
        for sequence in range(1, 5):
            request = control / f'{sequence:02}.request'
            while not request.exists():
                tor.require(time.monotonic() < deadline, 'TOR_SERVICE_DEADLINE')
                time.sleep(.1)
            info = request.lstat()
            tor.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_size <= 16 and info.st_mode & 0o077 == 0,
                        'TOR_SERVICE_CONTROL')
            action = request.read_bytes()
            if gated and gated['phase'] != 'qualification':
                tor.require(action == b'STOP\n', 'TOR_GATED_OBSERVER_TRANSITION')
            if action == b'OUTAGE\n' and running and not stopped_once:
                chutney('stop', limit=45)
                running, stopped_once = False, True
            elif action == b'RESUME\n' and not running and stopped_once and not restarted_once:
                pinned_configuration(False, generation)
                start()
                running, restarted_once = True, True
            elif action == b'STOP\n':
                chutney('stop', limit=45)
                running = False
            else:
                raise RuntimeError('TOR_SERVICE_CONTROL_TRANSITION')
            with (control / f'{sequence:02}.complete').open('xb') as output:
                output.write(b'TOR_CONTROL_COMPLETE\n')
            if action == b'STOP\n':
                return 0
        raise RuntimeError('TOR_SERVICE_CONTROL_BOUND')
    finally:
        # Also covers a partial start; namespace teardown reaps residual children.
        try:
            chutney('stop', limit=45)
        finally:
            (control / 'ready').unlink(missing_ok=True)
            with (control / 'closed').open('xb') as output:
                output.write(b'TOR_SERVICE_CLOSED\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--state', type=Path)
    parser.add_argument('--backends', type=Path)
    parser.add_argument('--inside', action='store_true')
    parser.add_argument('--restart-fresh-service', action='store_true')
    parser.add_argument('--start-fenced-service', action='store_true')
    parser.add_argument('--fresh-publication-fence', action='store_true')
    parser.add_argument('--refresh-evidence', type=Path)
    parser.add_argument('--prepare', action='store_true')
    parser.add_argument('--seconds', type=int, default=7200)
    parser.add_argument('--control-name', default='service-control-01')
    parser.add_argument('--mapping-generation', type=int, default=1)
    parser.add_argument('--config-generation', type=int, default=1)
    parser.add_argument('--tor-repair-pin', type=Path)
    parser.add_argument('--retained-runtime-config', type=Path)
    parser.add_argument('--retained-runtime-sha256')
    parser.add_argument('--fresh-repair-selection', type=Path)
    parser.add_argument('--s25-fresh-service', action='store_true')
    parser.add_argument('--s25-retained-service', action='store_true')
    parser.add_argument('--gated-selection', type=Path)
    parser.add_argument('--gated-sha256')
    parser.add_argument('--gated-deadline', type=float)
    # The admitted selection supplies the exact control, including a fresh
    # successor READ session; the refresh branch verifies equality below.
    parser.add_argument('--gated-refresh-control')
    args = parser.parse_args()
    gated = None
    if args.gated_selection is not None or args.gated_sha256 is not None:
        import cec_s23_gated_tor as gate
        gated_refresh = args.start_fenced_service and args.gated_refresh_control is not None
        tor.require(all(value is None for value in (args.tor_repair_pin,
                    args.retained_runtime_config, args.retained_runtime_sha256,
                    args.fresh_repair_selection)) and not args.s25_fresh_service
                    and not args.s25_retained_service and not args.fresh_publication_fence
                    and (not args.start_fenced_service or gated_refresh)
                    and not args.restart_fresh_service, 'TOR_GATED_PROFILE_CONFLICT')
        tor.require(args.inside == (args.gated_deadline is not None), 'TOR_GATED_DEADLINE')
        if args.inside or gated_refresh:
            gated = gate.admit(args.gated_selection, args.gated_sha256, inside=True)
            if gated_refresh:
                tor.require(not args.inside and args.gated_refresh_control == gated['control_name'],
                            'TOR_GATED_REFRESH_BINDING')
            else:
                gate.arguments(gated, args.seconds, args.prepare, args.control_name,
                               args.mapping_generation, args.config_generation, inside=True)
    else:
        tor.require(args.gated_deadline is None, 'TOR_GATED_DEADLINE')
        checked_lifetime(args.seconds, args.prepare, args.control_name, args.mapping_generation,
                     args.config_generation, args.retained_runtime_config, args.retained_runtime_sha256,
                     state=args.state, endpoints=args.backends, tor_repair_pin=args.tor_repair_pin,
                     inside_namespace=args.inside, fresh_selection=args.fresh_repair_selection,
                     s25_fresh=args.s25_fresh_service,
                     s25_retained=args.s25_retained_service)
    tor.require(args.gated_refresh_control is None or (args.start_fenced_service and gated is not None),
                'TOR_REFRESH_ARGUMENTS')
    tor.require(re.fullmatch(r'[a-z][a-z0-9-]{0,31}', args.control_name) is not None,
                'TOR_CONTROL_GENERATION_NAME')
    if args.fresh_publication_fence:
        tor.require(not args.s25_retained_service
                    and args.inside and not args.prepare and not args.restart_fresh_service
                    and not args.start_fenced_service and args.seconds == 1800
                    and args.control_name == 'service-control-01'
                    and args.mapping_generation == 1 and args.config_generation == 3
                    and args.state is None and args.backends is None
                    and args.fresh_repair_selection is None and args.tor_repair_pin is None
                    and args.retained_runtime_config is None and args.retained_runtime_sha256 is None,
                    'TOR_FRESH_PUBLICATION_PROFILE')
    tor.require(not (args.restart_fresh_service and args.start_fenced_service),
                'TOR_REFRESH_ARGUMENTS')
    if args.restart_fresh_service or args.start_fenced_service:
        stage = 'TOR_REFRESH_ARGUMENTS'
        try:
            tor.require(not args.inside and not args.prepare
                        and args.tor_repair_pin is None
                        and args.retained_runtime_config is None and args.retained_runtime_sha256 is None
                        and args.fresh_repair_selection is None
                        and not args.s25_fresh_service and not args.s25_retained_service
                        and not args.fresh_publication_fence
                        and args.state is None and args.backends is None
                        and args.seconds <= REFRESH_SECONDS and args.refresh_evidence is not None
                        and args.refresh_evidence.name in ('refresh-01', 'refresh-02')
                        and args.refresh_evidence.parent.parent == tor.RUN
                        and args.refresh_evidence.resolve() == args.refresh_evidence,
                        'TOR_REFRESH_ARGUMENTS')
            if args.start_fenced_service:
                tor.require(args.config_generation == 3 and args.mapping_generation == 1
                            and args.control_name == 'service-control-01'
                            and args.refresh_evidence.parent == tor.RUN /
                                (args.gated_refresh_control or 'service-control-01')
                            and (args.gated_refresh_control in (None, 'gated-qualify-01')
                                 or args.refresh_evidence.name == 'refresh-01'),
                            'TOR_REFRESH_ARGUMENTS')
            tor.private_directory(args.refresh_evidence.parent)
            # The pinned Chutney library and its existing dependencies are in
            # this venv; the namespace's main Python intentionally has none.
            from chutney.TorNet import Network
            deadline = time.monotonic() + args.seconds
            stage = 'TOR_REFRESH_CONFIGURATION'
            pinned_configuration(False, args.config_generation)
            stage = 'TOR_REFRESH_NETWORK_LOAD'
            network = Network.from_data_dir(tor.RUN / 'net')
            stage = 'TOR_REFRESH_UNKNOWN'
            if args.start_fenced_service:
                from chutney.known_bins import TorBin
                start_fenced_service(network, deadline, args.refresh_evidence, TorBin())
            else:
                restart_fresh_service(network, deadline, args.refresh_evidence)
        except BaseException as error:
            code = str(error)
            print(code if isinstance(error, RuntimeError) and code in REFRESH_CODES else stage)
            if isinstance(error, RefreshDeadline) and error.last_stage in REFRESH_CODES:
                print(error.last_stage)
            raise SystemExit(10)
        print('TOR_SERVICE_FRESH_RESTART_COMPLETE')
        raise SystemExit(0)
    tor.require(args.refresh_evidence is None, 'TOR_SERVICE_ARGUMENTS')
    if args.inside:
        tor.require(args.tor_repair_pin is None, 'TOR_REPAIR_HOST_ONLY')
        raise SystemExit(inside(args.seconds, args.prepare, args.control_name, args.config_generation,
                                args.fresh_publication_fence, gated, args.gated_deadline,
                                (args.gated_selection, args.gated_sha256) if gated else None,
                                args.s25_fresh_service, args.s25_retained_service))
    tor.require(args.state is not None and args.backends is not None, 'TOR_SERVICE_ARGUMENTS')
    raise SystemExit(host(args.state, args.backends, args.seconds, args.prepare,
                         args.control_name, args.mapping_generation, args.config_generation,
                         args.tor_repair_pin, args.retained_runtime_config, args.retained_runtime_sha256,
                         args.fresh_repair_selection, args.gated_selection, args.gated_sha256,
                         args.s25_fresh_service, args.s25_retained_service))
