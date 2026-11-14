#!/usr/bin/env python3
"""Finite read-only Core adapter for a separately authorized S08 accounting slot.

This starts no native service or wallet actor. LocalCore owns the unchanged Core
startup/binding checks and retained datadir; its loadwallet/stop are lifecycle
operations and cannot be requested through the external accounting channel.
"""
from __future__ import annotations

from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE / '.local/CEC-SWAPS/S08/r2'
TOOLS = SOURCE / '.local/CEC-SWAPS/S07/tools/bitcoin-28.1/bin'
MAX_MESSAGE = 4 * 1024 * 1024
READ_ONLY = frozenset(('getblockhash', 'getnetworkinfo', 'getbestblockhash',
                      'getblockheader', 'getrawtransaction', 'gettxout',
                      'listwallets', 'listdescriptors', 'getblockcount'))


def need(value, code):
    if not value:
        raise RuntimeError(code)


def encode(value):
    """JSON numbers retain their decimal spelling, including nested RPC money."""
    if isinstance(value, Decimal):
        need(value.is_finite(), 'S08_ACCOUNTING_NONFINITE_DECIMAL')
        return str(value).encode('ascii')
    if isinstance(value, float):
        raise RuntimeError('S08_ACCOUNTING_FLOAT_FORBIDDEN')
    if isinstance(value, dict):
        need(all(isinstance(key, str) for key in value), 'S08_ACCOUNTING_JSON_KEYS')
        return b'{' + b','.join(encode(key) + b':' + encode(item)
                                for key, item in value.items()) + b'}'
    if isinstance(value, (list, tuple)):
        return b'[' + b','.join(encode(item) for item in value) + b']'
    need(value is None or isinstance(value, (str, int, bool)), 'S08_ACCOUNTING_JSON_TYPE')
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode()


def send_message(channel, value):
    raw = encode(value)
    need(len(raw) <= MAX_MESSAGE, 'S08_ACCOUNTING_MESSAGE_LIMIT')
    channel.sendall(struct.pack('!I', len(raw)) + raw)


def read_message(channel):
    def exact(count):
        parts = bytearray()
        while len(parts) < count:
            row = channel.recv(count - len(parts))
            need(row, 'S08_ACCOUNTING_CHANNEL_DISCONNECTED')
            parts.extend(row)
        return bytes(parts)
    length, = struct.unpack('!I', exact(4))
    need(0 < length <= MAX_MESSAGE, 'S08_ACCOUNTING_MESSAGE_LIMIT')
    return json.loads(exact(length), parse_float=Decimal,
                      parse_constant=lambda value: (_ for _ in ()).throw(
                          RuntimeError('S08_ACCOUNTING_NONFINITE_JSON')))


def remaining(deadline_ns, service_horizon_unix=None, maximum=30):
    left = (deadline_ns - time.monotonic_ns()) / 10**9
    if service_horizon_unix is not None:
        left = min(left, service_horizon_unix - time.time())
    need(left > 0, 'S08_ACCOUNTING_PARENT_EXPIRED')
    return min(left, maximum)


def check_rpc(method, arguments, wallet=None):
    need(method in READ_ONLY and isinstance(arguments, (list, tuple))
         and len(arguments) <= 4
         and all(type(arg) in (str, int, bool) and '\n' not in str(arg)
                 and '\r' not in str(arg) for arg in arguments),
         'S08_ACCOUNTING_READ_ONLY_RPC_REQUIRED')
    need(wallet is None or (method == 'listdescriptors' and wallet == 's07-fixture'),
         'S08_ACCOUNTING_EXACT_DESCRIPTOR_WALLET')
    need(method != 'listdescriptors' or list(arguments) in ([], ['false'], [False]),
         'S08_ACCOUNTING_PRIVATE_DESCRIPTORS_FORBIDDEN')


def process_identity(pid):
    path = Path('/proc') / str(pid)
    tail = (path / 'stat').read_text().rsplit(')', 1)[1].split()
    return dict(pid=pid, start_ticks=int(tail[19]), parent_pid=int(tail[1]),
                executable=os.readlink(path / 'exe'))


def host_identity(expected, launcher_pid):
    """Join namespace PIDs to their actual host descendants, without proc aliases."""
    matches = []
    for path in Path('/proc').glob('[0-9]*'):
        try:
            row = process_identity(int(path.name))
            if (row['start_ticks'] != expected['start_ticks']
                    or row['executable'] != expected['executable']):
                continue
            status = (path / 'status').read_text().splitlines()
            namespace_pid = next(line.split()[-1] for line in status if line.startswith('NSpid:'))
            if int(namespace_pid) != expected['pid']:
                continue
            ancestor = row['pid']
            for _ in range(128):
                if ancestor == launcher_pid:
                    matches.append(row)
                    break
                if ancestor <= 1:
                    break
                ancestor = process_identity(ancestor)['parent_pid']
        except (FileNotFoundError, ProcessLookupError, PermissionError, StopIteration):
            continue
    need(len(matches) == 1, 'S08_ACCOUNTING_HOST_PROCESS_JOIN')
    return matches[0]


def _save(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(encode(value) + b'\n')
        stream.flush()
        os.fsync(stream.fileno())


def namespace_arguments(root, output):
    """Expose the finite Core closure after masking original private roots."""
    need(root == ROOT and root.resolve() == root, 'S08_ACCOUNTING_EXACT_ROOT')
    args = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user',
            '--unshare-pid', '--as-pid-1', '--unshare-net', '--unshare-ipc',
            '--unshare-uts', '--die-with-parent', '--new-session',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
            '--clearenv', '--setenv', 'PATH', '/usr/bin:/bin',
            '--setenv', 'PYTHONDONTWRITEBYTECODE', '1', '--chdir', '/tmp']
    hidden = {SOURCE / '.local', Path('/home/echo')}
    main_local = SOURCE.parent.parent / 'cec/.local'
    if main_local.exists():
        hidden.add(main_local)
    for path in sorted(hidden, key=str):
        args += ['--perms', '0700', '--tmpfs', str(path)]
    directories = set(hidden)

    def directory(path):
        if path == Path('/') or path in directories:
            return
        # Existing directories outside the masked trees are already read-only.
        if not any(path == hidden_path or hidden_path in path.parents for hidden_path in hidden):
            return
        directory(path.parent)
        args.extend(['--perms', '0700', '--dir', str(path)])
        directories.add(path)

    def mount(source, destination=None, writable=False):
        destination = source if destination is None else destination
        need(source.exists() and source.resolve() == source and not source.is_symlink(),
             'S08_ACCOUNTING_EXACT_MOUNT')
        directory(destination.parent)
        args.extend(['--bind' if writable else '--ro-bind', str(source), str(destination)])
        if source.is_dir():
            directories.add(destination)

    for name in ('bitcoin-cli', 'bitcoind'):
        mount(TOOLS / name)
    mount(root / 'core/setup.json')
    mount(root / 'core/data', writable=True)
    mount(output, writable=True)
    mount(output / 'daemon.log', root / 'core/daemon.log', writable=True)
    return args


class CoreOnlyService:
    def __init__(self, root, output, *, action_deadline_ns, cleanup_deadline_ns,
                 service_horizon_unix):
        self.root, self.output = Path(root), Path(output)
        need(self.root == ROOT and self.output.is_absolute()
             and self.output.resolve() == self.output
             and not self.output.is_relative_to(self.root), 'S08_ACCOUNTING_OUTPUT_SCOPE')
        need(type(action_deadline_ns) is int and type(cleanup_deadline_ns) is int
             and cleanup_deadline_ns > action_deadline_ns
             and type(service_horizon_unix) is int, 'S08_ACCOUNTING_ABSOLUTE_PARENT')
        self.action_deadline_ns, self.cleanup_deadline_ns = action_deadline_ns, cleanup_deadline_ns
        self.service_horizon_unix = service_horizon_unix
        self.process = self.channel = None
        self.identity = self.terminal = None
        self.child_failure = None

    def _timeout(self, deadline_ns=None, cleanup=False):
        limit = self.cleanup_deadline_ns if cleanup else self.action_deadline_ns
        if deadline_ns is not None:
            limit = min(limit, deadline_ns)
        return remaining(limit, None if cleanup else self.service_horizon_unix, maximum=90)

    def _exchange(self, value, deadline_ns=None, cleanup=False):
        need(self.channel is not None and self.process.poll() is None,
             'S08_ACCOUNTING_SERVICE_DISCONNECTED')
        self.channel.settimeout(self._timeout(deadline_ns, cleanup))
        try:
            send_message(self.channel, value)
            response = read_message(self.channel)
        except (OSError, RuntimeError, ValueError):
            self.channel_broken = True
            raise
        self._timeout(deadline_ns, cleanup)
        if response.get('ok') is not True:
            self.child_failure = response
            self.terminal = response.get('terminal')
        need(response.get('ok') is True, response.get('error', 'S08_ACCOUNTING_CHILD_REFUSED'))
        return response['value']

    def __enter__(self):
        self._timeout()
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        (self.output / 'daemon.log').touch(mode=0o600)
        parent, child = socket.socketpair()
        self.channel = parent
        config = dict(root=str(self.root), action_deadline_ns=self.action_deadline_ns,
                      cleanup_deadline_ns=self.cleanup_deadline_ns,
                      service_horizon_unix=self.service_horizon_unix)
        try:
            command = namespace_arguments(self.root, self.output) + [
                sys.executable, '-B', str(Path(__file__).resolve()), '_child', encode(config).decode()]
            self.process = subprocess.Popen(command, stdin=child, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.PIPE, env={'PATH': '/usr/bin:/bin'})
            self.launch_identity = process_identity(self.process.pid)
            self.stderr_bytes = 0

            def drain():
                path = self.output / 'supervisor.stderr'
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                    while raw := self.process.stderr.read(8192):
                        room = max(0, 131072 - self.stderr_bytes)
                        stream.write(raw[:room])
                        self.stderr_bytes += len(raw)

            self.stderr_thread = threading.Thread(target=drain, daemon=True)
            self.stderr_thread.start()
            child.close()
            self.channel.settimeout(self._timeout())
            response = read_message(self.channel)
            if response.get('ok') is not True:
                self.child_failure = response
                self.terminal = response.get('terminal')
            need(response.get('ok') is True, response.get('error', 'S08_ACCOUNTING_START_REFUSED'))
            self._timeout()
            self.identity = dict(response['value'], launcher=self.launch_identity)
            for role in ('supervisor', 'core'):
                self.identity['host_' + role] = host_identity(self.identity[role], self.process.pid)
            _save(self.output / 'identity.json', self.identity)
            return self
        except BaseException:
            child.close()
            self.__exit__(*sys.exc_info())
            raise

    def rpc(self, method, args=(), wallet=None, deadline_ns=None):
        check_rpc(method, args, wallet)
        limit = min(self.action_deadline_ns, self.action_deadline_ns if deadline_ns is None else deadline_ns)
        return self._exchange(dict(operation='rpc', method=method, arguments=args,
                                   wallet=wallet, deadline_ns=limit), limit)

    def validate(self, deadline_ns=None):
        limit = min(self.action_deadline_ns, self.action_deadline_ns if deadline_ns is None else deadline_ns)
        return self._exchange(dict(operation='validate', deadline_ns=limit), limit)

    def require_live(self):
        self._timeout()
        need(self.process is not None and self.process.poll() is None and self.identity is not None,
             'S08_ACCOUNTING_SERVICE_NOT_LIVE')
        for role in ('host_supervisor', 'host_core'):
            expected = self.identity[role]
            try:
                current = process_identity(expected['pid'])
            except (OSError, ValueError):
                raise RuntimeError('S08_ACCOUNTING_PROCESS_INCARNATION_CHANGED') from None
            need(all(current[field] == expected[field] for field in ('pid', 'start_ticks', 'executable')),
                 'S08_ACCOUNTING_PROCESS_INCARNATION_CHANGED')
        return self.identity

    def __exit__(self, exc_type=None, exc=None, tb=None):
        error = None
        cleanup_errors = []
        forced_stop = None
        receipt = None
        try:
            if self.process is not None and self.process.poll() is None:
                try:
                    if getattr(self, 'channel_broken', False):
                        self.channel.close()
                        self.channel = None
                        error = 'S08_ACCOUNTING_CHANNEL_PREVIOUSLY_FAILED'
                    else:
                        self.terminal = self._exchange(dict(operation='stop'), cleanup=True)
                except Exception as failure:
                    error = type(failure).__name__ + ': ' + str(failure)
                try:
                    self.process.wait(timeout=self._timeout(cleanup=True))
                except (subprocess.TimeoutExpired, RuntimeError) as failure:
                    forced_stop = dict(reason=type(failure).__name__ + ': ' + str(failure),
                                       signal='SIGKILL', monotonic_ns=time.monotonic_ns())
                    try:
                        self.process.kill()
                        self.process.wait(timeout=5)
                    except Exception as stop_failure:
                        cleanup_errors.append(dict(stage='forced_stop', type=type(stop_failure).__name__,
                                                   error=str(stop_failure)))
            if self.process is not None:
                # A child may already have failed and exited before __exit__.
                # Read any final structured failure rather than inferring Core's
                # exit from the launcher's return code or an absent PID.
                if self.terminal is None and self.child_failure is None and self.channel is not None:
                    try:
                        self.channel.settimeout(min(1, self._timeout(cleanup=True)))
                        response = read_message(self.channel)
                        if response.get('ok') is True:
                            self.terminal = response['value']
                        else:
                            self.child_failure = response
                            self.terminal = response.get('terminal')
                    except (OSError, RuntimeError, ValueError) as failure:
                        cleanup_errors.append(dict(stage='terminal_readback', type=type(failure).__name__,
                                                   error=str(failure)))
                if hasattr(self, 'stderr_thread'):
                    self.stderr_thread.join(timeout=2)
                receipt = dict(actual_exit=self.process.returncode, terminal=self.terminal,
                               stop_error=error, launcher=getattr(self, 'launch_identity', None),
                               first_failure=(dict(type=type(exc).__name__, error=str(exc))
                                              if exc is not None else self.child_failure or
                                              (dict(error=error) if error is not None else
                                               dict(error='S08_ACCOUNTING_UNEXPECTED_CHILD_EXIT',
                                                    actual_exit=self.process.returncode)
                                               if self.process.returncode != 0 else None)),
                               child_failure=self.child_failure, forced_stop=forced_stop,
                               cleanup_errors=cleanup_errors,
                               stopped_monotonic_ns=time.monotonic_ns(),
                               cleanup_deadline_ns=self.cleanup_deadline_ns,
                               cleanup_overrun=time.monotonic_ns() > self.cleanup_deadline_ns,
                               stderr_bytes=getattr(self, 'stderr_bytes', 0), stderr_retained_maximum=131072)
                try:
                    _save(self.output / 'terminal.json', receipt)
                except Exception as failure:
                    if exc is None:
                        raise
                    exc.add_note('S08_ACCOUNTING_TERMINAL_RECEIPT_FAILED: ' + type(failure).__name__ + ': ' + str(failure))
                need(exc is not None or (error is None and self.process.returncode == 0
                     and self.terminal is not None and self.terminal['core_actual_exit'] == 0
                     and forced_stop is None and not cleanup_errors
                     and not receipt['cleanup_overrun']), 'S08_ACCOUNTING_CLEANUP_FAILED')
        except Exception as failure:
            if exc is None:
                raise
            exc.add_note('S08_ACCOUNTING_CLEANUP_SECONDARY: ' + type(failure).__name__ + ': ' + str(failure))
        finally:
            if self.channel is not None:
                self.channel.close()
                self.channel = None
        return False


def child_main(config):
    os.umask(0o077)
    root = Path(config['root'])
    need(root == ROOT, 'S08_ACCOUNTING_EXACT_ROOT')
    spec = importlib.util.spec_from_file_location('s08_accounting_local_core', SOURCE / 'scripts/cec-swap-btc-local.py')
    btc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(btc)
    btc.ROOT, btc.PORT = root, 19467
    channel = socket.socket(fileno=0)

    class BoundedCore(btc.LocalCore):
        closing = False
        request_deadline = config['action_deadline_ns']

        def remaining(self, deadline_ns=None, maximum=30):
            limit = config['cleanup_deadline_ns'] if self.closing else min(
                config['action_deadline_ns'], self.request_deadline)
            if deadline_ns is not None:
                limit = min(limit, deadline_ns)
            try:
                return remaining(limit, None if self.closing else config['service_horizon_unix'], maximum)
            except RuntimeError as error:
                # LocalCore retries ordinary RPC startup failures. An expired
                # selected parent must leave that loop immediately instead.
                raise TimeoutError('S08_ACCOUNTING_PARENT_EXPIRED') from error

        def __exit__(self, *args):
            self.closing = True
            return super().__exit__(*args)

    core = BoundedCore(root)
    try:
        with core:
            identity = dict(schema='cec-swaps-s08-accounting-core-identity-v1',
                            supervisor=process_identity(os.getpid()),
                            core=process_identity(core.process.pid),
                            core_daemon_sha256=btc.DAEMON_SHA, core_cli_sha256=btc.CLI_SHA,
                            adapter_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                            local_core_source_sha256=hashlib.sha256(Path(spec.origin).read_bytes()).hexdigest(),
                            configuration_sha256=hashlib.sha256((core.datadir / 'bitcoin.conf').read_bytes()).hexdigest(),
                            setup_sha256=hashlib.sha256((core.directory / 'setup.json').read_bytes()).hexdigest(),
                            port=btc.PORT, root=str(root), namespace_network='private-loopback',
                            action_deadline_ns=config['action_deadline_ns'],
                            cleanup_deadline_ns=config['cleanup_deadline_ns'],
                            service_horizon_unix=config['service_horizon_unix'])
            channel.settimeout(core.remaining(maximum=90))
            send_message(channel, dict(ok=True, value=identity))
            while True:
                channel.settimeout(core.remaining(maximum=90))
                request = read_message(channel)
                if request.get('operation') == 'stop':
                    break
                core.request_deadline = min(config['action_deadline_ns'], request['deadline_ns'])
                core.remaining()
                if request['operation'] == 'validate':
                    value = core.validate(deadline_ns=core.request_deadline)
                else:
                    need(request['operation'] == 'rpc', 'S08_ACCOUNTING_OPERATION_REFUSED')
                    check_rpc(request['method'], request['arguments'], request.get('wallet'))
                    value = core.rpc(request['method'], request['arguments'], request.get('wallet'),
                                     deadline_ns=core.request_deadline)
                core.remaining()
                send_message(channel, dict(ok=True, value=value))
        channel.settimeout(remaining(config['cleanup_deadline_ns']))
        send_message(channel, dict(ok=True, value=dict(core_actual_exit=core.process.returncode,
                     core_pid=core.process.pid, stopped_monotonic_ns=time.monotonic_ns())))
    except Exception as error:
        try:
            channel.settimeout(1)
            terminal = (dict(core_actual_exit=core.process.poll(), core_pid=core.process.pid,
                             stopped_monotonic_ns=time.monotonic_ns())
                        if core.process is not None else None)
            send_message(channel, dict(ok=False, error=type(error).__name__ + ': ' + str(error),
                                       terminal=terminal))
        except (OSError, RuntimeError):
            pass
        raise
    finally:
        channel.close()


if __name__ == '__main__':
    need(len(sys.argv) == 3 and sys.argv[1] == '_child', 'S08_ACCOUNTING_PRIVATE_ENTRY_ONLY')
    child_main(json.loads(sys.argv[2]))
