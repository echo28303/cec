"""Bounded read-only RPC through an actual retained client namespace holder.

The coordinator owns the holder, pipes and namespace FDs. This module neither
enters namespaces nor launches/adopts/signals processes. Tokens travel only in
the owned control pipe, never filenames, argv, responses or diagnostics. Large
public checkpoint responses use exclusive private immutable spool files.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import select
import threading
import types

MAX_CALLS = 32768
MAX_RESPONSE = 32 * 1024**2
MAX_RETAINED = 1024**3
SMALL = 65536
REPLY_RESERVE_NS = 100_000_000
SAMPLING = frozenset(('get_network', 'get_health', 'get_metrics'))
UNAVAILABLE = frozenset(('REQUEST_TIMEOUT', 'API_BUSY', 'API_STORAGE_FAILURE', 'REQUEST_UNAVAILABLE', 'API_NOT_READY'))
INFO_ERRORS = {'INFO_CONNECTION_RESET': errno.ECONNRESET, 'INFO_CONNECTION_ABORTED': errno.ECONNABORTED,
               'INFO_TRANSPORT_TIMEOUT': errno.ETIMEDOUT}
INFO_UNAVAILABLE = frozenset(('INFO_CONNECTION_REFUSED', 'INFO_PREMATURE_EOF', 'INFO_REQUEST_DEADLINE', *INFO_ERRORS))


class TransportFailure(ValueError):
    pass


def need(value, code):
    if not value:
        raise TransportFailure(code)


def frozen(base, module, name):
    need(type(base) is types.ModuleType and base.CONTRACT.kind == 'concurrent', 'CLIENT_RUNTIME_REQUIRED')
    path = base.DIRECTORY / 'source' / name
    need(type(module) is types.ModuleType and Path(module.__file__) == path
         and base.sha(base.read(path, base.SOURCE_LIMIT)) == base.CONTRACT.extra_sources[name], 'CLIENT_SOURCE_CHANGED')


def validate(base, address, body, token, *, info=False):
    need(type(address) is str and type(body) is dict, 'CLIENT_REQUEST_FIELDS')
    field = 'abci' if info else 'api'
    need(address in [row[field] for row in base.PLAN['routes']['roster']], 'CLIENT_FIXED_DESTINATION')
    if info:
        need(body == {'operation': 'abci_info'} and token is None, 'CLIENT_FIXED_OPERATION')
        return
    if set(body) == {'operation'} and body['operation'] in SAMPLING:
        metric = body['operation'] == 'get_metrics'
        need((type(token) is str and re.fullmatch('[0-9a-f]{64}', token)) if metric else token is None,
             'CLIENT_TOKEN_POLICY')
    else:
        need(token is None, 'CLIENT_TOKEN_POLICY')
        base.public_request_operation(body, base.CONTRACT.checkpoint_limit)


def response_path(base, sequence):
    need(base.integer(sequence, 0, MAX_CALLS - 1), 'CLIENT_REQUEST_BOUND')
    return base.DIRECTORY / f'client-response-{sequence:05}.json'


class Server:
    """Read-only handler used solely by the frozen concurrent client holder."""
    def __init__(self, base, storage):
        frozen(base, storage, 'cec-bench-storage.py')
        base.own_role('client')
        self.base, self.storage, self.owner = base, storage, os.getpid()
        self.thread = threading.get_ident()
        self.sequence, self.retained = 0, 0

    def handle(self, message):
        b = self.base
        need(os.getpid() == self.owner and threading.get_ident() == self.thread
             and b.CONTRACT.kind == 'concurrent', 'CLIENT_SERVER_OWNER')
        b.own_role('client')
        need(type(message) is dict and set(message) == {'op', 'sequence', 'address', 'body', 'token', 'deadline_ns', 'info'}
             and message['op'] == 'client_request' and type(message['info']) is bool
             and type(message['sequence']) is int and message['sequence'] == self.sequence,
             'CLIENT_REQUEST_SEQUENCE')
        path = response_path(b, self.sequence)
        validate(b, message['address'], message['body'], message['token'], info=message['info'])
        with b.deadline_scope(message['deadline_ns']):
            # Keep response publication/control framing inside the caller's
            # absolute bound. A transient endpoint timeout must not consume the
            # entire pipe deadline and kill an otherwise healthy retained holder.
            request_deadline_ns = b.CALL_DEADLINE_NS - REPLY_RESERVE_NS
            need(b.now_ns() < request_deadline_ns, 'CLIENT_REPLY_BUDGET')
            value, reason = None, None
            if message['info']:
                try:
                    value = b.request_info(message['address'], request_deadline_ns / 1e9)
                except (OSError, b.Failure) as error:
                    reason = b.transient_info(error)
                    if reason not in INFO_UNAVAILABLE:
                        raise
            elif message['body']['operation'] in SAMPLING:
                value, reason = self.storage.request(message['address'], message['body']['operation'],
                    token=message['token'], deadline_ns=request_deadline_ns)
            else:
                try:
                    value = b.request(message['address'], message['body'], request_deadline_ns / 1e9)
                except b.Failure as error:
                    # Expected unavailability is data; protocol/identity errors
                    # fail the holder and are never arbitrary diagnostic text.
                    reasons = {'API_BUSY': 'API_BUSY', 'API_UNAVAILABLE': 'REQUEST_UNAVAILABLE',
                               'API_NOT_READY': 'API_NOT_READY', 'API_CONNECTION_REFUSED': 'REQUEST_UNAVAILABLE'}
                    if str(error) not in reasons:
                        raise
                    reason = reasons[str(error)]
            reasons = INFO_UNAVAILABLE if message['info'] else UNAVAILABLE
            need((type(value) is dict and reason is None) or
                 (value is None and type(reason) is str and reason in reasons), 'CLIENT_RESPONSE_SHAPE')
            raw = b.encoded({'value': value, 'reason': reason}, MAX_RESPONSE)
            need(self.retained + len(raw) <= MAX_RETAINED, 'CLIENT_RETAINED_BYTE_BOUND')
            b.new_file(path, raw, 0o400, maximum=MAX_RESPONSE)
            need(b.read(path, MAX_RESPONSE) == raw, 'CLIENT_RESPONSE_READBACK')
            result = {'status': 'CLIENT_RESPONSE', 'sequence': self.sequence,
                      'sha256': b.sha(raw), 'bytes': len(raw)}
            self.retained += len(raw)
            self.sequence += 1
            return result


class Client:
    """One retained pipe owner. A broken exchange permanently poisons this client."""
    def __init__(self, base, holder, net_fd, user_fd):
        need(type(base) is types.ModuleType and base.CONTRACT.kind == 'concurrent', 'CLIENT_RUNTIME_REQUIRED')
        self.base, self.holder, self.net_fd, self.user_fd = base, holder, net_fd, user_fd
        self.owner, self.sequence, self.retained, self.failed = os.getpid(), 0, 0, False
        self.thread = threading.get_ident()
        self.check()

    def check(self):
        b, item = self.base, self.holder
        need(not self.failed and os.getpid() == self.owner and threading.get_ident() == self.thread
             and b.CONTRACT.kind == 'concurrent', 'CLIENT_OWNER_OR_FAILED')
        b.own_role('bridge')
        need(any(owned is item for owned in b.OWNED) and item['record']['label'] == 'holder-client'
             and item['pidfd'] is not None and item['line'] is not None, 'CLIENT_RETAINED_HOLDER_REQUIRED')
        actual = b.owned_identity(item, True)
        need(not select.select([item['pidfd']], [], [], 0)[0], 'CLIENT_HOLDER_EXITED')
        context = b.parsed(b.read(b.DIRECTORY / 'namespace-client.json', SMALL), SMALL)
        need(context == {'role': 'client', 'namespace': item['namespace'],
             'owner': {'pid': actual['pid'], 'start_ticks': actual['start_ticks']}}
             and b.namespaces(actual['pid']) == item['namespace'], 'CLIENT_NAMESPACE_CHANGED')
        b.mod('exec').namespace_identity(self.net_fd, 'net', item['namespace']['net'])
        b.mod('exec').namespace_identity(self.user_fd, 'user', item['namespace']['user'])
        b.remaining()

    def exchange(self, address, body, *, token=None, deadline_ns, info=False):
        b = self.base
        try:
            self.check()
            need(type(info) is bool, 'CLIENT_REQUEST_FIELDS')
            validate(b, address, body, token, info=info)
            path = response_path(b, self.sequence)
            need(not path.exists(), 'CLIENT_RESPONSE_ALREADY_EXISTS')
            with b.deadline_scope(deadline_ns):
                self.holder['line'].send({'op': 'client_request', 'sequence': self.sequence,
                    'address': address, 'body': body, 'token': token, 'deadline_ns': b.CALL_DEADLINE_NS, 'info': info})
                result = self.holder['line'].receive(b.remaining(30))
                self.check()
                need(type(result) is dict and set(result) == {'status', 'sequence', 'sha256', 'bytes'}
                     and result['status'] == 'CLIENT_RESPONSE' and type(result['sequence']) is int
                     and result['sequence'] == self.sequence and b.hexdigest(result['sha256'])
                     and b.integer(result['bytes'], 1, MAX_RESPONSE), 'CLIENT_RESPONSE_CONTEXT')
                raw = b.read(path, MAX_RESPONSE)
                need(len(raw) == result['bytes'] and b.sha(raw) == result['sha256'], 'CLIENT_RESPONSE_PIN')
                need(self.retained + len(raw) <= MAX_RETAINED, 'CLIENT_RETAINED_BYTE_BOUND')
                value = b.parsed(raw, MAX_RESPONSE)
                reasons = INFO_UNAVAILABLE if info else UNAVAILABLE
                need(type(value) is dict and set(value) == {'value', 'reason'}
                     and ((type(value['value']) is dict and value['reason'] is None) or
                          (value['value'] is None and type(value['reason']) is str and value['reason'] in reasons)),
                     'CLIENT_RESPONSE_SHAPE')
                self.retained += len(raw)
                self.sequence += 1
                return value['value'], value['reason']
        except BaseException:
            self.failed = True
            raise

    def request(self, address, body, *, token=None, timeout=5):
        b = self.base
        need(b.integer(timeout, 1, 30), 'CLIENT_TIMEOUT')
        value, reason = self.exchange(address, body, token=token,
            deadline_ns=min(b.PLAN['work_deadline_ns'], b.now_ns() + timeout * 10**9))
        if reason is not None:
            raise TransportFailure('CLIENT_' + reason)
        return value

    def sample_request(self, address, operation, *, token=None, deadline_ns):
        need(type(operation) is str and operation in SAMPLING, 'CLIENT_FIXED_OPERATION')
        value, reason = self.exchange(address, {'operation': operation}, token=token, deadline_ns=deadline_ns)
        # The existing sampler vocabulary and independent projection stay intact.
        need(reason is None or reason in self.base.MODULES['cec-bench-storage.py'].REASONS,
             'CLIENT_SAMPLER_REASON')
        return value, reason

    def info(self, address, deadline_ns):
        value, reason = self.exchange(address, {'operation': 'abci_info'}, deadline_ns=deadline_ns, info=True)
        if reason in INFO_ERRORS:
            raise OSError(INFO_ERRORS[reason], reason)
        if reason is not None:
            raise self.base.Failure(reason)
        return value


class LabFacade:
    """Explicit transport for helpers accepting a lab module; no global patch."""
    def __init__(self, lab, client):
        need(type(lab) is types.ModuleType and type(client) is Client, 'CLIENT_LAB_FACADE')
        self._lab, self._client = lab, client

    def __getattr__(self, name):
        return getattr(self._lab, name)

    def request(self, address, body, *, token=None, timeout=5):
        return self._client.request(address, body, token=token, timeout=timeout)
