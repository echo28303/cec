#!/usr/bin/env python3
"""Artifact-only raw HTTP through one retained, authenticated namespace child.

Import-only library. The separately frozen publication controller owns entry.
Bodies are never JSON-decoded or re-encoded here. Child stdout carries only
closed metadata; owner-only immutable files retain bounded raw response bytes.
"""
from __future__ import annotations

import errno
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import threading
import time
import types

NAME = 'cec-publication-artifact-transport.py'
KINDS = ('payment', 'reservation_certificate', 'publish_vote', 'receipt')
ROLES = ('v000', 'v001', 'v002', 'v003')
MAX_BODY = 65537
MAX_CALLS = 992  # 16 prefix +480 original +496 recovery, never replenished.
MAX_BYTES = MAX_CALLS * MAX_BODY
RESERVE_NS = 150_000_000
NS = 1_000_000_000


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def query(value, tx):
    need(type(tx) is str and re.fullmatch('[0-9a-f]{64}', tx)
         and type(value) is dict and set(value) == {'operation', 'tx_id_hex', 'kind'}
         and value['operation'] == 'get_artifact' and value['tx_id_hex'] == tx
         and value['kind'] in KINDS, 'ARTIFACT_ONLY_EXACT_QUERY')


def raw_http(address, body, deadline_ns, *, clock=time.monotonic_ns):
    """One overall deadline; reserve its final150ms for retention/reaping.

    Connect/write/header/body all use that unchanged absolute bound. The only
    returned truncation is the65537-byte overflow sentinel for the observer.
    """
    need(type(address) is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', address)
         and int(address.rsplit(':', 1)[1]) < 65536, 'ARTIFACT_LOOPBACK_ENDPOINT')
    query(body, body.get('tx_id_hex') if type(body) is dict else None)
    need(type(deadline_ns) is int and clock() < deadline_ns <= clock() + NS,
         'ARTIFACT_ONE_SECOND_DEADLINE')
    import json
    encoded = (json.dumps(body, sort_keys=True, separators=(',', ':')) + '\n').encode()
    outgoing = (f'POST /v0 HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n'
                f'Content-Length: {len(encoded)}\r\nConnection: close\r\n\r\n').encode() + encoded
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stream.setblocking(False)
    header, result, wanted = bytearray(), bytearray(), None
    def remaining():
        left = (deadline_ns - RESERVE_NS - clock()) / NS
        need(left > 0, 'ARTIFACT_ABSOLUTE_DEADLINE')
        return min(.02, left)
    try:
        code = stream.connect_ex(('127.0.0.1', int(address.rsplit(':', 1)[1])))
        need(code in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY), 'ARTIFACT_CONNECT')
        connecting = code != 0
        while True:
            readers = [] if connecting or outgoing else [stream]
            writers = [stream] if connecting or outgoing else []
            ready_r, ready_w, _ = select.select(readers, writers, [], remaining())
            remaining()
            if ready_w:
                if connecting:
                    need(stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0, 'ARTIFACT_CONNECT')
                    connecting = False
                try:
                    count = stream.send(outgoing)
                except BlockingIOError:
                    continue
                need(count > 0, 'ARTIFACT_WRITE_EOF')
                outgoing = outgoing[count:]
            if ready_r:
                try:
                    block = stream.recv(min(8192, (8193 - len(header)) if wanted is None else MAX_BODY - len(result)))
                except BlockingIOError:
                    continue
                need(block, 'ARTIFACT_PREMATURE_EOF')
                if wanted is None:
                    header.extend(block)
                    offset = header.find(b'\r\n\r\n')
                    if offset < 0:
                        need(len(header) <= 8192, 'ARTIFACT_HEADER_BOUND')
                        continue
                    need(offset <= 8192, 'ARTIFACT_HEADER_BOUND')
                    lines = bytes(header[:offset]).split(b'\r\n')
                    need(1 <= len(lines) <= 65 and lines[0] in
                         (b'HTTP/1.1 200 OK', b'HTTP/1.0 200 OK'), 'ARTIFACT_HTTP_STATUS')
                    fields = {}
                    for line in lines[1:]:
                        name, sep, value = line.partition(b':')
                        need(sep and re.fullmatch(b'[A-Za-z0-9-]{1,80}', name)
                             and name.lower() not in fields and len(value) <= 4096, 'ARTIFACT_HTTP_HEADERS')
                        fields[name.lower()] = value.strip()
                    length = fields.get(b'content-length')
                    need(type(length) is bytes and re.fullmatch(b'[1-9][0-9]{0,9}', length)
                         and b'transfer-encoding' not in fields, 'ARTIFACT_HTTP_LENGTH')
                    wanted = int(length)
                    result.extend(header[offset + 4:])
                    header.clear()
                else:
                    result.extend(block)
                need(len(result) <= wanted, 'ARTIFACT_HTTP_TRAILING')
                if len(result) >= min(wanted, MAX_BODY):
                    remaining()
                    return bytes(result[:MAX_BODY])
    finally:
        stream.close()


def source(base):
    need(type(base) is types.ModuleType and base.CONTRACT.kind == 'publication', 'ARTIFACT_PUBLICATION_RUNTIME')
    path = base.DIRECTORY / 'source' / NAME
    need(Path(__file__) == path and base.sha(base.read(path, base.SOURCE_LIMIT))
         == base.CONTRACT.extra_sources[NAME], 'ARTIFACT_FROZEN_SOURCE')


def child(base, path, expected, authority):
    """Fixed child operation, after controller verifies source/runtime entry."""
    source(base)
    raw = base.read(path, 65536)
    need(base.sha(raw) == expected and path.parent == base.DIRECTORY
         and re.fullmatch(r'artifact-request-[0-9]{4}\.json', path.name), 'ARTIFACT_CHILD_INPUT_PIN')
    value = base.parsed(raw, 65536)
    fields = {'schema', 'sequence', 'runtime_plan_sha256', 'tx_id_hex', 'role', 'query',
              'deadline_ns', 'parent', 'namespace', 'clock', 'holder', 'max_bytes'}
    need(type(value) is dict and set(value) == fields
         and value['schema'] == 'cec-publication-artifact-request-v1'
         and value['runtime_plan_sha256'] == base.PLAN['plan_sha256']
         and value['role'] in ROLES and type(value['sequence']) is int
         and 0 <= value['sequence'] < MAX_CALLS and value['max_bytes'] == MAX_BODY,
         'ARTIFACT_CHILD_FIELDS')
    query(value['query'], value['tx_id_hex'])
    need(value['clock'] == base.clock() and value['namespace'] == base.namespaces(), 'ARTIFACT_CHILD_NAMESPACE')
    need(type(authority) is base.PublicationClientAuthority, 'ARTIFACT_TYPED_AUTHORITY')
    own = authority.check()
    parent = base.process(os.getppid())
    holder = base.process(own['owner']['pid'])
    need(value['parent'] == {k: parent[k] for k in ('pid', 'start_ticks')}
         and value['holder'] == own['owner'] == {k: holder[k] for k in ('pid', 'start_ticks')}
         and holder['parent_pid'] == parent['pid'] and holder['state'] not in ('Z', 'X')
         and parent['state'] not in ('Z', 'X'), 'ARTIFACT_CHILD_OWNERSHIP')
    bridge = base.parsed(base.read(base.DIRECTORY / 'namespace-bridge.json', 65536), 65536)
    need(bridge['owner'] == value['parent'], 'ARTIFACT_BRIDGE_OWNER')
    for pid in (os.getpid(), parent['pid'], holder['pid']):
        need(base.mod('exec').small(f'/proc/{pid}/cgroup', 4096).strip()
             == ('0::' + base.PLAN['resources']['cgroup']).encode(), 'ARTIFACT_CHILD_CGROUP')
    caps = dict(line.split(':', 1) for line in base.mod('exec').small('/proc/self/status', 65536).decode().splitlines() if ':' in line)
    need(all(caps.get(k, '').strip() == '0000000000000000' for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
         and caps.get('NoNewPrivs', '').strip() == '1', 'ARTIFACT_DROPPED_CAPABILITIES')
    need(type(value['deadline_ns']) is int and base.now_ns() < value['deadline_ns'] <= base.PLAN['work_deadline_ns'],
         'ARTIFACT_CHILD_DEADLINE')
    address = next(r['api'] for r in base.PLAN['routes']['roster'] if r['operator_id'] == value['role'])
    with base.deadline_scope(value['deadline_ns']):
        body = raw_http(address, value['query'], value['deadline_ns'])
        output = base.DIRECTORY / f"artifact-response-{value['sequence']:04}.raw"
        base.new_file(output, body, 0o400, maximum=MAX_BODY)
        need(base.read(output, MAX_BODY) == body, 'ARTIFACT_CHILD_READBACK')
        result = {'schema': 'cec-publication-artifact-response-v1', 'sequence': value['sequence'],
                  'input_sha256': expected, 'runtime_plan_sha256': base.PLAN['plan_sha256'],
                  'bytes': len(body), 'sha256': base.sha(body), 'deadline_ns': value['deadline_ns']}
        print(base.encoded(result).decode(), end='', flush=True)


class Client:
    def __init__(self, base, holder, net_fd, user_fd, tx):
        source(base)
        query({'operation': 'get_artifact', 'tx_id_hex': tx, 'kind': KINDS[0]}, tx)
        self.base, self.holder, self.net_fd, self.user_fd, self.tx = base, holder, net_fd, user_fd, tx
        self.pid, self.thread = os.getpid(), threading.get_ident()
        self.sequence, self.retained, self.failed = 0, 0, False
        self.check()

    def check(self):
        b, item = self.base, self.holder
        source(b)
        need(not self.failed and os.getpid() == self.pid and threading.get_ident() == self.thread,
             'ARTIFACT_OWNER_OR_POISONED')
        b.own_role('bridge')
        need(any(item is h for h in b.OWNED) and item['record']['label'] == 'holder-client'
             and item['pidfd'] is not None, 'ARTIFACT_RETAINED_HOLDER')
        actual = b.owned_identity(item, True)
        need(not select.select([item['pidfd']], [], [], 0)[0], 'ARTIFACT_HOLDER_EXITED')
        context = b.parsed(b.read(b.DIRECTORY / 'namespace-client.json', 65536), 65536)
        need(context == {'role': 'client', 'namespace': item['namespace'],
             'owner': {k: actual[k] for k in ('pid', 'start_ticks')}}
             and b.namespaces(actual['pid']) == item['namespace'], 'ARTIFACT_HOLDER_CHANGED')
        b.mod('exec').namespace_identity(self.net_fd, 'net', item['namespace']['net'])
        b.mod('exec').namespace_identity(self.user_fd, 'user', item['namespace']['user'])
        b.remaining()
        return context

    def request(self, role, body, *, deadline_ns, timeout, max_bytes):
        b = self.base
        item, primary, result = None, None, None
        started = b.now_ns()
        need(type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= 1
             and type(deadline_ns) is int and started < deadline_ns <= b.PLAN['work_deadline_ns']
             and type(max_bytes) is int and max_bytes == MAX_BODY, 'ARTIFACT_REQUEST_BUDGET')
        until = min(deadline_ns, started + int(timeout * NS), b.CALL_DEADLINE_NS or b.PLAN['work_deadline_ns'])
        need(until - started > RESERVE_NS, 'ARTIFACT_REQUEST_RESERVE')
        retained_start = len(b.OWNED)
        try:
            context = self.check()
            need(role in ROLES and self.sequence < MAX_CALLS and self.retained + MAX_BODY <= MAX_BYTES,
                 'ARTIFACT_REQUEST_CENSUS')
            query(body, self.tx)
            sequence = self.sequence
            self.sequence += 1  # Failed attempts consume their frozen allocation.
            value = {'schema': 'cec-publication-artifact-request-v1', 'sequence': sequence,
                'runtime_plan_sha256': b.PLAN['plan_sha256'], 'tx_id_hex': self.tx, 'role': role,
                'query': body, 'deadline_ns': until, 'max_bytes': MAX_BODY, 'clock': b.clock(),
                'parent': {k: b.process(os.getpid())[k] for k in ('pid', 'start_ticks')},
                'namespace': context['namespace'], 'holder': context['owner']}
            path = b.DIRECTORY / f'artifact-request-{sequence:04}.json'
            raw = b.encoded(value)
            b.new_file(path, raw)
            with b.deadline_scope(until - RESERVE_NS):
                item = b.start_publication_client(f'artifact-{sequence:04}', self.holder, self.net_fd, self.user_fd,
                                                   '--artifact-request', str(path), b.sha(raw))
                response = item['line'].receive(b.remaining(1))
                need(type(response) is dict and set(response) == {'schema', 'sequence', 'input_sha256',
                     'runtime_plan_sha256', 'bytes', 'sha256', 'deadline_ns'}
                     and response['schema'] == 'cec-publication-artifact-response-v1'
                     and response['sequence'] == sequence and type(response['sequence']) is int
                     and response['input_sha256'] == b.sha(raw)
                     and response['runtime_plan_sha256'] == b.PLAN['plan_sha256']
                     and response['deadline_ns'] == until and type(response['bytes']) is int
                     and 0 < response['bytes'] <= MAX_BODY, 'ARTIFACT_RESPONSE_IDENTITY')
                result = b.read(b.DIRECTORY / f'artifact-response-{sequence:04}.raw', MAX_BODY)
                need(len(result) == response['bytes'] and b.sha(result) == response['sha256'], 'ARTIFACT_RESPONSE_PIN')
                need(b.read(path, 65536) == raw, 'ARTIFACT_REQUEST_CHANGED')
                self.retained += len(result)
                self.check()
        except BaseException as error:
            self.failed, primary = True, error
        finally:
            # Failed start_exec may have retained a handle before returning it.
            children = b.OWNED[retained_start:]
            for child_item in children:
                try:
                    if primary is not None:
                        b.send_signal(child_item, signal.SIGKILL)
                    with b.deadline_scope(until):
                        code = b.reap(child_item, until / NS)
                        need(primary is not None or code == 0, 'ARTIFACT_CHILD_EXIT')
                        need(not child_item['line'].raw and not os.read(child_item['line'].reader, 65537),
                             'ARTIFACT_TRAILING_CONTROL')
                except BaseException as error:
                    self.failed = True
                    if primary is None:
                        primary = error
                    else:
                        primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
                finally:
                    for stream in (child_item['stdout'], child_item['stderr'], child_item['child'].stdin, child_item['child'].stdout):
                        if stream is not None and not stream.closed:
                            try:
                                stream.close()
                            except BaseException as error:
                                if primary is None:
                                    primary = error
                                else:
                                    primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
                    if child_item['pidfd'] is not None:
                        fd, child_item['pidfd'] = child_item['pidfd'], None
                        try:
                            os.close(fd)
                        except BaseException as error:
                            if primary is None:
                                primary = error
                            else:
                                primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
            if primary is not None:
                raise primary
        need(result is not None and b.now_ns() < until, 'ARTIFACT_WHOLE_REQUEST_DEADLINE')
        return result
