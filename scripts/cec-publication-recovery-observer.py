#!/usr/bin/env python3
"""Bounded test-only R1 availability composition, never a finality oracle.

Caller contract (no native launcher is provided): authenticate/freeze the run,
profile, config, route/runtime plans, node/transport PID-start-boot identities,
time namespace, seed fixture and this module. Pass held, independently pinned
JSON declaration/source bytes and exact seeded payment/RC/v000 own-vote bytes.
Construct Observer, call pre_release() while delivery is blocked, then call
post_release(authenticated_release) once. The caller authenticates that release
against the retained delivery adapter, unchanged process/routes and each of its
three demonstrated post-readiness failures. A timestamp alone is not evidence.

request(role, query, *, deadline_ns, timeout, max_bytes) is the narrow read-only
namespace transport seam: return at most max_bytes raw HTTP response bytes,
close/reap every owned request, enforce the SAME supplied absolute deadline and
per-call timeout across connect/read, and never log secrets. It must not return
parsed or synthesized responses. It must obey cancellation and the caller's
whole-service watchdog; synchronous Python cannot preempt a malicious callback.
The caller must use its already reviewed namespace/direct request transport.

The unchanged original Experiment.observe executes once with its original
30 rounds/480 calls and separate literal result/counters/raw directory. Its
expected POLL_LIMIT exception is retained in original_error and reported FAIL;
require_original_pass() re-raises that same exception. All other exceptions and
BaseException cancellation propagate unchanged after best-effort fixed-code
recording. Recovery never rewrites the original result. Recovery uses fixed 2s
slots anchored to authenticated actual release, skipping elapsed slots instead
of shifting them, <=31 rounds/496 calls/32MiB, 1s request cap and final 1s
retention reserve inside release+60s and the frozen work deadline. In practice
the retention reserve excludes the final +60s slot. There are no catch-up bursts.

All returned artifacts must match seeded T/RC, the seed own vote and previously
observed bytes; new remote own votes are retained per role. This validates API
identity/bytes, NOT signatures/proofs. Complete T/U/RC/all-vote native validation,
four independent signed replays (observed prefix distinguished from stopped
height), stopped reserve-history/U-only-lock/zero monetary entries, real wallet
export/privacy and whole-tree closure remain mandatory separate caller stages.
No receipt is permitted; twelve fetchable artifacts are not a PC or payment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import types

ORIGINAL_SHA256 = '10bb587e5924850ff0be8c474386c502f797772779828e089fbb8f81edf725cb'
DELIVERY_SHA256 = '448797f0d4097ce42e816ee808f4c073b3a4b30b4dfd08039c4710092f3de8d1'
ROLES = ('v000', 'v001', 'v002', 'v003')
KINDS = ('payment', 'reservation_certificate', 'publish_vote', 'receipt')
NS = 10**9
RESPONSE_LIMIT = 65536
BYTE_LIMIT = 32 * 1024**2
CONTEXT_FIELDS = {'run_id', 'network_id', 'config_hash', 'profile_id', 'manifest_sha256',
                  'source_commit', 'runtime_plan_sha256', 'route_plan_sha256',
                  'seed_state_sha256', 'process_identity_sha256', 'boot_id', 'time_namespace'}


class Failure(Exception):
    """Only fixed public codes; raw responses are retained privately."""


def need(value, code):
    if not value:
        raise Failure(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def parsed(raw):
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Failure('JSON_CONSTANT')))
    except (ValueError, UnicodeError, RecursionError):
        raise Failure('JSON_ENCODING') from None


def hex_digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def integer(value):
    return type(value) is int and 0 < value < 2**64


class PrivateEvidence:
    """Exclusive owner-only directory, bounded create-only no-follow files."""
    def __init__(self, path):
        self.path = Path(path)
        need(self.path.is_absolute() and self.path.parent.resolve(strict=True) == self.path.parent,
             'EVIDENCE_PARENT')
        self.path.mkdir(mode=0o700)
        info = self.path.stat()
        need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
             'PRIVATE_EVIDENCE_MODE')
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def write(self, name, raw):
        need(self.fd is not None, 'EVIDENCE_CLOSED')
        need(type(raw) is bytes and len(raw) <= RESPONSE_LIMIT + 1
             and re.fullmatch('[a-zA-Z0-9_.-]{1,100}', name), 'EVIDENCE_FILE_BOUND')
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=self.fd)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(self.fd)

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


class Scope:
    def __init__(self, owner, name, deadline, calls, byte_limit):
        self.owner, self.name, self.deadline = owner, name, deadline
        self.max_calls, self.max_bytes = calls, byte_limit
        self.api_count = self.api_bytes = self.rounds = 0
        self.sink = PrivateEvidence(owner.directory / name)
        self.budget = self
        self.directory = self.sink.path
        self.run = types.SimpleNamespace(manifest={'validators':
            [{'operator_id': role} for role in ROLES]})
        self.cold = types.SimpleNamespace(write_new=self.write_original)

    def remaining(self):
        remaining = (self.deadline - self.owner.clock()) / NS
        need(remaining > 1, 'OBSERVATION_RETENTION_RESERVE')
        return remaining - 1

    def write_original(self, path, raw):
        need(path.parent == self.directory, 'ORIGINAL_EVIDENCE_PATH')
        self.sink.write(path.name, raw)

    def call_artifact(self, operator, tx, kind):
        need(not self.owner.closed and self.sink.fd is not None, 'EVIDENCE_CLOSED')
        need(tx == self.owner.tx and operator['operator_id'] in ROLES and kind in KINDS,
             'ARTIFACT_QUERY_IDENTITY')
        need(self.api_count < self.max_calls, 'ARTIFACT_CALL_BUDGET')
        # Reserve a complete capped response plus the overflow sentinel before a call.
        need(self.api_bytes + RESPONSE_LIMIT + 1 <= self.max_bytes, 'ARTIFACT_BYTE_BUDGET')
        timeout = min(1.0, self.remaining())
        role = operator['operator_id']
        query = {'operation': 'get_artifact', 'tx_id_hex': tx, 'kind': kind}
        start = self.owner.clock()
        if self.name == 'original' and self.api_count % 16 == 0:
            self.rounds += 1
        self.api_count += 1
        index = self.api_count
        try:
            raw = self.owner.request(role, query, deadline_ns=self.deadline,
                                     timeout=timeout, max_bytes=RESPONSE_LIMIT + 1)
        except BaseException:
            self.owner.best_effort(self.sink, f'call-{index:04}-error.json',
                {'code': 'REQUEST_EXCEPTION', 'role': role, 'kind': kind, 'started_ns': start})
            raise
        need(type(raw) is bytes, 'RAW_RESPONSE_REQUIRED')
        # The seam is required to cap allocation; a violating seam is not trusted.
        self.api_bytes += len(raw)
        self.sink.write(f'call-{index:04}.raw', raw[:RESPONSE_LIMIT + 1])
        self.sink.write(f'call-{index:04}.json', encoded({'role': role, 'kind': kind,
            'started_ns': start, 'finished_ns': self.owner.clock(),
            'deadline_ns': self.deadline, 'response_bytes': len(raw)}))
        need(len(raw) <= RESPONSE_LIMIT and self.api_bytes <= self.max_bytes,
             'ARTIFACT_RESPONSE_BYTES_BOUND')
        need(self.owner.clock() - start <= int(timeout * NS), 'REQUEST_DEADLINE')
        self.remaining()
        artifact = self.owner.original.artifact_response(parsed(raw), tx, kind)
        self.owner.check(role, kind, artifact)
        return artifact

    def census(self):
        self.rounds += 1
        found = {}
        for role in ROLES:
            for kind in KINDS:
                found[(role, kind)] = self.call_artifact({'operator_id': role}, self.owner.tx, kind)
        return found

    def counters(self):
        return {'calls': self.api_count, 'response_bytes': self.api_bytes, 'rounds': self.rounds}


class Observer:
    def __init__(self, original_source, declaration, declaration_sha256, observer_sha256,
                 expected_context, seed, directory, request, *, clock=time.monotonic_ns,
                 sleep=time.sleep):
        need(type(original_source) is bytes and len(original_source) <= RESPONSE_LIMIT
             and sha(original_source) == ORIGINAL_SHA256, 'ORIGINAL_SOURCE_PIN')
        need(type(declaration) is bytes and len(declaration) <= RESPONSE_LIMIT
             and hex_digest(declaration_sha256) and sha(declaration) == declaration_sha256,
             'DECLARATION_PIN')
        value = parsed(declaration)
        need(type(value) is dict and set(value) == {'schema', 'context', 'sources', 'tx_id',
             'seed_sha256', 'pre_deadline_ns', 'release_ns', 'work_deadline_ns'}
             and value['schema'] == 'cec-publication-recovery-input-v1', 'DECLARATION_SCHEMA')
        need(type(expected_context) is dict and set(expected_context) == CONTEXT_FIELDS
             and all(type(v) is str and 0 < len(v) <= 256 for v in expected_context.values())
             and value['context'] == expected_context
             and expected_context['profile_id'] == 'CEC-IRONWOOD-V3', 'FROZEN_CONTEXT')
        need(hex_digest(observer_sha256)
             and sha(Path(__file__).read_bytes()) == observer_sha256
             and value['sources'] == {
             'publication_availability.py': ORIGINAL_SHA256,
             'cec-publication-delivery-adapter.py': DELIVERY_SHA256,
             'cec-publication-recovery-observer.py': observer_sha256}, 'SOURCE_PINS')
        need(hex_digest(value['tx_id']), 'SEEDED_TX_ID')
        need(type(seed) is dict and set(seed) == {'payment', 'reservation_certificate', 'publish_vote'}
             and all(type(v) is bytes and 0 < len(v) <= RESPONSE_LIMIT for v in seed.values())
             and value['seed_sha256'] == {k: sha(v) for k, v in seed.items()}, 'SEEDED_ARTIFACT_PINS')
        need(all(integer(value[k]) for k in ('pre_deadline_ns', 'release_ns', 'work_deadline_ns'))
             and clock() < value['pre_deadline_ns'] < value['release_ns']
             and value['release_ns'] + 60 * NS <= value['work_deadline_ns'], 'FROZEN_DEADLINES')
        self.clock, self.sleep, self.request = clock, sleep, request
        self.value, self.seed, self.tx = value, dict(seed), value['tx_id']
        self.input_sha256 = declaration_sha256
        self.seen, self.scopes = {}, []
        self.state = 'NEW'
        self.closed = False
        self.original_error = None
        self.report = {'schema': 'cec-publication-recovery-result-v1',
            'input_sha256': declaration_sha256, 'scope': 'availability_only_no_finality',
            'pre_release': {'status': 'NOT_RUN'}, 'original': {'status': 'NOT_RUN'},
            'recovery': {'status': 'NOT_RUN'},
            'caller_required': ['native_T_U_RC_all_votes', 'four_signed_replays',
                'stopped_history_U_only_lock_no_monetary_entries', 'real_wallet_privacy',
                'delivery_process_route_continuity', 'whole_tree_closure']}
        # Execute only exact pinned source bytes, never discover a module on disk.
        # __name__ prevents its standalone launcher running; no global env survives.
        self.original = types.ModuleType('held_publication_availability')
        self.original.__file__ = str(Path(__file__).resolve().parents[1] /
                                     'crates/cec-lab/tests/publication_availability.py')
        old_env = os.environ.get('CEC_LAB_REPOSITORY')
        import sys
        old_bytecode = sys.dont_write_bytecode
        try:
            exec(compile(original_source, self.original.__file__, 'exec'), self.original.__dict__)
        finally:
            sys.dont_write_bytecode = old_bytecode
            if old_env is None:
                os.environ.pop('CEC_LAB_REPOSITORY', None)
            else:
                os.environ['CEC_LAB_REPOSITORY'] = old_env
        self.sink = PrivateEvidence(directory)
        self.directory = self.sink.path
        self.sink.write('input.json', declaration)
        self.sink.write('original-source.py', original_source)

    @staticmethod
    def best_effort(sink, name, value):
        try:
            sink.write(name, encoded(value))
        except BaseException:
            # Failure recording must never replace the active exception/cancel.
            pass

    def check(self, role, kind, raw):
        if kind == 'receipt':
            need(raw is None, 'UNEXPECTED_COMPLETE_RECEIPT')
            return
        key = (role, kind)
        need(raw is not None or key not in self.seen, 'RETAINED_ARTIFACT_DISAPPEARED')
        if raw is None:
            return
        if kind in ('payment', 'reservation_certificate') or role == 'v000':
            need(raw == self.seed[kind], 'SEEDED_ARTIFACT_MISMATCH')
        need(key not in self.seen or self.seen[key] == raw, 'RETAINED_ARTIFACT_CHANGED')
        self.seen[key] = raw

    def scope(self, name, deadline, calls, byte_limit):
        need(not self.closed and self.sink.fd is not None, 'EVIDENCE_CLOSED')
        result = Scope(self, name, deadline, calls, byte_limit)
        self.scopes.append(result)
        return result

    def pre_release(self):
        need(not self.closed and self.sink.fd is not None, 'EVIDENCE_CLOSED')
        need(self.state == 'NEW', 'PRE_RELEASE_ORDER')
        self.state = 'PRE_RUNNING'
        scope = self.scope('pre-release', self.value['pre_deadline_ns'], 16, 2 * 1024**2)
        try:
            found = scope.census()
            expected = {(role, kind) for role in ROLES for kind in KINDS
                        if (role == 'v000' and kind != 'receipt')
                        or (role in ('v001', 'v002') and kind == 'payment')}
            need({key for key, raw in found.items() if raw is not None} == expected,
                 'PRE_RELEASE_SEEDED_DISTRIBUTION')
            self.report['pre_release'] = {'status': 'PASS', **scope.counters(),
                'artifacts': 5, 'receipt_absent_on_all_four': True}
            scope.sink.write('result.json', encoded(self.report['pre_release']))
            self.state = 'PRE_DONE'
            return self.report['pre_release'].copy()
        except BaseException:
            self.state = 'FAILED'
            self.best_effort(scope.sink, 'failure.json', {'status': 'FAIL',
                'code': 'PRE_RELEASE_EXCEPTION', **scope.counters()})
            raise

    def post_release(self, authenticated_release):
        need(not self.closed and self.sink.fd is not None, 'EVIDENCE_CLOSED')
        need(self.state == 'PRE_DONE', 'POST_RELEASE_ORDER')
        need(type(authenticated_release) is dict and set(authenticated_release) ==
             {'input_sha256', 'context', 'scheduled_release_ns', 'actual_release_ns', 'evidence_sha256'}
             and authenticated_release['input_sha256'] == self.input_sha256
             and authenticated_release['context'] == self.value['context']
             and authenticated_release['scheduled_release_ns'] == self.value['release_ns']
             and hex_digest(authenticated_release['evidence_sha256']), 'AUTHENTICATED_RELEASE_JOIN')
        released = authenticated_release['actual_release_ns']
        need(integer(released) and self.value['release_ns'] <= released <= self.clock()
             and released + 60 * NS <= self.value['work_deadline_ns'], 'AUTHENTICATED_RELEASE_TIME')
        self.state = 'POST_RUNNING'
        deadline = released + 60 * NS
        original = self.scope('original', deadline, 480, 32 * 1024**2)
        try:
            self.sink.write('authenticated-release.json', encoded(authenticated_release))
            try:
                # Exact reviewed method, not a copied/extended/reimplemented loop.
                literal = self.original.Experiment.observe(original, self.tx)
                original.rounds = literal['rounds']
                self.report['original'] = literal
            except self.original.PublicationFailure as error:
                if error.args != ('PUBLICATION_PROPAGATION_POLL_LIMIT',):
                    raise
                self.original_error = error
                original.rounds = 30
                self.report['original'] = {'status': 'FAIL', 'code': error.args[0],
                                           **original.counters()}
            original.sink.write('result.json', encoded(self.report['original']))
            recovery = self.scope('recovery', deadline, 496, BYTE_LIMIT)
            self.report['recovery'] = self.recover(recovery, released)
            recovery.sink.write('result.json', encoded(self.report['recovery']))
            self.sink.write('result.json', encoded(self.report))
            self.state = 'DONE'
            return parsed(encoded(self.report))
        except BaseException:
            self.state = 'FAILED'
            self.best_effort(self.sink, 'failure.json', {'status': 'FAIL',
                'code': 'POST_RELEASE_EXCEPTION', 'original': self.report['original'],
                'counters': {s.name: s.counters() for s in self.scopes}})
            raise

    def recover(self, scope, released):
        slots = []
        # Start at the first future fixed slot after the original observer.
        first = max(0, (self.clock() - released + 2 * NS - 1) // (2 * NS))
        for slot in range(first, 31):
            target = released + slot * 2 * NS
            if target >= scope.deadline - NS:
                break
            if self.clock() > target:
                continue
            self.sleep(max(0, (target - self.clock()) / NS))
            if self.clock() >= scope.deadline - NS:
                break
            need(self.clock() >= target, 'EARLY_SLOT_WAKE')
            # One round may consume several slots; never backdate or catch up.
            if self.clock() >= target + 2 * NS:
                continue
            slots.append(slot)
            try:
                found = scope.census()
            except Failure as error:
                if error.args[0] not in ('ARTIFACT_CALL_BUDGET', 'ARTIFACT_BYTE_BUDGET',
                                         'OBSERVATION_RETENTION_RESERVE'):
                    raise
                return {'status': 'FAIL', 'code': error.args[0], **scope.counters(), 'slots': slots}
            if sum(raw is not None for raw in found.values()) == 12:
                return {'status': 'PASS', **scope.counters(), 'artifacts': 12,
                    'receipt_absent_on_all_four': True, 'slots': slots,
                    'deadline_ns': scope.deadline, 'observed_ns': self.clock()}
        return {'status': 'FAIL', 'code': 'RECOVERY_WINDOW_EXHAUSTED',
                **scope.counters(), 'slots': slots, 'deadline_ns': scope.deadline}

    def require_original_pass(self):
        if self.original_error is not None:
            raise self.original_error
        need(self.report['original'].get('status') == 'PASS', 'ORIGINAL_NOT_PASS')

    def close(self):
        # Revoke work before any fallible descriptor close, even on NEW.
        self.closed = True
        self.state = 'CLOSED'
        errors = []
        for sink in [*(scope.sink for scope in self.scopes), self.sink]:
            try:
                sink.close()
            except BaseException as error:
                errors.append(error)
        if errors:
            errors[0].cec_secondary_errors = errors[1:]
            raise errors[0]

    def __enter__(self):
        need(not self.closed and self.sink.fd is not None, 'EVIDENCE_CLOSED')
        return self

    def __exit__(self, kind, error, traceback):
        try:
            self.close()
        except BaseException as secondary:
            if error is None:
                raise
            error.cec_secondary_errors = [*getattr(error, 'cec_secondary_errors', []), secondary]
        return False
