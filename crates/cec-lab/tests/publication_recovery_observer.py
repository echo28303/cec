#!/usr/bin/env python3
"""Public synthetic component fixtures; no native crypto/network or A4 credit.

The real, hash-pinned unchanged original observe method runs in these tests.
Only its sleep clock and the documented request seam are deterministic fixtures.
PrivateEvidence performs actual bounded exclusive disk writes; no native state.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'scripts/cec-publication-recovery-observer.py'
spec = importlib.util.spec_from_file_location('recovery_observer', SOURCE)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
ORIGINAL = (ROOT / 'crates/cec-lab/tests/publication_availability.py').read_bytes()
SOURCE_SHA = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
TEST_METRICS = {'request_calls': 0, 'original_invocations': 0, 'native_runs': 0,
                'owned_child_processes': 0}


class Clock:
    def __init__(self):
        self.now = 10 * M.NS
    def __call__(self):
        return self.now
    def sleep(self, seconds):
        self.now += round(seconds * M.NS)


class Fixture:
    def __init__(self, base, *, declaration_edit=None, context_edit=None, source=ORIGINAL):
        self.clock = Clock()
        self.release = 30 * M.NS
        self.context = {k: 'public-synthetic-' + k for k in M.CONTEXT_FIELDS}
        self.context['profile_id'] = 'CEC-IRONWOOD-V3'
        self.seed = {'payment': b'PUBLIC SYNTHETIC T', 'reservation_certificate': b'PUBLIC SYNTHETIC RC',
                     'publish_vote': b'PUBLIC SYNTHETIC v000 VOTE'}
        self.value = {'schema': 'cec-publication-recovery-input-v1', 'context': self.context,
            'sources': {'publication_availability.py': M.ORIGINAL_SHA256,
                'cec-publication-delivery-adapter.py': M.DELIVERY_SHA256,
                'cec-publication-recovery-observer.py': SOURCE_SHA}, 'tx_id': 'ab' * 32,
            'seed_sha256': {k: M.sha(v) for k, v in self.seed.items()},
            'pre_deadline_ns': 25 * M.NS, 'release_ns': self.release, 'work_deadline_ns': 100 * M.NS}
        if declaration_edit:
            declaration_edit(self.value)
        self.raw = M.encoded(self.value)
        expected = dict(self.context)
        if context_edit:
            context_edit(expected)
        self.calls = []
        self.transform = None
        self.ready_at = self.release
        self.role_ready = {}
        self.raise_error = None
        self.latency = 0
        self.observer = M.Observer(source, self.raw, M.sha(self.raw), SOURCE_SHA, expected,
            self.seed, base / 'observation', self.request, clock=self.clock, sleep=self.clock.sleep)
        # Explicitly test-only clock replacement; production source/code is unchanged.
        self.observer.original.time = types.SimpleNamespace(sleep=self.clock.sleep)

    def request(self, role, query, *, deadline_ns, timeout, max_bytes):
        TEST_METRICS['request_calls'] += 1
        self.calls.append((self.clock(), role, query.copy(), deadline_ns, timeout, max_bytes))
        if self.raise_error is not None:
            raise self.raise_error
        self.clock.now += self.latency
        kind = query['kind']
        ready = self.clock() >= self.role_ready.get((role, kind), self.ready_at)
        seeded = (role == 'v000' and kind != 'receipt') or (
            role in ('v001', 'v002') and kind == 'payment')
        artifact = None
        if kind != 'receipt' and (seeded or ready):
            artifact = self.seed.get(kind) if kind != 'publish_vote' or role == 'v000' else (
                'PUBLIC SYNTHETIC ' + role + ' VOTE').encode()
        value = {'ok': False, 'code': 'NOT_FOUND', 'data': None} if artifact is None else {
            'ok': True, 'code': None, 'data': {'tx_id_hex': query['tx_id_hex'], 'kind': kind,
                'artifact_b64': base64.b64encode(artifact).decode()}}
        raw = M.encoded(value)
        return self.transform(role, kind, raw) if self.transform else raw

    def authenticate(self):
        return {'input_sha256': M.sha(self.raw), 'context': self.context,
            'scheduled_release_ns': self.release, 'actual_release_ns': self.release,
            'evidence_sha256': 'cd' * 32}

    def post(self):
        self.clock.now = self.release
        if self.observer.state == 'PRE_DONE':
            TEST_METRICS['original_invocations'] += 1
        return self.observer.post_release(self.authenticate())


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cec-public-recovery-')
        self.base = Path(self.tmp.name)
        self.fixtures = []

    def tearDown(self):
        for fixture in self.fixtures:
            fixture.observer.close()
        self.tmp.cleanup()

    def fixture(self, **kwargs):
        directory = self.base / str(len(self.fixtures))
        directory.mkdir(mode=0o700)
        fixture = Fixture(directory, **kwargs)
        self.fixtures.append(fixture)
        return fixture

    def assertCode(self, code, operation):
        with self.assertRaises(M.Failure) as caught:
            operation()
        self.assertEqual(caught.exception.args, (code,))

    def test_closed_new_observer_rejects_before_scope_or_request(self):
        f = self.fixture()
        f.observer.close()
        before = sorted(str(p.relative_to(f.observer.directory)) for p in f.observer.directory.rglob('*'))
        self.assertCode('EVIDENCE_CLOSED', f.observer.pre_release)
        self.assertCode('EVIDENCE_CLOSED', f.observer.__enter__)
        self.assertEqual(f.calls, [])
        self.assertEqual(f.observer.state, 'CLOSED')
        self.assertEqual(before, sorted(str(p.relative_to(f.observer.directory)) for p in f.observer.directory.rglob('*')))

    def test_close_failure_revokes_work_before_descriptor_close(self):
        f = self.fixture()
        original = f.observer.sink.close
        error = OSError('PUBLIC_CLOSE_FAILURE')
        def fail():
            self.assertTrue(f.observer.closed)
            self.assertEqual(f.observer.state, 'CLOSED')
            raise error
        f.observer.sink.close = fail
        try:
            with self.assertRaises(OSError) as caught:
                f.observer.close()
            self.assertIs(caught.exception, error)
            self.assertCode('EVIDENCE_CLOSED', f.observer.pre_release)
            self.assertCode('EVIDENCE_CLOSED', lambda: f.observer.post_release({}))
            self.assertEqual(f.calls, [])
        finally:
            f.observer.sink.close = original
            f.observer.close()

    def test_closed_existing_scope_cannot_request(self):
        f = self.fixture()
        scope = f.observer.scope('held', 90 * M.NS, 16, M.BYTE_LIMIT)
        f.observer.close()
        self.assertCode('EVIDENCE_CLOSED', scope.census)
        self.assertEqual(f.calls, [])

    def test_exact_prefix_and_separate_original_recovery_pass(self):
        f = self.fixture()
        before = f.observer.pre_release()
        self.assertEqual((before['calls'], before['artifacts']), (16, 5))
        result = f.post()
        self.assertEqual(result['original'], {'status': 'PASS', 'rounds': 1, 'artifacts': 12,
            'receipt_absent_on_all_four': True, 'calls': 16,
            'response_bytes': f.observer.scopes[1].api_bytes})
        self.assertEqual(result['recovery']['status'], 'PASS')
        self.assertEqual(result['recovery']['calls'], 16)
        self.assertEqual(len(f.observer.seen), 12)
        self.assertEqual(result['scope'], 'availability_only_no_finality')
        f.observer.require_original_pass()
        post_calls = f.calls[16:]
        self.assertEqual({row[3] for row in post_calls}, {90 * M.NS})
        self.assertTrue(all(row[4] <= 1 and row[5] == 65537 for row in f.calls))
        for scope in f.observer.scopes:
            self.assertEqual(os.stat(scope.directory).st_mode & 0o777, 0o700)
            self.assertTrue(all(os.stat(path).st_mode & 0o777 == 0o600
                                for path in scope.directory.iterdir()))
        literal = json.loads((f.observer.directory / 'original/result.json').read_bytes())
        self.assertEqual(literal, result['original'])
        self.assertNotIn('status', result)  # no umbrella PASS hiding original failure

    def test_original_fail_late_pass_remain_separate(self):
        f = self.fixture()
        f.ready_at = f.release + 32 * M.NS
        f.observer.pre_release()
        result = f.post()
        self.assertEqual(result['original']['status'], 'FAIL')
        self.assertEqual(result['original']['calls'], 480)
        self.assertEqual(result['original']['rounds'], 30)
        self.assertEqual(result['recovery']['status'], 'PASS')
        self.assertEqual(result['recovery']['observed_ns'], f.release + 32 * M.NS)
        self.assertEqual(result['recovery']['slots'], list(range(4, 17)))
        with self.assertRaises(f.observer.original.PublicationFailure) as error:
            f.observer.require_original_pass()
        self.assertIs(error.exception, f.observer.original_error)
        self.assertEqual(json.loads((f.observer.directory / 'original/result.json').read_bytes()),
                         result['original'])

    def test_no_availability_window_exhaustion_fixed_slots(self):
        f = self.fixture()
        f.ready_at = f.release + 100 * M.NS
        f.observer.pre_release()
        result = f.post()
        self.assertEqual(result['recovery']['status'], 'FAIL')
        self.assertEqual(result['recovery']['code'], 'RECOVERY_WINDOW_EXHAUSTED')
        self.assertEqual(result['recovery']['slots'], list(range(4, 30)))
        self.assertEqual(result['recovery']['calls'], 416)
        self.assertLessEqual(result['recovery']['rounds'], 31)
        self.assertLessEqual(result['recovery']['response_bytes'], 32 * 1024**2)
        self.assertTrue(all(row[0] < 89 * M.NS for row in f.calls))

    def test_out_of_order_artifact_arrivals_consistent(self):
        f = self.fixture()
        for i, role in enumerate(reversed(M.ROLES)):
            f.role_ready[role, 'reservation_certificate'] = f.release + (i + 1) * M.NS
            f.role_ready[role, 'publish_vote'] = f.release + (4 - i) * M.NS
        f.observer.pre_release()
        result = f.post()
        self.assertEqual(result['original']['status'], 'PASS')
        self.assertGreater(result['original']['rounds'], 1)

    def test_prefix_missing_or_extra_artifact(self):
        for mode in ('missing', 'extra'):
            f = self.fixture()
            def mutate(role, kind, raw):
                if role == ('v001' if mode == 'missing' else 'v003') and kind == 'payment':
                    if mode == 'missing':
                        return M.encoded({'ok': False, 'code': 'NOT_FOUND', 'data': None})
                    return M.encoded({'ok': True, 'code': None, 'data': {'tx_id_hex': f.value['tx_id'],
                        'kind': kind, 'artifact_b64': base64.b64encode(f.seed[kind]).decode()}})
                return raw
            f.transform = mutate
            self.assertCode('PRE_RELEASE_SEEDED_DISTRIBUTION', f.observer.pre_release)

    def test_mismatched_payment_and_rc_bytes(self):
        for kind in ('payment', 'reservation_certificate'):
            f = self.fixture()
            def mutate(role, observed_kind, raw):
                value = json.loads(raw)
                if observed_kind == kind and value['ok']:
                    value['data']['artifact_b64'] = base64.b64encode(b'WRONG').decode()
                return M.encoded(value)
            f.transform = mutate
            self.assertCode('SEEDED_ARTIFACT_MISMATCH', f.observer.pre_release)

    def test_unexpected_receipt_fails_prefix(self):
        f = self.fixture()
        f.transform = lambda role, kind, raw: M.encoded({'ok': True, 'code': None, 'data': {
            'tx_id_hex': f.value['tx_id'], 'kind': kind, 'artifact_b64': 'WA=='}}) if kind == 'receipt' else raw
        self.assertCode('UNEXPECTED_COMPLETE_RECEIPT', f.observer.pre_release)

    def test_original_unexpected_receipt_preserves_exception(self):
        f = self.fixture()
        f.observer.pre_release()
        f.transform = lambda role, kind, raw: M.encoded({'ok': True, 'code': None, 'data': {
            'tx_id_hex': f.value['tx_id'], 'kind': kind, 'artifact_b64': 'WA=='}}) if kind == 'receipt' else raw
        self.assertCode('UNEXPECTED_COMPLETE_RECEIPT', f.post)
        self.assertFalse((f.observer.directory / 'recovery').exists())
        self.assertEqual(f.observer.scopes[1].rounds, 1)

    def test_api_identity_and_duplicate_json_rejected(self):
        for mutation in ('identity', 'duplicate'):
            f = self.fixture()
            def mutate(role, kind, raw):
                if mutation == 'duplicate':
                    return b'{"ok":false,"ok":false,"code":"NOT_FOUND","data":null}'
                value = json.loads(raw)
                value['data']['kind'] = 'receipt'
                return M.encoded(value)
            f.transform = mutate
            if mutation == 'duplicate':
                self.assertCode('DUPLICATE_JSON_KEY', f.observer.pre_release)
            else:
                with self.assertRaises(f.observer.original.PublicationFailure) as caught:
                    f.observer.pre_release()
                self.assertEqual(caught.exception.args, ('ARTIFACT_RESPONSE_IDENTITY',))

    def test_response_bound_retains_overflow_sentinel(self):
        f = self.fixture()
        f.transform = lambda *args: b'x' * 65537
        self.assertCode('ARTIFACT_RESPONSE_BYTES_BOUND', f.observer.pre_release)
        self.assertEqual((f.observer.directory / 'pre-release/call-0001.raw').stat().st_size, 65537)

    def test_slow_call_fails_one_second_cap(self):
        f = self.fixture()
        f.latency = M.NS + 1
        self.assertCode('REQUEST_DEADLINE', f.observer.pre_release)
        self.assertEqual(len(f.calls), 1)

    def test_pre_deadline_reserves_retention(self):
        f = self.fixture()
        f.clock.now = 24 * M.NS
        self.assertCode('OBSERVATION_RETENTION_RESERVE', f.observer.pre_release)
        self.assertEqual(f.calls, [])

    def test_exhausted_call_and_byte_budgets_make_no_request(self):
        for limit in ('call', 'byte'):
            f = self.fixture()
            scope = f.observer.scope('bounded', 25 * M.NS, 16, 2 * 1024**2)
            if limit == 'call':
                scope.api_count = 16
                code = 'ARTIFACT_CALL_BUDGET'
            else:
                scope.api_bytes = scope.max_bytes - 65536
                code = 'ARTIFACT_BYTE_BUDGET'
            self.assertCode(code, lambda: scope.call_artifact({'operator_id': 'v000'}, f.value['tx_id'], 'payment'))
            self.assertEqual(f.calls, [])

    def test_recovery_budget_exhaustion_is_separate_fail(self):
        f = self.fixture()
        scope = f.observer.scope('bounded-recovery', 90 * M.NS, 0, M.BYTE_LIMIT)
        f.clock.now = f.release
        result = f.observer.recover(scope, f.release)
        self.assertEqual(result['code'], 'ARTIFACT_CALL_BUDGET')
        self.assertEqual(result['calls'], 0)

    def test_late_slot_wake_skips_no_catchup(self):
        f = self.fixture()
        f.ready_at = 200 * M.NS
        scope = f.observer.scope('slow-recovery', 90 * M.NS, 496, M.BYTE_LIMIT)
        f.clock.now = f.release
        def oversleep(seconds):
            f.clock.sleep(seconds + 3)
        f.observer.sleep = oversleep
        result = f.observer.recover(scope, f.release)
        self.assertEqual(result['calls'], 0)
        self.assertEqual(result['code'], 'RECOVERY_WINDOW_EXHAUSTED')

    def test_retained_artifact_disappearance_or_change(self):
        for artifact in (None, b'CHANGED REMOTE VOTE'):
            f = self.fixture()
            f.observer.check('v001', 'publish_vote', b'PUBLIC SYNTHETIC VOTE')
            self.assertCode('RETAINED_ARTIFACT_DISAPPEARED' if artifact is None else
                            'RETAINED_ARTIFACT_CHANGED',
                            lambda: f.observer.check('v001', 'publish_vote', artifact))

    def test_frozen_declaration_sources_context_and_seed(self):
        cases = [({'declaration_edit': lambda v: v['sources'].update({'publication_availability.py': '00' * 32})}, 'SOURCE_PINS'),
            ({'context_edit': lambda c: c.update(run_id='other')}, 'FROZEN_CONTEXT'),
            ({'declaration_edit': lambda v: v['seed_sha256'].update(payment='00' * 32)}, 'SEEDED_ARTIFACT_PINS'),
            ({'declaration_edit': lambda v: v.update(release_ns=True)}, 'FROZEN_DEADLINES'),
            ({'source': ORIGINAL + b'\n'}, 'ORIGINAL_SOURCE_PIN')]
        for kwargs, code in cases:
            with tempfile.TemporaryDirectory(dir=self.base) as directory:
                self.assertCode(code, lambda: Fixture(Path(directory), **kwargs))

    def test_release_requires_prefix_and_authenticated_context(self):
        f = self.fixture()
        self.assertCode('POST_RELEASE_ORDER', lambda: f.observer.post_release(f.authenticate()))
        f.observer.pre_release()
        release = f.authenticate()
        self.assertCode('AUTHENTICATED_RELEASE_TIME', lambda: f.observer.post_release(release))
        f.clock.now = f.release
        release['context'] = dict(f.context, run_id='different')
        self.assertCode('AUTHENTICATED_RELEASE_JOIN', lambda: f.observer.post_release(release))

    def test_no_repeated_prefix_or_post(self):
        f = self.fixture()
        f.observer.pre_release()
        self.assertCode('PRE_RELEASE_ORDER', f.observer.pre_release)
        f.post()
        self.assertCode('POST_RELEASE_ORDER', f.post)

    def test_original_cancellation_exception_identity_and_private_record(self):
        for error in (KeyboardInterrupt(), SystemExit(19), RuntimeError('PRIVATE DO NOT LOG')):
            f = self.fixture()
            f.observer.pre_release()
            f.raise_error = error
            try:
                f.post()
            except BaseException as caught:
                self.assertIs(caught, error)
            else:
                self.fail('cancel swallowed')
            failure = (f.observer.directory / 'failure.json').read_bytes()
            self.assertNotIn(b'PRIVATE DO NOT LOG', failure)
            self.assertFalse((f.observer.directory / 'recovery').exists())

    def test_evidence_exclusive_no_overwrite(self):
        f = self.fixture()
        self.assertRaises(FileExistsError, f.observer.sink.write, 'input.json', b'overwrite')
        self.assertEqual((f.observer.directory / 'input.json').read_bytes(), f.raw)

    def test_cancellation_preserved_when_close_fails(self):
        f = self.fixture()
        error = KeyboardInterrupt()
        original_close = f.observer.sink.close
        secondary = OSError('PUBLIC synthetic close error')
        def failed_close():
            original_close()
            raise secondary
        f.observer.sink.close = failed_close
        try:
            with f.observer:
                raise error
        except BaseException as caught:
            self.assertIs(caught, error)
            self.assertEqual(caught.cec_secondary_errors, [secondary])
        else:
            self.fail('cancel swallowed')
        finally:
            f.observer.sink.close = original_close

    def test_recovery_time_and_byte_budget_exhaustion(self):
        for mode in ('bytes', 'time'):
            f = self.fixture()
            scope = f.observer.scope('recovery-bounds', 90 * M.NS, 496, M.BYTE_LIMIT)
            f.clock.now = f.release if mode == 'bytes' else 88 * M.NS
            if mode == 'bytes':
                scope.api_bytes = M.BYTE_LIMIT - 65536
            else:
                f.latency = M.NS
                f.ready_at = 200 * M.NS
            result = f.observer.recover(scope, f.release)
            self.assertEqual(result['status'], 'FAIL')
            self.assertEqual(result['code'], 'ARTIFACT_BYTE_BUDGET' if mode == 'bytes'
                             else 'OBSERVATION_RETENTION_RESERVE')
            self.assertEqual(result['calls'], 0 if mode == 'bytes' else 1)

    def test_request_exception_and_failure_record_error_does_not_mask(self):
        f = self.fixture()
        error = RuntimeError('PRIVATE')
        f.raise_error = error
        original = f.observer.best_effort
        # Actual writer failure occurs under the real best-effort handler.
        sink = M.PrivateEvidence(self.base / 'failure-sink')
        sink.close()
        self.assertCode('EVIDENCE_CLOSED', lambda: sink.write('failure.json', b'FIXED'))
        original(sink, 'failure.json', {'code': 'FIXED'})
        self.assertFalse((ROOT / 'failure.json').exists())
        self.assertFalse((sink.path / 'failure.json').exists())
        with self.assertRaises(RuntimeError) as caught:
            f.observer.pre_release()
        self.assertIs(caught.exception, error)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    children_path = Path(f'/proc/self/task/{os.getpid()}/children')
    children = children_path.read_text().strip()
    print(json.dumps({'schema': 'cec-recovery-observer-public-tests-v1', 'tests': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), **TEST_METRICS,
        'direct_children': children, 'pid': os.getpid(),
        'start_ticks': Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19],
        'cgroup': Path('/proc/self/cgroup').read_text().strip(),
        'original_sha256': M.sha(ORIGINAL), 'observer_sha256': SOURCE_SHA,
        'test_sha256': M.sha(Path(__file__).read_bytes()),
        'clock_request_scope': 'public deterministic seams; actual unchanged original observe code'}), flush=True)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not children else 1)
