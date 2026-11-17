"""Controller evidence regression; no native/Core/provider services."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace


spec = importlib.util.spec_from_file_location('s18_controller',
    Path(__file__).with_name('swaps-s18.py'))
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class TimingEvents(unittest.TestCase):
    def test_successive_and_failed_phases_preserve_prior_evidence(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-timing-') as name:
            root = Path(name)
            original = b'original stopped-run timing evidence'
            (root / 'phase-timings.json').write_bytes(original)
            journey = controller.Journey.__new__(controller.Journey)
            journey.timings = []
            with patch.object(controller, 'ROOT', root):
                self.assertEqual(journey.timed('first', lambda: 7), 7)
                self.assertEqual(journey.timed('second', lambda: 8), 8)
                def failure():
                    raise ValueError('original phase failure')
                with self.assertRaisesRegex(ValueError, 'original phase failure'):
                    journey.timed('failed', failure)
            events = [json.loads(row) for row in (root / 'phase-timings.jsonl').read_bytes().splitlines()]
            self.assertEqual([(r['name'], r['result']) for r in events],
                [('first', 'PASS'), ('second', 'PASS'), ('failed', 'FAIL')])
            self.assertEqual(events, journey.timings)
            self.assertTrue(all(r['ended_monotonic_ns'] >= r['started_monotonic_ns'] for r in events))
            self.assertEqual((root / 'phase-timings.json').read_bytes(), original)
            self.assertEqual(stat.S_IMODE((root / 'phase-timings.jsonl').stat().st_mode), 0o600)

    def test_symlink_cannot_redirect_timing_appends(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-timing-') as name:
            root = Path(name)
            target = root / 'retained'
            target.write_bytes(b'unchanged')
            (root / 'phase-timings.jsonl').symlink_to(target)
            journey = controller.Journey.__new__(controller.Journey)
            journey.timings = []
            with patch.object(controller, 'ROOT', root), self.assertRaises(OSError):
                journey.timed('refuse-alias', lambda: None)
            self.assertEqual(target.read_bytes(), b'unchanged')


class EmptyRetainedActorLogs(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='s18-empty-retained-log-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.name='captures/s18-resident-bob-20/stderr'
        self.path=self.root/self.name;self.path.parent.mkdir(parents=True);self.path.touch(mode=0o600)
        self.empty=hashlib.sha256(b'').hexdigest()
        patcher=patch.object(controller,'ROOT',self.root);patcher.start();self.addCleanup(patcher.stop)

    def test_real_empty_actor_stderr_matches_pin_without_mutating_file(self):
        before=self.path.stat()
        self.assertEqual(controller.retained_data_sha256(self.name,self.empty),self.empty)
        after=self.path.stat()
        self.assertEqual((before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns),
                         (after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns))
        self.assertEqual(self.path.read_bytes(),b'')
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_FILE'):controller.authority._raw(self.path)

    def test_empty_control_alias_nonprivate_linked_and_nonempty_wrong_hash_refuse(self):
        control=self.root/'controller-parent.json';control.touch(mode=0o600)
        with self.assertRaisesRegex(RuntimeError,'EMPTY_ACTOR_STDERR_ONLY'):
            controller.retained_data_sha256('controller-parent.json',self.empty)
        with self.assertRaisesRegex(RuntimeError,'EMPTY_ACTOR_STDERR_ONLY'):
            controller.retained_data_sha256('captures/s18-resident-bob-21/stderr',self.empty)
        with self.assertRaisesRegex(RuntimeError,'CANONICAL_RETAINED_DATA'):
            controller.retained_data_sha256('captures/./s18-resident-bob-20/stderr',self.empty)
        self.path.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_EMPTY_STDERR'):controller.retained_data_sha256(self.name,self.empty)
        self.path.chmod(0o600)
        linked=self.root/'linked-log';os.link(self.path,linked)
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_EMPTY_STDERR'):controller.retained_data_sha256(self.name,self.empty)
        linked.unlink();self.path.write_bytes(b'actual nonempty stderr')
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_EMPTY_STDERR'):controller.retained_data_sha256(self.name,self.empty)
        wrong='f'*64
        self.assertNotEqual(controller.retained_data_sha256(self.name,wrong),wrong)
        self.path.unlink();self.path.symlink_to(control)
        with self.assertRaisesRegex(RuntimeError,'EMPTY_ACTOR_STDERR_ONLY'):controller.retained_data_sha256(self.name,self.empty)


class StoppedCutRepresentation(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='s18-stopped-cut-size-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'r3';self.folder=self.root/'live-continuations';self.folder.mkdir(parents=True)
        for item in (patch.object(controller,'ROOT',self.root),patch.object(controller.roots,'R3',self.root)):
            item.start();self.addCleanup(item.stop)
        self.path=self.folder/'stopped-cut-0036.json'

    def put(self,raw):
        self.path.write_bytes(raw);self.path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def test_actual_observed_size_uses_only_stopped_cut_reader_and_original_authority_bound_stays(self):
        size=5689926
        raw=b'{"metadata_representation":"'+b'x'*(size-len(b'{"metadata_representation":""}'))+b'"}'
        pin=self.put(raw)
        self.assertEqual(self.path.stat().st_size,size)
        value,digest=controller.read_stopped_cut(self.path,pin)
        self.assertEqual(digest,pin);self.assertEqual(len(value['metadata_representation']),size-len(b'{"metadata_representation":""}'))
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_FILE'):controller.authority.read(self.path,pin,strict=True)
        self.assertLess(21087,controller.S18_STOPPED_METADATA_MAX_ENTRIES)
        self.assertEqual(controller.S18_STOPPED_METADATA_MAX_ENTRIES,32768)

    def test_hash_scope_duplicate_and_byte_bounds_still_refuse(self):
        pin=self.put(b'{"schema":"public stopped metadata"}')
        with self.assertRaisesRegex(RuntimeError,'STOPPED_CUT_HASH'):controller.read_stopped_cut(self.path,'0'*64)
        control=self.root/'controller-parent.json';control.write_bytes(self.path.read_bytes());control.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError,'EXACT_STOPPED_CUT_READER'):controller.read_stopped_cut(control,pin)
        pin=self.put(b'{"repeated":1,"repeated":2}')
        with self.assertRaisesRegex(RuntimeError,'DUPLICATE_FIELD'):controller.read_stopped_cut(self.path,pin)
        pin=self.put(b'{}'+b' '*(controller.S18_STOPPED_CUT_MAX_BYTES-1))
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_FILE'):controller.read_stopped_cut(self.path,pin)


class FreshAttempts(unittest.TestCase):
    def fixture(self, directory):
        root = directory / 'r2'; authority = directory / 'fresh-attempts'
        authority.mkdir(mode=0o700); (directory / 'r1').mkdir(mode=0o700)
        (directory / 'r1/retained').write_bytes(b'original unchanged state')
        grant = dict(schema='cec-swaps-s18-fresh-attempt-authorization-v1',
            authority_message='I authorize 5 more attempts and a new deadline if needed.',
            root_parent=str(directory), attempt_roots=[str(directory / f'r{n}') for n in range(2, 7)],
            maximum_attempts=5, budget_seconds=28800, cleanup_reserve_seconds=1800,
            preserved_root=str(directory / 'r1'),
            preserved_files_sha256={'retained':hashlib.sha256(b'original unchanged state').hexdigest()})
        raw = controller.base.encoded(grant)
        (authority / 'authorization-0001.json').write_bytes(raw)
        (authority / 'authorization-0001.json').chmod(0o600)
        return root, authority, hashlib.sha256(raw).hexdigest()

    def prepare(self, root):
        root.mkdir(mode=0o700)
        for leaf in ('offline-validation.json', 'artifact-bindings.json'):
            (root / leaf).write_bytes(b'{}')

    def test_five_fresh_attempts_share_one_nonrenewing_window_and_preserve_r1(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-fresh-') as name:
            directory = Path(name); root, authority, pin = self.fixture(directory)
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'FRESH_AUTHORITY_SHA256', pin):
                self.assertIsNone(controller.fresh_attempt_binding())
                self.assertFalse((authority / 'window-0001.json').exists())
                self.prepare(root); first = controller.fresh_attempt_binding(activate=True)
                original_window = (authority / 'window-0001.json').read_bytes()
                with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_FRESH_ATTEMPT'):
                    controller.fresh_attempt_binding(activate=True)
            for ordinal in range(2, 6):
                previous = directory / f'r{ordinal}'
                (previous / 'cleanup.json').write_bytes(controller.base.encoded(dict(
                    native_stop_complete=True, owned_children=[dict(actual_exit=0, actual_signal=None)])))
                root = directory / f'r{ordinal+1}'; self.prepare(root)
                with patch.object(controller, 'ROOT', root), patch.object(controller, 'FRESH_AUTHORITY_SHA256', pin):
                    current = controller.fresh_attempt_binding(activate=True)
                    self.assertEqual(current['deadline_monotonic_ns'], first['deadline_monotonic_ns'])
                    self.assertEqual(current['ordinal'], ordinal)
            self.assertEqual((authority / 'window-0001.json').read_bytes(), original_window)
            self.assertEqual((directory / 'r1/retained').read_bytes(), b'original unchanged state')
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'FRESH_AUTHORITY_SHA256', pin), \
                    self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_FRESH_ATTEMPT'):
                controller.fresh_attempt_binding(activate=True)

    def test_changed_authority_retained_state_and_expired_window_refuse(self):
        for changed in ('authority', 'retained', 'expired', 'renewed'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(prefix='cec-s18-fresh-') as name:
                directory = Path(name); root, authority, pin = self.fixture(directory)
                with patch.object(controller, 'ROOT', root), patch.object(controller, 'FRESH_AUTHORITY_SHA256', pin):
                    if changed == 'authority':
                        (authority / 'authorization-0001.json').write_bytes(b'{}')
                    elif changed == 'retained':
                        (directory / 'r1/retained').write_bytes(b'changed')
                    else:
                        self.prepare(root); first = controller.fresh_attempt_binding(activate=True)
                        (root / 'cleanup.json').write_bytes(controller.base.encoded(dict(
                            native_stop_complete=True, owned_children=[])))
                        if changed == 'renewed':
                            path = authority / 'window-0001.json'
                            window = json.loads(path.read_bytes())
                            for field in ('started_monotonic_ns', 'work_deadline_monotonic_ns', 'deadline_monotonic_ns'):
                                window[field] += 60 * 10**9
                            window['started_unix_seconds'] += 60
                            path.write_bytes(controller.base.encoded(window))
                        now = first['work_deadline_monotonic_ns'] if changed == 'expired' else time.monotonic_ns()
                        with patch.object(controller, 'ROOT', directory / 'r3'), \
                                patch.object(controller.time, 'monotonic_ns', return_value=now), \
                                self.assertRaisesRegex(RuntimeError,
                                    'FRESH_SHARED_WINDOW' if changed == 'expired' else 'FRESH_WINDOW_PREVIOUS_PIN'):
                            controller.fresh_attempt_binding()
                        continue
                    with self.assertRaises(RuntimeError):
                        controller.fresh_attempt_binding()
                    self.assertFalse((authority / 'window-0001.json').exists())

    def test_held_subflow_clips_readiness_and_phase_deadlines_and_restores_after_error(self):
        journey = controller.Journey.__new__(controller.Journey)
        now = time.monotonic_ns(); parent = now + 1000 * 10**9; hold = now + 600 * 10**9
        journey.capture = SimpleNamespace(deadline_ns=parent); journey.recovery_deadline_ns = parent
        with self.assertRaisesRegex(ValueError, 'original phase failure'):
            with journey.held_phase_deadline(hold):
                self.assertEqual(journey.capture.deadline_ns, hold)
                self.assertEqual(journey.recovery_deadline_ns, hold)
                with self.assertRaisesRegex(RuntimeError, 'HELD_PHASE_ORIGINAL_DEADLINE'):
                    with journey.held_phase_deadline(parent):
                        pass
                raise ValueError('original phase failure')
        self.assertEqual(journey.capture.deadline_ns, parent)
        self.assertEqual(journey.recovery_deadline_ns, parent)


class ResidentCleanup(unittest.TestCase):
    def test_stop_serializes_after_inflight_query_and_blocks_later_requests(self):
        journey = controller.Journey.__new__(controller.Journey)
        journey.resident_locks = {2: threading.Lock()}
        journey.stopping = threading.Event()
        entered, release, stop_started = threading.Event(), threading.Event(), threading.Event()
        calls = []
        def request(n, label, action, **fields):
            calls.append(action)
            if action == 'query':
                entered.set()
                self.assertTrue(release.wait(2))
            return action
        def stop():
            stop_started.set()
            return journey.resident(2, 'cleanup', 'stop')
        with patch.object(journey, 'resident_request', side_effect=request), \
                controller.concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            query = pool.submit(journey.resident, 2, 'original-query', 'query')
            self.assertTrue(entered.wait(2))
            journey.stopping.set()
            stopped = pool.submit(stop)
            self.assertTrue(stop_started.wait(2))
            self.assertEqual(calls, ['query'])
            release.set()
            self.assertEqual(query.result(timeout=2), 'query')
            self.assertEqual(stopped.result(timeout=2), 'stop')
            with self.assertRaisesRegex(RuntimeError, 'STOPPING_NO_NEW_REQUEST'):
                journey.resident(2, 'next-query', 'query')
            self.assertEqual(calls, ['query', 'stop'])

    def test_shutdown_joins_existing_read_before_stop_without_rewriting_or_reusing_inbox(self):
        with tempfile.TemporaryDirectory(prefix='s18-pending-drain-') as name:
            root=Path(name);directory=root/'resident-1'
            (directory/'inbox').mkdir(parents=True);(directory/'results').mkdir()
            inbox=directory/'inbox/000073.json'
            inbox.write_bytes(controller.base.encoded(dict(schema='cec-swaps-s18-resident-request-v1',sequence=73,
                label='original-read',action='query',original_label='native-claim')))
            original=inbox.read_bytes();future=controller.concurrent.futures.Future()
            journey=controller.Journey.__new__(controller.Journey)
            deadline=time.monotonic_ns()+2*10**9
            journey.total_deadline_ns=deadline;journey.capture=SimpleNamespace(deadline_ns=deadline)
            journey.residents={1:dict(sequence=73,future=future,pending_read_deadline_ns=deadline)}
            journey.resident_locks={1:threading.Lock()};events=[]
            def reply():
                time.sleep(.03)
                (directory/'results/000073.json').write_bytes(controller.base.encoded(dict(
                    schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=73,label='original-read',
                    request_sha256=hashlib.sha256(original).hexdigest(),outcome=dict(ok=False,error_class='READ_UNKNOWN'))))
            producer=threading.Thread(target=reply);producer.start()
            def stop(n,label,action,**fields):
                self.assertEqual(action,'stop');self.assertEqual(journey.residents[n]['sequence'],74)
                self.assertEqual(inbox.read_bytes(),original)
                events.append(('stop',74));future.set_result(None)
            journey.resident_request=stop
            with patch.object(controller,'ROOT',root):journey.close_resident(1,'cleanup-stop')
            producer.join(timeout=2)
            self.assertEqual(events,[('stop',74)]);self.assertNotIn(1,journey.residents)
            self.assertEqual(inbox.read_bytes(),original)
            self.assertEqual(json.loads((directory/'results/000073.json').read_bytes())['outcome']['error_class'],'READ_UNKNOWN')

    def test_unavailable_or_nonread_pending_request_never_queues_stop_or_reuses_slot(self):
        with tempfile.TemporaryDirectory(prefix='s18-pending-refuse-') as name:
            root=Path(name);directory=root/'resident-1';(directory/'inbox').mkdir(parents=True);(directory/'results').mkdir()
            request=dict(schema='cec-swaps-s18-resident-request-v1',sequence=73,label='existing',action='query',original_label='native-claim')
            inbox=directory/'inbox/000073.json';inbox.write_bytes(controller.base.encoded(request))
            journey=controller.Journey.__new__(controller.Journey);future=controller.concurrent.futures.Future()
            journey.total_deadline_ns=time.monotonic_ns()+10**9;journey.capture=SimpleNamespace(deadline_ns=journey.total_deadline_ns)
            journey.residents={1:dict(sequence=73,future=future,pending_read_deadline_ns=1)}
            journey.resident_locks={1:threading.Lock()};journey.resident_request=MagicMock()
            with patch.object(controller,'ROOT',root):
                with self.assertRaisesRegex(RuntimeError,'PENDING_READ_UNAVAILABLE'):journey.close_resident(1,'stop')
                request['action']='swap';inbox.write_bytes(controller.base.encoded(request))
                with self.assertRaisesRegex(RuntimeError,'PENDING_READ_ONLY'):journey.close_resident(1,'stop')
            journey.resident_request.assert_not_called();self.assertEqual(journey.residents[1]['sequence'],73)
            self.assertFalse((directory/'inbox/000074.json').exists());self.assertFalse((directory/'results/000073.json').exists())


class RetainedHistory(unittest.TestCase):
    def journey(self):
        journey = controller.Journey.__new__(controller.Journey)
        journey.plan = dict(maximum_height=4096)
        journey.lab = SimpleNamespace(checkpoints=SimpleNamespace(MAX_BLOCK=1048576, MAX_COMMIT=1048576),
            pairs=dict)
        journey.history_entries, journey.history_vectors = [], []
        journey.history_format, journey.history_captured = None, 0
        return journey

    def row(self, root, height, changes=False):
        header = dict(height=str(height), validators_hash='old',
            next_validators_hash='new' if changes else 'old')
        block_id = dict(hash=f'{height:064X}')
        values = dict(block=dict(jsonrpc='2.0', id=1, result=dict(block_id=block_id,
                block=dict(header=header))),
            commit=dict(jsonrpc='2.0', id=1, result=dict(canonical=False,
                signed_header=dict(header=header, commit=dict(height=str(height), block_id=block_id)))),
            replay=dict(engine_block_hash_hex=f'{height:064x}', state_hash_hex='a'*64,
                root_hex='b'*64, tree_size=height))
        if changes:
            values['validators'] = dict(result=dict(block_height=str(height+1), count='4',
                total='4', validators=[{}]*4))
        for kind, value in values.items():
            path = root / 'history' / f'{kind}-{height+1 if kind == "validators" else height}.json'
            path.write_bytes(controller.base.encoded(value))
            path.chmod(0o600)

    def test_unindexed_tip_bytes_reused_without_rpc_and_every_capture_is_indexed(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-history-') as name:
            root = Path(name); (root / 'history').mkdir()
            with patch.object(controller, 'ROOT', root):
                self.row(root, 1)
                first = self.journey(); first.restore_history_data(); first.history_manifest(1)
                original_manifest = (root / 'history/manifest-1.json').read_bytes()
                self.row(root, 2, changes=True)
                original_commit = (root / 'history/commit-2.json').read_bytes()
                resumed = self.journey(); resumed.restore_history_data()
                with patch.object(resumed, 'api', side_effect=AssertionError('must not recapture old RPC')):
                    resumed.history(2)
                manifest = json.loads((root / 'history/manifest-2.json').read_bytes())
                self.assertEqual(manifest['archived_height'], 2)
                self.assertEqual(manifest['checkpoints'][1]['commit_sha256'],
                    hashlib.sha256(original_commit).hexdigest())
                self.assertEqual(manifest['native_validators'][0]['height'], 3)
                self.assertEqual((root / 'history/commit-2.json').read_bytes(), original_commit)
                self.assertEqual((root / 'history/manifest-1.json').read_bytes(), original_manifest)
                again = self.journey(); again.restore_history_data()
                self.assertEqual(again.history_entries, resumed.history_entries)
                self.assertEqual(again.history_vectors, resumed.history_vectors)

    def test_incomplete_gapped_mismatched_or_missing_vector_suffix_is_refused(self):
        for failure in ('partial', 'gap', 'binding', 'vector'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(prefix='cec-s18-history-') as name:
                root = Path(name); (root / 'history').mkdir()
                self.row(root, 2 if failure == 'gap' else 1, changes=failure == 'vector')
                if failure == 'partial':
                    (root / 'history/replay-1.json').unlink()
                if failure == 'vector':
                    (root / 'history/validators-2.json').unlink()
                if failure == 'binding':
                    path = root / 'history/replay-1.json'
                    value = json.loads(path.read_bytes()); value['engine_block_hash_hex'] = '0'*64
                    path.write_bytes(controller.base.encoded(value))
                with patch.object(controller, 'ROOT', root), self.assertRaises(RuntimeError):
                    self.journey().restore_history_data()
                self.assertEqual(list((root / 'history').glob('manifest-*.json')), [])


class ContinuationBindings(unittest.TestCase):
    def test_correction_binds_original_and_refuses_role_source_or_exposure_changes(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-continuation-') as name:
            directory = Path(name)
            source = directory / 'source'; source.mkdir()
            root = directory / 'r1'; root.mkdir()
            folder = root / 'continuations'; folder.mkdir()
            (source / 'scripts').mkdir(); (source / 'crates').mkdir()
            (source / 'scripts/swaps-s18.py').write_bytes(b'corrected controller')
            stable = source / 'crates/unchanged.rs'; stable.write_bytes(b'unchanged role')
            row = lambda raw: dict(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
            old = {'scripts/swaps-s18.py': row(b'old controller'),
                   'crates/unchanged.rs': row(stable.read_bytes())}
            parent = dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                work_deadline_monotonic_ns=time.monotonic_ns() + 600_000_000_000,
                source=dict(source_files=old, cargo_locks={}))
            (root / 'controller-parent.json').write_text(json.dumps(parent))
            digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
            (folder / 'authorization.json').write_text(json.dumps(dict(maximum_continuations=5,
                root=str(root), parent_sha256=digest(root / 'controller-parent.json'))))
            (root / 'cleanup.json').write_text(json.dumps(dict(native_stop_complete=True, owner_stop_errors=[])))
            selected = dict(schema='cec-swaps-s18-controller-continuation-v1', root=str(root), sequence=1,
                stage='native-start-only', parent_sha256=digest(root / 'controller-parent.json'),
                authorization_sha256=digest(folder / 'authorization.json'),
                retained={'controller-parent.json':digest(root / 'controller-parent.json')},
                previous_cleanup='cleanup.json', corrected_source=dict(source_head='a'*40,
                    source_tree='b'*40, support_head='c'*40,
                    patch_sha256=hashlib.sha256(b'patch').hexdigest(), source_files={
                        **old,'scripts/swaps-s18.py':row((source / 'scripts/swaps-s18.py').read_bytes())}))
            path = folder / 'selection.json'; path.write_text(json.dumps(selected))
            def git(argv, cwd=None, **options):
                value = (b'patch' if argv[1] == 'diff' else
                    (('b'*40 if argv[-1] == 'HEAD^{tree}' else 'a'*40) if cwd == source else 'c'*40) + '\n')
                return value if options.get('text') else value.encode() if isinstance(value, str) else value
            with patch.object(controller, 'ROOT', root), patch.object(controller, 'C', source), \
                    patch.object(controller.subprocess, 'check_output', side_effect=git), \
                    patch.object(controller, 'continuation_artifact'):
                self.assertEqual(controller.continuation_binding(path, digest(path)), selected)
                for sequence in (True, 1.1, 0, 21):
                    with self.subTest(sequence=sequence):
                        changed = {**selected, 'sequence': sequence}
                        path.write_text(json.dumps(changed))
                        with self.assertRaisesRegex(RuntimeError, 'ORIGINAL_CONTINUATION_AUTHORITY'):
                            controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps(selected))
                (folder / 'use-0001.json').write_bytes(b'consumed')
                with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_CONTINUATION_ONLY'):
                    controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps({**selected, 'sequence': 2}))
                with self.assertRaisesRegex(RuntimeError, 'IMMEDIATE_PREVIOUS_CLEANUP'):
                    controller.continuation_binding(path, digest(path))
                path.write_text(json.dumps(selected))
                for sequence in range(2, 6):
                    (folder / f'use-{sequence:04}.json').write_bytes(b'consumed')
                with self.assertRaisesRegex(RuntimeError, 'NEXT_UNUSED_CONTINUATION_ONLY'):
                    controller.continuation_binding(path, digest(path))
                self.assertEqual(controller.continuation_binding(path, digest(path), admission=False), selected)
                for marker in folder.glob('use-*.json'):
                    marker.unlink()
                stable.write_bytes(b'changed role')
                with self.assertRaisesRegex(RuntimeError, 'BOUND_CONTROLLER_CHANGE'):
                    controller.continuation_binding(path, digest(path))
                stable.write_bytes(b'unchanged role')
                (root / 'held-fund.json').write_bytes(b'original financial exposure')
                with self.assertRaisesRegex(RuntimeError, 'NO_FINANCIAL_REPLACEMENT'):
                    controller.continuation_binding(path, digest(path))
                self.assertEqual(controller.continuation_binding(path, digest(path), admission=False), selected)

    def test_consumed_slots_cannot_have_gaps_or_fractional_names(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-slots-') as name:
            folder = Path(name)
            for marker in ('use-0002.json', 'use-01.1.json'):
                path = folder / marker
                path.write_bytes(b'consumed')
                with self.subTest(marker=marker), self.assertRaisesRegex(RuntimeError, 'FIVE_CONTINUATIONS_ONLY'):
                    controller.continuation_uses(folder)
                path.unlink()

    def test_post_bootstrap_resume_requires_original_retention_and_no_financial_stage(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-retained-stage-') as name:
            root = Path(name)
            for directory in ('core', 'service-retention', 'requests', 'results'):
                (root / directory).mkdir()
            for name in ('controller-parent.json', 'core/setup.json', 'service-bootstrap-result.json',
                    'provider-plan', 'provider-setup-plan', 'provider-setup-inputs', 'funding-origin',
                    'service-retention/s18-plan.json'):
                (root / name).write_bytes(b'original')
            (root / 'create-result.json').write_text(json.dumps(
                dict(status='PASS', owners=4, authenticated_genesis=True)))
            (root / 'cleanup-continuation-06.json').write_text(json.dumps(
                dict(cleanup_finished_monotonic_ns=20)))
            retained = dict(schema='cec-swaps-s18-retained-services-v1',
                controller_parent_sha256=controller.sha(root / 'controller-parent.json'),
                authenticated_eof_and_tar_structure_verified=True,
                owners=[dict(owner=n) for n in ('alice', 'bob', 'carol', 'validator3')],
                cleanup=dict(cleanup_finished_monotonic_ns=19))
            report = root / 'retained-services.json'
            report.write_text(json.dumps(retained))
            self.assertEqual(controller.continuation_stage(root, 7), ('owner-protection',
                dict(sequence=0, report=report.name, sha256=controller.sha(report))))
            for marker in ('setup-result.json', 'trade.json', 'held-fund.json'):
                with self.subTest(marker=marker):
                    (root / marker).write_bytes(b'original effect')
                    with self.assertRaisesRegex(RuntimeError, 'NO_FINANCIAL_REPLACEMENT'):
                        controller.continuation_stage(root, 7)
                    (root / marker).unlink()
            (root / 'requests/retained-command').write_bytes(b'original request')
            with self.assertRaisesRegex(RuntimeError, 'EXACT_STOPPED_OWNER_PROTECTION_STAGE'):
                controller.continuation_stage(root, 7)
            (root / 'requests/retained-command').unlink()
            report.write_text(json.dumps({**retained, 'controller_parent_sha256': '0' * 64}))
            with self.assertRaisesRegex(RuntimeError, 'EXACT_STOPPED_SERVICE_RETENTION'):
                controller.continuation_stage(root, 7)
            (root / 'cleanup-continuation-07.json').write_text(json.dumps(
                dict(cleanup_finished_monotonic_ns=21, retained_services='retained-services.json')))
            with self.assertRaisesRegex(RuntimeError, 'IMMEDIATE_PREVIOUS_SERVICE_RETENTION'):
                controller.continuation_stage(root, 8)
            # A restore failure before any actor starts retains the same
            # encrypted cut selected by the consumed predecessor, not a new cut.
            report.write_text(json.dumps(retained))
            folder = root / 'continuations'; folder.mkdir()
            selected = dict(stage='owner-protection', sequence=7, service_retention=dict(
                sequence=0, report=report.name, sha256=controller.sha(report)))
            selection = folder / 'selection-0007.json'
            selection.write_text(json.dumps(selected))
            (folder / 'use-0007.json').write_text(json.dumps(dict(
                selection=str(selection), selection_sha256=controller.sha(selection))))
            stopped = dict(cleanup_finished_monotonic_ns=21,
                owned_children=[dict(label='s18-restore-retained-services')])
            (root / 'cleanup-continuation-07.json').write_text(json.dumps(stopped))
            self.assertEqual(controller.continuation_stage(root, 8),
                ('owner-protection', selected['service_retention']))
            (root / 'cleanup-continuation-07.json').write_text(json.dumps({**stopped,
                'owned_children': [dict(label='s18-providers')]}))
            with self.assertRaisesRegex(RuntimeError, 'NO_SERVICES_AFTER_FAILED_RESTORE'):
                controller.continuation_stage(root, 8)
            (root / 'cleanup-continuation-07.json').write_text(json.dumps(stopped))
            selection.write_text(json.dumps({**selected, 'sequence': 6}))
            with self.assertRaisesRegex(RuntimeError, 'EXACT_PREVIOUS_RESTORE_SELECTION'):
                controller.continuation_stage(root, 8)
            completed = dict(status='PASS', owners=4, actual_two_copy_protection=True, saved_kit_checked=True)
            (root / 'setup-result.json').write_text(json.dumps(completed))
            (root / 'cleanup-continuation-09.json').write_text(json.dumps(dict(
                cleanup_finished_monotonic_ns=22, retained_services='retained-services-9.json')))
            (root / 'retained-services-9.json').write_text(json.dumps({**retained,
                'root': str(root), 'retention_sequence': 9}))
            self.assertEqual(controller.continuation_stage(root, 10)[0], 'owner-contacts')
            (root / 'setup-result.json').write_text(json.dumps({**completed, 'owners': 3}))
            with self.assertRaisesRegex(RuntimeError, 'EXACT_COMPLETED_PROTECTION'):
                controller.continuation_stage(root, 10)
            (root / 'setup-result.json').write_text(json.dumps(completed))
            (root / 'cleanup-continuation-10.json').write_text(json.dumps(dict(
                cleanup_finished_monotonic_ns=23, retained_services='retained-services-10.json')))
            (root / 'retained-services-10.json').write_text(json.dumps({**retained,
                'root': str(root), 'retention_sequence': 10}))
            contacts = dict(status='PASS', owners=4, managed_one_use_authority=True,
                trusted_current_contacts_per_owner=5)
            (root / 'contacts-result.json').write_text(json.dumps(contacts))
            self.assertEqual(controller.continuation_stage(root, 11)[0], 'initial-snapshot')
            for changed in ({**contacts, 'owners': 3}, {**contacts, 'managed_one_use_authority': False}):
                (root / 'contacts-result.json').write_text(json.dumps(changed))
                with self.assertRaisesRegex(RuntimeError, 'EXACT_COMPLETED_CONTACTS'):
                    controller.continuation_stage(root, 11)
            (root / 'contacts-result.json').write_text(json.dumps(contacts))
            (root / 'held-fund.json').write_bytes(b'original financial exposure')
            with self.assertRaisesRegex(RuntimeError, 'NO_FINANCIAL_REPLACEMENT'):
                controller.continuation_stage(root, 11)

    def test_empty_s18_mountpoints_do_not_create_funding_custody(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-clock-') as name:
            root = Path(name)
            for leaf in ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts'):
                (root / leaf).mkdir(mode=0o700)
            with patch.object(controller.base, 'SWAPS_S18_ROOTS', (root,)):
                controller.base.require_pre_provider_enrollment(root)
                (root / 'q/retained').write_bytes(b'provider state')
                with self.assertRaisesRegex(RuntimeError, 'MOUNTPOINT_NOT_EMPTY'):
                    controller.base.require_pre_provider_enrollment(root)

    def test_dpos_resume_keeps_approvals_initial_cut_and_first_original_only(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-dpos-resume-') as name:
            root = Path(name)
            for directory in ('requests', 'results', 'dpos-originals'):
                (root / directory).mkdir()
            def save(relative, value):
                (root / relative).write_text(json.dumps(value))
            save('negotiation.json', dict(schema='cec-swaps-s18-negotiation-v1',
                managed_one_use_authority=True, terms_digest='original-terms',
                approvals=dict(bob='original-bob', carol='original-carol')))
            save('trade.json', dict(schema='cec-swaps-s18-selected-trade-v1',
                terms_digest='original-terms', genesis_principal_and_fee_verified=True))
            for name in ('terms.json', 'expected-bob.json', 'expected-carol.json', 'dpos-approval.json'):
                save('requests/' + name, {})
            for name in ('accept.json', 'independent-ad-preview.json', 'bob-identity.json',
                    'propose.json', 'finalize.json', 'carol-identity.json', 'publish.json'):
                save('results/' + name, {})
            for actor in ('bob', 'carol'):
                save(f'results/approve-{actor}.json', dict(response=dict(status='observed',
                    error_code=None, swap=dict(approved=True, approval_id_hex='original-' + actor))))
            for n, balance in enumerate((1000, 30, 70)):
                save(f's18-initial-reopened-owner-{n}-snapshot.json', dict(owner=controller.DEVICES[n],
                    balances={'00' * 32: str(balance)}, height=35, state_hash='state',
                    tree_root='tree', tree_size=7))
                save(f'results/state-initial-{n}.json', dict(height=35, disk_reopened=True,
                    trade_closure_audited=True))
            original = root / 'dpos-originals/dpos-adopt-prepare.retained'
            original.write_bytes(b'original retained request')
            self.assertEqual(len(controller.dpos_preparation_inputs(root)), 25)
            for relative, error in (
                    ('requests/native-fund.json', 'NO_LATER_FINANCIAL_REQUEST_OR_RESULT'),
                    ('dpos-originals/dpos-adopt-prove.retained', 'ONLY_ORIGINAL_ADOPT_PREPARATION'),
                    ('dpos-prepared.json', 'ONLY_ORIGINAL_ADOPT_PREPARATION')):
                save(relative, {})
                with self.assertRaisesRegex(RuntimeError, error):
                    controller.dpos_preparation_inputs(root)
                (root / relative).unlink()
            save('results/approve-bob.json', dict(response=dict(status='observed', error_code=None,
                swap=dict(approved=True, approval_id_hex='replacement-bob'))))
            with self.assertRaisesRegex(RuntimeError, 'SAME_ORIGINAL_APPROVALS'):
                controller.dpos_preparation_inputs(root)
            self.assertEqual(original.read_bytes(), b'original retained request')
            save('results/approve-bob.json', dict(response=dict(status='observed', error_code=None,
                swap=dict(approved=True, approval_id_hex='original-bob'))))
            save('dpos-originals/dpos-adopt-prepare-history-continuation.json',
                dict(child_local_request_id='child', child_request_sha256='child-hash'))
            save('results/dpos-adopt-prepare.json', dict(local_request_id='child',
                request_sha256='child-hash', staking=dict(plan='original-plan')))
            candidate = dict(schema='cec-dpos-retained-plan-v2', audited=True, proof_started=True,
                plan='original-plan', transaction='original-transaction', candidate_sha256='original-candidate')
            for label in ('dpos-adopt-prove', 'dpos-adopt-submit'):
                save(f'results/{label}.json', dict(local_request_id=label, staking=candidate))
                (root / f'dpos-originals/{label}.retained').write_text(label)
            (root / 'dpos-observations').mkdir()
            (root / 'dpos-originals/dpos-adopt-sync.retained').write_text('original-sync')
            save('dpos-observations/dpos-adopt-sync-delivery-000000.json',
                dict(local_request_id='original-sync', status='refused', error_code='HISTORY_NOT_READY'))
            self.assertIn('results/dpos-adopt-prove.json', controller.dpos_preparation_inputs(root))
            save('results/dpos-adopt-submit.json', dict(local_request_id='dpos-adopt-submit',
                staking={**candidate, 'candidate_sha256': 'replacement-candidate'}))
            with self.assertRaisesRegex(RuntimeError, 'SAME_PROVED_ADOPT_ORIGINAL'):
                controller.dpos_preparation_inputs(root)


class FundedPrimaryResume(unittest.TestCase):
    def run_resume(self, directory, setup, recovering=False, collecting=False, checkpoint_error=None):
        root = Path(directory)
        (root / 'dpos-submitted.json').write_text(json.dumps(dict(result=dict(transaction='original-exit'))))
        for n in range(3):
            (root / f's18-initial-reopened-owner-{n}-snapshot.json').write_text(json.dumps(dict(owner=n)))
        journey = MagicMock(spec=controller.Journey)
        journey.capture = SimpleNamespace(deadline_ns=123)
        journey.roles = {}
        journey.history_captured = False
        journey.continuation_selection = dict(trade_id_hex='original-trade', sequence=5 if recovering else 4,
            schema='cec-swaps-s18-recovery-continuation-v1' if recovering
                else 'cec-swaps-s18-funded-continuation-v1')
        journey.execute_funded_owner_tail.side_effect = lambda *args: controller.Journey.execute_funded_owner_tail(journey, *args)
        journey.timed.side_effect = lambda label, action: action()
        journey.until.side_effect = lambda action, predicate, *a, **k: action()
        journey.api.return_value = dict(status='CHECKPOINTED')
        journey.resident.return_value = dict(response=dict(status='observed',
            contact_payment=dict(operation=dict(transaction_id_hex='original-fund'))))
        journey.external.return_value = dict(checked_delivery={})
        if collecting:
            terminal = dict(bob='bob-terminal.json', carol='carol-terminal.json')
            onward = dict(transaction='original-onward')
            (root/'onward.json').write_text(json.dumps(onward))
            for actor,name in terminal.items():
                (root/name).write_text(json.dumps(dict(outcome=dict(result=dict(response=dict(swap=dict(actor=actor)))))))
            (root/'recovery-inputs').mkdir();(root/'recovery-inputs/final-selection.json').write_text('{}')
            journey.continuation_selection.update(schema=controller.R3_FUNDED_SCHEMA, sequence=41,
                native_fund_transaction='original-fund', bitcoin_fund_transaction='original-btc-fund',
                terminal_observations=terminal, native_settlement=dict(transaction_id_hex='original-claim',checkpoint_height=663),
                completed_payout=dict(onward_result='onward.json'))
            def api(owner, operation, **fields):
                result=dict(status='CHECKPOINTED',tx_id_hex=fields['tx_id_hex'],checkpoint_height=663,last_error=None)
                if fields['tx_id_hex']=='original-claim' and checkpoint_error:
                    result.update(checkpoint_error)
                    if checkpoint_error.get('omit_last_error'):
                        result.pop('last_error')
                return result
            journey.api.side_effect=api
            def until(getter,predicate,code,**fields):
                result=getter();controller.need(predicate(result),code);return result
            journey.until.side_effect=until
        core = MagicMock()
        core.validated_setup = setup
        core.__enter__.return_value = core
        btc = SimpleNamespace(LocalCore=MagicMock(return_value=core))
        grant = dict(native_fund_transaction='original-fund', bitcoin_fund_transaction='original-btc-fund')
        with patch.object(controller, 'ROOT', root), patch.object(controller, 'module', return_value=btc), \
                patch.object(controller.namespaces, 'SharedNamespace'), patch.object(controller, 'phase'), \
                patch.object(controller.renewal, 'primary_context', return_value=dict(authorization=grant)), \
                patch.object(controller.roots, 'R3', root if collecting else controller.roots.R3), \
                patch.object(controller, 'execution_authority'):
            try:
                controller.Journey.execute_funded_primary(journey)
            except RuntimeError as error:
                return journey, core, error
        return journey, core, None

    def test_resume_queries_both_originals_and_never_reenters_funding(self):
        with tempfile.TemporaryDirectory() as directory:
            setup = dict(original_setup=True)
            journey, core, error = self.run_resume(directory, setup)
        self.assertIsNone(error)
        self.assertEqual([call.kwargs['tx_id_hex'] for call in journey.api.call_args_list],
            ['original-fund', 'original-exit'])
        journey.external.assert_called_once_with('primary-04-external-fund-delivery', 1, 'original-trade',
            dict(operation='verify_delivery', transaction_id_hex='original-btc-fund', action='Fund'))
        core.mine.assert_called_once_with(2)
        core.preflight.assert_not_called()
        journey.finish_funded.assert_called_once_with(setup, [dict(owner=n) for n in range(3)],
            'original-trade', 'original-fund')
        journey.transact_bitcoin.assert_not_called()
        journey.swap.assert_not_called()
        journey.shutdown.assert_called_once_with(True)

    def test_missing_retained_core_setup_refuses_without_fresh_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            journey, core, error = self.run_resume(directory, None)
        self.assertRegex(str(error), 'ORIGINAL_CORE_REQUIRED_NO_PREFLIGHT')
        core.preflight.assert_not_called()
        core.mine.assert_not_called()
        journey.external.assert_not_called()
        journey.finish_funded.assert_not_called()
        journey.shutdown.assert_called_once_with(False)

    def test_captured_resume_never_opens_source_bob_or_repeats_import_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            setup = dict(original_setup=True)
            journey, core, error = self.run_resume(directory, setup, recovering=True)
        self.assertIsNone(error)
        journey.open_resident.assert_called_once_with(2, money=True)
        journey.intake.assert_not_called()
        journey.finish_funded.assert_not_called()
        journey.recover_original.assert_not_called()
        journey.resume_captured_recovery.assert_called_once_with()
        journey.external.assert_called_once_with('primary-05-external-fund-delivery', 2, 'original-trade',
            dict(operation='verify_delivery', transaction_id_hex='original-btc-fund', action='Fund'))
        journey.finish_recovered.assert_called_once_with(setup, [dict(owner=n) for n in range(3)],
            'original-trade', 'original-fund')
        journey.transact_bitcoin.assert_not_called()
        journey.swap.assert_not_called()

    def test_collection_only_prepares_current_view_and_never_opens_or_repeats_money(self):
        with tempfile.TemporaryDirectory() as directory:
            setup=dict(original_setup=True)
            journey,core,error=self.run_resume(directory,setup,collecting=True)
        self.assertIsNone(error)
        journey.prepare_recovery_view.assert_called_once_with(journey.continuation_selection)
        self.assertEqual([c.kwargs['tx_id_hex'] for c in journey.api.call_args_list],
            ['original-fund','original-exit','original-claim','original-onward'])
        journey.collect_financial_tail.assert_called_once_with(setup,[dict(owner=n) for n in range(3)],
            'original-trade','original-fund','original-claim',dict(transaction='original-onward'),
            dict(bob=dict(actor='bob'),carol=dict(actor='carol')))
        for name in ('execute_funded_owner_tail','open_resident','resume_accepted_native_claim','external',
                     'finish','finish_settled_native_claim','transact_bitcoin','swap','intake','export_payout_receipt'):
            getattr(journey,name).assert_not_called()
        core.mine.assert_not_called()
        journey.shutdown.assert_called_once_with(True)

    def test_collection_requires_fresh_exact_claim_checkpoint_before_captures(self):
        for changed in (dict(tx_id_hex='foreign'),dict(last_error='GUARDED'),dict(checkpoint_height=664),dict(omit_last_error=True)):
            with self.subTest(changed=changed),tempfile.TemporaryDirectory() as directory:
                journey,core,error=self.run_resume(directory,{},collecting=True,checkpoint_error=changed)
                self.assertRegex(str(error),'COLLECTION_ORIGINAL_NATIVE_CHECKPOINT')
                journey.collect_financial_tail.assert_not_called();journey.open_resident.assert_not_called()
                journey.shutdown.assert_called_once_with(False)

    def test_shared_collection_uses_current_owning_captures_and_cold_snapshots(self):
        journey=MagicMock(spec=controller.Journey);journey.residents={};journey.continuation_selection=None
        journey.height.return_value=1400;journey.history_captured=1401
        journey.command_id.side_effect=lambda label:'retained-'+label
        journey.recovery_view=SimpleNamespace(wrapper='current-view')
        journey.final_selection_sha256='current-final-selection'
        journey.timed.side_effect=lambda label,action:action()
        final=[dict(height=1500,balances={'00'*32:value}) for value in (1039,29,29)]
        journey.snapshot.return_value=final
        with tempfile.TemporaryDirectory() as directory,patch.object(controller,'ROOT',Path(directory)):
            controller.Journey.collect_financial_tail(journey,{},[], 'trade','fund','claim',{}, {'bob':{},'carol':{}})
        self.assertEqual([c.args for c in journey.capture_financial.call_args_list],
            [(2,'native-fund','retained-native-fund','fund'),(1,'native-claim','retained-native-claim','claim')])
        journey.snapshot.assert_called_once_with('final')
        self.assertEqual([call.args[0] for call in journey.history.call_args_list],[1401,1501])
        journey.step.assert_any_call('dpos-capture',1400,release=True)
        journey.start_recovery_history.assert_called_once_with(1401)
        self.assertEqual([c.args[0] for c in journey.step.call_args_list],['dpos-capture','onward-inputs'])
        journey.step.assert_any_call('onward-inputs',1500,wrapper='current-view',
            CEC_SWAPS_S18_FINAL_SELECTION_SHA256='current-final-selection')
        journey.final_adapter.return_value.collect.assert_called_once()
        journey.open_resident.assert_not_called();journey.swap.assert_not_called()
        journey.residents={1:object()}
        with self.assertRaisesRegex(RuntimeError,'COLLECTION_OWNERS_STOPPED'):
            controller.Journey.collect_financial_tail(journey,{},[],'trade','fund','claim',{}, {})

    def test_retained_captures_skip_only_repeated_capture_and_publish_before_owning_dpos_sync(self):
        journey=MagicMock(spec=controller.Journey);journey.residents={}
        journey.continuation_selection=dict(captured_financial=dict(fund='results/native-fund-financial.json',
            claim='recovery-results/native-claim-financial.json'))
        events=[];journey.height.return_value=1400;journey.history_captured=1401
        journey.until.side_effect=lambda getter,predicate,code,**fields:(self.assertFalse(predicate(1401)),
            self.assertTrue(predicate(1402)),events.append('signed-successor'))
        journey.history.side_effect=lambda target:events.append(('history',target))
        journey.start_recovery_history.side_effect=lambda target:events.append(('publish',target))
        journey.step.side_effect=lambda phase,*args,**fields:events.append((phase,args))
        journey.timed.side_effect=lambda label,action:action()
        journey.snapshot.return_value=[dict(height=1500,balances={'00'*32:value}) for value in (1039,29,29)]
        journey.recovery_view=SimpleNamespace(wrapper='current-view');journey.final_selection_sha256='final'
        with tempfile.TemporaryDirectory() as directory,patch.object(controller,'ROOT',Path(directory)):
            controller.Journey.collect_financial_tail(journey,{},[],'trade','fund','claim',{}, {})
        journey.capture_financial.assert_not_called();journey.open_resident.assert_not_called()
        self.assertEqual(events[:4],['signed-successor',('history',1401),('publish',1401),('dpos-capture',(1400,))])
        journey.snapshot.assert_called_once_with('final');journey.final_adapter.return_value.collect.assert_called_once()

    def test_new_forecast_preserves_original_and_previous_invocation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'trade.json').write_text(json.dumps(dict(terms=dict(timing={}))))
            old = root / 'forecast-saved_material_recovery.json'
            previous = root / 'forecast-saved_material_recovery-primary-03.json'
            old.write_bytes(b'original forecast'); previous.write_bytes(b'previous forecast')
            journey = MagicMock(spec=controller.Journey)
            journey.continuation_selection = dict(schema='cec-swaps-s18-funded-continuation-v1', sequence=4)
            journey.plan = controller.default_plan()
            journey.total_deadline_ns = time.monotonic_ns() + 100_000 * 10**9
            journey.height.return_value = 10
            journey.run = SimpleNamespace(manifest=dict(validators=[{}]))
            journey.fee_control.return_value = dict(remaining_handovers=20,
                reserved_journal_bytes=0, max_journal_bytes=1)
            with patch.object(controller, 'ROOT', root):
                controller.Journey.require_tail(journey, 'saved_material_recovery')
            self.assertEqual(old.read_bytes(), b'original forecast')
            self.assertEqual(previous.read_bytes(), b'previous forecast')
            current = json.loads((root / 'forecast-saved_material_recovery-primary-04.json').read_bytes())
            self.assertEqual(current['stage'], 'saved_material_recovery')
            self.assertEqual(current['actual_height'], 10)


class RetainedProviderArtifact(unittest.TestCase):
    def test_server_artifact_requires_original_context_and_actual_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            root = source / 'run'; root.mkdir()
            runtime = dict(coordinator=dict(path='/original/server', sha256_hex='11' * 32))
            parent = dict(source=dict(cargo_locks={'Cargo.lock': 'original-lock'}))
            (root / 'runtime.json').write_text(json.dumps(runtime))
            (root / 'controller-parent.json').write_text(json.dumps(parent))
            files = {}
            for name in controller.PROVIDER_SOURCE:
                path = source / name; path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('unchanged compiled source')
                files[name] = dict(sha256=controller.sha(path))
            build = dict(roles=dict(provider_daemon=dict(sha256='22' * 32)), provenance=dict(
                parent_sha256=controller.sha(root / 'controller-parent.json'),
                original_runtime_sha256=controller.sha(root / 'runtime.json'),
                original_coordinator=runtime['coordinator'], cargo_locks=parent['source']['cargo_locks'],
                source_files=files))
            store = SimpleNamespace(object=lambda digest: Path('/frozen/server'))
            with patch.object(controller, 'C', source), patch.object(controller, 'ROOT', root), \
                    patch.object(controller.base, 'validated_build_selection', return_value=('build', build)):
                _, pin = controller.provider_artifact(store, 'build')
                self.assertEqual(pin, dict(path='/frozen/server', sha256_hex='22' * 32))
                build['provenance']['original_coordinator'] = dict(path='/replacement')
                with self.assertRaisesRegex(RuntimeError, 'EXACT_RETAINED_PROVIDER_CONTEXT'):
                    controller.provider_artifact(store, 'build')
                build['provenance']['original_coordinator'] = runtime['coordinator']
                next(iter(files.values()))['sha256'] = '00' * 32
                with self.assertRaisesRegex(RuntimeError, 'PROVIDER_ACTUAL_COMPILATION_SOURCE'):
                    controller.provider_artifact(store, 'build')


class R3PrelaunchBinding(unittest.TestCase):
    def setUp(self):
        env=patch.dict(os.environ,{});env.start();self.addCleanup(env.stop)
        self.temp=tempfile.TemporaryDirectory(prefix='cec-s18-prelaunch-');self.addCleanup(self.temp.cleanup)
        self.source=Path(self.temp.name)/'source';self.source.mkdir()
        self.root=Path(self.temp.name)/'r3';(self.root/'native').mkdir(parents=True)
        self.names={'scripts/cec-lab','scripts/swaps-s18.py','scripts/swaps_s18_authority.py','host.rs','unchanged-r3.rs','Cargo.lock'}
        for n in self.names:
            p=self.source/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('frozen public source '+n)
        self.files={n:dict(sha256=controller.sha(self.source/n),bytes=(self.source/n).stat().st_size) for n in self.names}
        self.locks={'Cargo.lock':controller.sha(self.source/'Cargo.lock')}
        manifest=dict(run_id='original-run',binaries={'generator':{'sha256':'11'*32},'driver':{'sha256':'22'*32}},validators=[{}, {}, {}, {}])
        (self.root/'native/manifest.json').write_text(json.dumps(manifest))
        (self.root/'offline-validation.json').write_text(json.dumps(dict(status='PASS',actual_epoch_blocks=5,block_interval_ms=12000)))
        self.original=dict(runtime_build='runtime',worker_build='workers',manifest_sha256='33'*32,runtime_sha256='44'*32)
        self.selected=dict(original=self.original,controller_build='controller',wallet_test_build='host',
            corrected_source=dict(source_files=self.files,cargo_locks=self.locks))
        self.roles={'entry':'scripts/swaps-s18.py','authority':'scripts/swaps_s18_authority.py'}
        provenance=dict(source_files={'unchanged-r3.rs':self.files['unchanged-r3.rs']},cargo_locks=self.locks)
        self.expected=dict(native_manifest_sha256='33'*32,run_id='original-run',original_generator_sha256='11'*32,
            original_driver_sha256='22'*32,original_runtime_sha256='44'*32,standing_authority_sha256=controller.authority.AUTHORITY_SHA256)
        runtime=dict(roles={r:dict(sha256=('11'*32 if r=='generator' else '22'*32 if r=='driver' else r),bytes=1) for r in controller.RUNTIME},provenance=provenance)
        workers=dict(roles={r:dict(sha256=r,bytes=1) for r in controller.WORKERS},provenance=provenance)
        lab=dict(roles={'controller':dict(sha256=self.files['scripts/cec-lab']['sha256'],bytes=1)},provenance=dict(self.expected))
        host=dict(roles={'wallet_test':dict(sha256='new-host',bytes=1)},provenance=dict(self.expected,cargo_locks=self.locks,source_files={'host.rs':self.files['host.rs']}))
        self.builds=dict(runtime=runtime,workers=workers,controller=lab,host=host)
        self.store=SimpleNamespace(object=lambda digest:self.source/'objects'/digest)
        self.runtime_input=dict(schema='cec-swaps-s18-runtime-v1',runtime_build='runtime',worker_build='workers')
        self.runtime_input['roles']={r:dict(path=str(self.store.object(v['sha256'])),sha256_hex=v['sha256']) for r,v in workers['roles'].items()}
        for name,role in (('helper','helper'),('wallet_cli','wallet')):
            self.runtime_input['roles'][name]=dict(path=str(self.store.object(runtime['roles'][role]['sha256'])),sha256_hex=runtime['roles'][role]['sha256'])
        patches=[patch.object(controller,'ROOT',self.root),patch.object(controller.roots,'R3',self.root),patch.object(controller,'C',self.source),
            patch.object(controller,'CONTROLLER_ROLES',self.roles),patch.object(controller,'HOST_SOURCE',{'host.rs'}),
            patch.object(controller.authority,'validate',return_value={}),patch.object(controller.authority,'validate_prelaunch',return_value=self.selected),
            patch.object(controller,'module',return_value=SimpleNamespace(Store=lambda **_:self.store)),
            patch.object(controller.base,'validated_build_selection',side_effect=lambda _store,identity:(identity,self.builds[identity]))]
        for item in patches:item.start();self.addCleanup(item.stop)

    def test_source_and_artifact_overlay_keeps_original_roles_and_forwards_controller(self):
        self.assertIs(controller.prelaunch_binding(self.root/'prelaunch-selection-0001.json','55'*32),self.selected)
        def base_init(journey,**kwargs):
            self.assertEqual(kwargs,dict(controller_build='controller'))
            journey.runtime=self.runtime_input;journey.roles=dict(self.runtime_input['roles'])
            journey.run=SimpleNamespace(manifest=dict(validators=[{}, {}, {}, {}]),_swaps_s18=True)
        with patch.object(controller,'policy',return_value=controller.default_plan()),patch.object(controller.base.Journey,'__init__',new=base_init):
            journey=controller.Journey(prelaunch=self.root/'prelaunch-selection-0001.json',prelaunch_sha256='55'*32)
        try:
            self.assertEqual(journey.roles['wallet_test']['sha256_hex'],'new-host')
            self.assertEqual(journey.runtime['roles']['wallet_test']['sha256_hex'],'wallet_test')
            self.assertIs(journey.provenance,self.selected['corrected_source'])
        finally:journey.pool.shutdown(wait=True)

    def test_missing_original_source_or_crossed_compiled_context_refuses(self):
        old=self.files.pop('unchanged-r3.rs')
        with self.assertRaisesRegex(RuntimeError,'SOURCE_CLOSURE'):
            controller.prelaunch_binding(self.root/'prelaunch-selection-0001.json','55'*32)
        self.files['unchanged-r3.rs']=old
        self.builds['host']['provenance']['original_runtime_sha256']='66'*32
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_CONTEXT'):
            controller.prelaunch_binding(self.root/'prelaunch-selection-0001.json','55'*32)

    def test_funded_current_source_allows_entry_fix_but_not_changed_compiled_host(self):
        original=json.loads(json.dumps(self.selected))
        current=json.loads(json.dumps(self.selected['corrected_source']))
        current.update(source_head='head',source_tree='tree',support_head='support',
            patch_sha256=hashlib.sha256(b'diff').hexdigest())
        name='scripts/swaps-s18.py';(self.source/name).write_text('new entry correction')
        current['source_files'][name]=dict(sha256=controller.sha(self.source/name),bytes=(self.source/name).stat().st_size)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller.subprocess,'check_output',side_effect=git):
            controller.r3_current_source(dict(corrected_source=current),original)
            (self.source/'host.rs').write_text('changed compiled host source')
            current['source_files']['host.rs']=dict(sha256=controller.sha(self.source/'host.rs'),bytes=(self.source/'host.rs').stat().st_size)
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):
                controller.r3_current_source(dict(corrected_source=current),original)

    def test_compatible_host_allows_only_runtime_delta_and_is_applied_after_original_host(self):
        runtime_path='crates/cec-wallet/src/pndr_owner_runtime.rs'
        file=self.source/runtime_path;file.parent.mkdir(parents=True);file.write_text('original runtime source')
        self.files[runtime_path]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        readiness_path='scripts/swaps-s06.py';readiness=self.source/readiness_path;readiness.write_text('maintained readiness')
        self.files[readiness_path]=dict(sha256=controller.sha(readiness),bytes=readiness.stat().st_size)
        original=json.loads(json.dumps(self.selected))
        current=json.loads(json.dumps(original['corrected_source']))
        current.update(source_head='head',source_tree='tree',support_head='support',
            patch_sha256=hashlib.sha256(b'diff').hexdigest())
        file.write_text('corrected typed owner directory geometry')
        current['source_files'][runtime_path]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        selected=dict(stage=controller.R3_CONFIRMED_CLAIM_STAGE,sequence=25,parent_sha256='b'*64,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            host_correction=dict(build_id='corrected-host',sha256='new-host-role'),corrected_source=current)
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in ('host.rs',runtime_path)})
        self.builds['corrected-host']=dict(roles={'wallet_test':dict(sha256='new-host-role',bytes=1)},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',{'host.rs',runtime_path}), \
                patch.object(controller.subprocess,'check_output',side_effect=git):
            controller.r3_current_source(selected,original)
            compiled['prelaunch_selection_sha256']='d'*64
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):
                controller.r3_current_source(selected,original)
            compiled['prelaunch_selection_sha256']='c'*64
            old=current['source_files']['host.rs'];(self.source/'host.rs').write_text('unapproved second Rust delta')
            current['source_files']['host.rs']=dict(sha256=controller.sha(self.source/'host.rs'),bytes=(self.source/'host.rs').stat().st_size)
            compiled['source_files']['host.rs']=current['source_files']['host.rs']
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):
                controller.r3_current_source(selected,original)
            (self.source/'host.rs').write_text('frozen public source host.rs')
            current['source_files']['host.rs']=old;compiled['source_files']['host.rs']=old
            self.root.joinpath('controller-parent.json').write_text(json.dumps(dict(source=original['corrected_source'])))
            def base_init(journey,**kwargs):
                journey.runtime=self.runtime_input;journey.roles=dict(self.runtime_input['roles'])
                journey.run=SimpleNamespace(manifest=dict(validators=[{}, {}, {}, {}]),_swaps_s18=True)
            with patch.object(controller,'r3_funded_binding',return_value=selected), \
                    patch.object(controller.authority,'validate_prelaunch',return_value=original), \
                    patch.object(controller,'policy',return_value=controller.default_plan()), \
                    patch.object(controller.base.Journey,'__init__',new=base_init):
                journey=controller.Journey(continuation=self.root/'live-continuations/selection-0025.json',continuation_sha256='e'*64)
            try:
                self.assertEqual(journey.roles['wallet_test']['sha256_hex'],'new-host-role')
                self.assertEqual(journey.runtime['roles']['wallet_test']['sha256_hex'],'wallet_test')
                self.assertEqual(journey.prelaunch_selection['wallet_test_build'],'host')
            finally:journey.pool.shutdown(wait=True)

    def test_corrected_inventory_requires_current_compiled_row_and_accepted_original_scope(self):
        name='crates/cec-wallet/src/dpos_inventory.rs'
        file=self.source/name;file.parent.mkdir(parents=True);file.write_text('original inventory grammar')
        self.files[name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        ready=self.source/'scripts/swaps-s06.py';ready.write_text('maintained readiness')
        self.files['scripts/swaps-s06.py']=dict(sha256=controller.sha(ready),bytes=ready.stat().st_size)
        original=json.loads(json.dumps(self.selected));current=json.loads(json.dumps(original['corrected_source']))
        current.update(source_head='head',source_tree='tree',support_head='support',patch_sha256=hashlib.sha256(b'diff').hexdigest())
        file.write_text('corrected current frame suffix grammar')
        current['source_files'][name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=33,parent_sha256='b'*64,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            host_correction=dict(build_id='inventory-host',sha256='inventory-role'),corrected_source=current)
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in ('host.rs',name)})
        self.builds['inventory-host']=dict(roles={'wallet_test':dict(sha256='inventory-role',bytes=1)},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',{'host.rs',name}),patch.object(controller.subprocess,'check_output',side_effect=git):
            controller.r3_current_source(selected,original)
            compiled['source_files'][name]=original['corrected_source']['source_files'][name]
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):controller.r3_current_source(selected,original)
            compiled['source_files'][name]=current['source_files'][name]
            selected['stage']=controller.R3_CONFIRMED_CLAIM_STAGE
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):controller.r3_current_source(selected,original)

    def test_exact_original_confirm_correction_requires_captured_scope_and_current_compiler_rows(self):
        additions={'crates/cec-wallet/src/runtime_client.rs','crates/cec-wallet/src/swaps_s18_dpos.rs'}
        for name in additions:
            file=self.source/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_text('original Confirm path')
            self.files[name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        ready=self.source/'scripts/swaps-s06.py';ready.write_text('maintained readiness')
        self.files['scripts/swaps-s06.py']=dict(sha256=controller.sha(ready),bytes=ready.stat().st_size)
        original=json.loads(json.dumps(self.selected));current=json.loads(json.dumps(original['corrected_source']))
        current.update(source_head='head',source_tree='tree',support_head='support',patch_sha256=hashlib.sha256(b'diff').hexdigest())
        for name in additions:
            file=self.source/name;file.write_text('authorized same-original Confirm after owning Sync')
            current['source_files'][name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=42,parent_sha256='b'*64,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            captured_financial=dict(fund='retained-fund',claim='retained-claim'),
            host_correction=dict(build_id='confirm-host',sha256='confirm-role'),corrected_source=current)
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in {'host.rs'}|additions})
        self.builds['confirm-host']=dict(roles={'wallet_test':dict(sha256='confirm-role',bytes=1)},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',{'host.rs'}|additions),patch.object(controller.subprocess,'check_output',side_effect=git):
            controller.r3_current_source(selected,original)
            name=next(iter(additions));compiled['source_files'][name]=original['corrected_source']['source_files'][name]
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):controller.r3_current_source(selected,original)
            compiled['source_files'][name]=current['source_files'][name];selected.pop('captured_financial')
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):controller.r3_current_source(selected,original)

    def test_original_release_requires_both_new_compiled_inputs_with_historical_vintages_preserved(self):
        additions={'crates/cec-wallet/src/swap_claim_continuation.rs','crates/cec-wallet/src/swap_s18_continuation.rs'}
        original=json.loads(json.dumps(self.selected));current=json.loads(json.dumps(original['corrected_source']))
        for name in additions|{'scripts/swaps-s06.py'}:
            file=self.source/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_text('current source '+name)
            current['source_files'][name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        current.update(source_head='head',source_tree='tree',support_head='support',patch_sha256=hashlib.sha256(b'diff').hexdigest())
        selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=34,parent_sha256='b'*64,
            scheduling_window=dict(path='checked-window-2',sha256='d'*64),
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            host_correction=dict(build_id='release-host',sha256='release-role'),corrected_source=current)
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in additions|{'host.rs'}})
        self.builds['release-host']=dict(roles={'wallet_test':dict(sha256='release-role')},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',additions|{'host.rs'}), \
                patch.object(controller,'r3_controller_correction',return_value=None), \
                patch.object(controller.subprocess,'check_output',side_effect=git):
            self.assertEqual(controller.host_source_for(),{'host.rs'})
            self.assertEqual(controller.host_source_for(dict(sequence=33,scheduling_window={})),{'host.rs'})
            controller.r3_current_source(selected,original)
            compiled['source_files'].pop('crates/cec-wallet/src/swap_s18_continuation.rs')
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):controller.r3_current_source(selected,original)

    def test_receipt_factor_caller_delta_requires_settled_scope_and_current_compiled_host(self):
        name='crates/cec-wallet/src/swaps_s09_resident.rs';file=self.source/name
        file.parent.mkdir(parents=True);file.write_text('old receipt caller')
        self.files[name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        ready=self.source/'scripts/swaps-s06.py';ready.write_text('readiness')
        self.files['scripts/swaps-s06.py']=dict(sha256=controller.sha(ready),bytes=ready.stat().st_size)
        original=json.loads(json.dumps(self.selected));current=json.loads(json.dumps(original['corrected_source']))
        file.write_text('corrected current sensitive factor context')
        current['source_files'][name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        current.update(source_head='head',source_tree='tree',support_head='support',patch_sha256=hashlib.sha256(b'diff').hexdigest())
        selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=35,parent_sha256='b'*64,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            host_correction=dict(build_id='receipt-host',sha256='receipt-role'),corrected_source=current,
            native_settlement={'unit_already_validated_cursor':True})
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in ('host.rs',name)})
        self.builds['receipt-host']=dict(roles={'wallet_test':dict(sha256='receipt-role')},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',{'host.rs',name}),patch.object(controller.subprocess,'check_output',side_effect=git):
            controller.r3_current_source(selected,original)
            selected.pop('native_settlement')
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):controller.r3_current_source(selected,original)
            selected['native_settlement']={'unit_already_validated_cursor':True}
            compiled['source_files'][name]=original['corrected_source']['source_files'][name]
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):controller.r3_current_source(selected,original)

    def test_current_start_checkpoint_requires_new_store_compiler_row_and_completed_scope(self):
        session='crates/cec-wallet/src/native_session_recovered_master.rs';store='crates/cec-wallet/src/wallet_store.rs'
        for name in (session,store):
            file=self.source/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_text('original '+name)
            self.files[name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        ready=self.source/'scripts/swaps-s06.py';ready.write_text('readiness')
        self.files['scripts/swaps-s06.py']=dict(sha256=controller.sha(ready),bytes=ready.stat().st_size)
        original=json.loads(json.dumps(self.selected));current=json.loads(json.dumps(original['corrected_source']))
        for name in (session,store):
            file=self.source/name;file.write_text('held current checkpoint correction '+name)
            current['source_files'][name]=dict(sha256=controller.sha(file),bytes=file.stat().st_size)
        current.update(source_head='head',source_tree='tree',support_head='support',patch_sha256=hashlib.sha256(b'diff').hexdigest())
        selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=38,parent_sha256='b'*64,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='c'*64),
            host_correction=dict(build_id='held-start-host',sha256='held-start-role'),corrected_source=current,
            completed_payout={'unit_already_validated_cursor':True})
        compiled=dict(self.expected,parent_sha256='b'*64,prelaunch_selection_sha256='c'*64,
            original_wallet_test_build='host',cargo_locks=self.locks,
            source_files={n:current['source_files'][n] for n in ('host.rs',session,store)})
        self.builds['held-start-host']=dict(roles={'wallet_test':dict(sha256='held-start-role')},provenance=compiled)
        def git(argv,**options):
            if 'diff' in argv:return b'diff'
            return 'tree' if argv[-1]=='HEAD^{tree}' else 'support' if options['cwd']==self.source.parent/'swaps-s01-support' else 'head'
        with patch.object(controller,'HOST_SOURCE',{'host.rs',session,store}),patch.object(controller.subprocess,'check_output',side_effect=git):
            self.assertNotIn(store,controller.host_source_for())
            self.assertNotIn(store,controller.host_source_for(dict(sequence=37,scheduling_window={'path':'same'})))
            self.assertIn(store,controller.host_source_for(selected))
            controller.r3_current_source(selected,original)
            saved=compiled['source_files'].pop(store)
            with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_COMPILED_HOST'):controller.r3_current_source(selected,original)
            compiled['source_files'][store]=saved
            selected.pop('completed_payout')
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):controller.r3_current_source(selected,original)
            selected['completed_payout']={'unit_already_validated_cursor':True}
            selected['stage']=controller.R3_CONFIRMED_CLAIM_STAGE
            with self.assertRaisesRegex(RuntimeError,'CONTROLLER_ONLY_CORRECTION'):controller.r3_current_source(selected,original)


class R3ResetScheduling(unittest.TestCase):
    setUp = R3PrelaunchBinding.setUp
    def reset_selection(self):
        return dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE, sequence=30,
            parent_sha256='b'*64, window_sha256='c'*64,
            scheduling_window=dict(path=str(self.root/'operational-windows/window-0002.json'),sha256='e'*64),
            selected_monotonic_ns=time.monotonic_ns(),
            controller_correction=dict(build_id='reset-controller',sha256=self.files['scripts/cec-lab']['sha256']),
            corrected_source=self.selected['corrected_source'])

    def test_controller_overlay_requires_exact_role_original_and_active_window(self):
        selected=self.reset_selection()
        provenance=dict(self.expected, original_controller_build='controller', original_parent_sha256='b'*64,
            original_window_sha256='c'*64,scheduling_window=selected['scheduling_window'])
        self.builds['reset-controller']=dict(roles={'controller':dict(sha256=self.files['scripts/cec-lab']['sha256'])},
            provenance=provenance)
        self.assertEqual(controller.r3_controller_correction(selected,self.selected),'reset-controller')
        provenance['scheduling_window']=dict(selected['scheduling_window'],sha256='f'*64)
        with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_CONTROLLER'):
            controller.r3_controller_correction(selected,self.selected)
        provenance['scheduling_window']=selected['scheduling_window']
        self.builds['reset-controller']['roles']['generator']={}
        with self.assertRaisesRegex(RuntimeError,'COMPATIBLE_CONTROLLER'):
            controller.r3_controller_correction(selected,self.selected)

    def test_selected_active_bounds_are_admitted_without_replacing_parent(self):
        selected=self.reset_selection()
        selected.update(service_retention=dict(sequence=29,sha256='f'*64),authorization_sha256=controller.authority.AUTHORITY_SHA256)
        parent=dict(deadline_monotonic_ns=10,work_deadline_monotonic_ns=9)
        self.root.joinpath('controller-parent.json').write_text(json.dumps(parent))
        original=self.root.joinpath('controller-parent.json').read_bytes()
        self.root.joinpath('live-uses').mkdir()
        now=time.monotonic_ns();active=dict(sequence=2,started_monotonic_ns=now-1000000000,
            work_deadline_monotonic_ns=now+1000000000,deadline_monotonic_ns=now+2000000000)
        context=dict(active_window=active,active_window_path=selected['scheduling_window']['path'],active_window_sha256='e'*64)
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=selected;journey.continuation_path=self.root/'live-continuations/selected.json'
        journey.continuation_sha256='a'*64;journey.capture=SimpleNamespace()
        with patch.object(controller,'continuation_binding',return_value=selected), \
                patch.object(controller.authority,'validate',return_value=context),patch.dict(os.environ,{},clear=True):
            journey.enroll_parent()
            self.assertEqual(os.environ['CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256'],'e'*64)
            self.assertEqual(os.environ['CEC_SWAPS_S18_OPERATION_SELECTION'],str(journey.continuation_path))
            self.assertNotIn('CEC_SWAPS_S18_WINDOW_SHA256',os.environ)
        self.assertEqual(journey.work_deadline_ns,active['work_deadline_monotonic_ns'])
        self.assertEqual(journey.total_deadline_ns,active['deadline_monotonic_ns'])
        use=controller.read(self.root/'live-uses/use-0030.json')
        self.assertEqual(use['scheduling_window'],selected['scheduling_window'])
        self.assertEqual(use['window_sha256'],'c'*64)
        self.assertEqual(self.root.joinpath('controller-parent.json').read_bytes(),original)
        crossed=dict(context,active_window_sha256='f'*64)
        with self.assertRaisesRegex(RuntimeError,'ACTIVE_WINDOW_PIN'):controller.r3_scheduling(selected,crossed)

    def test_current_controller_forwarded_before_base_constructor(self):
        original=json.loads(json.dumps(self.selected));selected=self.reset_selection()
        selected['prelaunch_selection']=dict(path=str(self.root/'prelaunch-selection-0001.json'),sha256='a'*64)
        self.root.joinpath('controller-parent.json').write_text(json.dumps(dict(source=original['corrected_source'])))
        def base_init(journey,**kwargs):
            self.assertEqual(kwargs,dict(controller_build='reset-controller'))
            self.assertEqual(os.environ['CEC_SWAPS_S18_OPERATION_SELECTION_SHA256'],'b'*64)
            self.assertEqual(os.environ['CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256'],'e'*64)
            journey.runtime=self.runtime_input;journey.roles=dict(self.runtime_input['roles'])
            journey.run=SimpleNamespace(manifest=dict(validators=[{}, {}, {}, {}]),_swaps_s18=True)
        with patch.object(controller,'r3_funded_binding',return_value=selected), \
                patch.object(controller,'r3_controller_correction',return_value='reset-controller'), \
                patch.object(controller,'r3_provider_correction',return_value=None), \
                patch.object(controller.authority,'validate_prelaunch',return_value=original), \
                patch.object(controller,'policy',return_value=controller.default_plan()), \
                patch.object(controller.base.Journey,'__init__',new=base_init), patch.dict(os.environ,{},clear=True):
            journey=controller.Journey(continuation=self.root/'live-continuations/selection.json',continuation_sha256='b'*64)
        journey.pool.shutdown(wait=True)

    def test_expired_shutdown_keeps_original_deadline_and_reports_active_overrun(self):
        self.root.joinpath('controller-parent.json').write_text(json.dumps(dict(deadline_monotonic_ns=7)))
        journey=controller.Journey.__new__(controller.Journey)
        journey.stopping=threading.Event();journey.stop_clock=threading.Event();journey.clock_thread=None
        journey.total_deadline_ns=1;journey.work_deadline_ns=1;journey.residents={};journey.provider=None
        journey.capture=SimpleNamespace(stop=lambda:[]);journey.owner_captures=[];journey.core_fds=()
        journey.recovery_view=None;journey.service_state_active=False;journey.pool=SimpleNamespace(shutdown=lambda **_:None)
        journey.continuation_selection=dict(schema=controller.R3_FUNDED_SCHEMA,sequence=30)
        journey.lifecycle=MagicMock()
        with patch.dict(os.environ,{'CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256':'e'*64},clear=True):
            journey.shutdown(False)
        report=controller.read(self.root/'cleanup-primary-30.json')
        self.assertEqual(report['original_parent_deadline_ns'],7)
        self.assertEqual(report['operational_deadline_monotonic_ns'],1)
        self.assertEqual(report['operational_window_sha256'],'e'*64)
        self.assertGreater(report['cleanup_overrun_seconds'],0)
        self.assertTrue(report['native_stop_complete'])
        journey.lifecycle.assert_called_once_with('s18-native-stop','stop')


class R3FundedContinuation(unittest.TestCase):
    """Public stopped-cut DATA fixtures; no wallets, services or real ledger."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='cec-s18-r3-funded-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'r3'; self.root.mkdir(mode=0o700)
        self.folder = self.root / 'live-continuations'; self.folder.mkdir(mode=0o700)
        (self.root / 'live-uses').mkdir(mode=0o700)
        self.parent = dict(deadline_monotonic_ns=10**25, work_deadline_monotonic_ns=10**25-1,
            prelaunch_selection=dict(path=str(self.root/'prelaunch-selection-0001.json'), sha256='a'*64),
            prelaunch_selection_sha256='a'*64)
        self.context = dict(parent=self.parent, parent_sha256='b'*64, window_sha256='c'*64,
            last_use_sha256='d'*64, prelaunch={})
        self.names = {'cleanup.json', 'retained-services.json', 'core/setup.json', 'trade.json',
            'negotiation.json', 'held-fund.json', 'dpos-submitted.json', 'original-owner-offline.json',
            'operational-windows/window-0001.json', 'live-uses/use-0021.json', 'prelaunch-selection-0001.json',
            'recovery-inputs/final-selection.json', 'recovery-view/prepared.json',
            'recovery-view/public-root/package-import.json', 'recovery-view/public-root/inactive-native-import.json',
            'recovery-view/public-root/native-activation-complete.json',
            'recovery-view/public-root/s18-recovered-bob-stop.json', 'stale-source-refusal.json',
            'results/external-terminal-external-fund.json', 'resident-1/results/000001.json',
            'resident-2/results/000001.json', *(f's18-initial-reopened-owner-{n}-snapshot.json' for n in range(3))}
        for name in self.names: self.write(name, {})
        self.write('cleanup.json', dict(native_stop_complete=True, owner_stop_errors=[], service_state_active=True,
            retained_services='retained-services.json', owned_children=[dict(actual_exit=0, actual_signal=None)]))
        self.write('held-fund.json', dict(transaction_hex='1'*64))
        self.write('trade.json',dict(terms_digest='6'*64))
        self.write('results/external-terminal-external-fund.json', dict(transaction_id_hex='2'*64))
        self.write('recovery-view/public-root/native-activation-complete.json',
            dict(schema='cec-swaps-s18-native-activation-v1',disk_reopened=True, writer_generation=2, actors_started=0))
        self.write('recovery-view/public-root/s18-recovered-bob-stop.json',
            dict(schema='cec-pndr-owner-runtime-v3',outcome='stopped', terminal_error=None, unfinished_workers=0, proof_jobs_started=0, network_jobs_started=0))
        for owner, label in ((1, 'native-import'), (2, 'native-fund')):
            self.write(f'resident-{owner}/results/000001.json', dict(label=label, outcome=dict(ok=True,
                result=dict(response=dict(swap=dict(trade_id_hex='3'*64, transaction_id_hex='1'*64))))))
        for leaf in ('master', 'bob'): (self.root / 'restored' / leaf).mkdir(parents=True, mode=0o700)
        self.cut = dict(schema='cec-swaps-s18-r3-restored-stopped-cut-v1', root=str(self.root),
            sequence=21, next_sequence=22, standing_authority_sha256=controller.authority.AUTHORITY_SHA256,
            parent_sha256='b'*64, window_sha256='c'*64, prelaunch_selection_sha256='a'*64, use21_sha256='d'*64,
            native_fund_transaction='1'*64, bitcoin_fund_transaction='2'*64, trade_id_hex='3'*64,
            native_fund_result='resident-2/results/000001.json', native_import_result='resident-1/results/000001.json',
            retained_files_sha256={n:controller.sha(self.root/n) for n in self.names},
            restored_metadata={f'restored/{n}':controller.renewal._primary_master_metadata(self.root/'restored'/n)
                for n in ('master', 'bob')})
        self.write('live-continuations/stopped-cut-0021.json', self.cut)
        pins = self.cut['retained_files_sha256']
        self.selected = dict(schema=controller.R3_FUNDED_SCHEMA, root=str(self.root), sequence=22,
            stage='restored-ready-before-claims', authorization_sha256=controller.authority.AUTHORITY_SHA256,
            parent_sha256='b'*64, window_sha256='c'*64, original_use_sha256='d'*64,
            prelaunch_selection=self.parent['prelaunch_selection'],
            stopped_cut=dict(path=str(self.folder/'stopped-cut-0021.json'),
                sha256=controller.sha(self.folder/'stopped-cut-0021.json')),
            retained=pins, service_retention=dict(sequence=0, report='retained-services.json', sha256=pins['retained-services.json']),
            original_owner_offline_sha256=pins['original-owner-offline.json'],
            recovery_view_prepared_sha256=pins['recovery-view/prepared.json'], corrected_source={},
            **{k:self.cut[k] for k in ('native_fund_transaction','bitcoin_fund_transaction','trade_id_hex',
                'native_fund_result','native_import_result')})
        self.path = self.folder/'selection-0022-public.json'; self.write(str(self.path.relative_to(self.root)), self.selected)
        for patcher in (patch.object(controller,'ROOT',self.root),patch.object(controller.roots,'R3',self.root),
                patch.object(controller.authority,'validate',return_value=self.context),
                patch.object(controller.authority,'validate_cleanup',return_value=self.context),
                patch.object(controller,'r3_current_source')):
            patcher.start();self.addCleanup(patcher.stop)

    def write(self, name, value):
        file = self.root/name;file.parent.mkdir(parents=True,exist_ok=True)
        file.write_bytes(controller.base.encoded(value));file.chmod(0o600)

    def binding(self, admission=True):
        return controller.r3_funded_binding(self.path,controller.sha(self.path),admission)

    def test_admission_is_append_only_and_original_clock_anchor_survives(self):
        self.assertEqual(self.binding(), self.selected)
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.continuation_path=self.path
        journey.continuation_sha256=controller.sha(self.path);journey.capture=SimpleNamespace()
        self.write('controller-parent.json', self.parent)
        original=(self.root/'controller-parent.json').read_bytes()
        with patch.dict(os.environ,{},clear=True):
            journey.enroll_parent()
            self.assertEqual(os.environ['CEC_SWAPS_S18_RETENTION_SEQUENCE'],'22')
            self.assertEqual(os.environ['CEC_SWAPS_S18_RESTORE_SEQUENCE'],'0')
            self.assertNotIn('CEC_SWAPS_S18_CONTINUATION_SEQUENCE',os.environ)
        self.assertEqual(journey.work_deadline_ns,self.parent['work_deadline_monotonic_ns'])
        self.assertEqual((self.root/'controller-parent.json').read_bytes(),original)
        with self.assertRaisesRegex(RuntimeError,'NEXT_LOCAL_INVOCATION'): self.binding()
        (self.root/'restored/bob/new-live-journal').write_text('allowed live state after admission')
        self.assertEqual(self.binding(admission=False),self.selected)

    def test_changed_cut_destination_and_unknown_cleanup_refuse_before_admission(self):
        (self.root/'restored/bob/unexpected').write_text('changed stopped state')
        with self.assertRaisesRegex(RuntimeError,'DESTINATION_METADATA_CHANGED'): self.binding()
        (self.root/'restored/bob/unexpected').unlink()
        self.write('cleanup.json',dict(native_stop_complete=True,owner_stop_errors=['UNKNOWN']))
        with self.assertRaisesRegex(RuntimeError,'STOPPED_CONTEXT_CHANGED'): self.binding()
        self.assertFalse((self.root/'live-uses/use-0022.json').exists())

    def test_original_fund_and_claim_outputs_cannot_be_replaced(self):
        self.selected['native_fund_transaction']='4'*64
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'SAME_FUNDED_OPERATIONS'): self.binding()
        self.selected['native_fund_transaction']='1'*64
        self.write(str(self.path.relative_to(self.root)),self.selected)
        self.write('requests/native-claim-review.json',{})
        with self.assertRaisesRegex(RuntimeError,'NO_PRIOR_CLAIM_OR_ADMISSION'): self.binding()

    def test_reopen_path_cannot_call_activation_import_or_stale_source(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.capture=SimpleNamespace(deadline_ns=123000000000)
        events=[]
        journey.prepare_recovery_view=MagicMock();journey.open_resident=MagicMock(side_effect=lambda *a,**k:events.append('open'))
        journey.recovery_view=SimpleNamespace(wrapper=object())
        # The real early-ready case adds no history itself.
        journey.financial_ready=MagicMock(side_effect=lambda *a:events.append('ready'))
        journey.until=MagicMock(side_effect=lambda getter,predicate,*a,**k:
            (self.assertFalse(predicate(16)),self.assertTrue(predicate(17)),events.append('signed-successor')))
        journey.history=MagicMock(side_effect=lambda target:events.append(('capture',target)))
        journey.height=MagicMock(return_value=15);journey.step=MagicMock();journey.activate_recovery=MagicMock()
        with patch.object(controller,'save') as saved,patch.object(controller,'sha',return_value='a'*64):
            journey.resume_restored_primary()
        journey.open_resident.assert_called_once_with(1,money=True,wrapper=journey.recovery_view.wrapper)
        journey.financial_ready.assert_called_once_with(123.0)
        self.assertEqual(events,['open','signed-successor',('capture',16),'ready'])
        journey.step.assert_not_called();journey.activate_recovery.assert_not_called()
        self.assertEqual(saved.call_args.args[0],self.root/'recovery-protection-ready.json')

    def next_stopped_cut(self):
        previous=self.selected['sequence'];sequence=previous+1
        previous_selection=dict(path=str(self.path),sha256=controller.sha(self.path))
        use_name=f'live-uses/use-{previous:04}.json'
        self.write(use_name,dict(schema='cec-swaps-s18-r3-funded-use-v1',ordinal=previous,
            root=str(self.root),authorization_sha256=controller.authority.AUTHORITY_SHA256,
            parent_sha256='b'*64,window_sha256='c'*64,selection=previous_selection))
        cleanup_name=f'cleanup-primary-{previous:02}.json';report_name=f'retained-services-{previous}.json'
        self.write(cleanup_name,dict(native_stop_complete=True,owner_stop_errors=[],
            service_state_active=True,retained_services=report_name,
            owned_children=[dict(actual_exit=None,actual_signal=15)]))
        self.write(report_name,dict(authenticated_by_owning_restore_only=True))
        pins=dict(self.cut['retained_files_sha256'])
        added=[cleanup_name,report_name,use_name,str(self.path.relative_to(self.root)),
            f'live-continuations/stopped-cut-{previous-1:04}.json']
        if sequence>=24:
            for name in ('recovery-protection-ready.json','results/external-claim-prepare.json'):
                if not (self.root/name).exists():
                    value=(dict(schema='cec-wallet-runtime-client-output-v1',original_command_id=None,
                        response=dict(schema='cec-wallet-runtime-ipc-v1',status='refused',
                            error_code='HISTORY_NOT_READY',command_id=None,swap=None))
                        if name.startswith('results/') else {})
                    self.write(name,value)
                added.append(name)
        for name in added:
            pins[name]=controller.sha(self.root/name)
        retention=dict(sequence=previous,report=report_name,sha256=pins[report_name])
        self.cut={**self.cut,'sequence':previous,'next_sequence':sequence,'retained_files_sha256':pins,
            'previous_use_sha256':pins[use_name],'previous_selection':previous_selection,
            'service_retention':retention}
        cut_name=f'live-continuations/stopped-cut-{previous:04}.json';self.write(cut_name,self.cut)
        self.selected={**self.selected,'sequence':sequence,'retained':pins,'service_retention':retention,
            'stopped_cut':dict(path=str(self.root/cut_name),sha256=controller.sha(self.root/cut_name)),
            'previous_use_sha256':pins[use_name],'previous_selection':previous_selection}
        self.path=self.folder/f'selection-{sequence:04}-public.json'
        self.write(str(self.path.relative_to(self.root)),self.selected)

    def test_invocation23_uses_immediate_archive22_and_same_clock(self):
        self.next_stopped_cut()
        self.assertEqual(self.binding(),self.selected)
        self.write('controller-parent.json',self.parent)
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.continuation_path=self.path
        journey.continuation_sha256=controller.sha(self.path);journey.capture=SimpleNamespace()
        with patch.dict(os.environ,{},clear=True):
            journey.enroll_parent()
            self.assertEqual(os.environ['CEC_SWAPS_S18_RETENTION_SEQUENCE'],'23')
            self.assertEqual(os.environ['CEC_SWAPS_S18_RESTORE_SEQUENCE'],'22')
        self.assertEqual(journey.work_deadline_ns,self.parent['work_deadline_monotonic_ns'])
        self.assertTrue((self.root/'live-uses/use-0022.json').is_file())
        self.assertEqual(self.binding(admission=False),self.selected)

    def test_invocation23_refuses_old_archive_and_changed_original_prefix(self):
        self.next_stopped_cut()
        retention=self.selected['service_retention']
        self.selected['service_retention']=dict(sequence=0,report='retained-services.json',
            sha256=self.selected['retained']['retained-services.json'])
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_SERVICE_CUT'):self.binding()
        self.selected['service_retention']=retention
        self.cut['retained_files_sha256']['trade.json']='e'*64
        self.write('live-continuations/stopped-cut-0022.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0022.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_RETAINED_PREFIX'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0023.json').exists())

    def test_next_stopped_invocation_preserves_prior_readiness_and_has_no_count_ceiling(self):
        self.next_stopped_cut();self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],24)
        self.assertEqual(self.binding(),self.selected)
        original=(self.root/'recovery-protection-ready.json').read_bytes()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.continuation_sha256='f'*64
        journey.capture=SimpleNamespace(deadline_ns=123000000000)
        journey.prepare_recovery_view=MagicMock();journey.open_resident=MagicMock()
        journey.recovery_view=SimpleNamespace(wrapper=object());journey.financial_ready=MagicMock()
        journey.height=MagicMock(return_value=15);journey.until=MagicMock();journey.history=MagicMock()
        with patch.object(controller,'sha',return_value='a'*64):journey.resume_restored_primary()
        ready=json.loads((self.root/'recovery-protection-ready-0024.json').read_bytes())
        self.assertEqual(ready['continuation_sequence'],24)
        self.assertEqual(ready['continuation_selection_sha256'],'f'*64)
        self.assertEqual((self.root/'recovery-protection-ready.json').read_bytes(),original)
        # The cursor checks contiguous names; it cannot skip an unconsumed use.
        self.write('live-uses/use-0025.json',{})
        with self.assertRaisesRegex(RuntimeError,'CONTIGUOUS_LOCAL_USES'):controller.r3_next_sequence()
        self.write('live-uses/use-0024.json',{})
        for number in range(26,44):self.write(f'live-uses/use-{number:04}.json',{})
        self.assertEqual(controller.r3_next_sequence(),44)

    def test_claim_retry_requires_owning_empty_journal_before_forecast_and_prepare(self):
        self.next_stopped_cut();self.next_stopped_cut()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.history_captured=247
        events=[]
        journey.start_recovery_history=lambda through:events.append(('publish',through))
        status=dict(trade_id_hex='3'*64,backend='bitcoin',attempt_ids_hex=['pending-original'],possibly_exposed=True)
        journey.external=lambda label,owner,trade,operation:(events.append(('status',operation)),status)[1]
        journey.require_tail=lambda stage,**fields:events.append(('forecast',stage))
        journey.transact_bitcoin=MagicMock(side_effect=LookupError('stop before test preparation'))
        journey.timed=lambda name,action:action()
        setup=dict(coins=dict(carol_claim_fee='same original fee coin'))
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_EXTERNAL_ATTEMPT_RECONCILIATION_REQUIRED'):
            journey.finish_recovered(setup,[], '3'*64,'1'*64)
        journey.transact_bitcoin.assert_not_called()
        self.assertFalse(any(row[0]=='forecast' for row in events))
        events.clear();status.update(attempt_ids_hex=[],possibly_exposed=False)
        with self.assertRaisesRegex(LookupError,'stop before test preparation'):
            journey.finish_recovered(setup,[],'3'*64,'1'*64)
        self.assertEqual([row[0] for row in events],['publish','status','forecast'])
        self.assertEqual(journey.transact_bitcoin.call_args.kwargs['prepare_label'],
            'primary-24-external-claim-prepare')

    def test_unique_prepare_preserves_refusal_and_keeps_canonical_original_followup_labels(self):
        self.next_stopped_cut();self.next_stopped_cut()
        old=(self.root/'results/external-claim-prepare.json').read_bytes()
        journey=controller.Journey.__new__(controller.Journey)
        journey.external=MagicMock(side_effect=[dict(attempt_id_hex='attempt'),
            dict(transaction_id_hex='transaction'),dict(transaction_id_hex='transaction'),
            dict(canonical_charge={'same':'charge'}),dict(checked_delivery={'same':'delivery'})])
        journey.transact_bitcoin('external-claim',2,'3'*64,dict(kind='Claim'),secret=True,
            prepare_label='primary-24-external-claim-prepare')
        labels=[call.args[0] for call in journey.external.call_args_list]
        self.assertEqual(labels,['primary-24-external-claim-prepare','external-claim-sign',
            'external-claim-submit','external-claim-query-0','external-claim-delivery'])
        self.assertEqual((self.root/'results/external-claim-prepare.json').read_bytes(),old)
        self.assertTrue((self.root/'results/external-terminal-external-claim.json').exists())

    def test_history_publisher_cannot_return_an_older_finite_cut_than_retained_data(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.history_captured=247;journey.history_through=235
        journey.history_server=SimpleNamespace(poll=lambda:None)
        journey.history_manifest=MagicMock(side_effect=LookupError('selected cut reached'))
        with self.assertRaisesRegex(LookupError,'selected cut reached'):
            journey.start_recovery_history(235)
        journey.history_manifest.assert_called_once_with(247)

    def confirmed_claim_cut(self):
        self.next_stopped_cut();self.next_stopped_cut();self.next_stopped_cut()
        transaction='4'*64;attempt='5'*64
        charge=dict(transaction=list(bytes.fromhex(transaction)),paid=1000,block=dict(height=194))
        delivery=dict(transaction=list(bytes.fromhex(transaction)),paid=1000,principal_sats=1000000)
        claim=dict(attempt_id_hex=attempt,transaction_id_hex=transaction,
            prepare_result='results/primary-24-external-claim-prepare.json',
            sign_result='results/external-claim-sign.json',submit_result='results/external-claim-submit.json',
            terminal_result='results/external-terminal-external-claim.json',delivery_result='results/external-claim-delivery.json')
        for key in ('prepare_result','sign_result','submit_result','delivery_result'):
            swap=dict(trade_id_hex='3'*64,backend='bitcoin')
            swap.update(dict(attempt_id_hex=attempt) if key=='prepare_result' else
                dict(checked_delivery=delivery) if key=='delivery_result' else dict(transaction_id_hex=transaction))
            self.write(claim[key],dict(schema='cec-wallet-runtime-client-output-v1',original_command_id=None,
                response=dict(schema='cec-wallet-runtime-ipc-v1',status='observed',error_code=None,swap=swap)))
        self.write(claim['terminal_result'],dict(owner=2,action='Claim',attempt_id_hex=attempt,
            transaction_id_hex=transaction,canonical_charge=charge,checked_delivery=delivery))
        refusal='resident-1/results/000019.json'
        self.write(refusal,dict(schema='cec-swaps-s18-resident-result-v1',owner=1,label='bob-public-secret',
            outcome=dict(ok=True,result=dict(response=dict(status='refused',error_code='RUNTIME_REFUSED')))))
        for name in [claim[key] for key in ('prepare_result','sign_result','submit_result','terminal_result','delivery_result')]+[refusal]:
            self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        self.cut.update(stage=controller.R3_CONFIRMED_CLAIM_STAGE,bitcoin_claim=claim,bob_observe_refusal=refusal)
        self.write('live-continuations/stopped-cut-0024.json',self.cut)
        self.selected.update(stage=controller.R3_CONFIRMED_CLAIM_STAGE,bitcoin_claim=claim,
            bob_observe_refusal=refusal,host_correction=dict(build_id='checked-host',sha256='f'*64),
            bob_public_observation=controller.r3_bob_observation(25))
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0024.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        return charge,delivery

    def test_confirmed_claim_stage_binds_receipts_and_preclaim_route_still_refuses(self):
        self.confirmed_claim_cut()
        self.assertEqual(self.binding(),self.selected)
        self.selected['stage']=self.cut['stage']=controller.R3_PRECLAIM_STAGE
        self.write('live-continuations/stopped-cut-0024.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0024.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'CLOSED_HISTORY_REFUSAL|NO_PRIOR_CLAIM_OR_ADMISSION'):self.binding()

    def test_confirmed_claim_reconciliation_only_queries_delivery_then_bob_observation(self):
        charge,delivery=self.confirmed_claim_cut()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.history_captured=300
        journey.start_recovery_history=MagicMock();journey.timed=lambda name,action:action()
        journey.transact_bitcoin=MagicMock();journey.prepare_first_bitcoin_claim=MagicMock()
        journey.finish_native_claim=MagicMock()
        result=Path(self.selected['bob_public_observation']['result']);number=int(result.stem)
        journey.residents={1:dict(sequence=number)}
        identity=dict(trade_id_hex='3'*64,backend='bitcoin')
        observed=dict(trade_id_hex='3'*64,observed_preimage_transaction_id_hex='4'*64)
        def external(label,owner,trade,operation):
            if operation['operation']=='query':return dict(identity,attempt_ids_hex=['5'*64],canonical_charge=charge)
            if operation['operation']=='verify_delivery':return dict(identity,checked_delivery=delivery)
            self.write(f'resident-1/inbox/{number:06}.json',dict(label=label))
            self.write(str(result),dict(schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=number,
                label=label,request_sha256=controller.sha(self.root/f'resident-1/inbox/{number:06}.json'),
                outcome=dict(ok=True,result=dict(response=dict(status='observed',swap=observed)))))
            return observed
        journey.external=MagicMock(side_effect=external)
        journey.finish_recovered({},[],'3'*64,'1'*64)
        self.assertEqual([call.args[3]['operation'] for call in journey.external.call_args_list],
            ['query','verify_delivery','observe'])
        self.assertEqual(journey.external.call_args_list[-1].args[0],'primary-25-bob-public-secret')
        journey.transact_bitcoin.assert_not_called();journey.prepare_first_bitcoin_claim.assert_not_called()
        journey.finish_native_claim.assert_called_once_with({},[],'3'*64,'1'*64)
        journey.external=MagicMock(return_value=dict(identity,attempt_ids_hex=['5'*64],canonical_charge=None))
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_BITCOIN_CLAIM_CANONICALITY'):
            journey.reconcile_bitcoin_claim('3'*64)

    def test_financial_owner_open_publishes_suffix_captured_during_readiness(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.residents={};journey.owner_captures=[];journey.recovery_view=None
        journey.work_deadline_ns=10**25;journey.history_captured=10
        journey.current_cut=lambda:9;journey.height=lambda:12
        events=[];journey.history=lambda target:events.append(('capture',target))
        journey.start_recovery_history=lambda target:events.append(('publish',target))
        journey.until=lambda getter,predicate,*a,**k:self.assertTrue(predicate(getter()))
        future=SimpleNamespace(done=lambda:False)
        def opening(worker):
            journey.history_captured=20
            self.write('resident-0/ready-000001.json',dict(managed_one_use_authority=True))
            events.append(('actual-ready',20));return future
        journey.pool=SimpleNamespace(submit=opening)
        with patch.object(controller.base,'Capture',return_value=SimpleNamespace()):journey.open_resident(0,money=True)
        self.assertEqual(events,[('capture',10),('publish',10),('actual-ready',20),('publish',20)])

    def test_both_native_ready_callbacks_publish_before_ack_under_the_ready_lock(self):
        for interface in ('step','owner'):
            with self.subTest(interface=interface):
                journey=controller.Journey.__new__(controller.Journey)
                journey.ready_lock=threading.Lock();journey.history_captured=10
                journey.plan=dict(final_cut_ceiling=4094);journey.height=lambda:30
                journey.until=lambda getter,predicate,*a,**k:self.assertTrue(predicate(getter()))
                journey.history=MagicMock();events=[]
                def financial(parent):
                    events.append(('financial',journey.ready_lock.locked()));journey.history_captured=20
                journey.financial_ready=financial
                journey.start_recovery_history=lambda cut:events.append(('publish',cut,journey.ready_lock.locked()))
                journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+300*10**9)
                journey.roles=dict(wallet_test=dict(path='/public/test-only-no-exec'))
                journey.core_fds=()
                def consume_ready(callback):
                    callback(123.0);events.append(('ack',journey.ready_lock.locked()))
                if interface=='step':
                    def phase(*a,**fields):consume_ready(fields['native_ready']);return 'returned'
                    with patch.object(controller,'phase',side_effect=phase):
                        self.assertEqual(journey.step('callback-order',height=9,release=True),'returned')
                else:
                    journey.current_cut=lambda:9;journey.residents={};journey.owner_captures=[]
                    journey.recovery_view=None;journey.work_deadline_ns=journey.capture.deadline_ns
                    journey.execution_namespace=SimpleNamespace(command=lambda argv:argv,descriptor=42)
                    folder=self.root/'mock-callback-capture';folder.mkdir();(folder/'stdout').write_bytes(b'SWAPS_S18_PHASE_PASS')
                    def capture_call(*a,**fields):
                        consume_ready(fields['native_ready'])
                        self.write('resident-0/ready-000001.json',dict(managed_one_use_authority=True));return folder
                    def submit(worker):worker();return SimpleNamespace(done=lambda:False)
                    journey.pool=SimpleNamespace(submit=submit)
                    with patch.object(controller.base,'Capture',return_value=SimpleNamespace(call=capture_call)):
                        journey.open_resident(0,money=True)
                index=events.index(('financial',True))
                self.assertEqual(events[index:index+3],[('financial',True),('publish',20,True),('ack',False)])

    def test_protective_tail_keeps_native_deadline_after_bitcoin_reveal_is_past(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.plan=controller.default_plan();journey.total_deadline_ns=time.monotonic_ns()+40000*10**9
        journey.height=lambda:1;journey.run=SimpleNamespace(manifest=dict(validators=[{}]*4));journey.residents={1:{}}
        journey.continuation_selection=None
        statuses=dict(remaining_handovers=50,reserved_journal_bytes=0,max_journal_bytes=100,
            financial_ready=True,consensus_ready=True)
        journey.fee_control=lambda *a:statuses
        timing=dict(external_refund=int(time.time())-100,native_refund=int(time.time())+30000,
            clock_uncertainty=1,external_claim=300,safety_margin=60)
        self.write('trade.json',dict(terms=dict(timing=timing)))
        with patch.object(controller,'save'):
            journey.require_tail('native_claim_intake',protective=True)
            with self.assertRaisesRegex(RuntimeError,'ORIGINAL_REVEAL_AND_PROTECTIVE_TAIL'):
                journey.require_tail('native_claim_intake',disclosure=True)
            timing['native_refund']=int(time.time())+1;self.write('trade.json',dict(terms=dict(timing=timing)))
            with self.assertRaisesRegex(RuntimeError,'ORIGINAL_REVEAL_AND_PROTECTIVE_TAIL'):
                journey.require_tail('native_claim_intake',protective=True)

    def completed_manual_cut(self):
        self.confirmed_claim_cut()
        observed=self.selected['bob_public_observation'];result=Path(observed['result'])
        request=f'resident-1/inbox/{result.name}'
        self.write(request,dict(label=observed['label']))
        self.write(str(result),dict(schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=int(result.stem),
            label=observed['label'],request_sha256=controller.sha(self.root/request),outcome=dict(ok=True,result=dict(
                response=dict(status='observed',swap=dict(trade_id_hex='3'*64,observed_preimage_transaction_id_hex='4'*64))))))
        stop='recovery-view-live-0025/public-root/s18-recovered-bob-stop.json'
        self.write(stop,dict(schema='cec-pndr-owner-runtime-v3',outcome='stopped',proof_jobs_started=0,
            unfinished_workers=0,terminal_error=None))
        denied=dict(approved=False,dispatched=False,retained=False,state='OWNER_DENIED')
        self.write('resident-1/inbox/000027.json',dict(label='first-claim-denied'))
        self.write('resident-1/results/000027.json',dict(owner=1,sequence=27,label='first-claim-denied',
            request_sha256=controller.sha(self.root/'resident-1/inbox/000027.json'),outcome=dict(ok=True,result=denied)))
        self.write('manual-claim-refusal.json',dict(status='PASS',denied=denied,monitor_enrolled=False,
            actor_stop_report=stop,actor_stop_report_sha256=controller.sha(self.root/stop),activity_before=[],activity_after=[]))
        self.next_stopped_cut()
        for name in (str(result),request,stop,'manual-claim-refusal.json','resident-1/results/000027.json',
                     'resident-1/inbox/000027.json'):
            self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        manual=dict(report='manual-claim-refusal.json',observed=observed)
        self.cut.update(stage=controller.R3_MANUAL_DENIAL_STAGE,manual_denial=manual)
        self.write('live-continuations/stopped-cut-0025.json',self.cut)
        self.selected.update(stage=controller.R3_MANUAL_DENIAL_STAGE,manual_denial=manual)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0025.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)

    def test_completed_manual_stage_preserves_observation_denial_and_stops_before_new_native_review(self):
        self.completed_manual_cut();self.assertEqual(self.binding(),self.selected)
        original=(self.root/'manual-claim-refusal.json').read_bytes()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.history_captured=350
        journey.start_recovery_history=MagicMock();journey.reconcile_bitcoin_claim=MagicMock()
        journey.prepare_first_bitcoin_claim=MagicMock();journey.external=MagicMock();journey.finish_native_claim=MagicMock()
        journey.finish_recovered({},[],'3'*64,'1'*64)
        journey.reconcile_bitcoin_claim.assert_called_once_with('3'*64)
        journey.external.assert_not_called();journey.prepare_first_bitcoin_claim.assert_not_called()
        journey.deny_first_native_claim=MagicMock();journey.native_claim_readiness=MagicMock()
        journey.require_tail=MagicMock(side_effect=LookupError('stop at fresh protective forecast'));journey.swap=MagicMock()
        with self.assertRaisesRegex(LookupError,'fresh protective forecast'):
            controller.Journey.finish_native_claim(journey,{},[],'3'*64,'1'*64)
        journey.deny_first_native_claim.assert_not_called();journey.swap.assert_not_called()
        journey.native_claim_readiness.assert_called_once_with('primary-26-')
        journey.require_tail.assert_called_once_with('native_claim_intake',protective=True)
        self.assertEqual((self.root/'manual-claim-refusal.json').read_bytes(),original)

    def test_native_claim_readiness_converges_owning_history_and_current_epoch_without_reopen_or_sign(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+300*10**9)
        original_deadline=journey.capture.deadline_ns;journey.ready_lock=threading.Lock();events=[];iteration=0
        journey.run=SimpleNamespace(manifest=dict(validators=[{}]*4));journey.history_captured=10
        def ready(parent):
            nonlocal iteration
            iteration+=1;journey.history_captured=10+iteration;events.append(('financial',iteration))
        journey.financial_ready=ready;journey.start_recovery_history=lambda target:events.append(('publish',target))
        polls={}
        def resident(owner,label,action):
            events.append((action,iteration))
            if action=='discover':return dict(response=dict(status='observed'))
            polls[iteration]=polls.get(iteration,0)+1
            return dict(response=dict(status='observed',payload=dict(verified_height=journey.history_captured,
                private_scan_height=0 if polls[iteration]==1 else journey.history_captured,pending_commands=0,
                paused=False,seed_only_guard=False,contradiction_guard=False)))
        journey.resident=resident
        def until(getter,predicate,*a,**k):
            self.assertFalse(predicate(getter()));self.assertTrue(predicate(getter()))
        journey.until=until
        journey.fee_control=lambda *a:dict(financial_ready=iteration>1,consensus_ready=True)
        journey.open_resident=MagicMock();journey.swap=MagicMock()
        journey.native_claim_readiness('primary-26-')
        self.assertEqual(iteration,2)
        self.assertEqual(events[:3],[('financial',1),('publish',11),('discover',1)])
        self.assertIn(('publish',12),events)
        journey.open_resident.assert_not_called();journey.swap.assert_not_called()
        self.assertEqual(journey.capture.deadline_ns,original_deadline)

    def accepted_native_cut(self):
        self.completed_manual_cut()
        command=hashlib.sha256(b'CEC-SWAPS-S18-P2\0native-claim').digest()[:16].hex()
        review='requests/native-claim-review.json'
        self.write(review,dict(command_id=command,trade_id_hex='3'*64,terms_digest_hex='6'*64,
            owner='bob',restored=True,approval=True,automatic_monitor=False,whole_native_atoms=40,independent_fee_atoms=1))
        added=[review]
        for number,label in ((34,'native-claim'),(35,'native-claim-query-1'),(36,'native-claim-query-2')):
            inbox=f'resident-1/inbox/{number:06}.json';result=f'resident-1/results/{number:06}.json'
            request=dict(sequence=number,label=label)
            request.update(dict(action='swap',approve=True,operation=dict(op='protective_claim',command_id=command,
                trade_id_hex='3'*64,fee=1)) if number==34 else dict(action='query',original_label='native-claim'))
            self.write(inbox,request)
            outcome=(dict(ok=False,error_class='S09_EXACT_RETAINED_QUERY') if number==36 else
                dict(ok=True,result=dict(local_request_id=command,command_request_sha256='7'*64,
                    response=dict(status='accepted' if number==34 else 'observed',error_code=None,command_id=command))))
            self.write(result,dict(schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=number,label=label,
                request_sha256=controller.sha(self.root/inbox),outcome=outcome))
            added.extend((inbox,result))
        self.next_stopped_cut()
        cleanup='cleanup-primary-26.json';value=json.loads((self.root/cleanup).read_bytes())
        value['owner_stop_errors']=['OWNER_1_RuntimeError'];self.write(cleanup,value);added.append(cleanup)
        for name in ('provider-plan','controller-parent.json','runtime.json','native/manifest.json','native/engine-genesis.json'):
            if not (self.root/name).exists():self.write(name,{})
            added.append(name)
        for name in added:self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        native=dict(command_id_hex=command,original_label='native-claim',review=review,
            request='resident-1/inbox/000034.json',accepted_result='resident-1/results/000034.json',
            observed_query='resident-1/results/000035.json',failed_query='resident-1/results/000036.json',
            local_request_id=command,command_request_sha256='7'*64)
        reconciliation=dict(prior_cleanup=dict(path=cleanup,sha256=controller.sha(self.root/cleanup)),
            required_mode='paused-owning-original-query')
        self.cut.update(stage=controller.R3_ACCEPTED_NATIVE_STAGE,native_claim=native,cleanup_reconciliation=reconciliation)
        self.write('live-continuations/stopped-cut-0026.json',self.cut)
        self.selected.update(stage=controller.R3_ACCEPTED_NATIVE_STAGE,native_claim=native,
            cleanup_reconciliation=reconciliation,provider_correction={'unit_checked':'provider'})
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0026.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)

    def test_accepted_stage_preserves_exact_claim_and_allows_only_old_specific_stop_error(self):
        self.accepted_native_cut();self.assertEqual(self.binding(),self.selected)
        original=(self.root/'cleanup-primary-26.json').read_bytes()
        self.selected['native_claim']['command_id_hex']='8'*32
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'EXACT_ACCEPTED_NATIVE_CLAIM'):self.binding()
        self.assertEqual((self.root/'cleanup-primary-26.json').read_bytes(),original)
        self.assertFalse((self.root/'live-uses/use-0027.json').exists())

    def test_accepted_admission_requires_provider_plan_pin_and_checks_its_actual_bytes(self):
        self.accepted_native_cut()
        pins=dict(self.cut['retained_files_sha256']);pins.pop('provider-plan')
        self.cut['retained_files_sha256']=pins;self.selected['retained']=pins
        self.write('live-continuations/stopped-cut-0026.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0026.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'STOPPED_CONTEXT_COMPLETE'):self.binding()
        pins['provider-plan']=controller.sha(self.root/'provider-plan')
        self.write('live-continuations/stopped-cut-0026.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0026.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        self.write('provider-plan',dict(changed=True))
        with self.assertRaisesRegex(RuntimeError,'STOPPED_CONTEXT_CHANGED'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0027.json').exists())

    def test_later_healthy_cleanup_uses_latest_archive_without_erasing_old_owner_error(self):
        self.accepted_native_cut();old=(self.root/'cleanup-primary-26.json').read_bytes()
        self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],28);self.assertEqual(self.binding(),self.selected)
        self.assertEqual(self.selected['service_retention']['sequence'],27)
        self.assertEqual(self.selected['cleanup_reconciliation']['prior_cleanup']['path'],'cleanup-primary-26.json')
        self.assertEqual((self.root/'cleanup-primary-26.json').read_bytes(),old)
        self.assertEqual(json.loads(old)['owner_stop_errors'],['OWNER_1_RuntimeError'])

    def latest_failed_owner_cut(self):
        self.accepted_native_cut()
        for _ in range(4):self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],31)
        name='cleanup-primary-30.json';value=controller.read(self.root/name)
        value['owner_stop_errors']=['OWNER_1_RuntimeError']
        self.repin_latest_cleanup(name,value)
        return name,value

    def repin_latest_cleanup(self,name,value):
        self.write(name,value)
        self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        cutpath=self.selected['stopped_cut']['path']
        self.write(str(Path(cutpath).relative_to(self.root)),self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(Path(cutpath))
        self.write(str(self.path.relative_to(self.root)),self.selected)

    def test_latest_owner_error_allows_only_paused_original_reconciliation_and_preserves_errors(self):
        name,value=self.latest_failed_owner_cut()
        old26=(self.root/'cleanup-primary-26.json').read_bytes();old30=(self.root/name).read_bytes()
        self.assertEqual(self.binding(),self.selected)
        self.assertEqual(self.selected['cleanup_reconciliation']['prior_cleanup']['path'],'cleanup-primary-26.json')
        self.assertEqual((self.root/name).read_bytes(),old30)
        self.assertEqual((self.root/'cleanup-primary-26.json').read_bytes(),old26)
        self.assertEqual(self.selected['service_retention']['sequence'],30)
        self.assertFalse((self.root/'live-uses/use-0031.json').exists())

    def test_latest_owner_error_refuses_wrong_error_live_children_or_native_stop_failure(self):
        name,value=self.latest_failed_owner_cut()
        for change in (dict(owner_stop_errors=['OWNER_1_UnknownError']),dict(native_stop_complete=False),
                       dict(owned_children=[dict(actual_exit=None,actual_signal=None)])):
            with self.subTest(change=change):
                self.repin_latest_cleanup(name,dict(value,**change))
                with self.assertRaisesRegex(RuntimeError,'PREVIOUS_OWNERS_STOPPED'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0031.json').exists())

    def test_latest_owner_error_requires_exact_paused_mode_and_original_context(self):
        self.latest_failed_owner_cut()
        self.selected['cleanup_reconciliation'].pop('required_mode')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'PAUSED_COLD_RECONCILIATION_ONLY'):self.binding()
        self.selected['cleanup_reconciliation']['required_mode']='paused-owning-original-query'
        self.selected['native_claim']['command_request_sha256']='8'*64
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'EXACT_ACCEPTED_NATIVE_CLAIM'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0031.json').exists())

    def candidate_cut(self):
        self.accepted_native_cut();original=self.selected['native_claim']
        name='resident-1/results/000055.json'
        inbox='resident-1/inbox/000055.json'
        self.write(inbox,dict(sequence=55,label='primary-31-accepted-native-query-5',action='query',original_label='native-claim'))
        self.cut['retained_files_sha256'][inbox]=controller.sha(self.root/inbox)
        row=dict(schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=55,label='primary-31-accepted-native-query-5',
            request_sha256=controller.sha(self.root/inbox),outcome=dict(ok=True,result=dict(local_request_id=original['local_request_id'],
                command_request_sha256=original['command_request_sha256'],response=dict(status='observed',error_code=None,
                    command_id=original['command_id_hex'],contact_payment=dict(operation=dict(transaction_id_hex='9'*64))))))
        self.write(name,row);self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        descriptor=dict(transaction_id_hex='9'*64,source_result=name)
        self.cut['native_candidate']=descriptor;self.selected['native_candidate']=descriptor
        self.write('live-continuations/stopped-cut-0026.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0026.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        return row

    def test_native_candidate_binds_actual_observed_original_and_refuses_foreign_or_omitted_candidate(self):
        row=self.candidate_cut();self.assertEqual(self.binding(),self.selected)
        del self.selected['native_candidate']
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'SAME_NATIVE_CANDIDATE'):self.binding()
        self.selected['native_candidate']=self.cut['native_candidate']
        name=self.selected['native_candidate']['source_result']
        row['outcome']['result']['command_request_sha256']='8'*64
        self.write(name,row);self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        self.write('live-continuations/stopped-cut-0026.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0026.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        with self.assertRaisesRegex(RuntimeError,'NATIVE_CANDIDATE_ORIGINAL'):self.binding()

    def test_raw_native_candidate_statuses_share_one_private_append_file_without_implying_settlement(self):
        self.candidate_cut()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.continuation_sha256='a'*64
        responses=[dict(ok=False,code='NOT_FOUND',data=None),
                   dict(ok=True,code=None,data=dict(status='PENDING_UNKNOWN')),
                   dict(ok=False,code='RECOVERY_GUARDED',data=dict(detail='actual node reply')),
                   dict(ok=True,code=None,data=dict(status='CHECKPOINTED',checkpoint_height=12,tx_id_hex='9'*64,last_error=None))]
        public=MagicMock(side_effect=responses)
        journey.run=SimpleNamespace(manifest=dict(validators=[{},dict(api_address='actual-pinned-node')]),public_request=public)
        self.assertEqual(journey.observe_native_candidate_start(),responses[0])
        original=self.selected['native_claim']
        response=dict(status='observed',command_id=original['command_id_hex'],
            contact_payment=dict(operation=dict(transaction_id_hex='9'*64)))
        self.assertIsNone(journey.settled_native_claim(response));self.assertIsNone(journey.settled_native_claim(response))
        self.assertEqual(journey.settled_native_claim(response)['transaction_id_hex'],'9'*64)
        file=self.root/'native-claim-node-status-0027.jsonl'
        rows=[json.loads(raw) for raw in file.read_bytes().splitlines()]
        self.assertEqual([row['response'] for row in rows],responses)
        self.assertEqual(rows[0]['phase'],'startup-before-owner-open')
        self.assertTrue(all(row['source_result']['sha256']==self.selected['retained']['resident-1/results/000055.json'] for row in rows))
        self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
        self.assertEqual(len(list(self.root.glob('native-claim-node-status-*'))),1)
        before=file.read_bytes()
        with self.assertRaisesRegex(RuntimeError,'NATIVE_STATUS_NO_CLOBBER'):journey.observe_native_candidate_start()
        response['swap']=dict(transaction_id_hex='8'*64)
        with self.assertRaisesRegex(RuntimeError,'NATIVE_CANDIDATE_CHANGED'):journey.settled_native_claim(response)
        self.assertEqual(file.read_bytes(),before);self.assertEqual(public.call_count,4)
        public.assert_called_with('actual-pinned-node',dict(operation='get_payment_status',tx_id_hex='9'*64),timeout=5,return_envelope=True)

    def test_native_status_transport_failure_is_retained_without_success_or_new_operation(self):
        self.candidate_cut()
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=self.selected;journey.continuation_sha256='a'*64
        journey.run=SimpleNamespace(manifest=dict(validators=[{},dict(api_address='actual-pinned-node')]),
            public_request=MagicMock(side_effect=TimeoutError('not retained in DATA')))
        with self.assertRaises(TimeoutError):journey.observe_native_candidate_start()
        row=json.loads((self.root/'native-claim-node-status-0027.jsonl').read_text())
        self.assertEqual(row['api_error_class'],'TimeoutError');self.assertNotIn('response',row)
        self.assertNotIn('not retained in DATA',json.dumps(row))

    def pending_read_cut(self):
        self.accepted_native_cut()
        for _ in range(7):self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],34)
        name='resident-1/inbox/000073.json'
        self.write(name,dict(schema='cec-swaps-s18-resident-request-v1',sequence=73,
            label='primary-33-accepted-native-query-8',action='query',original_label='native-claim'))
        self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        pending=dict(owner=1,sequence=73,request=name,request_sha256=controller.sha(self.root/name))
        self.cut['pending_owner_read']=pending;self.selected['pending_owner_read']=pending
        cleanup='cleanup-primary-33.json';value=controller.read(self.root/cleanup)
        value['owner_stop_errors']=['OWNER_1_FileExistsError'];self.repin_latest_cleanup(cleanup,value)
        return cleanup,value

    def test_exact_pending_read_allows_guarded_fileexists_cleanup_without_changing_old_inbox(self):
        name,value=self.pending_read_cut();raw=(self.root/'resident-1/inbox/000073.json').read_bytes()
        self.assertEqual(self.binding(),self.selected)
        self.assertEqual((self.root/'resident-1/inbox/000073.json').read_bytes(),raw)
        self.assertEqual(controller.read(self.root/name)['owner_stop_errors'],['OWNER_1_FileExistsError'])
        self.assertFalse((self.root/'resident-1/results/000073.json').exists())
        self.assertFalse((self.root/'live-uses/use-0034.json').exists())

    def test_fileexists_requires_exact_unanswered_read_not_financial_request_or_replayed_result(self):
        self.pending_read_cut()
        del self.selected['pending_owner_read'];self.cut.pop('pending_owner_read')
        self.repin_latest_cleanup('cleanup-primary-33.json',controller.read(self.root/'cleanup-primary-33.json'))
        with self.assertRaisesRegex(RuntimeError,'PREVIOUS_OWNERS_STOPPED'):self.binding()
        name='resident-1/inbox/000073.json';pending=dict(owner=1,sequence=73,request=name,request_sha256=controller.sha(self.root/name))
        self.selected['pending_owner_read']=pending;self.cut['pending_owner_read']=pending
        self.write('resident-1/results/000073.json',dict(outcome=dict(ok=False)))
        self.repin_latest_cleanup('cleanup-primary-33.json',controller.read(self.root/'cleanup-primary-33.json'))
        with self.assertRaisesRegex(RuntimeError,'PENDING_QUERY_NOT_REPLACED'):self.binding()
        (self.root/'resident-1/results/000073.json').unlink()
        request=controller.read(self.root/name);request['action']='swap';self.write(name,request)
        self.cut['retained_files_sha256'][name]=controller.sha(self.root/name);pending['request_sha256']=controller.sha(self.root/name)
        self.repin_latest_cleanup('cleanup-primary-33.json',controller.read(self.root/'cleanup-primary-33.json'))
        with self.assertRaisesRegex(RuntimeError,'PENDING_QUERY_ONLY'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0034.json').exists())

    def test_pending_read_without_actual_hash_pin_cannot_qualify_even_if_null_values_match(self):
        self.pending_read_cut()
        name='resident-1/inbox/000073.json'
        self.cut['retained_files_sha256'].pop(name)
        self.selected['pending_owner_read']['request_sha256']=None
        self.repin_latest_cleanup('cleanup-primary-33.json',controller.read(self.root/'cleanup-primary-33.json'))
        with self.assertRaisesRegex(RuntimeError,'EXACT_PENDING_OWNER_READ'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0034.json').exists())

    def test_pending_read_start_expects_ready74_without_writing_a_new_request73(self):
        self.pending_read_cut();directory=self.root/'resident-1'
        for number in range(1,73):
            file=directory/'results'/f'{number:06}.json'
            if not file.exists():self.write(str(file.relative_to(self.root)),dict(stopped_public_result=number))
        raw=(directory/'inbox/000073.json').read_bytes()
        journey=controller.Journey.__new__(controller.Journey);journey.continuation_selection=self.selected
        journey.continuation_sha256='a'*64;journey.residents={};journey.recovery_view=SimpleNamespace(wrapper=lambda argv:argv)
        journey.current_cut=lambda:1;journey.height=lambda:3;journey.history_captured=2;journey.history=MagicMock();journey.start_recovery_history=MagicMock()
        journey.owner_captures=[];journey.work_deadline_ns=time.monotonic_ns()+10**9
        journey.capture=SimpleNamespace(deadline_ns=journey.work_deadline_ns);journey.ready_lock=threading.Lock();journey.core_fds=()
        journey.execution_namespace=SimpleNamespace(descriptor=17);journey.pool=SimpleNamespace(submit=lambda fn:controller.concurrent.futures.Future())
        def until(getter,predicate,label,**fields):
            if label=='S18_MANAGED_OWNER_READY':
                self.assertEqual(journey.residents[1]['sequence'],74)
                original=self.selected['native_claim']
                self.write('resident-1/ready-000074.json',dict(managed_one_use_authority=True,paused_start=True,paused=True,
                    initial_status=dict(status='observed',payload=dict(paused=True)),operation_selection_sha256='a'*64,
                    accepted_command_id_hex=original['command_id_hex'],accepted_local_request_id=original['local_request_id'],
                    accepted_command_request_sha256=original['command_request_sha256']))
                self.assertTrue(predicate(getter()))
        journey.until=until
        with patch.object(controller,'execution_authority'),patch.object(controller.base,'Capture',return_value=SimpleNamespace(deadline_ns=None)):
            journey.open_resident(1,money=True,wrapper=journey.recovery_view.wrapper,paused_start=True)
        self.assertEqual(journey.residents[1]['sequence'],74)
        self.assertEqual((directory/'inbox/000073.json').read_bytes(),raw)
        self.assertFalse((directory/'inbox/000074.json').exists());self.assertFalse((directory/'results/000073.json').exists())

    def settled_native_cut(self):
        self.candidate_cut()
        for _ in range(8):self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],35)
        original=self.selected['native_claim'];query='resident-1/results/000102.json';request='resident-1/inbox/000102.json'
        self.write(request,dict(schema='cec-swaps-s18-resident-request-v1',sequence=102,
            label='primary-34-accepted-native-query-24',action='query',original_label='native-claim'))
        self.write(query,dict(schema='cec-swaps-s18-resident-result-v1',owner=1,sequence=102,
            label='primary-34-accepted-native-query-24',request_sha256=controller.sha(self.root/request),
            outcome=dict(ok=True,result=dict(local_request_id=original['local_request_id'],
                command_request_sha256=original['command_request_sha256'],response=dict(status='observed',error_code=None,
                    command_id=original['command_id_hex'],contact_payment=dict(operation=dict(transaction_id_hex='9'*64)))))))
        audit=dict(schema='cec-swaps-s18-native-claim-reconciliation-v1',root=str(self.root),sequence=34,
            original_command_id=original['command_id_hex'],original_request_sha256=original['command_request_sha256'],
            actual_settled_query=dict(path=query,sha256=controller.sha(self.root/query)),node_checkpointed=dict(
                transaction_id_hex='9'*64,observation=dict(status='CHECKPOINTED',tx_id_hex='9'*64,checkpoint_height=663,last_error=None)))
        name='native-claim-reconciliation-0034.json';self.write(name,audit)
        for item in (name,query,request):self.cut['retained_files_sha256'][item]=controller.sha(self.root/item)
        settled=dict(transaction_id_hex='9'*64,checkpoint_height=663,reconciliation=name)
        self.cut['native_settlement']=settled;self.selected['native_settlement']=settled
        self.repin_latest_cleanup('cleanup-primary-34.json',controller.read(self.root/'cleanup-primary-34.json'))
        return audit

    def test_settlement_cursor_joins_original_owning_query_and_node_checkpoint(self):
        audit=self.settled_native_cut();self.assertEqual(self.binding(),self.selected)
        name='native-claim-reconciliation-0034.json';audit['node_checkpointed']['observation']['checkpoint_height']=664
        self.write(name,audit);self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        self.repin_latest_cleanup('cleanup-primary-34.json',controller.read(self.root/'cleanup-primary-34.json'))
        with self.assertRaisesRegex(RuntimeError,'RETAINED_NATIVE_SETTLEMENT'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0035.json').exists())

    def test_settled_cursor_never_continues_and_refuses_missing_fresh_owning_or_node_confirmation(self):
        journey,events=self.accepted_native_runner(settled_first=True)
        journey.continuation_selection['native_settlement']=dict(transaction_id_hex='9'*64,checkpoint_height=48,
            reconciliation='already-validated-public-audit')
        self.assertEqual(journey.resume_accepted_native_claim(),'9'*64)
        self.assertNotIn('continue_swap',[item[0] for item in events]);self.assertIn('resume',[item[0] for item in events])
        (self.root/'native-claim-reconciliation-0027.json').unlink()
        journey,events=self.accepted_native_runner()
        journey.continuation_selection['native_settlement']=dict(transaction_id_hex='9'*64,checkpoint_height=48,
            reconciliation='already-validated-public-audit')
        with self.assertRaisesRegex(RuntimeError,'FRESH_SETTLED_ORIGINAL_REQUIRED'):journey.resume_accepted_native_claim()
        self.assertNotIn('continue_swap',[item[0] for item in events]);self.assertNotIn('resume',[item[0] for item in events])
        journey,events=self.accepted_native_runner(settled_first=True)
        journey.continuation_selection['native_settlement']=dict(transaction_id_hex='9'*64,checkpoint_height=48,
            reconciliation='already-validated-public-audit')
        journey.run.public_request=lambda *a,**k:dict(ok=True,code=None,data=dict(status='PENDING_UNKNOWN'))
        with self.assertRaisesRegex(RuntimeError,'FRESH_SETTLED_ORIGINAL_REQUIRED'):journey.resume_accepted_native_claim()
        self.assertNotIn('continue_swap',[item[0] for item in events]);self.assertNotIn('resume',[item[0] for item in events])
        self.assertFalse((self.root/'native-claim-reconciliation-0027.json').exists())

    def test_fresh_settlement_node_must_name_same_transaction_and_have_no_error_before_resume(self):
        for change in (dict(tx_id_hex='8'*64),dict(last_error='SAFETY_HALT')):
            with self.subTest(change=change):
                journey,events=self.accepted_native_runner(settled_first=True)
                journey.continuation_selection['native_settlement']=dict(transaction_id_hex='9'*64,checkpoint_height=48,
                    reconciliation='already-validated-public-audit')
                data=dict(status='CHECKPOINTED',checkpoint_height=48,tx_id_hex='9'*64,last_error=None)
                data.update(change)
                journey.run.public_request=lambda *a,**k:dict(ok=True,code=None,data=data)
                with self.assertRaisesRegex(RuntimeError,'ORIGINAL_NATIVE_CHECKPOINT'):journey.resume_accepted_native_claim()
                self.assertNotIn('resume',[item[0] for item in events]);self.assertNotIn('continue_swap',[item[0] for item in events])
                self.assertFalse((self.root/'native-claim-reconciliation-0027.json').exists())

    def test_settled_payout_intake_uses_fresh_continuation_label_without_repeating_claim(self):
        labels=[]
        for sequence in (35,36):
            journey=controller.Journey.__new__(controller.Journey)
            journey.continuation_selection=dict(schema=controller.R3_FUNDED_SCHEMA,sequence=sequence,
                native_settlement=dict(transaction_id_hex='9'*64,checkpoint_height=663))
            journey.included=MagicMock();journey.intake=MagicMock();journey.swap=MagicMock();journey.resident=MagicMock()
            journey.timed=MagicMock(side_effect=LookupError('stop before receipt export'))
            with self.assertRaisesRegex(LookupError,'stop before receipt export'):
                journey.finish_settled_native_claim({},[],'3'*64,'1'*64,'9'*64)
            journey.included.assert_called_once_with('9'*64)
            label=f'primary-{sequence:02}-claim-payout-bob'
            journey.intake.assert_called_once_with(1,label,'9'*64);labels.append(label)
            journey.swap.assert_not_called();journey.resident.assert_not_called()
        self.assertEqual(len(set(labels)),2)
        self.assertNotIn('claim-payout-bob',labels)

    def test_retained_pin_loop_accepts_empty_actor_stderr_and_refuses_changed_nonempty_bytes(self):
        name='captures/s18-resident-bob-20/stderr'
        file=self.root/name;file.parent.mkdir(parents=True);file.touch(mode=0o600)
        self.cut['retained_files_sha256'][name]=hashlib.sha256(b'').hexdigest()
        self.write('live-continuations/stopped-cut-0021.json',self.cut)
        self.selected['stopped_cut']['sha256']=controller.sha(self.folder/'stopped-cut-0021.json')
        self.write(str(self.path.relative_to(self.root)),self.selected)
        self.assertEqual(self.binding(),self.selected)
        file.write_bytes(b'changed genuine stderr')
        with self.assertRaisesRegex(RuntimeError,'PRIVATE_EMPTY_STDERR'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0022.json').exists())

    def completed_payout_fixture(self):
        self.settled_native_cut()
        for _ in range(2):self.next_stopped_cut()
        self.assertEqual(self.selected['sequence'],37)
        command='8b4b406c3fcd757485b6e2226119be60';transaction='cc444189a8f71c6e46df21b659b10df941ebfd83200cae304f0e504d38530ed2'
        completed=dict(receipt_verification='receipt-verification.json',onward_result='recovery-results/onward.json',
            onward_query='resident-1/results/000213.json',alice_spendability='resident-0/results/000006.json',
            onward_command_id=command,onward_transaction_id=transaction)
        binary='receipt-exports/selected-payout-receipt.bin';file=self.root/binary;file.parent.mkdir();file.write_bytes(b'retained receipt DATA fixture');file.chmod(0o600)
        selector=dict(source='incoming',transaction_id=list(bytes.fromhex('9'*64)),output_index=0,include_change=False)
        receipt=dict(status='PASS',historical_selected_output=True,selected_receipt_sha256=controller.sha(file),selector=selector,
            explicit_preview_digest_hex='e'*64,compiled_wallet_cli=dict(sha256_hex='c'*64),
            verifier_result=dict(status='AUTHENTICATED_RECEIPT',transaction_id='9'*64,output_index=0,atomic_amount='40',origin='swap_claim'))
        self.write('receipt-verification.json',receipt)
        onward=dict(schema='cec-swaps-s09-transfer-result-v1',transaction=transaction,command=command,asset_hex='00'*32,amount=39,fee=1)
        self.write('recovery-results/onward.json',onward)
        for owner,number,label,action,extra,result in (
            (1,141,'selected-payout-receipt','receipt_export',dict(selector=selector,preview_digest_hex='e'*64,approve=True),
                dict(exported=True,explicit_private_export=str(file),compiled_wallet_cli='c'*64)),
            (1,143,'onward-confirm','transfer_confirm',dict(original_label='onward-quote',approve=True),dict(local_request_id=command)),
            (1,213,'onward-query-70','query',dict(original_label='onward-confirm'),dict(local_request_id=command,command_request_sha256='d'*64,
                response=dict(status='observed',error_code=None,command_id=command,contact_payment=dict(operation=dict(transaction_id_hex=transaction))))),
            (1,214,'onward','transfer_result',dict(original_label='onward-confirm'),onward),
            (0,6,'onward-alice-spendability-4','spendability',dict(transaction=transaction),dict(response=dict(status='observed',error_code=None,
                received_spendability=dict(included=True,owned_output_count=1,witness_verified_output_count=1,verified_height=981,private_scan_height=981))))):
            request=f'resident-{owner}/inbox/{number:06}.json';row=f'resident-{owner}/results/{number:06}.json'
            self.write(request,dict(schema='cec-swaps-s18-resident-request-v1',sequence=number,label=label,action=action,**extra))
            self.write(row,dict(schema='cec-swaps-s18-resident-result-v1',owner=owner,sequence=number,label=label,
                request_sha256=controller.sha(self.root/request),outcome=dict(ok=True,result=result)))
            for name in (request,row):self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        for name in (binary,'receipt-verification.json','recovery-results/onward.json'):
            self.cut['retained_files_sha256'][name]=controller.sha(self.root/name)
        self.cut['completed_payout']=completed;self.selected['completed_payout']=completed
        self.repin_latest_cleanup('cleanup-primary-36.json',controller.read(self.root/'cleanup-primary-36.json'))
        return completed,onward

    def test_completed_payout_binds_exact_receipt_onward_and_alice_eligibility(self):
        completed,onward=self.completed_payout_fixture();self.assertEqual(self.binding(),self.selected)
        onward['amount']=38;self.write('recovery-results/onward.json',onward)
        self.cut['retained_files_sha256']['recovery-results/onward.json']=controller.sha(self.root/'recovery-results/onward.json')
        self.repin_latest_cleanup('cleanup-primary-36.json',controller.read(self.root/'cleanup-primary-36.json'))
        with self.assertRaisesRegex(RuntimeError,'COMPLETED_ORIGINAL_ONWARD'):self.binding()
        self.assertFalse((self.root/'live-uses/use-0037.json').exists())

    def test_completed_onward_only_queries_original_and_node_never_quotes_confirms_or_continues(self):
        completed,onward=self.completed_payout_fixture()
        journey=controller.Journey.__new__(controller.Journey);journey.continuation_selection=self.selected
        journey.plan=dict(proof_timeout_seconds=1800);journey.resident=MagicMock(return_value=controller.read(self.root/completed['onward_query'])['outcome']['result'])
        journey.api=MagicMock(return_value=dict(status='CHECKPOINTED',checkpoint_height=949,tx_id_hex=completed['onward_transaction_id'],last_error=None))
        journey.included=MagicMock();journey.until=lambda getter,predicate,*args,**fields:getter() if predicate(getter()) else None
        self.assertEqual(journey.reconcile_completed_payout(),onward)
        self.assertTrue(all(call.args[2]=='query' and call.kwargs==dict(original_label='onward-confirm') for call in journey.resident.call_args_list))
        journey.api.return_value['tx_id_hex']='0'*64
        with self.assertRaisesRegex(RuntimeError,'FRESH_ONWARD_NODE_CHECKPOINT'):journey.reconcile_completed_payout()
        journey.intake=MagicMock();journey.export_payout_receipt=MagicMock();journey.transfer_payout=MagicMock()
        with self.assertRaisesRegex(RuntimeError,'COMPLETED_PAYOUT_NO_NEW_MONEY'):
            journey.finish_settled_native_claim({},[],'3'*64,'1'*64,'9'*64)
        journey.intake.assert_not_called();journey.export_payout_receipt.assert_not_called();journey.transfer_payout.assert_not_called()

    def test_terminal_change_witness_waits_for_fresh_scan_and_exact_remaining_outputs(self):
        for owner,expected_owned in ((1,2),(2,1)):
            with self.subTest(owner=owner):
                journey=controller.Journey.__new__(controller.Journey);journey.history_through=1000
                journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+1800*10**9)
                journey.intake=MagicMock(return_value=dict(status='accepted',error_code=None))
                replies=iter([dict(included=True,owned_output_count=expected_owned,witness_verified_output_count=0,verified_height=1000,private_scan_height=1000),
                              dict(included=True,owned_output_count=expected_owned,witness_verified_output_count=1,verified_height=1000,private_scan_height=1000)])
                def resident(n,label,action,**fields):
                    return dict(response=dict(status='observed',error_code=None,**(
                        dict(received_spendability=next(replies)) if action=='spendability' else {})))
                journey.resident=MagicMock(side_effect=resident)
                def until(getter,predicate,code,**fields):
                    if code=='S18_TERMINAL_CURRENT_CHANGE_WITNESS':self.assertFalse(predicate(getter()))
                    value=getter();self.assertTrue(predicate(value));return value
                journey.until=until
                eligible=journey.terminal_intake(owner,f'primary-37-terminal-{owner}','9'*64)
                self.assertEqual(eligible['verified_height'],1000)
                self.assertEqual(eligible['owned_output_count'],expected_owned)
                journey.intake.assert_called_once_with(owner,f'primary-37-terminal-{owner}',terminal_discovery=True)
                self.assertEqual([call.args[2] for call in journey.resident.call_args_list],['status','discover','spendability','spendability'])

    def test_terminal_stale_discovery_completion_is_drained_once_and_guarded_reply_never_qualifies(self):
        for initial_status in ('accepted','observed'):
            with self.subTest(initial_status=initial_status):
                journey=controller.Journey.__new__(controller.Journey);journey.history_through=1000;events=[]
                journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+1800*10**9)
                journey.intake=MagicMock(return_value=dict(status=initial_status,error_code=None))
                replies=iter(['accepted','observed'])
                def resident(n,label,action,**fields):
                    events.append(action)
                    if action=='discover':return dict(response=dict(status=next(replies),error_code=None))
                    if action=='status':return dict(response=dict(status='observed',error_code=None))
                    return dict(response=dict(status='observed',error_code=None,received_spendability=dict(
                        included=True,owned_output_count=2,witness_verified_output_count=1,verified_height=1000,private_scan_height=1000)))
                journey.resident=resident
                def until(getter,predicate,*args,**fields):
                    for _ in range(3):
                        value=getter()
                        if predicate(value):return value
                    self.fail('test did not observe ordinary Discovery completion')
                journey.until=until
                journey.terminal_intake(1,'primary-37-terminal-bob','9'*64)
                self.assertEqual(events,['status','discover','status','discover','spendability'])
        journey.intake.return_value=dict(status='observed',error_code=None)
        journey.resident=MagicMock(side_effect=[dict(response=dict(status='observed',error_code=None)),
            dict(response=dict(status='refused',error_code='AUTHORITY_GUARDED'))])
        with self.assertRaisesRegex(RuntimeError,'DISCOVERY_COMPLETION_REPLY'):journey.terminal_intake(1,'guarded','9'*64)
        self.assertEqual(journey.resident.call_count,2)

    def test_terminal_unknown_discovery_has_no_completion_credit_until_real_observed(self):
        for initial_status in ('accepted','unknown'):
            with self.subTest(initial=initial_status):
                journey=controller.Journey.__new__(controller.Journey);journey.history_through=1000;events=[]
                journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+1800*10**9)
                journey.intake=MagicMock(return_value=dict(status=initial_status,error_code='QUERY_COMMAND' if initial_status=='unknown' else None))
                replies=iter([dict(status='unknown',error_code='QUERY_COMMAND'),dict(status='observed',error_code=None),dict(status='observed',error_code=None)])
                def resident(n,label,action,**fields):
                    events.append(action)
                    if action=='discover':
                        reply=next(replies);events.append(reply['status']);return dict(response=reply)
                    if action=='status':return dict(response=dict(status='observed',error_code=None))
                    return dict(response=dict(status='observed',received_spendability=dict(included=True,owned_output_count=2,
                        witness_verified_output_count=1,verified_height=1000,private_scan_height=1000)))
                journey.resident=resident
                def until(getter,predicate,*args,**fields):
                    for _ in range(4):
                        value=getter()
                        if predicate(value):return value
                    self.fail('test pending Discovery never completed')
                journey.until=until
                journey.terminal_intake(1,'primary-39-terminal-bob','9'*64)
                self.assertEqual(events.count('unknown'),1)
                self.assertEqual(events.count('observed'),1 if initial_status=='accepted' else 2)
                self.assertGreater(events.index('spendability'),events.index('observed'))
                self.assertEqual(events[-1],'spendability')

    def test_generic_money_intake_still_rejects_unknown_and_terminal_flag_cannot_select_money(self):
        journey=controller.Journey.__new__(controller.Journey);journey.current_cut=lambda:1;journey.height=lambda:3
        journey.history=MagicMock();journey.start_recovery_history=MagicMock();journey.until=MagicMock()
        journey.resident=MagicMock(return_value=dict(response=dict(status='unknown',error_code='QUERY_COMMAND')))
        with self.assertRaisesRegex(RuntimeError,'S18_INTAKE_REFUSED'):journey.intake(1,'money','9'*64)
        journey.resident.reset_mock()
        with self.assertRaisesRegex(RuntimeError,'IS_NONFINANCIAL'):journey.intake(1,'money','9'*64,terminal_discovery=True)
        journey.resident.assert_not_called()
        self.assertEqual(journey.intake(1,'terminal',terminal_discovery=True),dict(status='unknown',error_code='QUERY_COMMAND'))

    def test_late_read_barrier_cannot_dispatch_discovery_after_completion_deadline(self):
        journey=controller.Journey.__new__(controller.Journey);journey.history_through=10
        journey.capture=SimpleNamespace(deadline_ns=999);journey.intake=MagicMock(return_value=dict(status='accepted',error_code=None))
        journey.resident=MagicMock(return_value=dict(response=dict(status='observed',error_code=None)))
        journey.until=lambda getter,predicate,*args,**fields:getter()
        with patch.object(controller.time,'monotonic_ns',side_effect=[100,101,102,1000]):
            with self.assertRaisesRegex(RuntimeError,'TERMINAL_DISCOVERY_PARENT'):journey.terminal_intake(1,'late','9'*64)
        self.assertEqual([call.args[2] for call in journey.resident.call_args_list],['status'])

    def test_terminal_labels_are_unique_and_observation_approval_follows_current_witness(self):
        journey=controller.Journey.__new__(controller.Journey);journey.continuation_selection=dict(schema=controller.R3_FUNDED_SCHEMA,sequence=37)
        events=[];journey.core=SimpleNamespace(mine=lambda count:events.append(('mine',count)))
        def witness(owner,label,tx):
            events.append(('witness',owner,label,tx));return dict(verified_height=7)
        journey.terminal_intake=witness
        journey.current_cut=lambda:7;journey.height=lambda:9
        journey.until=lambda getter,predicate,*args,**fields:getter() if predicate(getter()) else self.fail('no signed successor')
        journey.history=lambda through:events.append(('capture',through))
        def publish(through):events.append(('publish',through));journey.history_through=through
        journey.start_recovery_history=publish
        def external(label,owner,trade,operation):
            events.append(('abort',owner,label));return dict(abort_observation=dict(decision='native_resolved',native_funding_transaction_id_hex='1'*64,native_consumed_by_transaction_id_hex='9'*64))
        journey.external=external;journey.residents={};journey.capture_financial=MagicMock();journey.step=MagicMock()
        journey.collect_financial_tail=MagicMock(side_effect=LookupError('stop before final replay'))
        with self.assertRaisesRegex(LookupError,'stop before final replay'):journey.finish({},[],'3'*64,'1'*64,'9'*64,{})
        self.assertEqual(events,[('mine',2),('witness',1,'primary-37-terminal-bob','9'*64),('capture',8),('publish',8),('abort',1,'primary-37-terminal-external-bob'),
                                 ('witness',2,'primary-37-terminal-carol','1'*64),('capture',8),('publish',8),('abort',2,'primary-37-terminal-external-carol')])

    def test_terminal_owner_floor_without_published_successor_never_dispatches_abort(self):
        journey=controller.Journey.__new__(controller.Journey)
        journey.continuation_selection=dict(schema=controller.R3_FUNDED_SCHEMA,sequence=40)
        journey.core=SimpleNamespace(mine=MagicMock());journey.terminal_intake=MagicMock(return_value=dict(verified_height=7))
        journey.current_cut=lambda:7;journey.height=lambda:9
        journey.until=lambda getter,predicate,*args,**fields:getter() if predicate(getter()) else self.fail('test has no signed successor')
        journey.history=MagicMock();journey.history_through=7;journey.start_recovery_history=MagicMock()
        journey.external=MagicMock();journey.resident=MagicMock()
        with self.assertRaisesRegex(RuntimeError,'PUBLIC_SUCCESSOR_AVAILABLE'):
            journey.finish({},[],'3'*64,'1'*64,'9'*64,{})
        journey.history.assert_called_once_with(8);journey.start_recovery_history.assert_called_once_with(8)
        journey.external.assert_not_called();journey.resident.assert_not_called()

    def accepted_native_runner(self, settled_first=False, unknown=False, resume_status='observed', unpause_lag=0, initial_busy=0, pending_busy=0):
        self.accepted_native_cut();selected=self.selected;command=selected['native_claim']['command_id_hex']
        for name in ('checkpoints/swap-intended.json','checkpoints/latest-swap-receipt.json','controller-parent.json'):
            self.write(name,{})
        journey=controller.Journey.__new__(controller.Journey);events=[];paused=True;queries=0;observed_queries=0;resuming=False
        journey.continuation_selection=selected;journey.continuation_sha256='a'*64;journey.history_captured=50
        journey.capture=SimpleNamespace(deadline_ns=time.monotonic_ns()+300*10**9)
        journey.ready_lock=threading.Lock();journey.plan=dict(proof_timeout_seconds=1800)
        journey.height=lambda:50;journey.history=MagicMock();journey.start_recovery_history=MagicMock()
        journey.prepare_recovery_view=lambda selected:None;journey.recovery_view=SimpleNamespace(wrapper=object())
        journey.residents={};journey.swap=MagicMock();journey.financial_ready=MagicMock()
        def opening(owner,**fields):
            events.append(('open',fields.get('paused_start',False)));journey.residents[1]=dict(sequence=37)
            self.write('resident-1/ready-000037.json',dict(fixture='normal cold reader ready'))
        journey.open_resident=opening
        def resident(owner,label,action,**fields):
            nonlocal paused,queries,observed_queries,resuming,unpause_lag,initial_busy,pending_busy
            events.append((action,label));number=journey.residents[1]['sequence']
            if action=='status':
                if resuming:
                    if unpause_lag:unpause_lag-=1
                    else:paused=False
                result=dict(response=dict(status='observed',error_code=None,payload=dict(paused=paused)))
            elif action=='resume':resuming=True;result=dict(response=dict(status=resume_status,error_code=None))
            elif action=='continue_swap':result=dict(response=dict(status='accepted',command_id=command))
            else:
                queries+=1
                busy=(not resuming and initial_busy>0) or (resuming and pending_busy>0)
                if busy:
                    if resuming:pending_busy-=1
                    else:initial_busy-=1
                    response=dict(status='deferred',error_code='TRANSPORT_BUSY',command_id=command)
                else:
                    observed_queries+=1
                    response=dict(status='unknown' if unknown else 'observed',error_code=None,command_id=command)
                    if settled_first or observed_queries>1:response['contact_payment']=dict(operation=dict(transaction_id_hex='9'*64))
                result=dict(local_request_id=command,command_request_sha256='7'*64,response=response)
            self.write(f'resident-1/results/{number:06}.json',dict(outcome=dict(result=result)))
            journey.residents[1]['sequence']+=1;return result
        journey.resident=resident
        journey.api=lambda *a,**k:dict(status='CHECKPOINTED',checkpoint_height=48,tx_id_hex='9'*64,last_error=None)
        journey.run=SimpleNamespace(manifest=dict(validators=[{},dict(api_address='actual-pinned-node')]),
            public_request=lambda *a,**k:dict(ok=True,code=None,data=journey.api()))
        journey.included=lambda tx:events.append(('included',tx))
        journey.close_resident=lambda *a:events.append(('stop',a[1]))
        def until(getter,predicate,label,**fields):
            if label=='S18_ACCEPTED_NATIVE_SIGNED_SUCCESSOR':return None
            for _ in range(4):
                value=getter()
                if predicate(value):return value
            self.fail('test native control did not become ready')
        journey.until=until
        return journey,events

    def test_paused_accepted_original_is_queried_before_resume_and_pending_continue_only(self):
        journey,events=self.accepted_native_runner()
        review=(self.root/'requests/native-claim-review.json').read_bytes()
        self.assertEqual(journey.resume_accepted_native_claim(),'9'*64)
        actions=[item[0] for item in events]
        self.assertLess(actions.index('query'),actions.index('resume'))
        self.assertLess(actions.index('resume'),actions.index('continue_swap'))
        self.assertEqual(actions.count('continue_swap'),1);journey.swap.assert_not_called()
        audit=json.loads((self.root/'native-claim-reconciliation-0027.json').read_bytes())
        self.assertEqual(audit['prior_cleanup']['path'],'cleanup-primary-26.json')
        self.assertIn('actual_paused_status',audit);self.assertIn('actual_unpaused_status',audit)
        self.assertNotIn('status',audit);self.assertNotIn('authenticated_eof',audit)
        self.assertEqual((self.root/'requests/native-claim-review.json').read_bytes(),review)

    def test_exact_busy_queries_retry_without_approval_until_observed_and_without_another_continue(self):
        journey,events=self.accepted_native_runner(initial_busy=1,pending_busy=1)
        self.assertEqual(journey.resume_accepted_native_claim(),'9'*64)
        actions=[item[0] for item in events]
        self.assertEqual(actions[:actions.index('resume')].count('query'),2)
        self.assertEqual(actions.count('continue_swap'),1)
        query_labels=[item[1] for item in events if item[0]=='query']
        self.assertEqual(len(query_labels),4)
        self.assertTrue(query_labels[1].endswith('-busy-1'));self.assertTrue(query_labels[3].endswith('-busy-1'))
        results=[json.loads(path.read_bytes()) for path in sorted((self.root/'resident-1/results').glob('*.json'))]
        actual_busy=[row for row in results if row.get('outcome',{}).get('result',{}).get('response',{}).get('status')=='deferred']
        self.assertEqual(len(actual_busy),2)
        audit=json.loads((self.root/'native-claim-reconciliation-0027.json').read_bytes())
        self.assertIn('actual_settled_query',audit);journey.swap.assert_not_called()

    def test_busy_then_unknown_never_resumes_and_expired_query_never_dispatches(self):
        journey,events=self.accepted_native_runner(initial_busy=1,unknown=True)
        with self.assertRaisesRegex(RuntimeError,'FRESH_OWNING_SAME_NATIVE_ORIGINAL'):journey.resume_accepted_native_claim()
        self.assertNotIn('resume',[row[0] for row in events]);self.assertNotIn('continue_swap',[row[0] for row in events])
        count=len(events)
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_QUERY_DEADLINE'):
            journey.original_native_claim_query('expired',deadline_ns=1)
        self.assertEqual(len(events),count)
        self.assertFalse((self.root/'native-claim-reconciliation-0027.json').exists())

    def test_already_settled_original_is_never_continued_and_unknown_remains_paused(self):
        journey,events=self.accepted_native_runner(settled_first=True)
        self.assertEqual(journey.resume_accepted_native_claim(),'9'*64)
        self.assertNotIn('continue_swap',[item[0] for item in events])
        self.assertIn('resume',[item[0] for item in events]);journey.swap.assert_not_called()

    def test_unknown_original_never_unpauses_or_continues(self):
        journey,events=self.accepted_native_runner(unknown=True)
        with self.assertRaisesRegex(RuntimeError,'FRESH_OWNING_SAME_NATIVE_ORIGINAL'):
            journey.resume_accepted_native_claim()
        actions=[item[0] for item in events]
        self.assertNotIn('resume',actions);self.assertNotIn('continue_swap',actions)
        self.assertFalse((self.root/'native-claim-reconciliation-0027.json').exists())
        journey.swap.assert_not_called()

    def test_resume_ack_can_be_accepted_but_continue_waits_for_actual_unpaused_status(self):
        journey,events=self.accepted_native_runner(resume_status='accepted',unpause_lag=1)
        self.assertEqual(journey.resume_accepted_native_claim(),'9'*64)
        controls=[item for item in events if item[0] in ('resume','status','continue_swap')]
        resume_at=next(n for n,item in enumerate(controls) if item[0]=='resume')
        self.assertEqual([item[0] for item in controls[resume_at:resume_at+4]],
            ['resume','status','status','continue_swap'])
        audit=json.loads((self.root/'native-claim-reconciliation-0027.json').read_bytes())
        resumed=json.loads((self.root/audit['actual_normal_resume']['path']).read_bytes())
        active=json.loads((self.root/audit['actual_unpaused_status']['path']).read_bytes())
        self.assertEqual(resumed['outcome']['result']['response']['status'],'accepted')
        self.assertIs(active['outcome']['result']['response']['payload']['paused'],False)
        journey.swap.assert_not_called()

    def test_accepted_resume_ack_never_substitutes_for_actual_unpaused_status(self):
        journey,events=self.accepted_native_runner(resume_status='accepted',unpause_lag=99)
        with self.assertRaisesRegex(AssertionError,'did not become ready'):
            journey.resume_accepted_native_claim()
        self.assertNotIn('continue_swap',[item[0] for item in events])
        self.assertFalse((self.root/'native-claim-reconciliation-0027.json').exists())
        journey.swap.assert_not_called()


class CleanSourceClosure(unittest.TestCase):
    def test_committed_readiness_remains_pinned_and_cannot_be_omitted_from23(self):
        # No dirty/untracked files contribute to this selection. Source files
        # are public checkout DATA; no runtime state or native process is used.
        def git(argv,**options):
            if not options.get('text'):return b''
            if argv[1]=='remote':return 'git@github.com:echo28303/cec-support.git\n'
            return '1'*40+'\n'
        with tempfile.TemporaryDirectory(prefix='cec-s18-clean-source-') as directory, \
                patch.object(controller,'ROOT',Path(directory)/'r3'), \
                patch.object(controller.subprocess,'check_output',side_effect=git):
            current=controller.source_selection(dict(scope='clean-tree source closure regression'))
        row=current['source_files'].pop('scripts/swaps-s06.py')
        self.assertEqual(row['sha256'],controller.sha(controller.C/'scripts/swaps-s06.py'))
        original=dict(corrected_source=current)
        with self.assertRaisesRegex(RuntimeError,'READINESS_SOURCE_REQUIRED'):
            controller.r3_current_source(dict(sequence=23,corrected_source=current),original)


class R3OfflineSelection(unittest.TestCase):
    def load(self):
        spec=importlib.util.spec_from_file_location('s18_r3_offline_controller',Path(__file__).with_name('swaps-s18.py'))
        value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

    def test_selected_r3_data_and_roots_role_preserve_financial_defaults(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}), patch('subprocess.Popen') as spawn:
            value=self.load()
        self.assertEqual(value.ROOT,controller.roots.R3)
        self.assertEqual(value.base.ROOT,value.ROOT)
        self.assertEqual(value.renewal.ROOT,value.ROOT)
        self.assertEqual(value.CONTROLLER_ROLES['roots'],'scripts/swaps_s18_roots.py')
        self.assertEqual((value.default_plan()['checkpoint_interval_ms'],value.default_plan()['epoch_blocks'],
            value.default_plan()['principal_atoms'],value.default_plan()['external_atoms']),(12000,5,40,'1000000'))
        spawn.assert_not_called()

    def test_default_plan_accepts_root_before_action_without_effects(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}), \
                patch('sys.argv',['swaps-s18.py','--root',str(controller.roots.R3),'default-plan']), \
                patch('subprocess.Popen') as spawn, patch('builtins.print') as output:
            value=self.load();value.main()
            self.assertEqual(value.ROOT,controller.roots.R3)
            self.assertEqual(json.loads(output.call_args.args[0])['principal_atoms'],40)
        spawn.assert_not_called()

    def test_r3_run_and_direct_execution_refuse_before_spawn_or_attempt_consumption(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}), patch('subprocess.Popen') as spawn, \
                patch('os.execve') as replace:
            value=self.load()
            def checked(_root,require_parent=False):
                if require_parent:raise RuntimeError('ADMITTED_PARENT_REQUIRED')
                return {}
            with patch('sys.argv',['swaps-s18.py','run','--root',str(value.ROOT)]), \
                    patch.object(value,'fresh_attempt_binding') as consume, patch.object(value,'Journey') as journey, \
                    patch.object(value.authority,'validate',side_effect=checked):
                with self.assertRaisesRegex(RuntimeError,'R3_PRELAUNCH_REQUIRED'):value.main()
                consume.assert_not_called();journey.assert_not_called()
            capture=MagicMock()
            with patch.object(value.authority,'validate',side_effect=checked):
                with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT_REQUIRED'):
                    value.phase(capture,{},'create')
            capture.call.assert_not_called()
            with self.assertRaisesRegex(RuntimeError,'R2_CONTINUATION_ONLY'):
                value.select_funded_continuation(SimpleNamespace(root=value.ROOT))
            with patch.object(value.authority,'validate',return_value={}):
                with self.assertRaisesRegex(RuntimeError,'R3_PRELAUNCH_REQUIRED'):value.Journey()
        spawn.assert_not_called();replace.assert_not_called()

    def test_r3_prepare_reaches_offline_selection_without_r2_grants_and_keeps_absent_root_guard(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}):value=self.load()
        args=SimpleNamespace(root=value.ROOT,plan=Path('/inert-plan'),roles=Path('/inert-roles'))
        with patch.object(value,'policy',return_value=value.default_plan()), \
                patch.object(value,'fresh_attempt_binding') as old_grant, \
                patch.object(value,'publish_selection',side_effect=RuntimeError('OFFLINE_SELECTION_REACHED')) as publish, \
                patch.object(value.os.path,'lexists',return_value=False):
            with self.assertRaisesRegex(RuntimeError,'OFFLINE_SELECTION_REACHED'):value.prepare(args)
            old_grant.assert_not_called();publish.assert_called_once()
        with patch.object(value,'policy',return_value=value.default_plan()), \
                patch.object(value.os.path,'lexists',return_value=True), patch.object(value,'publish_selection') as publish:
            with self.assertRaisesRegex(RuntimeError,'ABSENT_EXACT_ROOT'):value.prepare(args)
            publish.assert_not_called()

    def test_r3_core_cannot_launch_even_with_a_constructed_instance(self):
        with patch.dict(os.environ,{'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}), patch('subprocess.Popen') as spawn:
            spec=importlib.util.spec_from_file_location('s18_r3_offline_core',Path(__file__).with_name('cec-swap-btc-s18-local.py'))
            core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
            self.assertEqual(core.ROOT,controller.roots.R3)
            with patch.object(core.authority,'validate',side_effect=RuntimeError('ADMITTED_PARENT_REQUIRED')) as validate:
                with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT_REQUIRED'):core.LocalCore()
                with self.assertRaisesRegex(RuntimeError,'SELECTED_ROOT'):core.LocalCore(root=controller.roots.R2)
                instance=core.LocalCore.__new__(core.LocalCore);instance.root=core.ROOT
                with self.assertRaisesRegex(RuntimeError,'ADMITTED_PARENT_REQUIRED'):instance.launch_daemon(['/inert-daemon'])
                validate.assert_any_call(controller.roots.R3,require_parent=True)
        spawn.assert_not_called()

    def test_exact_r3_capture_runs_only_inert_python_and_preserves_parent_bounds(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-r3-capture-') as name, \
                patch.object(controller.base,'ROOT',controller.roots.R3):
            capture=controller.base.Capture(Path(name)/'captures')
            env={'CEC_SWAPS_S18_ROOT':str(controller.roots.R3)}
            try:
                folder=capture.call('inert-r3',[os.sys.executable,'-B','-c',
                    'import os,time; print("R3_INERT_READY_FD="+str("CEC_NAM_NATIVE_READY_FD" in os.environ),flush=True); time.sleep(.05)'],
                    env,timeout=5)
                self.assertEqual((folder/'stdout').read_text().strip(),'R3_INERT_READY_FD=False')
                self.assertEqual(controller.read(folder/'wait.json')['actual_exit'],0)
                with patch.object(capture,'spawn') as spawn:
                    with self.assertRaisesRegex(RuntimeError,'EXPLICIT_ORIGINAL_NATIVE_READY_PARENT_REQUIRED'):
                        capture.call('over-bound',['/inert-unused'],env,timeout=28801,native_ready=lambda _:None,
                            native_ready_deadline_ns=time.monotonic_ns()+28801*10**9)
                    spawn.assert_not_called()
            finally:
                stopped=capture.stop()
            self.assertTrue(all(row['actual_exit']==0 and row['actual_signal'] is None for row in stopped))

    def test_only_retention_phase_uses_cleanup_authority(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-retain-phase-') as name:
            folder=Path(name);(folder/'stdout').write_bytes(b'SWAPS_S18_PHASE_PASS 1 passed; 0 failed; 0 ignored')
            capture=MagicMock(deadline_ns=time.monotonic_ns()+5*10**9)
            capture.call.return_value=folder
            with patch.object(controller,'ROOT',controller.roots.R3), \
                    patch.object(controller.authority,'validate_cleanup',return_value={}) as cleanup, \
                    patch.object(controller.authority,'validate',side_effect=RuntimeError('WORK_EXPIRED')) as work:
                controller.phase(capture,{'wallet_test':{'path':'/inert-frozen-host'}},'retain-services')
                cleanup.assert_called_once_with(controller.roots.R3);work.assert_not_called()
                for phase in ('create','restore-retained-services'):
                    with self.assertRaisesRegex(RuntimeError,'WORK_EXPIRED'):
                        controller.phase(capture,{},phase)
            self.assertEqual(capture.call.call_count,1)

    def test_lifecycle_stop_has_no_fresh_work_authority_gate(self):
        with tempfile.TemporaryDirectory(prefix='cec-s18-stop-') as name:
            root=Path(name);journey=controller.Journey.__new__(controller.Journey)
            (root/'captures').mkdir(mode=0o700)
            journey.run=SimpleNamespace(stop=MagicMock(return_value={'status':'STOPPED'}))
            with patch.object(controller.base,'ROOT',root), \
                    patch.object(controller.authority,'validate',side_effect=RuntimeError('WORK_EXPIRED')) as work:
                self.assertEqual(journey.lifecycle('cleanup-native-stop','stop')['status'],'STOPPED')
                work.assert_not_called()
            journey.run.stop.assert_called_once_with()




class TerminalObservationCursor(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.patcher=patch.object(controller,'ROOT',self.root);self.patcher.start();self.addCleanup(self.patcher.stop)
        self.selected=dict(stage=controller.R3_ACCEPTED_NATIVE_STAGE,sequence=41,root=str(self.root),
            parent_sha256='a'*64,window_sha256='b'*64,native_fund_transaction='c'*64,trade_id_hex='d'*64,
            native_settlement=dict(transaction_id_hex='e'*64,checkpoint_height=663),completed_payout=dict(done='retained'),
            native_claim=dict(command_id_hex='f'*32,command_request_sha256='a'*64),retained={},
            terminal_observations=dict(bob='resident-1/results/000262.json',carol='resident-2/results/000113.json'))
        self.cut=dict(terminal_observations=self.selected['terminal_observations'])
        original={**self.selected,'schema':controller.R3_FUNDED_SCHEMA,'sequence':40}
        self.anchor=self.root/'live-continuations'/('selection-0040-'+'1'*16+'.json')
        self.save(str(self.anchor.relative_to(self.root)),original)
        # Actual selector paths use the content digest prefix.
        digest=controller.sha(self.anchor);real=self.anchor.with_name(f'selection-0040-{digest[:16]}.json')
        self.anchor.rename(real);self.selected['retained'].pop(str(self.anchor.relative_to(self.root)))
        self.anchor=real;self.selected['retained'][str(real.relative_to(self.root))]=digest
        self.save('live-uses/use-0040.json',dict(schema='cec-swaps-s18-r3-funded-use-v1',ordinal=40,
            root=str(self.root),parent_sha256='a'*64,window_sha256='b'*64,selection=dict(path=str(real),sha256=digest)))
        self.save('cleanup-primary-40.json',dict(native_stop_complete=True,owner_stop_errors=[],owned_children=[dict(actual_exit=0)]))
        self.save('recovery-protection-ready-0040.json',dict(actual_open_resident=True))
        self.save('resident-1/ready-000248.json',dict(paused=True))
        audit=dict(schema='cec-swaps-s18-native-claim-reconciliation-v1',root=str(self.root),sequence=40,
            original_command_id='f'*32,original_request_sha256='a'*64,
            actual_current_ready=self.ref('resident-1/ready-000248.json'),
            node_checkpointed=dict(transaction_id_hex='e'*64,observation=dict(tx_id_hex='e'*64,
                status='CHECKPOINTED',last_error=None,checkpoint_height=663)))
        for number,key in enumerate(('actual_paused_status','actual_same_original_query','actual_normal_resume',
                'actual_unpaused_status','actual_settled_query'),248):
            name=f'resident-1/results/{number:06}.json';self.save(name,{})
            self.save(f'resident-1/inbox/{number:06}.json',{});audit[key]=self.ref(name)
        self.save('native-claim-reconciliation-0040.json',audit)
        for actor,owner,number in (('bob',1,262),('carol',2,113)):
            label=f'primary-40-terminal-external-{actor}'
            req=f'resident-{owner}/inbox/{number:06}.json'
            self.save(req,dict(sequence=number,label=label,action='swap',approve=True,
                operation=dict(op='external',trade_id_hex='d'*64,operation=dict(operation='abort'))))
            swap=dict(backend='bitcoin',trade_id_hex='d'*64,abort_observation=dict(decision='native_resolved',
                financial_effects=False,native_funding_transaction_id_hex='c'*64,native_consumed_by_transaction_id_hex='e'*64))
            self.save(f'resident-{owner}/results/{number:06}.json',dict(schema='cec-swaps-s18-resident-result-v1',
                owner=owner,sequence=number,label=label,request_sha256=self.selected['retained'][req],
                outcome=dict(ok=True,result=dict(response=dict(status='observed',error_code=None,swap=swap)))))
            req=f'resident-{owner}/inbox/{number+1:06}.json'
            self.save(req,dict(sequence=number+1,label='normal-stop',action='stop'))
            self.save(f'resident-{owner}/results/{number+1:06}.json',dict(schema='cec-swaps-s18-resident-result-v1',
                owner=owner,sequence=number+1,label='normal-stop',request_sha256=self.selected['retained'][req],
                outcome=dict(ok=True,result=dict(state='STOP_REQUESTED'))))

    def save(self,name,value):
        file=self.root/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(controller.base.encoded(value))
        self.selected['retained'][name]=controller.sha(file)

    def ref(self,name):
        return dict(path=name,sha256=self.selected['retained'][name])

    def test_actual_terminal_receipts_anchor_original40_across_later_invocations(self):
        controller.r3_terminal_observations(self.selected,self.cut)
        self.selected['sequence']=42
        controller.r3_terminal_observations(self.selected,self.cut)

    def test_effect_foreign_context_missing_pin_and_stop_ack_cannot_establish_completion(self):
        for change,expected in ((lambda:self.selected['retained'].pop('resident-2/inbox/000113.json'),'OBSERVATION_PINS'),
                (lambda:self.save('cleanup-primary-40.json',dict(native_stop_complete=True,owner_stop_errors=[],
                    owned_children=[dict(actual_exit=None,actual_signal=None)])),'ACTORS_STOPPED'),
                (lambda:self.selected.update(trade_id_hex='0'*64),'COMPLETED_TERMINAL_OBSERVATION')):
            with self.subTest(expected=expected):
                original=json.loads(json.dumps(self.selected));change()
                with self.assertRaisesRegex(RuntimeError,expected):controller.r3_terminal_observations(self.selected,self.cut)
                self.selected=original
                self.save('cleanup-primary-40.json',dict(native_stop_complete=True,owner_stop_errors=[],owned_children=[dict(actual_exit=0)]))



class CapturedFinancialCursor(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        patcher=patch.object(controller,'ROOT',self.root);patcher.start();self.addCleanup(patcher.stop)
        self.selected=dict(sequence=42,stage=controller.R3_ACCEPTED_NATIVE_STAGE,completed_payout={},
            terminal_observations={},retained={},trade_id_hex='a'*64,native_fund_transaction='b'*64,
            native_settlement=dict(transaction_id_hex='c'*64),
            native_claim=dict(command_id_hex=hashlib.sha256(b'CEC-SWAPS-S18-P2\0native-claim').digest()[:16].hex()),
            captured_financial=dict(fund='results/native-fund-financial.json',claim='recovery-results/native-claim-financial.json'))
        self.cut=dict(captured_financial=self.selected['captured_financial'])
        self.save('genesis-inputs.json',dict(carol=[dict(amount=30,nullifier='d'*64),dict(amount=40,nullifier='e'*64)],
            bob=[dict(amount=30,nullifier='f'*64)]))
        self.save('held-fund-identities.json',dict(candidate_sha256='1'*64))
        for kind,owner,branch,suffix,inputs in (('fund',2,1,'02',['d'*64,'e'*64]),('claim',1,2,'03',['f'*64])):
            label='native-'+kind;command=hashlib.sha256(b'CEC-SWAPS-S18-P2\0'+label.encode()).digest()[:16].hex()
            tx='b'*64 if kind=='fund' else 'c'*64
            observation=dict(transaction=tx,status='CHECKPOINTED',last_error=None)
            self.save(self.selected['captured_financial'][kind],dict(command_id=command,native_command='2'*64,
                trade_id='a'*64,transaction=tx,branch=branch,fee=1,inputs=inputs,
                candidate_sha256='1'*64,proof_sha256='3'*64,proof_dispatched=True,
                collector_error_grants_no_retry_or_release=True,possibly_exposed=kind=='claim',native_observation=observation,
                locks=[dict(nullifier=value,locked=False) for value in inputs],
                frames=[dict(index=index,purpose='delivery',sha256='4'*64) for index in (0,1)]))
            self.save(('requests' if kind=='fund' else 'recovery-inputs/requests')+'/'+label+'.json',
                dict(schema='cec-swaps-s18-capture-v1',owner=owner,label=label,command=command,native_observation=observation))
            self.save(f'captures/s18-capture-command-{suffix}/process.json',dict(argv=['actual-compiled-sdk',
                'nam_payments_native::swaps_s18::native_swaps_s18_phase']))
            self.save(f'captures/s18-capture-command-{suffix}/wait.json',dict(actual_exit=0,timed_out=False))

    def save(self,name,value):
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(controller.base.encoded(value))
        self.selected['retained'][name]=controller.sha(path)

    def test_completed_owning_captures_reuse_exact_originals(self):
        controller.r3_captured_financial(self.selected,self.cut)
        self.selected['sequence']=43;controller.r3_captured_financial(self.selected,self.cut)

    def test_foreign_transaction_inputs_proof_and_owning_failure_refuse(self):
        name=self.selected['captured_financial']['claim'];original=controller.read(self.root/name)
        for changed in (dict(transaction='0'*64),dict(command_id='0'*32),dict(fee=2),dict(inputs=['d'*64]),
                        dict(proof_dispatched=False),dict(proof_sha256='invalid')):
            with self.subTest(changed=changed):
                self.save(name,{**original,**changed})
                with self.assertRaisesRegex(RuntimeError,'ORIGINAL_CAPTURED_FINANCIAL'):
                    controller.r3_captured_financial(self.selected,self.cut)
        self.save(name,original)
        self.save('captures/s18-capture-command-03/wait.json',dict(actual_exit=101,timed_out=False))
        with self.assertRaisesRegex(RuntimeError,'SUCCESSFUL_ORIGINAL_CAPTURE'):
            controller.r3_captured_financial(self.selected,self.cut)

    def test_missing_pin_or_noncollection_stage_cannot_reuse_capture(self):
        name='genesis-inputs.json';digest=self.selected['retained'].pop(name)
        with self.assertRaisesRegex(RuntimeError,'CAPTURED_FINANCIAL_PINS'):
            controller.r3_captured_financial(self.selected,self.cut)
        self.selected['retained'][name]=digest;self.selected['stage']=controller.R3_PRECLAIM_STAGE
        with self.assertRaisesRegex(RuntimeError,'CAPTURED_FINANCIAL_SCOPE'):
            controller.r3_captured_financial(self.selected,self.cut)


if __name__ == '__main__':
    unittest.main()
