#!/usr/bin/env python3
"""Public fixtures for retained lab context, lease, deadlines and signal handoff.

Run only with the primary RAM-only wrapper. No native CEC executable, wallet,
key, proof or namespace is created. Real kernel flock, descriptors, signals and
one small owned Python child test orchestration; API/replay values are fixtures.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


F = load('runtime_public_fixtures', ROOT / 'scripts/test_ironwood_native_namespace_smoke.py')
S = F.S
with patch.dict(os.environ, {'CEC_LAB_REPOSITORY': str(ROOT)}):
    L = load('runtime_lab_under_test', ROOT / 'scripts/cec-lab')
E = load('runtime_net_exec', ROOT / 'scripts/cec-net-exec.py')


class RetainedRuntime(unittest.TestCase):
    def setUp(self):
        self.mask = os.umask(0o077)
        (ROOT / '.local').mkdir(mode=0o700, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='public-runtime-test-', dir=ROOT / '.local')
        self.root = Path(self.temp.name)
        self.run_path = self.root / 'run'
        self.run_path.mkdir(mode=0o700)
        self.directory = self.root / 'runtime'
        self.directory.mkdir(mode=0o700)
        self.saved = {name: getattr(S, name) for name in ('PLAN', 'DIRECTORY', 'CONTRACT', 'MODULES',
            'OWNED', 'STOP', 'CLEANING', 'CLEANUP_UNTIL_NS', 'AUXILIARY', 'CALL_DEADLINE_NS', 'DRIVER_COMMON')}
        S.MODULES = {'cec-lab': L, 'cec-net-exec.py': E}
        S.OWNED, S.STOP, S.CLEANING, S.AUXILIARY = [], False, False, False
        S.CLEANUP_UNTIL_NS = S.CALL_DEADLINE_NS = S.DRIVER_COMMON = None
        S.CONTRACT = S.SMOKE_CONTRACT
        self.manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': '11' * 16,
                         'immutable_files_sha256': {}, 'binaries': {}, 'validators': []}
        sentinel = {'schema': 'cec-lab-run-v0', 'run_id': self.manifest['run_id'],
                    'canonical_path': str(self.run_path), 'scope': 'public runtime component fixture'}
        L.write_new(self.run_path / 'RUN-SENTINEL.json', L.encoded(sentinel))
        self.manifest['sentinel_sha256'] = L.digest(self.run_path / 'RUN-SENTINEL.json')
        L.write_new(self.run_path / 'operation.lock', b'')
        self.write_manifest()
        self.deadline = S.now_ns() + 30 * 10**9
        self.plan = {'input': {'run': str(self.run_path), 'run_id': self.manifest['run_id'],
                              'manifest_sha256': self.manifest_hash},
                     'clock': S.clock(), 'work_deadline_ns': self.deadline,
                     'stop_deadline_ns': self.deadline + 10 * 10**9,
                     'resources': {'cgroup': E.cgroup()}}
        self.install_plan()

    def tearDown(self):
        try:
            # Only the direct child handles created by this fixture are eligible.
            if S.OWNED:
                S.begin_cleanup()
                S.close_all()
            for name, value in self.saved.items():
                setattr(S, name, value)
        finally:
            self.temp.cleanup()
            os.umask(self.mask)

    def write_manifest(self):
        raw = L.encoded(self.manifest)
        (self.run_path / 'manifest.json').write_bytes(raw)
        self.manifest_hash = S.sha(raw)
        (self.run_path / 'manifest.sha256').write_text(self.manifest_hash)

    def install_plan(self):
        raw = S.encoded(self.plan)
        (self.directory / 'runtime-plan.json').write_bytes(raw)
        S.PLAN, S.DIRECTORY = {**self.plan, 'plan_sha256': S.sha(raw)}, self.directory

    def held(self):
        return S.HeldRunLease(self.run_path, self.manifest['run_id'], self.manifest_hash, self.deadline)

    @contextlib.contextmanager
    def context(self):
        with self.held() as held:
            operations = S.RetainedRunOperations(held)
            context = L.RunContext(operations)
            run = L.Run(self.run_path, context=context)
            yield run, context, operations, held

    def failure(self, code, function, *args, **kwargs):
        with self.assertRaisesRegex(S.Failure, '^' + code + '$'):
            function(*args, **kwargs)

    def test_real_lease_borrow_keeps_one_exclusive_descriptor(self):
        run = L.Run(self.run_path)
        with self.held() as held:
            fd = held.fd
            with held.borrow(run), held.borrow(run, exclusive=False):
                self.assertEqual((held.fd, held.depth), (fd, 2))
                with (self.run_path / 'operation.lock').open('rb') as competing:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(competing.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(held.depth, 0)
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.failure('OPERATION_LEASE_ONCE', held.__enter__)

    def test_symlink_and_shared_lock_are_not_authority(self):
        lock = self.run_path / 'operation.lock'
        lock.unlink()
        target = self.run_path / 'public-other-lock'
        target.write_bytes(b'')
        lock.symlink_to(target)
        with self.assertRaises(OSError):
            with self.held():
                self.fail('symlink was accepted')
        lock.unlink()
        os.link(target, lock)
        with self.assertRaisesRegex(S.Failure, 'OPERATION_LOCK_IDENTITY'):
            with self.held():
                self.fail('hard-linked lock was accepted')

    def test_replaced_lock_preserves_original_body_failure_and_closes_fd(self):
        original = ValueError('PUBLIC_BODY_FAILURE')
        with self.assertRaises(ValueError) as caught:
            with self.held() as held:
                fd = held.fd
                (self.run_path / 'operation.lock').rename(self.run_path / 'retained-lock')
                (self.run_path / 'operation.lock').write_bytes(b'')
                raise original
        self.assertIs(caught.exception, original)
        self.assertEqual(str(original.cec_lease_close_error), 'OPERATION_LOCK_REPLACED')
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_manifest_change_foreign_run_and_expired_lease_refused(self):
        with self.held() as held:
            foreign = types.SimpleNamespace(path=self.root, manifest_hash=self.manifest_hash,
                                            manifest=self.manifest)
            self.failure('OPERATION_FOREIGN_RUN', held.assert_held, foreign)
            with patch.object(S, 'now_ns', return_value=self.deadline):
                self.failure('OPERATION_LEASE_EXPIRED', held.assert_held)
            path = self.run_path / 'manifest.json'
            original = path.read_bytes()
            try:
                path.write_bytes(original + b' ')
                self.failure('OPERATION_MANIFEST_CHANGED', held.assert_held)
            finally:
                path.write_bytes(original)

    def test_lease_cannot_transfer_to_another_thread(self):
        failures = []
        with self.held() as held:
            def foreign():
                try:
                    held.assert_held()
                except S.Failure as error:
                    failures.append(str(error))
            thread = threading.Thread(target=foreign)
            thread.start()
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, ['OPERATION_LEASE_OWNER'])
            held.assert_held()

    def test_nested_deadlines_only_shorten_and_restore_after_error(self):
        outer, inner = self.deadline - 10**9, self.deadline - 2 * 10**9
        with S.deadline_scope(outer):
            with S.deadline_scope(self.deadline):
                self.assertEqual(S.CALL_DEADLINE_NS, outer)
            with self.assertRaisesRegex(ValueError, 'PUBLIC_FAILURE'):
                with S.deadline_scope(inner):
                    self.assertEqual(S.CALL_DEADLINE_NS, inner)
                    raise ValueError('PUBLIC_FAILURE')
            self.assertEqual(S.CALL_DEADLINE_NS, outer)
        self.assertIsNone(S.CALL_DEADLINE_NS)
        for invalid in (True, 0, -1, self.deadline + 1):
            with self.subTest(deadline=invalid), self.assertRaisesRegex(S.Failure, 'ABSOLUTE_WORK_DEADLINE'):
                with S.deadline_scope(invalid):
                    self.fail('invalid deadline entered')

    def test_lab_context_retains_owner_methods_and_exact_run(self):
        with self.context() as (run, context, operations, held):
            with patch.object(L, 'request', side_effect=AssertionError('default request used')):
                with patch.object(S, 'request', return_value={'fixture': 'public health'}) as request:
                    result = run.public_request('127.0.0.1:1', {'operation': 'get_health'}, timeout=2)
                    self.assertEqual(result, {'fixture': 'public health'})
                    request.assert_called_once()
            with run.lock(), run.lock(exclusive=False):
                self.assertEqual(held.depth, 2)
            with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_BIND_ONCE'):
                context.bind(run)
            with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_IDENTITY'):
                context.call('request', object(), '127.0.0.1:1', {})
            with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_IDENTITY'):
                context.call('spawn', run)
            operations.check(run)

    def test_context_rejects_free_callbacks_and_mixed_owners(self):
        methods = ('bind', 'profile_query', 'request', 'lease', 'replay')
        free = types.SimpleNamespace(**{name: lambda *_args: None for name in methods})
        with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_BOUND_METHODS'):
            L.RunContext(free)
        with self.held() as held:
            first, second = S.RetainedRunOperations(held), S.RetainedRunOperations(held)
            first.request = second.request
            with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_BOUND_METHODS'):
                L.RunContext(first)

    def test_context_refuses_second_lifecycle_before_any_side_effect(self):
        with self.context() as (run, _context, _operations, _held):
            with patch.object(L.subprocess, 'Popen', side_effect=AssertionError('unexpected process')):
                for operation, args in ((run.start, ()), (run.stop, ()),
                                        (run.spawn, ({}, 'node', [])), (run.terminate, ({},))):
                    with self.subTest(operation=operation.__name__):
                        with self.assertRaisesRegex(L.LabError, 'RUN_CONTEXT_EXTERNAL_LIFECYCLE'):
                            operation(*args)

    def test_context_checks_plan_bytes_even_when_object_is_unchanged(self):
        with self.context() as (run, _context, operations, _held):
            file = self.directory / 'runtime-plan.json'
            original = file.read_bytes()
            try:
                file.write_bytes(original + b' ')
                self.failure('RUN_RUNTIME_CHANGED', operations.check, run)
            finally:
                file.write_bytes(original)
            original_plan = S.PLAN
            try:
                S.PLAN = copy.deepcopy(original_plan)
                self.failure('RUN_RUNTIME_REPLACED', operations.check, run)
            finally:
                S.PLAN = original_plan

    def test_ordinary_lab_request_remains_unchanged(self):
        run = L.Run(self.run_path)
        with patch.object(L, 'request', return_value={'public': 1}) as request:
            self.assertEqual(run.public_request('127.0.0.1:1', {'operation': 'get_health'}, timeout=2), {'public': 1})
            request.assert_called_once_with('127.0.0.1:1', {'operation': 'get_health'}, timeout=2)

    def test_context_profile_query_still_passes_exact_lab_validation(self):
        # Actual public profile bytes, public inert generator, no native launch.
        profile = self.run_path / 'profile'
        profile.mkdir(mode=0o700)
        for name in L.PROFILE_FILES:
            source = ROOT / 'Cargo.lock' if name == 'Cargo.lock' else ROOT / 'artifacts' / name
            L.write_new(profile / name, source.read_bytes())
            self.manifest['immutable_files_sha256']['profile/' + name] = L.digest(profile / name)
        (self.run_path / 'bin').mkdir(mode=0o700)
        L.write_new(self.run_path / 'bin/public-generator', b'PUBLIC INERT FIXTURE; NOT EXECUTABLE')
        L.write_new(self.run_path / 'bin/cec-lab-driver.py', (ROOT / 'scripts/cec-lab').read_bytes())
        for name, relative in (('generator', 'bin/public-generator'), ('driver', 'bin/cec-lab-driver.py')):
            self.manifest['binaries'][name] = {'file': relative, 'sha256': L.digest(self.run_path / relative)}
        value = {'schema': 'cec-lab-profile-identity-v1', 'profile_name': 'CEC-IRONWOOD-V3',
                 'profile_id_hex': 'ab' * 32, 'artifact_sha256': L.profile_artifact_hashes(ROOT / 'artifacts', ROOT / 'Cargo.lock'),
                 'driver_sha256': L.digest(ROOT / 'scripts/cec-lab')}
        self.manifest.update(profile_id_hex=value['profile_id_hex'], config_hash_hex='cd' * 32,
                             driver_sha256=value['driver_sha256'])
        for name, fields in (('generated-public.json', {'profile_id_hex': value['profile_id_hex'], 'config_hash_hex': 'cd' * 32}),
                             ('network-descriptor.json', {'profile_id_hex': value['profile_id_hex']}),
                             ('app-state.json', {'crypto_profile_descriptor_hex': (profile / 'crypto-profile.json').read_bytes().hex()})):
            L.write_new(self.run_path / name, L.encoded(fields))
        self.write_manifest()
        self.plan['input']['manifest_sha256'] = self.manifest_hash
        self.install_plan()
        with self.context() as (run, _context, _operations, _held):
            with patch.object(L, 'reference_profile_identity', side_effect=AssertionError('default helper launched')):
                with patch.object(S, 'profile_query', return_value=(value, {}, b'public fixture')):
                    run.require_active_profile()
                for field, replacement in (('profile_name', 'CEC-ORCHARD-FIXED-V2'),
                                           ('driver_sha256', '00' * 32), ('schema', 'wrong')):
                    changed = {**value, field: replacement}
                    with self.subTest(field=field), patch.object(S, 'profile_query', return_value=(changed, {}, b'public fixture')):
                        with self.assertRaisesRegex(L.LabError, 'REFERENCE_PROFILE_IDENTITY_MISMATCH'):
                            run.require_active_profile()

    def test_runtime_contract_separates_smoke_and_concurrent_without_new_authority(self):
        sources = {name: 'ab' * 32 for name in S.RuntimeContract.CONCURRENT_SOURCES}
        contract = S.RuntimeContract('concurrent', extra_sources=sources)
        self.assertEqual(contract.checkpoint_limit, 4096)
        self.assertEqual(S.SMOKE_CONTRACT.checkpoint_limit, 2)
        self.assertNotEqual(contract.schema, S.SMOKE_CONTRACT.schema)
        self.failure('IMMUTABLE_RUNTIME_CONTRACT', setattr, contract, 'kind', 'smoke')
        with self.assertRaises(TypeError):
            contract.extra_sources['cec-bench-concurrent.py'] = 'cd' * 32
        self.failure('TRUSTED_RUNTIME_CONTRACT_REQUIRED', S.runtime_contract, {'kind': 'concurrent'})
        self.failure('RUNTIME_CONTRACT_SOURCES', S.RuntimeContract, 'concurrent', extra_sources={})
        S.CONTRACT = contract
        self.failure('SMOKE_TOPOLOGY_AUTHORITY_REQUIRED', S.topology_start)
        self.failure('SMOKE_COORDINATOR_AUTHORITY_REQUIRED', S.coordinator)

    def test_checkpoint_cap_cannot_authorize_unrelated_api_operations(self):
        S.public_request_operation({'operation': 'get_health'}, 2)
        S.public_request_operation({'operation': 'get_checkpoint', 'height': 4096}, 4096)
        for body in ({'operation': 'get_checkpoint', 'height': 3},
                     {'operation': 'get_checkpoint', 'height': True},
                     {'operation': 'submit_payment'}, {'operation': 'get_health', 'extra': 1}):
            self.failure('API_FIXED_OPERATION', S.public_request_operation, body, 2)

    def test_runtime_reader_binds_exact_input_and_sources_without_installing_authority(self):
        run = self.root / '.local/runs/public'
        directory = run / 'evidence' / S.SMOKE_CONTRACT.directory_name
        (directory / 'source').mkdir(mode=0o700, parents=True)
        value, *_unused, routes = F.fixtures()
        value['run'] = str(run)
        value['source_sha256'][S.SELF.name] = S.sha(S.SELF.read_bytes())
        for name, expected in value['source_sha256'].items():
            raw = (ROOT / 'scripts' / name).read_bytes()
            self.assertEqual(S.sha(raw), expected)
            L.write_new(directory / 'source' / name, raw)
        raw_input = S.encoded(value)
        L.write_new(directory / 'input.json', raw_input)
        origin = S.now_ns()
        plan = {'schema': S.SMOKE_CONTRACT.schema, 'directory': str(directory),
            'input': value, 'input_sha256': S.sha(raw_input), 'routes': routes,
            'uid': os.getuid(), 'gid': os.getgid(), 'clock': S.clock(),
            'host_namespaces': S.namespaces(), 'resources': self.plan['resources'],
            'origin_ns': origin, 'work_deadline_ns': origin + S.WORK_SECONDS * 10**9,
            'stop_deadline_ns': origin + (S.WORK_SECONDS + S.STOP_SECONDS) * 10**9,
            'scope': S.SMOKE_CONTRACT.scope, 'host_ram_before': {}}
        raw_plan = S.encoded(plan)
        L.write_new(directory / 'runtime-plan.json', raw_plan)
        before = S.PLAN, S.DIRECTORY, S.CONTRACT
        with patch.object(S, 'REPO', self.root), patch.object(S, 'SELF', directory / 'source' / S.SELF.name):
            observed = S.read_runtime_plan(directory, S.sha(raw_plan))
            self.assertEqual(observed['input'], value)
            self.assertEqual((S.PLAN, S.DIRECTORY, S.CONTRACT), before)
            # Re-hashing the outer plan does not authorize a mismatched retained input.
            changed_input = {**value, 'mode': 'bft-control'}
            changed_raw = S.encoded(changed_input)
            (directory / 'input.json').write_bytes(changed_raw)
            changed_plan = S.encoded({**plan, 'input_sha256': S.sha(changed_raw)})
            (directory / 'runtime-plan.json').write_bytes(changed_plan)
            self.failure('RETAINED_INPUT_PIN', S.read_runtime_plan, directory, S.sha(changed_plan))
            (directory / 'input.json').write_bytes(raw_input)
            (directory / 'runtime-plan.json').write_bytes(raw_plan)
            path = directory / 'source/cec-lab'
            path.write_bytes(path.read_bytes() + b'\n# altered public fixture\n')
            self.failure('RETAINED_SOURCE_PIN', S.read_runtime_plan, directory, S.sha(raw_plan))
        self.assertEqual((S.PLAN, S.DIRECTORY, S.CONTRACT), before)

    def test_replay_requires_exact_frozen_arguments_and_terminal_retained_helper(self):
        self.manifest['binaries']['generator'] = {'file': 'public-inert-generator', 'sha256': 'ab' * 32}
        self.manifest['resources'] = {'proof_workers': 1}
        # Explicitly synthetic run object: the real binary verifier is a separate boundary.
        with self.held() as held:
            operations = S.RetainedRunOperations(held)
            run = object.__new__(L.Run)
            run.path, run.manifest, run.manifest_hash = self.run_path, self.manifest, self.manifest_hash
            operations.bind(run)
            directory = self.run_path / 'evidence/verify-20260918T090000-12345678/v000'
            directory.mkdir(mode=0o700, parents=True)
            log = directory.parent / 'v000-observer.log'
            argv = [run.binary('generator'), '__replay', str(run.path), str(directory), '2']
            command = Mock(side_effect=AssertionError('forbidden helper launch'))
            with patch.object(S, 'command', command):
                for changed in ([*argv[:-1], '3'], [*argv[:-1], '02'], [argv[0], '__unchecked', *argv[2:]]):
                    self.failure('RUN_REPLAY_ARGUMENTS', operations.replay, run, changed, log, 10, 1)
                self.failure('RUN_REPLAY_BUDGET', operations.replay, run, argv, log, 10, 2)
                command.assert_not_called()
            # These are public boundary doubles, not native process/proof results.
            helper = {'child': types.SimpleNamespace(pid=123),
                      'record': {'reaped': False, 'exit_code': 0, 'identity_absent': False}}
            with patch.object(S, 'command', return_value=(b'{"public_fixture":true}\n', helper)):
                self.failure('RUN_REPLAY_NOT_RETAINED_TERMINAL', operations.replay, run, argv, log, 10, 1)
                self.assertFalse(log.exists())
            # An unrelated successful record also cannot satisfy actual retention.
            helper['record'].update(reaped=True, identity_absent=True)
            with patch.object(S, 'command', return_value=(b'{"public_fixture":true}\n', helper)):
                self.failure('RUN_REPLAY_NOT_RETAINED_TERMINAL', operations.replay, run, argv, log, 10, 1)
            self.assertFalse(log.exists())

    def frozen_common(self):
        source = self.directory / 'source'
        source.mkdir(mode=0o700)
        file = source / 'cec-bench-closed-loop.py'
        raw = (ROOT / 'scripts/cec-bench-closed-loop.py').read_bytes()
        L.write_new(file, raw)
        common = load('public_frozen_runtime_common', file)
        extras = {name: 'ab' * 32 for name in S.RuntimeContract.CONCURRENT_SOURCES}
        extras[file.name] = S.sha(raw)
        S.CONTRACT = S.RuntimeContract('concurrent', extra_sources=extras)
        return common

    @contextlib.contextmanager
    def signal_restore(self):
        critical = (signal.SIGTERM, signal.SIGINT, signal.SIGALRM)
        handlers = {number: signal.getsignal(number) for number in critical}
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        try:
            S.install_signals()
            yield
        finally:
            signal.pthread_sigmask(signal.SIG_BLOCK, set(critical))
            for number, handler in handlers.items():
                signal.signal(number, handler)
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def test_real_signal_policy_restores_stop_semantics_and_original_exception(self):
        common = self.frozen_common()
        with self.signal_restore():
            with self.assertRaises(common.Termination) as caught:
                with S.driver_signal_policy(common):
                    self.assertIs(S.DRIVER_COMMON, common)
                    os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(str(caught.exception), 'EXTERNAL_TERMINATION')
            self.assertTrue(S.STOP)
            self.assertIsNone(S.DRIVER_COMMON)
            self.assertIs(signal.getsignal(signal.SIGTERM), S.stopped_signal)

    def test_signal_at_popen_return_retains_real_child_before_raising(self):
        common = self.frozen_common()
        actual = subprocess.Popen
        created = []
        def popen(*args, **kwargs):
            child = actual(*args, **kwargs)
            created.append(child)
            os.kill(os.getpid(), signal.SIGTERM)
            return child
        with self.signal_restore():
            try:
                with self.assertRaises(common.Termination):
                    with S.driver_signal_policy(common), patch.object(S.subprocess, 'Popen', side_effect=popen):
                        S.retain('public-signal-child', ['/usr/bin/python3', '-I', '-B', '-c', 'import time; time.sleep(5)'])
                self.assertEqual(len(created), 1)
                self.assertEqual(len(S.OWNED), 1)
                self.assertIs(S.OWNED[0]['child'], created[0])
                self.assertIsNone(S.OWNED[0]['record']['start_ticks'])
            finally:
                S.begin_cleanup()
                rows = S.close_all()
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0]['reaped'] and rows[0]['identity_absent'])
            self.assertNotIn('cleanup_error', rows[0])
            self.assertFalse(Path('/proc', str(created[0].pid)).exists())
            self.assertTrue(S.OWNED[0]['stdout'].closed and S.OWNED[0]['stderr'].closed)

    def test_signal_policy_rejects_an_unfrozen_module(self):
        common = self.frozen_common()
        common.__file__ = str(ROOT / 'scripts/cec-bench-closed-loop.py')
        with self.signal_restore(), self.assertRaisesRegex(S.Failure, 'DRIVER_SIGNAL_SOURCE'):
            with S.driver_signal_policy(common):
                self.fail('unfrozen source accepted')


if __name__ == '__main__':
    unittest.main(verbosity=2)
