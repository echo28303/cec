#!/usr/bin/env python3
"""REPLY1 real IPC/harness result -> OBS4 collector after namespace teardown.

The selected Rust component uses a controlled nonfinancial backend. Static
signed-authority DATA comes from the existing namespace fixture; this test
establishes transport/persistence/collection, not financial acceptance.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import test_swaps_s08_namespace as namespace
import test_swaps_s08_ns4 as ns4
from test_swaps_s08_lifecycle import checked_failure

SOURCE = namespace.SOURCE
CANONICAL = Path('/media/echo/WD4TB1/privacy_coin/cec')
TEST = 'nam_payments_native::swaps_s04::reply1_connected_abort_fixture'
LABEL = 's08-command-final-external-bob-tail-r26'
put = namespace.put


def environment(root, binary, phase, output):
    # Deliberately do not inherit credentials, endpoints, or original selection.
    return dict(PATH='/usr/bin:/bin', PYTHONPATH=str(SOURCE/'scripts'),
        PYTHONDONTWRITEBYTECODE='1', RUST_TEST_THREADS='1',
        CEC_SWAPS_REPLY1_ROOT=str(root), CEC_SWAPS_REPLY1_OUTPUT=str(output),
        CEC_SWAPS_REPLY1_PHASE=phase, CEC_SWAPS_REPLY1_WALLET_TEST=str(binary),
        CEC_REPLY1_HOST_NET_NS=os.readlink('/proc/self/ns/net'))


def prepare_namespace(root, binary):
    args = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user',
        '--unshare-pid', '--as-pid-1', '--die-with-parent', '--unshare-net',
        '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp']
    hidden = {SOURCE/'.local', CANONICAL/'.local'}
    for path in sorted(hidden):
        args += ['--perms', '0700', '--tmpfs', str(path)]
    # The selected executable may live in the masked local build cache.
    directories = set(hidden) | {Path('/'), Path('/tmp')}
    def directory(path):
        if path in directories:
            return
        directory(path.parent)
        args.extend(['--dir', str(path)])
        directories.add(path)
    directory(binary.parent)
    args += ['--ro-bind', str(binary), str(binary), '--bind', str(root), str(root)]
    return args


def worker(root, binary, phase, outer=False):
    assert root.is_absolute() and root.parent == Path('/tmp') and root.name.startswith('cec-reply1-')
    if outer:
        s = ns4.controller(23)
        s.ROOT = root
        data = s.read(root/'fixture-authority.json')
        authority = data['authority']
        s.LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA = data['anchor_sha']
        s.intake_only_successor_authority = lambda **_: authority
        args = s.core_executor_restrictions()
        args += [sys.executable, '-B', __file__, '--worker', str(root), str(binary), phase]
        return subprocess.run(args, stdin=subprocess.DEVNULL).returncode
    for path in (SOURCE/'.local', CANONICAL/'.local'):
        allowed = ({binary.relative_to(path).parts[0]} if binary.is_relative_to(path) else set())
        assert path.is_dir() and {p.name for p in path.iterdir()} == allowed, 'original local state visible'
        assert not (path/'CEC-SWAPS/S08/r2').exists(), 'original retained root visible'
    assert os.readlink('/proc/self/ns/net') != os.environ['CEC_REPLY1_HOST_NET_NS']
    if phase.startswith('execute'):
        for name in ('q/c.sock', *(f'q/{p}/m.sock' for p in ('sa', 'sb', 'ra', 'rb'))):
            assert stat.S_ISCHR((root/name).stat().st_mode), name
        assert not (root/'w/bob/private').exists()
        assert not (root/'requests/unrelated-private').exists()
    result = subprocess.run([str(binary), TEST, '--exact', '--ignored', '--nocapture'],
        stdin=subprocess.DEVNULL, timeout=60)
    return result.returncode


class ConnectedReplyTests(unittest.TestCase):
    def test_actual_reply_persisted_once_and_collected_after_stop_and_teardown(self):
        selected = os.environ.get('CEC_SWAPS_REPLY1_WALLET_TEST')
        if not selected:
            self.skipTest('select compiled REPLY1 component with CEC_SWAPS_REPLY1_WALLET_TEST')
        binary = Path(selected).resolve(strict=True)
        self.assertTrue(binary.is_file() and os.access(binary, os.X_OK))
        for phase in ('execute', 'execute-persistence-failure', 'execute-save-expiry'):
            with self.subTest(phase=phase):
                self.run_case(binary, phase)

    def run_case(self, binary, phase):
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix='cec-reply1-', dir='/tmp') as directory:
            root = Path(directory)
            root.chmod(0o700)
            s = ns4.controller(23)
            s.ROOT = root
            authority = namespace.fixture(root, s)
            output = root/'results/final-external-bob.json'
            args = prepare_namespace(root, binary)
            args += [sys.executable, '-B', __file__, '--worker', str(root), str(binary), 'prepare']
            prepared = subprocess.run(args, env=environment(root, binary, 'prepare', output),
                stdin=subprocess.DEVNULL, capture_output=True, timeout=70)
            self.assertEqual(prepared.returncode, 0, prepared.stderr.decode()+prepared.stdout.decode())
            local_id = (root/'requests/final-external-bob.retained').read_bytes()
            identity = s.original_abort_retained_identity(local_id)
            prepared_identity = s.read(root/'reply-fixture-identity.json')
            self.assertEqual(prepared_identity['local_request_id'], identity['local_request_id'])
            self.assertEqual(prepared_identity['command_request_sha256'], identity['request_sha256_hex'])
            self.assertEqual(prepared_identity['request_sha256'], s.sha(root/'requests/final-external-bob.json'))
            self.assertEqual(prepared_identity['setup_server_admissions'], 0)
            self.assertEqual(prepared_identity['setup_backend_executions'], 0)
            state = root/'restored/bob/owner/client'
            retained = {path: path.read_bytes() for path in (
                state/(local_id.decode()+'.request.json'), state/(local_id.decode()+'.receipt.json'))}
            authority['prior_original_abort_identity'] = identity
            authority['late_schedule_inputs'] = {name: dict(path=str(root/name), sha256_hex=s.sha(root/name))
                for name in s.LATE_ABORT_IMMUTABLE_INPUTS}
            data = s.read(root/'fixture-authority.json')
            put(root, 'fixture-authority.json', dict(data, authority=authority))
            s.intake_only_successor_authority = lambda **_: authority
            s.observation_prior_evidence = lambda *_, **__: identity
            put(root, s.OPERATIONAL_SELECTION, dict(component='REPLY1', disposable=True))
            deadline = time.monotonic_ns()+60*10**9
            clock = put(root, s.OPERATIONAL_CLOCK, dict(schema=s.operational_clock_schema(), run_ordinal=23,
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                action_deadline_monotonic_ns=deadline, selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION)))
            view = s.observation_service_view()
            s.observation_directory(view)
            for name in ('requests/final-external-bob.retained', 'requests/final-external-bob.json', 'core/setup.json'):
                put(view/'root', name, (root/name).read_bytes())
            real_mount = s.late_abort_immutable_mounts
            def immutable(mount):
                ordinal = s.OPERATIONAL_RUN_ORDINAL
                s.OPERATIONAL_RUN_ORDINAL = 23
                try:
                    real_mount(mount, authority)
                finally:
                    s.OPERATIONAL_RUN_ORDINAL = ordinal
            # Reuse the real finite mount builder without unrelated historical
            # financial-authority loading; the mounted input checks remain real.
            s.OPERATIONAL_RUN_ORDINAL = 5
            s.OPERATIONAL_TAIL_ONLY = False
            with mock.patch.object(s, 'late_abort_immutable_mounts', side_effect=immutable), \
                 mock.patch.object(s, 'observation_service_view', return_value=view), \
                 mock.patch.object(s, 'operational_selected', return_value=False), \
                 mock.patch.object(s, 'core_module', return_value=SimpleNamespace(TOOLS=root/'tools')):
                args, actual_view = s.service_mounts(dict(wallet_test=dict(path=str(binary))), static_preflight=True)
            self.assertEqual(actual_view, view)
            s.OPERATIONAL_RUN_ORDINAL = 23
            s.OPERATIONAL_TAIL_ONLY = True
            put(view/'root', 'fixture-authority.json', s.read(root/'fixture-authority.json'))
            put(view/'root', 'reply-fixture-identity.json', (root/'reply-fixture-identity.json').read_bytes())
            admission = put(root, s.observation_record_name('original-abort-admitted'), dict(run_ordinal=23,
                deadline_monotonic_ns=deadline, clock_sha256=clock['sha256_hex'],
                selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION),
                request_sha256=s.sha(root/'requests/final-external-bob.json'), original_client_identity=identity))
            scope = dict(run_ordinal=23, selected_clock_sha256=clock['sha256_hex'],
                selection_sha256=s.sha(root/s.OPERATIONAL_SELECTION),
                request_sha256=s.sha(root/'requests/final-external-bob.json'),
                original_client_identity=identity, deadline_monotonic_ns=deadline)
            for name in (s.OPERATIONAL_CLOCK, s.OPERATIONAL_SELECTION,
                         s.observation_record_name('original-abort-admitted')):
                put(view/'root', name, (root/name).read_bytes())
            dispatch = Path(s.observation_record_name('original-abort-dispatched')).with_suffix('.used')
            put(view/'root', dispatch, dict(admission_sha256=admission['sha256_hex'],
                deadline_monotonic_ns=deadline, scope=scope))
            args += ['--unshare-net', '--chdir', str(root), sys.executable, '-B', __file__,
                '--outer', str(root), str(binary), phase]
            capture = s.base.Capture(root/'captures')
            if phase == 'execute':
                try:
                    capture.call(LABEL, args, env=environment(root, binary, phase, output), timeout=70)
                except Exception as error:
                    folder = root/'captures'/LABEL
                    self.fail(str(error)+'\n'+(folder/'stderr').read_text()+(folder/'stdout').read_text())
            else:
                self.assertIn('PHASE_FAILED', checked_failure(capture.call, LABEL, args,
                    environment(root, binary, phase, output), 70))
            capture.stop()
            # The fixture has authenticated Stop and exited before collection.
            manifest = s.read(view/'root/reply-fixture.json')
            self.assertEqual(manifest['local_request_id'], identity['local_request_id'])
            self.assertEqual(manifest['command_request_sha256'], identity['request_sha256_hex'])
            self.assertEqual(manifest['unknown_sha256'], prepared_identity['unknown_sha256'])
            self.assertEqual(manifest['request_admissions'], 1)
            self.assertEqual(manifest['backend_executions'], 1)
            self.assertEqual(manifest['targets'], 0)
            self.assertEqual(manifest['scheduler_handshakes'], 0)
            for field in ('authenticated_stop', 'terminal_ok', 'source_unknown_unchanged', 'source_request_unchanged'):
                self.assertIs(manifest[field], True)
            self.assertIs(manifest['new_original_execution'], False)
            service = s.CoreService.__new__(s.CoreService)
            service.view = view
            guest = view/'root/results/final-external-bob.json'
            raw = guest.read_bytes()
            self.assertEqual(json.loads(raw)['response']['status'], 'observed')
            self.assertEqual(json.loads(raw)['command_request_sha256'], identity['request_sha256_hex'])
            destination = s.observation_result_path()
            if phase != 'execute':
                self.assertIn('COMPLETION', checked_failure(service.collect))
                self.assertFalse(destination.exists())
                diagnostic = view/'root/s08-abort-reply-diagnostic.json'
                promoted = s.observation_attempt_root()/'produced'/diagnostic.name
                self.assertEqual(promoted.read_bytes(), diagnostic.read_bytes())
                for path, before in retained.items():
                    self.assertEqual(path.read_bytes(), before)
                self.summary(s, view, started, phase, raw, manifest)
                return
            # Occupied current output refuses; it cannot be overwritten.
            s.observation_directory(destination.parent)
            put(destination.parent, destination.name, b'occupied disposable output')
            self.assertIn('RETAINED_BYTES_CHANGED', checked_failure(service.collect))
            destination.unlink()
            service.collect()
            self.assertEqual(destination.read_bytes(), raw)
            diagnostic = view/'root/s08-abort-reply-diagnostic.json'
            promoted_diagnostic = s.observation_attempt_root()/'produced'/diagnostic.name
            self.assertEqual(promoted_diagnostic.read_bytes(), diagnostic.read_bytes())
            saved = destination.stat()
            service.collect()
            self.assertEqual(destination.stat().st_mtime_ns, saved.st_mtime_ns)
            self.assertEqual(s.selected_observation_result().read_bytes(), raw)
            self.assertFalse((root/'results/final-external-bob.json').exists())
            for path, before in retained.items():
                self.assertEqual(path.read_bytes(), before)
            self.refusals(s, service, view, raw)
            self.assertEqual(s.read(view/'root/reply-fixture.json'), manifest)
            self.summary(s, view, started, phase, raw, manifest)

    def summary(self, s, view, started, phase, raw, manifest):
        evidence = self.preserve_evidence(s, view, phase)
        summary = dict(status='PASS', component='REPLY1_CONNECTED_COLLECTOR', case=phase,
            elapsed_seconds=time.monotonic()-started, result_sha256=hashlib.sha256(raw).hexdigest(),
            collected_after_authenticated_stop_and_teardown=phase == 'execute',
            success_shaped_failed_completion_refused=phase != 'execute',
            both_local_roots_masked=True, network_namespace_isolated=True,
            financial_backend='STRUCTURALLY_ABSENT', fixture=manifest, evidence=evidence)
        summary_path = SOURCE/'.local/CEC-SWAPS/S08/reply1'/f'collector-connected-summary-{time.time_ns()}.json'
        put(summary_path.parent, summary_path.name, summary)
        print(json.dumps(dict(summary, summary_path=str(summary_path))), flush=True)

    def preserve_evidence(self, s, view, phase):
        """Retain only bounded component completion bytes before temp teardown."""
        destination = SOURCE/'.local/CEC-SWAPS/S08/reply1'/f'connected-{time.time_ns()}-{phase}'
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination.mkdir(mode=0o700)
        files = {
            **{f'capture/{name}': s.ROOT/'captures'/LABEL/name
               for name in ('stdout', 'stderr', 'wait.json', 'process.json')},
            'sampled-result.json': view/'root/results/final-external-bob.json',
            'diagnostic.json': view/'root/s08-abort-reply-diagnostic.json',
            'fixture-identity.json': s.ROOT/'reply-fixture-identity.json',
            'fixture-manifest.json': view/'root/reply-fixture.json',
            'collected-result.json': s.observation_result_path(),
            'collected-result.binding.json': s.observation_result_path().with_suffix('.binding.json'),
        }
        retained = {}
        absent = []
        total = 0
        for name, source in files.items():
            if not source.exists():
                self.assertIn(name, ('collected-result.json', 'collected-result.binding.json'))
                self.assertNotEqual(phase, 'execute')
                absent.append(name)
                continue
            info = source.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertLessEqual(info.st_size, 1024*1024)
            total += info.st_size
            self.assertLessEqual(total, 4*1024*1024)
            raw = source.read_bytes()
            self.assertEqual(len(raw), info.st_size)
            output = destination/name
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with output.open('xb') as stream:
                stream.write(raw)
            mode = stat.S_IMODE(info.st_mode)
            output.chmod(mode)
            self.assertEqual(output.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), mode)
            retained[name] = dict(path=str(output), bytes=len(raw), mode=oct(mode),
                sha256=hashlib.sha256(raw).hexdigest())
        return dict(directory=str(destination), files=retained, absent=absent,
            total_bytes=total, source='DISPOSABLE_CONNECTED_FIXTURE_ONLY')

    def refusals(self, s, service, view, raw):
        """Mutate only disposable copies, then rejoin the exact saved result."""
        guest = view/'root/results/final-external-bob.json'
        for field in ('local_request_id', 'request_sha256', 'command_request_sha256'):
            changed = json.loads(raw)
            changed[field] = '00'*16 if field == 'local_request_id' else '00'*32
            put(guest.parent, guest.name, changed)
            self.assertIn('SCHEMA_AND_REQUEST', checked_failure(service.collect))
        guest.unlink()
        diagnostic = view/'root/s08-abort-reply-diagnostic.json'
        promoted = s.observation_attempt_root()/'produced'/diagnostic.name
        promoted.unlink()
        self.assertTrue(checked_failure(service.collect))
        self.assertEqual(promoted.read_bytes(), diagnostic.read_bytes())
        put(guest.parent, guest.name, raw)
        diagnostic_raw = diagnostic.read_bytes()
        for field, value in (('local_request_id', '00'*16), ('request_sha256', '00'*32),
                             ('command_request_sha256', '00'*32), ('scope', 'SUCCESS')):
            changed = json.loads(diagnostic_raw)
            changed[field] = value
            put(diagnostic.parent, diagnostic.name, changed)
            self.assertIn('DIAGNOSTIC_REQUEST_BINDING', checked_failure(service.collect))
        put(diagnostic.parent, diagnostic.name, diagnostic_raw)
        dispatch = (view/'root'/s.observation_record_name('original-abort-dispatched')).with_suffix('.used')
        old_dispatch = dispatch.read_bytes()
        for field, value in (('run_ordinal', 22), ('selection_sha256', '00'*32)):
            changed = json.loads(old_dispatch)
            changed['scope'][field] = value
            put(dispatch.parent, dispatch.name, changed)
            self.assertIn('DISPATCH_BINDING', checked_failure(service.collect))
        put(dispatch.parent, dispatch.name, old_dispatch)
        request = s.ROOT/'requests/final-external-bob.json'
        old_request = request.read_bytes()
        for field, value in (('owner', 2), ('trade', '00'*32)):
            changed = json.loads(old_request)
            if field == 'trade':
                changed['operation']['trade_id_hex'] = value
            else:
                changed[field] = value
            put(request.parent, request.name, changed)
            self.assertTrue(checked_failure(service.collect))
        put(request.parent, request.name, old_request)
        wait = s.ROOT/'captures'/LABEL/'wait.json'
        process = wait.with_name('process.json')
        original_wait, original_process = wait.read_bytes(), process.read_bytes()
        wait.unlink()
        self.assertIn('COMPLETION', checked_failure(service.collect))
        put(wait.parent, wait.name, original_wait)
        for field, value in (('actual_exit', 1), ('timed_out', True), ('completed_without_native_ready', True)):
            changed = json.loads(original_wait)
            changed[field] = value
            put(wait.parent, wait.name, changed)
            self.assertIn('COMPLETION', checked_failure(service.collect))
        put(wait.parent, wait.name, original_wait)
        process.unlink()
        self.assertIn('COMPLETION', checked_failure(service.collect))
        put(process.parent, process.name, original_process)
        for field in ('label', 'capture'):
            changed = json.loads(original_process)
            changed[field] = 'wrong-attempt'
            put(process.parent, process.name, changed)
            self.assertIn('COMPLETION', checked_failure(service.collect))
        put(process.parent, process.name, original_process)
        service.collect()
        self.assertEqual(s.observation_result_path().read_bytes(), raw)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] in ('--worker', '--outer'):
        raise SystemExit(worker(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[1] == '--outer'))
    unittest.main()
