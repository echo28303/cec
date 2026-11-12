#!/usr/bin/env python3
"""Disposable NS2 controller composition; no retained services or wallet data."""
import base64
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


def controller():
    spec = importlib.util.spec_from_file_location('s08_composition', Path(__file__).with_name('swaps-s08.py'))
    value = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {}, clear=True):
        spec.loader.exec_module(value)
    return value


class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='s08-composition-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.s08 = controller()
        self.s08.ROOT = self.root

    def write(self, name, value):
        path = self.root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        self.s08.persist_c1_record(path, value)
        return path

    def executable(self, denied=None):
        # This executable only observes its envelope. It imports no wallet code.
        payload = (
            "import json,os,sys; from pathlib import Path; "
            "result={'argv':sys.argv[1:],'env':dict(os.environ)}; "
            + ("result['source_marker_visible']=Path(" + repr(str(denied/'marker')) + ").exists(); " if denied else '')
            + "print(json.dumps(result)); "
            "os.write(3,b'fixture-ready') if 'CEC_NAM_NATIVE_READY_FD' in os.environ else None"
        )
        argv = [sys.executable, '-c', payload]
        if denied:
            argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user', '--unshare-pid',
                    '--proc', '/proc', '--die-with-parent', '--tmpfs', str(denied), *argv]
        path = self.root/'no-wallet-executor'
        path.write_text('#!' + sys.executable + '\nimport os,sys\nargv=' + repr(argv) + '\nos.execv(argv[0],argv+sys.argv[1:])\n')
        path.chmod(0o700)
        return dict(path=str(path), sha256_hex=self.s08.sha(path))

    def historical(self, denied=None):
        deadline = time.monotonic_ns() + 60*10**9
        parent = self.write('controller-parent.json', dict(deadline_monotonic_ns=deadline))
        selection = dict(wallet=self.executable(denied), deadline_monotonic_ns=deadline,
                         parent_sha256=self.s08.sha(parent))
        env = dict(CEC_SWAPS_S08_ROOT=str(self.root), CEC_SWAPS_S08_PHASE='snapshot',
                   CEC_SWAPS_S08_OWNER='1', CEC_SWAPS_S08_LABEL='fixture',
                   CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
        return selection, dict(env=env, timeout=5)

    @contextlib.contextmanager
    def operational(self):
        s = self.s08
        s.select_further_operational_run(13)
        s.select_operational_tail()
        selected = dict(owner_decision_sha256='11'*32, permit=dict(sha256_hex='22'*32))
        self.write(s.OPERATIONAL_SELECTION, selected)
        checkpoint = dict(checkpoint_height=5012, checkpoint_block_hash_hex='33'*32,
                          checkpoint_state_hash_hex='44'*32)
        self.write(s.OPERATIONAL_STOPPED, checkpoint)
        started, unix = time.monotonic_ns(), int(time.time())
        clock = dict(schema=s.operational_clock_schema(), root=str(self.root),
                     owner_decision_sha256=selected['owner_decision_sha256'],
                     selection_sha256=s.sha(self.root/s.OPERATIONAL_SELECTION),
                     permit_sha256=selected['permit']['sha256_hex'],
                     time_owner_decision_sha256=s.OPERATIONAL_NS2_OWNER_SHA,
                     master_authorization_sha256=s.OPERATIONAL_MASTER_SHA, run_ordinal=13,
                     predecessor_clock_sha256=s.operational_installed_clock_sha(),
                     boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     started_monotonic_ns=started, action_deadline_monotonic_ns=started+6600*10**9,
                     deadline_monotonic_ns=started+7200*10**9, start_unix=unix,
                     action_deadline_unix=unix+6600, deadline_unix=unix+7200,
                     budget_seconds=7200, cleanup_reserve_seconds=600,
                     **checkpoint, **s.operational_successor_clock_fields())
        self.write(s.OPERATIONAL_CLOCK, clock)
        selection = dict(operational_run_ordinal=13, operational_tail_only=True,
                         operational_selection_sha256=s.sha(self.root/s.OPERATIONAL_SELECTION),
                         operational_permit_sha256=selected['permit']['sha256_hex'],
                         parent_sha256=s.sha(self.root/s.OPERATIONAL_CLOCK),
                         deadline_monotonic_ns=clock['action_deadline_monotonic_ns'], wallet=self.executable())
        env = dict(CEC_SWAPS_S08_ROOT=str(self.root), CEC_SWAPS_S08_PHASE='snapshot',
                   CEC_SWAPS_S08_OWNER='1', CEC_SWAPS_S08_LABEL='native-payout',
                   CEC_NAM_PHASE_DEADLINE_NS=str(clock['action_deadline_monotonic_ns']),
                   **s.operational_environment())
        # Only expensive retained metadata authentication is substituted. The
        # real selected-run router, finite clock and both env consumers execute.
        with mock.patch.object(s, 'operational_selection', return_value=selected), mock.patch.object(
                s, 'operational_time_owner', return_value=s.OPERATIONAL_NS2_OWNER_SHA), mock.patch.object(
                s, 'completed_operational_claim'):
            yield selection, dict(env=env, timeout=5), clock

    def exchange(self, selection, request, ready=False):
        s = self.s08
        client, broker = socket.socketpair()
        parent, guest = socket.socketpair()
        for channel in (client, broker, parent, guest):
            channel.settimeout(8)
            self.addCleanup(channel.close)
        observed, errors = [], []

        def execute():
            fds = []
            try:
                received, fds = s.receive_executor_request(guest)
                observed.append(copy.deepcopy(received))
                s.send_message(guest, s.execute_wallet_request(selection, received, fds))
            except BaseException as error:
                errors.append(error)
            finally:
                for descriptor in fds:
                    os.close(descriptor)

        def supervise():
            try:
                s.broker_executor_request(selection, broker, parent, 6)
            except BaseException as error:
                errors.append(error)

        workers = [threading.Thread(target=execute), threading.Thread(target=supervise)]
        read_fd = write_fd = None
        if ready:
            read_fd, write_fd = os.pipe()
        try:
            for worker in workers:
                worker.start()
            s.send_executor_request(client, request, [] if write_fd is None else [write_fd])
            result = s.read_message(client)
            for worker in workers:
                worker.join(8)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            self.assertEqual(errors, [])
            self.assertEqual(observed[0]['env'], request['env'])
            self.assertGreater(observed[0]['timeout'], 0)
            self.assertLessEqual(observed[0]['timeout'], request['timeout'])
            self.assertEqual(result['code'], 0, base64.b64decode(result['stderr']).decode())
            if ready:
                self.assertEqual(os.read(read_fd, 13), b'fixture-ready')
            return json.loads(base64.b64decode(result['stdout']))
        finally:
            for channel in (client, broker, parent, guest):
                channel.close()
            for worker in workers:
                worker.join(8)
            for descriptor in (read_fd, write_fd):
                if descriptor is not None:
                    os.close(descriptor)

    def refuse_at_broker(self, selection, request, pattern):
        with contextlib.ExitStack() as stack:
            client, broker = socket.socketpair()
            parent, guest = socket.socketpair()
            for channel in (client, broker, parent, guest):
                stack.callback(channel.close)
            self.s08.send_executor_request(client, request, [])
            with self.assertRaisesRegex((RuntimeError, KeyError), pattern):
                self.s08.broker_executor_request(selection, broker, parent, 5)
            guest.setblocking(False)
            with self.assertRaises(BlockingIOError):
                guest.recv(1)

    def test_socket_broker_guest_and_bounded_child_preserve_envelope_and_ready_fd(self):
        selection, request = self.historical()
        observed = self.exchange(selection, request, ready=True)
        self.assertEqual(observed['argv'], [self.s08.SELECTOR, '--ignored', '--exact', '--nocapture', '--test-threads=1'])
        for key, value in request['env'].items():
            self.assertEqual(observed['env'][key], value)
        self.assertEqual({key: observed['env'][key] for key in ('PATH', 'RAYON_NUM_THREADS', 'RUST_TEST_THREADS',
                         'CEC_NAM_NATIVE_READY_FD', 'CEC_NAM_NATIVE_READY_LAUNCHER')},
                         dict(PATH='/usr/bin:/bin', RAYON_NUM_THREADS='2', RUST_TEST_THREADS='1',
                              CEC_NAM_NATIVE_READY_FD='3', CEC_NAM_NATIVE_READY_LAUNCHER='bwrap-private-pid'))

    def test_selected_host_metadata_missing_crossed_and_extra_are_refused_before_handoff(self):
        selection, request = self.historical()
        pin = dict(path=str(self.write('host-pin.json', dict(fixture=True))), sha256_hex='ab'*32)
        self.s08._TIMING_HOST_PIN = pin
        request['env'].update(CEC_SWAPS_S08_TIMING_HOST_CORRECTION=pin['path'],
                              CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256=pin['sha256_hex'])
        self.exchange(selection, request)
        for key in ('CEC_SWAPS_S08_TIMING_HOST_CORRECTION', 'CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256'):
            for mode in ('missing', 'crossed'):
                with self.subTest(key=key, mode=mode):
                    bad = copy.deepcopy(request)
                    if mode == 'missing':
                        del bad['env'][key]
                    else:
                        bad['env'][key] = 'crossed'
                    self.refuse_at_broker(selection, bad, 'TIMING_HOST_PIN')
        bad = copy.deepcopy(request)
        bad['env']['UNREVIEWED'] = 'yes'
        self.refuse_at_broker(selection, bad, 'ENV_SCOPE')

    def test_actual_ns2_selection_clock_and_env_consumers_compose_and_refuse_crossed_context(self):
        with self.operational() as (selection, request, clock):
            self.assertEqual(self.s08.OPERATIONAL_RUN_ORDINAL, 13)
            self.s08.validate_operational_clock(clock)
            self.exchange(selection, request)
            for mode in ('missing', 'crossed', 'extra'):
                with self.subTest(mode=mode):
                    bad = copy.deepcopy(request)
                    if mode == 'missing':
                        del bad['env']['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION']
                    elif mode == 'crossed':
                        bad['env']['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'] = str(self.root/'old-selection.json')
                    else:
                        bad['env']['CEC_SWAPS_S08_C1_SUPPLEMENT'] = str(self.root/'old-authority.json')
                    self.refuse_at_broker(selection, bad, 'EXPLICIT_ONLY_CURRENT_ENV')
                    with self.assertRaisesRegex(RuntimeError, 'EXPLICIT_ONLY_CURRENT_ENV'):
                        self.s08.execute_wallet_request(selection, bad, [])
            crossed = dict(selection, parent_sha256='00'*32)
            self.refuse_at_broker(crossed, request, 'EXACT_CORE_PARENT')
            with self.assertRaisesRegex(RuntimeError, 'EXACT_CORE_PARENT'):
                self.s08.execute_wallet_request(crossed, request, [])

    def test_source_denied_marker_is_hidden_in_real_disposable_namespace(self):
        if not shutil.which('bwrap'):
            self.skipTest('bwrap unavailable: source-denied namespace NOT_RUN')
        probe = subprocess.run(['/usr/bin/bwrap', '--ro-bind', '/', '/', '--unshare-user', '/usr/bin/true'],
                               capture_output=True, timeout=5)
        if probe.returncode:
            self.skipTest('bwrap user namespace unavailable: source-denied namespace NOT_RUN')
        denied = self.root/'fixture-original-source'
        denied.mkdir()
        (denied/'marker').write_text('disposable fixture source, no private retained bytes')
        selection, request = self.historical(denied)
        self.assertTrue((denied/'marker').exists())
        observed = self.exchange(selection, request)
        self.assertFalse(observed['source_marker_visible'])
        self.assertTrue((denied/'marker').exists())

    def test_real_cli_dispatches_exact_ns2_slot_at_service_launch(self):
        s = self.s08
        old_base_root = s.base.ROOT
        try:
            with mock.patch.object(s.sys, 'argv', ['swaps-s08.py', 'resume-original-transfer-successor',
                                   '--root', str(self.root), '--run-ordinal', '13']), mock.patch.object(s, 'Journey') as launch:
                s.main()
            launch.assert_called_once_with(operational=True)
            launch.return_value.execute_operational.assert_called_once_with(
                timing_retry=False, store_correction=False, retry_probe=False, retry_sdk=False,
                resume_transfer_startup=False)
            self.assertEqual(s.OPERATIONAL_RUN_ORDINAL, 13)
            self.assertEqual(s.OPERATIONAL_TIME_OWNER, s.OPERATIONAL_NS2_OWNER)
            self.assertTrue(s.OPERATIONAL_TAIL_ONLY)
        finally:
            s.base.ROOT = old_base_root

    def test_two_real_timing_updates_preserve_existing_history_and_authority_is_exclusive(self):
        s = self.s08
        s.select_further_operational_run(13)
        original = dict(schema='cec-swaps-s08-six-durations-v1', run_ordinal=13,
                        stages=[dict(stage='earlier', status='FAIL', seconds=1, attempt='retained-fixture')])
        path = self.write('s08-six-durations-r16.json', original)
        before = path.read_bytes()
        s.record_successor_timing('native_startup', time.monotonic(), 'PASS')
        s.record_successor_timing('provider_initialization', time.monotonic(), 'PASS')
        value = s.read(path)
        self.assertEqual(value['stages'][0], original['stages'][0])
        self.assertEqual([row['stage'] for row in value['stages']], ['earlier', 'native_startup', 'provider_initialization'])
        self.assertEqual([row['attempt'] for row in value['stages'][1:]], ['r16-ns2', 'r16-ns2'])
        self.assertEqual((self.root/'s08-six-durations-r16-before-host-correction.json').read_bytes(), before)
        authority = self.write('fixture-one-use-authority.json', dict(consumed=True))
        immutable = authority.read_bytes()
        with self.assertRaises(FileExistsError):
            s.persist_c1_record(authority, dict(consumed=False))
        self.assertEqual(authority.read_bytes(), immutable)

    def test_two_actual_capacity_captures_preserve_prior_files_and_validate_current_lease(self):
        s = self.s08
        with self.operational() as (selection, request, clock):
            old = self.write('s08-original-transfer-startup-capacity-r15.json', dict(historical=True))
            before = old.read_bytes()
            lease = dict(clock_sha256_hex=s.sha(self.root/s.OPERATIONAL_CLOCK),
                         selection_sha256_hex=s.sha(self.root/s.OPERATIONAL_SELECTION), run_ordinal=13,
                         master_authorization_sha256=s.OPERATIONAL_MASTER_SHA,
                         predecessor_clock_sha256=s.operational_installed_clock_sha(), **s.operational_checkpoint())
            actor = object.__new__(s.Journey)
            actor.native_height_bounds = lambda: (6144, 6143)
            actor.operational_extension = mock.Mock(_permit_digest_hex='55'*32)
            actor.run = mock.Mock(manifest=dict(config_hash_hex='66'*32, profile_id_hex='77'*32))
            actor.run.s08_operational_environment.return_value = s.operational_environment()
            financial = dict(ready=True, completed_handovers=12, remaining_handovers=2,
                             reserved_journal_bytes=20, max_journal_bytes=100,
                             operational_extension=dict(permit_digest_hex='55'*32, max_handovers=14,
                                                        max_native_height=6144, monitor_max_height=6143, effect_lease=lease))
            health = dict(consensus_ready=True, signing_halted=False, height=5012,
                          config_hash_hex='66'*32, profile_id_hex='77'*32, financial=financial)
            actor.api = mock.Mock(return_value=health)
            actor.require_operational_node_activation()
            first = self.root/'s08-operational-extension-performance-r16-capacity.json'
            first_bytes = first.read_bytes()
            actor.require_operational_node_activation()
            second = self.root/'s08-operational-extension-performance-r16-capacity-attempt-1.json'
            self.assertEqual(first.read_bytes(), first_bytes)
            self.assertEqual(old.read_bytes(), before)
            for path in (first, second):
                report = s.read(path)
                self.assertEqual(len(report['validators']), 4)
                self.assertEqual(report['clock_sha256'], lease['clock_sha256_hex'])
                self.assertFalse(report['financial_authority'])
            with mock.patch.object(s, 'persist_c1_record', side_effect=OSError('fixture telemetry unavailable')), mock.patch.object(s.sys, 'stderr') as diagnostic:
                actor.require_operational_node_activation()
                self.assertTrue(diagnostic.write.called)
            bad_health = copy.deepcopy(health)
            bad_health['financial']['operational_extension']['effect_lease']['predecessor_clock_sha256'] = '00'*32
            actor.api.return_value = bad_health
            with self.assertRaisesRegex(RuntimeError, 'CURRENT_JOURNAL_CLOCK_LEASES'):
                actor.require_operational_node_activation()


if __name__ == '__main__':
    unittest.main()
