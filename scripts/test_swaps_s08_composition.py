#!/usr/bin/env python3
"""Disposable NS2/NS3 controller composition; no retained services or wallet data."""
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
    def operational(self, ordinal=13):
        s = self.s08
        s.select_further_operational_run(ordinal)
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
                     time_owner_decision_sha256=(s.OPERATIONAL_NS7_OWNER_SHA if ordinal==18 else s.OPERATIONAL_NS6_OWNER_SHA if ordinal==17 else s.OPERATIONAL_NS5_OWNER_SHA if ordinal==16 else s.OPERATIONAL_NS4_OWNER_SHA if ordinal==15 else s.OPERATIONAL_NS3_OWNER_SHA if ordinal==14 else s.OPERATIONAL_NS2_OWNER_SHA),
                     master_authorization_sha256=s.OPERATIONAL_MASTER_SHA, run_ordinal=ordinal,
                     predecessor_clock_sha256=s.operational_installed_clock_sha(),
                     boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     started_monotonic_ns=started, action_deadline_monotonic_ns=started+6600*10**9,
                     deadline_monotonic_ns=started+7200*10**9, start_unix=unix,
                     action_deadline_unix=unix+6600, deadline_unix=unix+7200,
                     budget_seconds=7200, cleanup_reserve_seconds=600,
                     **checkpoint, **s.operational_successor_clock_fields())
        self.write(s.OPERATIONAL_CLOCK, clock)
        selection = dict(operational_run_ordinal=ordinal, operational_tail_only=True,
                         operational_selection_sha256=s.sha(self.root/s.OPERATIONAL_SELECTION),
                         operational_permit_sha256=selected['permit']['sha256_hex'],
                         parent_sha256=s.sha(self.root/s.OPERATIONAL_CLOCK),
                         deadline_monotonic_ns=clock['action_deadline_monotonic_ns'], wallet=self.executable())
        env = dict(CEC_SWAPS_S08_ROOT=str(self.root), CEC_SWAPS_S08_PHASE='snapshot',
                   CEC_SWAPS_S08_OWNER='1', CEC_SWAPS_S08_LABEL='native-payout',
                   CEC_NAM_PHASE_DEADLINE_NS=str(clock['action_deadline_monotonic_ns']),
                   **s.operational_environment())
        if ordinal in (15,16,17,18):
            env.update(CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
        if ordinal==15:
            selection['ns4_prestart_correction']=dict(path=str(self.root/s.OPERATIONAL_NS4_PRESTART_CORRECTION),
                sha256_hex=s.OPERATIONAL_NS4_PRESTART_CORRECTION_SHA)
        if ordinal==14:selection['ns3_prestart_correction']=dict(path=str(self.root/s.OPERATIONAL_NS3_PRESTART_CORRECTION),
            sha256_hex=s.OPERATIONAL_NS3_PRESTART_CORRECTION_SHA)
        # Only expensive retained metadata authentication is substituted. The
        # real selected-run router, finite clock and both env consumers execute.
        with mock.patch.object(s, 'operational_selection', return_value=selected), mock.patch.object(
                s, 'operational_time_owner', return_value=clock['time_owner_decision_sha256']), mock.patch.object(
                s, 'completed_operational_claim'), mock.patch.object(s, 'ns3_prestart_artifact_correction'), mock.patch.object(s,'ns4_prestart_artifact_correction'):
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

    def test_actual_ns3_clock_broker_guest_and_current_env_compose(self):
        with self.operational(14) as (selection, request, clock):
            s = self.s08
            self.assertEqual(s.OPERATIONAL_RUN_ORDINAL, 14)
            self.assertEqual(s.OPERATIONAL_TIME_OWNER, s.OPERATIONAL_NS3_OWNER)
            self.assertEqual(clock['schema'], 'cec-swaps-s08-operational-extension-clock-v11')
            self.assertEqual(clock['master_authorization_sha256'], s.OPERATIONAL_TRANSFER_MASTER_SHA)
            s.validate_operational_clock(clock)
            self.exchange(selection, request)
            for field, value in (('schema', 'cec-swaps-s08-operational-extension-clock-v10'),
                                 ('run_ordinal', 13), ('predecessor_clock_sha256', s.OPERATIONAL_NS2_PREDECESSOR_SHA),
                                 ('master_authorization_sha256', '00'*32), ('budget_seconds', 10800),
                                 ('failed_cleanup_sha256', '00'*32)):
                with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, 'CURRENT_FINITE_CLOCK'):
                    s.validate_operational_clock(dict(clock, **{field: value}))
            crossed = copy.deepcopy(request)
            crossed['env']['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'] = str(self.root/'s08-operational-extension-started-r16.json')
            self.refuse_at_broker(selection, crossed, 'EXPLICIT_ONLY_CURRENT_ENV')
            with self.assertRaisesRegex(RuntimeError, 'EXPLICIT_ONLY_CURRENT_ENV'):
                s.execute_wallet_request(selection, crossed, [])

    def test_actual_ns4_clock_broker_guest_refuses_outgoing_before_queue(self):
        with self.operational(15) as (selection,request,clock):
            s=self.s08
            self.assertEqual(clock['schema'],'cec-swaps-s08-operational-extension-clock-v12')
            self.assertEqual(clock['confirmed_transfer_sha256'],s.NS4_TRANSFER)
            s.validate_operational_clock(clock)
            observed=self.exchange(selection,request)
            self.assertEqual(observed['env']['CEC_SWAPS_S08_ACTOR_OWNER'],'0')
            for name in ('transfer','operational-extension-continue','unit4-recovery-continue'):
                bad=copy.deepcopy(request);bad['env']['CEC_SWAPS_S08_PHASE']=name
                self.refuse_at_broker(selection,bad,'NS4_OUTGOING_PHASE_FORBIDDEN')
                with self.assertRaisesRegex(RuntimeError,'NS4_OUTGOING_PHASE_FORBIDDEN'):
                    s.execute_wallet_request(selection,bad,[])
            with self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                s.validate_operational_clock(dict(clock,confirmed_transfer_sha256='00'*32))

    def test_actual_ns5_clock_broker_guest_refuses_outgoing_before_queue(self):
        with self.operational(16) as (selection,request,clock):
            s=self.s08
            self.assertEqual(clock['schema'],'cec-swaps-s08-operational-extension-clock-v13')
            self.assertEqual(clock['confirmed_transfer_sha256'],s.NS4_TRANSFER)
            s.validate_operational_clock(clock)
            observed=self.exchange(selection,request)
            self.assertEqual(observed['env']['CEC_SWAPS_S08_ACTOR_OWNER'],'0')
            for name in ('transfer','operational-extension-continue','unit4-recovery-continue'):
                bad=copy.deepcopy(request);bad['env']['CEC_SWAPS_S08_PHASE']=name
                self.refuse_at_broker(selection,bad,'NS4_OUTGOING_PHASE_FORBIDDEN')
                with self.assertRaisesRegex(RuntimeError,'NS4_OUTGOING_PHASE_FORBIDDEN'):
                    s.execute_wallet_request(selection,bad,[])
            with self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                s.validate_operational_clock(dict(clock,confirmed_transfer_sha256='00'*32))

    def test_actual_ns6_clock_broker_guest_receiving_and_exact_abort_only(self):
        for ordinal in (17,18):
            self.root=Path(self.temporary.name)/f'ordinal-{ordinal}'
            self.root.mkdir()
            self.s08=controller();self.s08.ROOT=self.root
            with self.operational(ordinal) as (selection,request,clock):
                s=self.s08
                self.assertEqual(clock['schema'],f'cec-swaps-s08-operational-extension-clock-v{ordinal-3}')
                self.assertEqual(s.OPERATIONAL_TIME_OWNER,getattr(s,f'OPERATIONAL_NS{ordinal-11}_OWNER'))
                s.validate_operational_clock(clock)
                for owner,label in (('0','native-onward-received'),('2','final-carol')):
                    receiving=copy.deepcopy(request)
                    receiving['env'].update(CEC_SWAPS_S08_OWNER=owner,CEC_SWAPS_S08_LABEL=label)
                    self.assertEqual(self.exchange(selection,receiving)['env']['CEC_SWAPS_S08_ACTOR_OWNER'],owner)
                abort=self.write('requests/final-external-bob.json',dict(schema='cec-swaps-s08-command-v1',
                    label='final-external-bob',owner=1,operation=dict(op='external',trade_id_hex=s.C1_TRADE,
                        operation=dict(operation='abort'))))
                command=copy.deepcopy(request)
                command['env'].pop('CEC_SWAPS_S08_OWNER');command['env'].pop('CEC_SWAPS_S08_LABEL')
                command['env'].update(CEC_SWAPS_S08_PHASE='command',CEC_SWAPS_S08_REQUEST=str(abort))
                self.assertEqual(self.exchange(selection,command)['env']['CEC_SWAPS_S08_ACTOR_OWNER'],'1')
                for name in ('transfer','operational-extension-continue','unit4-recovery-continue','monitor-tick'):
                    bad=copy.deepcopy(request);bad['env']['CEC_SWAPS_S08_PHASE']=name
                    self.refuse_at_broker(selection,bad,'NS4_OUTGOING_PHASE_FORBIDDEN')
                    with self.assertRaisesRegex(RuntimeError,'NS4_OUTGOING_PHASE_FORBIDDEN'):
                        s.execute_wallet_request(selection,bad,[])
                for field,value in (('schema',f'cec-swaps-s08-operational-extension-clock-v{ordinal-4}'),
                                    ('confirmed_transfer_sha256','00'*32),('predecessor_clock_sha256',s.OPERATIONAL_NS5_PREDECESSOR_SHA)):
                    with self.subTest(field=field),self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                        s.validate_operational_clock(dict(clock,**{field:value}))

    def test_real_cli_selects_only_closed_ns6_class(self):
        for ordinal in (17,18):
            self.s08=controller();self.s08.ROOT=self.root
            s=self.s08;old_base_root=s.base.ROOT
            try:
                with mock.patch.object(s.sys,'argv',['swaps-s08.py','resume-intake-only-successor',
                        '--root',str(self.root),'--run-ordinal',str(ordinal)]),mock.patch.object(s,'IntakeOnlyJourney') as launch, \
                        mock.patch.object(s,'Journey') as outgoing:
                    s.main()
                launch.assert_called_once_with(operational=True);outgoing.assert_not_called()
                self.assertEqual(s.OPERATIONAL_TIME_OWNER,getattr(s,f'OPERATIONAL_NS{ordinal-11}_OWNER'))
            finally:s.base.ROOT=old_base_root

    def test_real_cli_selects_only_closed_ns4_class(self):
        s=self.s08;old_base_root=s.base.ROOT
        try:
            with mock.patch.object(s.sys,'argv',['swaps-s08.py','resume-intake-only-successor',
                    '--root',str(self.root),'--run-ordinal','15']),mock.patch.object(s,'IntakeOnlyJourney') as launch, \
                    mock.patch.object(s,'Journey') as outgoing:
                s.main()
            launch.assert_called_once_with(operational=True);outgoing.assert_not_called()
            self.assertEqual(s.OPERATIONAL_TIME_OWNER,s.OPERATIONAL_NS4_OWNER)
        finally:s.base.ROOT=old_base_root

    def test_real_cli_dispatches_only_closed_ns3_successor_slot(self):
        s = self.s08
        old_base_root = s.base.ROOT
        try:
            with mock.patch.object(s.sys, 'argv', ['swaps-s08.py', 'resume-original-transfer-successor',
                                   '--root', str(self.root), '--run-ordinal', '14']), mock.patch.object(s, 'Journey') as launch:
                s.main()
            launch.assert_called_once_with(operational=True)
            launch.return_value.execute_operational.assert_called_once_with(
                timing_retry=False, store_correction=False, retry_probe=False, retry_sdk=False,
                resume_transfer_startup=False)
            self.assertEqual(s.OPERATIONAL_TIME_OWNER, s.OPERATIONAL_NS3_OWNER)
            self.assertTrue(s.OPERATIONAL_TAIL_ONLY)
        finally:
            s.base.ROOT = old_base_root
        for action, ordinal in (('resume-operational-tail', '14'),
                                ('resume-original-transfer-store-correction', '14'),
                                ('resume-original-transfer-successor', '15')):
            fresh = controller()
            with self.subTest(action=action, ordinal=ordinal), mock.patch.object(fresh.sys, 'argv',
                    ['swaps-s08.py', action, '--root', str(self.root), '--run-ordinal', ordinal]), \
                    mock.patch.object(fresh, 'Journey') as launch, self.assertRaises(RuntimeError):
                fresh.main()
            launch.assert_not_called()

    def test_ns3_prospective_authority_binds_original_quota_and_installed_history(self):
        s = self.s08
        s.select_further_operational_run(14)
        s.select_operational_tail()
        checkpoint = dict(checkpoint_height=5075, checkpoint_block_hash_hex='31'*32,
                          checkpoint_state_hash_hex='32'*32)
        clock = self.write('s08-operational-extension-started-r16.json', dict(root=str(self.root),
            run_ordinal=13, master_authorization_sha256=s.OPERATIONAL_TRANSFER_MASTER_SHA,
            permit_sha256=s.OPERATIONAL_TAIL_PERMIT_SHA))
        selection = self.write('s08-operational-extension-selection-r16.json', dict(historical=True))
        cleanup = self.write(s.OPERATIONAL_NS3_CLEANUP, dict(native_stop_complete=True, cleanup_overrun_seconds=0))
        amendment = self.write(s.OPERATIONAL_TRANSFER_MASTER, dict(original_financial_authority=True))
        preparation = self.write('s08-original-transfer-preparation-r14.json', dict(original_preparation=True))
        performance = self.write('performance.json', dict(status='PASS', scope='startup only'))
        closeout = self.write('closeout.json', dict(financial_status='UNKNOWN'))
        stopped = self.write(s.OPERATIONAL_STOPPED, dict(installed_clock_sha256=s.sha(clock), **checkpoint))
        pin = lambda path: dict(path=str(path), sha256_hex=s.sha(path))
        value = dict(schema='cec-swaps-s08-original-transfer-time-artifact-successor-v1', root=str(self.root),
            task='S08-NS3', authorized_run_ordinal=14, maximum_runs=1,
            budget_seconds=7200, action_seconds=6600, cleanup_reserve_seconds=600, new_financial_permissions=0,
            goal_sha256=s.OPERATIONAL_NS3_GOAL_SHA, predecessor_clock_sha256=s.sha(clock), checkpoint=checkpoint,
            financial_master_sha256=s.OPERATIONAL_TRANSFER_MASTER_SHA,
            original_owner_command='a6a0443b3d4a5619071227d2dd45687e',
            original_native_command='ec00acd69fd5df4ecb2a19f691da54f41fb418eb946357f68e43323c2fae39ab',
            original_preparation_sha256='f595332ee3f8dc5ff218dd20ec46f14e345128bdc0c6317b53bfd64953f7b811',
            restart_forecast_seconds=4100, startup_forecast_seconds=500, onward_and_intakes_forecast_seconds=3000,
            final_accounting_replay_forecast_seconds=600, maximum_handovers=14, maximum_native_height=6144,
            maximum_monitor_height=6143, prospective_only=True, preserve_prior_clocks_and_consumed_records=True,
            failed_clock=pin(clock), failed_selection=pin(selection), failed_cleanup=pin(cleanup),
            original_amendment=pin(amendment), original_preparation=pin(preparation),
            failed_performance=pin(performance), prior_closeout=pin(closeout))
        owner = self.write(s.OPERATIONAL_NS3_OWNER, value)
        with contextlib.ExitStack() as stack:
            for name, path in (('OPERATIONAL_NS3_PREDECESSOR_SHA', clock), ('OPERATIONAL_NS3_SELECTION_SHA', selection),
                               ('OPERATIONAL_NS3_CLEANUP_SHA', cleanup), ('OPERATIONAL_TRANSFER_MASTER_SHA', amendment),
                               ('OPERATIONAL_TRANSFER_PREPARATION_SHA', preparation)):
                stack.enter_context(mock.patch.object(s, name, s.sha(path)))
            # Rebind the original master in both records to the disposable
            # fixture's authenticated bytes; the tested implementation owns
            # every pin check and all prospective/financial restrictions.
            value['financial_master_sha256'] = s.OPERATIONAL_TRANSFER_MASTER_SHA
            s.replace_view(clock, s.base.encoded(dict(root=str(self.root), run_ordinal=13,
                master_authorization_sha256=s.OPERATIONAL_TRANSFER_MASTER_SHA, permit_sha256=s.OPERATIONAL_TAIL_PERMIT_SHA)))
            s.OPERATIONAL_NS3_PREDECESSOR_SHA = s.sha(clock)
            value['predecessor_clock_sha256'] = s.sha(clock)
            value['failed_clock'] = pin(clock)
            s.replace_view(stopped, s.base.encoded(dict(installed_clock_sha256=s.sha(clock), **checkpoint)))
            stack.enter_context(mock.patch.object(s, 'completed_operational_claim'))
            stack.enter_context(mock.patch.object(s, 'ns3_prestart_artifact_correction'))
            def install(record):
                s.replace_view(owner, s.base.encoded(record))
                s.OPERATIONAL_NS3_OWNER_SHA = s.sha(owner)
            install(value)
            self.assertEqual(s.original_transfer_ns3_authority(), s.sha(owner))
            for field, bad in (('new_financial_permissions', 1), ('maximum_runs', 2), ('authorized_run_ordinal', 13),
                               ('goal_sha256', '00'*32), ('financial_master_sha256', '00'*32),
                               ('restart_forecast_seconds', 3600), ('maximum_native_height', 7000),
                               ('original_owner_command', 'another-command')):
                with self.subTest(field=field):
                    install(dict(value, **{field: bad}))
                    with self.assertRaisesRegex(RuntimeError, 'NS3_PROSPECTIVE_AUTHORITY'):
                        s.original_transfer_ns3_authority()
            install(value)
            s.replace_view(stopped, s.base.encoded(dict(installed_clock_sha256='00'*32, **checkpoint)))
            with self.assertRaisesRegex(RuntimeError, 'NS3_ACTUAL_INSTALLED_PREDECESSOR'):
                s.original_transfer_ns3_authority()

    def test_ns7_supervised_signal_before_or_during_dispatch_is_buffered(self):
        for boundary in ('connect','request'):
            with self.subTest(boundary=boundary),tempfile.TemporaryDirectory() as directory:
                s=controller();s.select_further_operational_run(18);s.select_operational_tail();s.ROOT=Path(directory)
                channel=mock.MagicMock();channel.__enter__.return_value=channel
                installed=[];frames=[];previous=object()
                def install(signum,handler):
                    self.assertEqual(signum,s.signal.SIGTERM)
                    installed.append(handler)
                    return previous
                def connect(*args):
                    self.assertEqual(len(installed),1)
                    ready=s.read(s.ROOT/f's08-ns7-stop-ready-{s.os.getpid()}.json')
                    self.assertEqual(ready,dict(pid=s.os.getpid(),
                        start_ticks=Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]))
                    if boundary=='connect':installed[0](s.signal.SIGTERM,None)
                def send(stream,value):
                    self.assertIs(stream,channel);frames.append(value)
                    if 'env' in value:
                        # Signals cannot interleave a Stop frame inside the request.
                        installed[0](s.signal.SIGTERM,None);installed[0](s.signal.SIGTERM,None)
                        self.assertEqual(len(frames),1)
                def response(*args):
                    installed[0](s.signal.SIGTERM,None)
                    return dict(stdout='',stderr='',code=0)
                environment=dict(CEC_NAM_PHASE_DEADLINE_NS=str(s.time.monotonic_ns()+10**9),
                    CEC_SWAPS_S08_PHASE='snapshot',CEC_SWAPS_S08_OWNER='0',CEC_SWAPS_S08_LABEL='native-onward-received')
                with mock.patch.dict(s.os.environ,environment,clear=True),mock.patch.object(s.socket,'socket',return_value=channel), \
                     mock.patch.object(s.signal,'signal',side_effect=install),mock.patch.object(s,'connect_control_socket',side_effect=connect), \
                     mock.patch.object(s,'send_message',side_effect=send),mock.patch.object(s,'read_message',side_effect=response) as read, \
                     mock.patch.object(s.sys,'stdout'),mock.patch.object(s.sys,'stderr'):
                    if boundary=='connect':
                        with self.assertRaisesRegex(RuntimeError,'PROVIDER_EXIT_BEFORE_OWNER_DISPATCH'):s.supervised_exec()
                        channel.sendmsg.assert_not_called();read.assert_not_called();self.assertEqual(frames,[])
                    else:
                        with self.assertRaises(SystemExit) as result:s.supervised_exec()
                        self.assertEqual(result.exception.code,0)
                        channel.sendmsg.assert_called_once_with([b'E'],[])
                        self.assertEqual(len(frames),2)
                        self.assertEqual(frames[1],s.OWNER_STOP_REQUEST)
                self.assertIs(installed[-1],previous)

    def test_ns3_terminal_actor_reports_are_collected_before_core_teardown(self):
        for ordinal in (14,18):
            self.root=Path(self.temporary.name)/f'teardown-{ordinal}'
            self.root.mkdir()
            self.s08=controller();self.s08.ROOT=self.root
            s = self.s08
            s.select_further_operational_run(ordinal)
            tree = self.root/'view/root'
            tree.mkdir(parents=True)
            (tree/'results').mkdir()
            report = tree/'s08-native-onward-actor.json'
            report.write_bytes(s.base.encoded(dict(unfinished_workers=0, proof_jobs_started=0)))
            service = object.__new__(s.CoreService)
            service.view = tree.parent
            service.journey = mock.Mock(c1=True)
            service.process = mock.Mock()
            service.process.poll.return_value = None
            events = []
            service.journey.intake_provider_teardown.side_effect=lambda:events.append('dependency_teardown_begin')
            def stopped(*args):
                self.assertTrue((self.root/report.name).is_file())
                events.append('core_stop_after_terminal_capture')
                service.process.poll.return_value = 0
            service.client = mock.Mock()
            service.client.rpc.side_effect = stopped
            service.__exit__(None, None, None)
            self.assertEqual(events, (['dependency_teardown_begin'] if ordinal==18 else [])+['core_stop_after_terminal_capture'])
            self.assertEqual((self.root/report.name).read_bytes(), report.read_bytes())
            self.assertFalse((self.root/'missing-actor.json').exists())

    def test_ns3_restart_forecast_keeps_completed_work_and_cleanup_separate(self):
        s = self.s08
        s.select_further_operational_run(14)
        s.select_operational_tail()
        actor = object.__new__(s.Journey)
        actor.plan = dict(prospective_budget=dict(final_cut_accounting_replay=600,
            onward_and_intakes=3000, claim_reconciliation_payout=900))
        for name in ('s08-native-payout-reopened-owner-1-snapshot.json', 'results/state-native-payout-1.json'):
            self.write(name, dict(completed=True))
        self.assertEqual(actor.operational_tail_seconds(False), 3600)
        self.assertEqual(actor.operational_tail_seconds(True), 4100)
        # Authenticated completed intake observations let the existing planner
        # reserve only remaining accounting; no fresh restart is launched here.
        for owner in (1, 0):
            self.write(f's08-native-onward-received-reopened-owner-{owner}-snapshot.json', dict(completed=True))
            self.write(f'results/state-native-onward-received-{owner}.json', dict(completed=True))
        self.assertEqual(actor.operational_tail_seconds(False), 600)
        self.assertEqual(actor.operational_tail_seconds(True), 1100)

    def test_ns3_native_closed_timings_capture_refusal_without_inventing_missing_work(self):
        s = self.s08
        s.select_further_operational_run(14)
        folder = self.root/'captures/original-onward'
        folder.mkdir(parents=True)
        (folder/'stderr').write_text(
            'S08_TIMING stage=WALLET_ACTOR_OPEN owner=1 elapsed_ms=78479 ok=true scope=runtime_artifacts_services_archive_and_local_audits\n'
            'S08_TIMING stage=ORIGINAL_COMMAND_RECONCILIATION owner=1 elapsed_ms=13823 ok=false decision=CONTINUE_ORIGINAL_RECOVERY response=REFUSED scope=ready_actor_exact_original_query_through_continue_reply\n'
            'S08_TIMING stage=PROOF_PROTECTION_PUBLICATION owner=2 elapsed_ms=200 ok=true scope=foreign_owner\n'
            'S08_TIMING stage=ORIGINAL_COMMAND_RECONCILIATION owner=1 elapsed_ms=1 ok=true decision=UNREVIEWED response=ACCEPTED scope=unsupported\n'
            'S08_TIMING stage=ORIGINAL_COMMAND_RECONCILIATION owner=1 elapsed_ms=1 ok=true decision=UNRESOLVED response=UNREVIEWED scope=unsupported\n'
            'S08_TIMING stage=ORIGINAL_COMMAND_RECONCILIATION owner=1 elapsed_ms=1 ok=true scope=missing_outcome\n'
            'S08_TIMING stage=UNREVIEWED owner=1 elapsed_ms=0 ok=true scope=unsupported\n'
            'private-unstructured-data is never copied into the timing projection\n')
        s.record_selected_wallet_timings(folder)
        rows = s.read(self.root/'s08-six-durations-r17.json')['stages']
        self.assertEqual([row['stage'] for row in rows], ['restored_wallet_audit', 'original_command_reconciliation'])
        self.assertEqual([row['status'] for row in rows], ['PASS', 'REFUSED_OR_FAILED'])
        self.assertEqual([row['seconds'] for row in rows], [78.479, 13.823])
        self.assertEqual(rows[1]['decision'], 'CONTINUE_ORIGINAL_RECOVERY')
        self.assertEqual(rows[1]['response'], 'REFUSED')
        self.assertEqual(rows[1]['scope'], 'ready_actor_exact_original_query_through_continue_reply')
        self.assertTrue(all(row['source_capture']=='captures/original-onward/stderr' for row in rows))
        self.assertNotIn('private-unstructured-data', (self.root/'s08-six-durations-r17.json').read_text())
        self.assertFalse(any(row['stage']=='proof_protection_publication' for row in rows))

    def test_ns3_timing_is_separate_and_never_resets_ns2_history(self):
        s = self.s08
        s.select_further_operational_run(14)
        baseline = self.write('s08-six-durations-r16.json', dict(stages=[dict(status='PARTIAL')]))
        before = baseline.read_bytes()
        for stage in ('native_startup', 'provider_initialization', 'restored_wallet_audit',
                      'original_command_reconciliation', 'proof_protection_publication', 'final_independent_signed_replay'):
            s.record_successor_timing(stage, time.monotonic(), 'PASS')
        value = s.read(self.root/'s08-six-durations-r17.json')
        self.assertEqual(value['run_ordinal'], 14)
        self.assertEqual(len(value['stages']), 6)
        self.assertTrue(all(row['attempt']=='r17-ns3' for row in value['stages']))
        self.assertEqual(baseline.read_bytes(), before)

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


def enrolled_selector_lab(s, name):
    lab = s.module(name, s.C/'scripts/cec-lab')
    # The selector deliberately binds this retained enrollment, independent of
    # the checkout importing it. No retained DATA is read by these mocked tests.
    lab.ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source')
    s.ROOT = lab.ROOT/'.local/CEC-SWAPS/S08/r2'
    return lab


class CheckedNs3LabTests(unittest.TestCase):
    def lab(self):
        s = controller()
        return s, enrolled_selector_lab(s, 's08_checked_production_lab')

    def test_compiled_source_hash_uses_compact_canonical_bytes_not_lab_record_format(self):
        s, lab = self.lab()
        compiled = dict(source_head='ab'*20, selected_features=['pndr-local', 'nam-native'],
            source_files={'crates/cec-wallet/src/a.rs':'12'*32, 'crates/cec-core/src/b.rs':'34'*32},
            cargo_lock_sha256='56'*32, metadata=dict(enabled=True, count=14, absent=None))
        canonical = json.dumps(compiled, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        self.assertEqual(canonical, s.base.encoded(compiled))
        self.assertNotEqual(canonical, lab.encoded(compiled))
        self.assertEqual(lab.s08_compiled_source_sha256(compiled), s.base.hashlib.sha256(canonical).hexdigest())
        self.assertNotEqual(lab.s08_compiled_source_sha256(compiled), s.base.hashlib.sha256(lab.encoded(compiled)).hexdigest())
        self.assertEqual(lab.s08_compiled_source_sha256(dict(reversed(list(compiled.items())))),
                         lab.s08_compiled_source_sha256(compiled))

    def test_actual_lab_selector_refuses_unchecked_and_crossed_suffixes_before_read(self):
        s, lab = self.lab()
        run = object.__new__(lab.Run)
        run.path = s.ROOT/'native'
        run._swaps_s08 = True
        for name in ('_context', 'runtime_selection', '_s28_node_selection', '_p7_node_selection',
                     '_s04_application_selection', '_nam_supply_controller'):
            setattr(run, name, None)
        for name in ('s08-operational-extension-selection-r17.json',
                     's08-operational-extension-selection-r17-final.json',
                     's08-operational-extension-selection-r17-store-corrected.json',
                     's08-operational-extension-selection-r16-checked.json',
                     's08-operational-extension-selection-r18.json'):
            with self.subTest(name=name), mock.patch.object(lab, 's28_node_selection_json') as loading:
                with self.assertRaisesRegex(lab.LabError, 'S08_EXTENSION_SELECTION_PATH'):
                    run.select_s08_operational_extension(s.ROOT/name, 'ab'*32)
                loading.assert_not_called()
        with mock.patch.object(lab, 's28_node_selection_json', side_effect=RuntimeError('CHECKED_SELECTION_REACHED')) as loading:
            with self.assertRaisesRegex(RuntimeError, 'CHECKED_SELECTION_REACHED'):
                run.select_s08_operational_extension(s.ROOT/'s08-operational-extension-selection-r17-ready.json', 'ab'*32)
            loading.assert_called_once()

    def test_actual_lab_checked_environment_keeps_original_single_clock_name(self):
        s, lab = self.lab()
        run = object.__new__(lab.Run)
        run.path = s.ROOT/'native'
        path = s.ROOT/'s08-operational-extension-selection-r17-ready.json'
        run._s08_operational_selection = dict(path=path, sha256='ab'*32,
            value=dict(permit=dict(path=str(s.ROOT/'s08-operational-extension-tail-permit.json'))))
        with mock.patch.object(lab, 'digest', return_value='ab'*32):
            env = run.s08_operational_environment()
        self.assertEqual(env['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION'], str(path))
        self.assertEqual(env['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'], str(s.ROOT/'s08-operational-extension-started-r17.json'))

    @unittest.skipUnless(os.environ.get('CEC_S08_NS3_CHECKED_PREFLIGHT') == '1',
                         'explicit frozen checked NS3 artifacts not selected: actual offline Journey preflight NOT_RUN')
    def test_actual_checked_ns3_journey_and_profile_before_clock(self):
        # This opt-in check exercises the normal Journey/Run constructor and
        # production selector with frozen real metadata. It starts no clock or
        # retained service, opens no wallet, and performs no financial action.
        s = controller()
        s.select_further_operational_run(14)
        s.select_operational_tail()
        # main() selects this base root before constructing the real Journey.
        self.addCleanup(setattr, s.base, 'ROOT', s.base.ROOT)
        s.base.ROOT = s.ROOT
        clock = s.ROOT/s.OPERATIONAL_CLOCK
        self.assertFalse(os.path.lexists(clock))
        correction = s.ns3_prestart_artifact_correction(require_unstarted=True)
        prior = {key: Path(correction[key]['path']).read_bytes()
                 for key in ('failed_selection', 'failed_roles', 'failed_reader_adoption')}
        actor = s.Journey(operational=True)
        self.assertIsInstance(actor.run, actor.lab.Run)
        self.assertEqual(actor.run._s08_operational_selection['path'], s.ROOT/s.OPERATIONAL_SELECTION)
        self.assertEqual(actor.run.s08_operational_environment(), s.operational_environment())
        self.assertIsNone(actor.run._compiled_profile_identity)
        with s.operational_environment_scope():
            s.phase(actor.capture, actor.roles, 'validate-profile')
            profile = s.fresh_s08_profile_handoff(actor.run, actor.lab)
        self.assertEqual(profile['status'], 'PASS')
        self.assertTrue(profile['full_unchanged_active_profile_check'])
        offline = s.read(s.ROOT/'offline-validation.json')
        self.assertEqual(offline['status'], 'PASS')
        self.assertFalse(offline['clocks_started'])
        self.assertFalse(offline['native_services_started'])
        self.assertEqual(offline['actual_epoch_blocks'], 5)
        self.assertFalse(os.path.lexists(clock))
        self.assertTrue(all(Path(correction[key]['path']).read_bytes()==raw for key, raw in prior.items()))
        self.assertTrue(all(process.poll() is not None for process, _, _ in actor.capture.children))
        print(json.dumps(dict(scope='ACTUAL_CHECKED_NS3_JOURNEY_RUN_AND_OFFLINE_PROFILE', status='PASS',
            selection_sha256=s.sha(s.ROOT/s.OPERATIONAL_SELECTION), clock_started=False,
            retained_services_started=False, original_failed_records_unchanged=True)), flush=True)


class CheckedNs4LabTests(unittest.TestCase):
    def test_actual_lab_checked_ns4_route_and_original_clock(self):
        s=controller();lab=enrolled_selector_lab(s,'s08_ns4_lab')
        run=object.__new__(lab.Run);run.path=s.ROOT/'native';run._swaps_s08=True
        for name in ('_context','runtime_selection','_s28_node_selection','_p7_node_selection',
                     '_s04_application_selection','_nam_supply_controller'):setattr(run,name,None)
        path=s.ROOT/'s08-operational-extension-selection-r18-checked.json'
        with mock.patch.object(lab,'s28_node_selection_json',side_effect=RuntimeError('NS4_SELECTION_REACHED')) as load:
            with self.assertRaisesRegex(RuntimeError,'NS4_SELECTION_REACHED'):
                run.select_s08_operational_extension(path,'ab'*32)
            load.assert_called_once()
        run._s08_operational_selection=dict(path=path,sha256='ab'*32,
            value=dict(permit=dict(path=str(s.ROOT/'s08-operational-extension-tail-permit.json'))))
        with mock.patch.object(lab,'digest',return_value='ab'*32):env=run.s08_operational_environment()
        self.assertEqual(env['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],str(s.ROOT/'s08-operational-extension-started-r18.json'))

    def test_actual_lab_ns6_checked_path_and_single_clock(self):
        s=controller();lab=enrolled_selector_lab(s,'s08_ns6_lab')
        run=object.__new__(lab.Run);run.path=s.ROOT/'native';run._swaps_s08=True
        for name in ('_context','runtime_selection','_s28_node_selection','_p7_node_selection',
                     '_s04_application_selection','_nam_supply_controller'):setattr(run,name,None)
        path=s.ROOT/'s08-operational-extension-selection-r20-checked.json'
        with mock.patch.object(lab,'s28_node_selection_json',side_effect=RuntimeError('NS6_SELECTION_REACHED')):
            with self.assertRaisesRegex(RuntimeError,'NS6_SELECTION_REACHED'):
                run.select_s08_operational_extension(path,'ab'*32)
        for name in ('r20','r20-ready','r27-checked'):
            with self.subTest(name=name),mock.patch.object(lab,'s28_node_selection_json') as loading:
                with self.assertRaisesRegex(lab.LabError,'SELECTION_PATH'):
                    run.select_s08_operational_extension(s.ROOT/f's08-operational-extension-selection-{name}.json','ab'*32)
                loading.assert_not_called()
        run._s08_operational_selection=dict(path=path,sha256='ab'*32,
            value=dict(permit=dict(path=str(s.ROOT/'s08-operational-extension-tail-permit.json'))))
        with mock.patch.object(lab,'digest',return_value='ab'*32):env=run.s08_operational_environment()
        self.assertEqual(env['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],str(s.ROOT/'s08-operational-extension-started-r20.json'))

    def test_actual_lab_ns7_checked_path_and_single_clock(self):
        s=controller();lab=enrolled_selector_lab(s,'s08_ns7_lab')
        run=object.__new__(lab.Run);run.path=s.ROOT/'native';run._swaps_s08=True
        for name in ('_context','runtime_selection','_s28_node_selection','_p7_node_selection',
                     '_s04_application_selection','_nam_supply_controller'):setattr(run,name,None)
        path=s.ROOT/'s08-operational-extension-selection-r21-checked.json'
        with mock.patch.object(lab,'s28_node_selection_json',side_effect=RuntimeError('NS7_SELECTION_REACHED')) as loading:
            with self.assertRaisesRegex(RuntimeError,'NS7_SELECTION_REACHED'):
                run.select_s08_operational_extension(path,'ab'*32)
            loading.assert_called_once_with(path,'ab'*32)
        for name in ('r21','r21-ready','r27-checked'):
            with self.subTest(name=name),mock.patch.object(lab,'s28_node_selection_json') as loading:
                with self.assertRaisesRegex(lab.LabError,'SELECTION_PATH'):
                    run.select_s08_operational_extension(s.ROOT/f's08-operational-extension-selection-{name}.json','ab'*32)
                loading.assert_not_called()
        run._s08_operational_selection=dict(path=path,sha256='ab'*32,
            value=dict(permit=dict(path=str(s.ROOT/'s08-operational-extension-tail-permit.json'))))
        with mock.patch.object(lab,'digest',return_value='ab'*32):env=run.s08_operational_environment()
        self.assertEqual(env['CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK'],str(s.ROOT/'s08-operational-extension-started-r21.json'))

    def test_ns4_fixed_prestart_correction_preserves_rejected_packet_and_one_clock(self):
        s=controller();s.select_further_operational_run(15);s.select_operational_tail()
        with tempfile.TemporaryDirectory() as directory:
            s.ROOT=Path(directory)
            def pin(name):
                path=s.ROOT/name;path.write_bytes(s.base.encoded(dict(retained=name)))
                return dict(path=str(path),sha256_hex=s.sha(path))
            value=dict(schema='cec-swaps-s08-ns4-prestart-artifact-correction-v1',task='S08-NS4',root=str(s.ROOT),
                goal_sha256=s.OPERATIONAL_NS4_GOAL_SHA,financial_master_sha256=s.OPERATIONAL_TRANSFER_MASTER_SHA,
                clock=str(s.ROOT/s.OPERATIONAL_CLOCK),clock_started=False,retained_services_started=False,
                no_additional_time=True,no_additional_reconstruction=True,no_additional_financial_permissions=True,
                preserve_all_prior_records=True,failure_stage='IMMUTABLE_REPLAY_PIN_SIZE_BEFORE_CLOCK',
                corrected_selection=str(s.ROOT/s.OPERATIONAL_SELECTION),corrected_roles=str(s.ROOT/s.OPERATIONAL_ROLES),
                corrected_reader_adoption=str(s.ROOT/s.OPERATIONAL_READER_ADOPTION),corrected_stopped=str(s.ROOT/s.OPERATIONAL_STOPPED),
                failed_selection=pin('s08-operational-extension-selection-r18.json'),
                failed_roles=pin('s08-operational-extension-roles-r18.json'),
                failed_reader_adoption=pin('s08-operational-extension-reader-adoption-r18.json'),
                failed_stopped=pin('s08-operational-extension-stopped-state-r18.json'),
                failed_stderr=pin('preflight.stderr'),original_preflight=pin('preflight.json'),
                prospective_authority=pin(s.OPERATIONAL_NS4_OWNER),original_financial_master=pin(s.OPERATIONAL_TRANSFER_MASTER))
            s.OPERATIONAL_NS4_OWNER_SHA=value['prospective_authority']['sha256_hex']
            s.OPERATIONAL_TRANSFER_MASTER_SHA=value['original_financial_master']['sha256_hex']
            value['financial_master_sha256']=s.OPERATIONAL_TRANSFER_MASTER_SHA
            path=s.ROOT/s.OPERATIONAL_NS4_PRESTART_CORRECTION
            def selected(record):
                path.write_bytes(s.base.encoded(record));s.OPERATIONAL_NS4_PRESTART_CORRECTION_SHA=s.sha(path)
            selected(value)
            checked=s.ns4_prestart_artifact_correction(require_unstarted=True)
            self.assertEqual(checked['clock'],str(s.ROOT/'s08-operational-extension-started-r18.json'))
            for field,new in (('clock_started',True),('no_additional_time',False),
                    ('corrected_selection',str(s.ROOT/'s08-operational-extension-selection-r18.json')),
                    ('corrected_stopped',str(s.ROOT/'s08-operational-extension-stopped-state-r18.json'))):
                with self.subTest(field=field):
                    selected(dict(value,**{field:new}))
                    with self.assertRaisesRegex(RuntimeError,'EXACT_PRESTART_CORRECTION'):s.ns4_prestart_artifact_correction()
            selected(value)
            (s.ROOT/s.OPERATIONAL_CLOCK).write_bytes(b'original started clock')
            with self.assertRaisesRegex(RuntimeError,'CLOCK_NOT_STARTED'):s.ns4_prestart_artifact_correction(require_unstarted=True)
            (s.ROOT/s.OPERATIONAL_CLOCK).unlink()
            (s.ROOT/'s08-operational-extension-selection-r18.json').write_bytes(b'changed failed packet')
            with self.assertRaisesRegex(RuntimeError,'PIN_CHANGED'):s.ns4_prestart_artifact_correction()

    @unittest.skipUnless(os.environ.get('CEC_S08_NS4_CHECKED_PREFLIGHT')=='1',
        'explicit frozen NS4 artifacts not selected: actual offline Journey preflight NOT_RUN')
    def test_actual_ns4_journey_run_sdk_and_fresh_profile_before_clock(self):
        s=controller();s.select_further_operational_run(15);s.select_operational_tail()
        self.addCleanup(setattr,s.base,'ROOT',s.base.ROOT);s.base.ROOT=s.ROOT
        clock=s.ROOT/s.OPERATIONAL_CLOCK;self.assertFalse(os.path.lexists(clock))
        authority=s.intake_only_successor_authority(return_record=True)
        before={key:s.sha(Path(authority[key]['path'])) for key in ('failed_clock','failed_selection','failed_cleanup')}
        actor=s.IntakeOnlyJourney(operational=True)
        self.assertIsInstance(actor.run,actor.lab.Run)
        self.assertEqual(actor.run._s08_operational_selection['path'],s.ROOT/s.OPERATIONAL_SELECTION)
        with s.operational_environment_scope():
            s.phase(actor.capture,actor.roles,'validate-profile')
            profile=s.fresh_s08_profile_handoff(actor.run,actor.lab)
        self.assertEqual(profile['status'],'PASS');self.assertTrue(profile['full_unchanged_active_profile_check'])
        self.assertEqual(s.read(s.ROOT/'offline-validation.json')['actual_epoch_blocks'],5)
        self.assertFalse(os.path.lexists(clock))
        self.assertTrue(all(s.sha(Path(authority[key]['path']))==digest for key,digest in before.items()))
        self.assertTrue(all(process.poll() is not None for process,_,_ in actor.capture.children))
        print(json.dumps(dict(scope='ACTUAL_NS4_JOURNEY_RUN_SDK_FRESH_PROFILE',status='PASS',
            selection_sha256=s.sha(s.ROOT/s.OPERATIONAL_SELECTION),clock_started=False,retained_services_started=False)),flush=True)


if __name__ == '__main__':
    unittest.main()
