"""Focused role-manifest and real child-boundary checks; no financial network."""
import hashlib
import ast
import contextlib
import inspect
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest import mock
import uuid
import time
from concurrent.futures import ThreadPoolExecutor

import cec_host as host


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.state = self.root / "controller"
        self.mailbox = self.root / "mailbox"
        self.opposite = self.root / "validator"
        for p in (self.state, self.mailbox, self.opposite):
            p.mkdir(mode=0o700)
        self.write(self.mailbox / "seed", b"m" * 32)
        self.secret = self.opposite / "key"
        self.write(self.secret, b"synthetic-private-canary")
        self.exe = self.root / "public-executable"
        self.write(self.exe, Path("/usr/bin/true").read_bytes(), mode=0o500)
        self.cpus = sorted(os.sched_getaffinity(0))
        self.value = {"schema": "cec-host-v1", "enabled": False, "state_directory": str(self.state),
                      "disk_floor_bytes": 1024**3, "bounded_new_bytes": 16 * 1024**2,
                      "roles": {"mailbox": {"root": str(self.mailbox), "control": str(self.mailbox / "c.sock"),
                      "clock_file": None, "executable": {"path": str(self.exe), "sha256": hashlib.sha256(self.exe.read_bytes()).hexdigest()},
                      "budget": {"cpus": [self.cpus[0]], "memory_bytes": 256 * 1024**2,
                                 "tasks": 32, "file_descriptors": 128}}}}

    def write(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)

    def manifest(self):
        path = self.state / "manifest.json"
        self.write(path, json.dumps(self.value).encode())
        return host.Manifest(path)

    def test_port_preflight_accepts_closed_server_time_wait_but_rejects_listener(self):
        import errno
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            with self.assertRaises(OSError) as active:
                host.check_loopback_port_available(port)
            self.assertEqual(active.exception.errno, errno.EADDRINUSE)
            with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
                accepted, _ = server.accept()
                accepted.close()
                self.assertEqual(client.recv(1), b"")
        # A closed listener leaves accepted server connections in TIME_WAIT.
        # This is not a conflicting listener and must not prevent safe rejoin.
        with socket.socket() as plain:
            with self.assertRaises(OSError) as stale:
                plain.bind(("127.0.0.1", port))
            self.assertEqual(stale.exception.errno, errno.EADDRINUSE)
        host.check_loopback_port_available(port)

    def test_default_off_and_absent_validator_needs_no_credentials(self):
        manifest = self.manifest()
        self.assertEqual(set(manifest.preflight("mailbox-only")), {"mailbox"})
        with self.assertRaisesRegex(host.Refused, "HOST_DISABLED"):
            host.Host(manifest).change("mailbox-only")
        with self.assertRaisesRegex(host.Refused, "HOST_ROLE_MISSING"):
            manifest.preflight("combined")

    def test_explicit_runtime_selection_preserves_manifest_and_reaches_worker_arguments(self):
        self.value['roles']['validator'] = {'run': str(self.opposite), 'operator_index': 0,
            'manifest_sha256': '0' * 64,
            'budget': {**self.value['roles']['mailbox']['budget'], 'cpus': [self.cpus[0]]}}
        del self.value['roles']['mailbox']
        original = self.manifest()
        raw = original.path.read_bytes()
        selection = self.root / 'selection.json'
        self.write(selection, b'{"public":"synthetic selection forwarding only"}')
        digest = hashlib.sha256(selection.read_bytes()).hexdigest()
        manifest = host.Manifest(original.path, runtime_selection=selection,
                                 runtime_selection_sha256=digest)
        with mock.patch.object(host.subprocess, 'run', return_value=mock.Mock(returncode=0)) as launch:
            host.start_scope(manifest, 'validator', 'cec-host-' + '1' * 32 + '-validator.service')
            command = launch.call_args.args[0]
            self.assertEqual(command[-4:], ['--runtime-selection', str(selection),
                                           '--runtime-selection-sha256', digest])
        with mock.patch.object(host, 'Validator') as adapter:
            row = manifest.value['roles']['validator']
            manifest.validator_adapter(row, selection=manifest.runtime_selection)
            self.assertEqual(adapter.call_args.kwargs, {
                'runtime_selection': selection, 'runtime_selection_sha256': digest})
        self.assertEqual(original.path.read_bytes(), raw)
        self.assertEqual(manifest.pin, original.pin)
        with self.assertRaisesRegex(host.Refused, 'HOST_RUNTIME_SELECTION_PIN'):
            host.Manifest(original.path, runtime_selection=selection, runtime_selection_sha256='0' * 64)

    def test_controller_derived_allowance_above_old_ceiling_debits_before_launch(self):
        self.value['enabled'] = True
        manifest = self.manifest()
        manager = host.Host(manifest, retained_limit=13)
        manager.state['roles']['validator'] = {'unit': 'cec-host-fixture-validator.service'}
        manager.state['retained_starts'] = 12
        def launch(*_args):
            self.assertEqual(json.loads(manager.path.read_bytes())['retained_starts'], 13)
        with mock.patch.object(manifest, 'preflight'), \
             mock.patch.object(manager, 'role_status', side_effect=[
                 {'state': 'STOPPED'}, {'state': 'STOPPED'}, {'state': 'RUNNING'}]), \
             mock.patch.object(manager, 'status', return_value={'checked': True}), \
             mock.patch.object(host, 'start_scope', side_effect=launch):
            manager._change('validator-only')
        with mock.patch.object(manifest, 'preflight'), \
             mock.patch.object(manager, 'role_status', return_value={'state': 'STOPPED'}), \
             mock.patch.object(host, 'start_scope') as start:
            with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_ALLOWANCE'):
                manager._change('validator-only')
            start.assert_not_called()

    def test_retained_lifetime_is_explicit_pinned_and_forwarded_for_each_original_validator(self):
        self.check_retained_lifetime('completion-09', '09')

    def test_renewed_lifetime_is_explicit_pinned_and_forwarded_for_each_original_validator(self):
        self.check_retained_lifetime('renewed-01', 'renewed-01')

    def test_renewed_wallet_repair_uses_exact_prospective_native_selection(self):
        self.check_retained_lifetime('renewed-02', 'renewed-02')

    def test_pending_history_repair_uses_exact_prospective_native_selection(self):
        self.check_retained_lifetime('renewed-03', 'renewed-03')

    def test_retained16_uses_exact_prospective_native_selection(self):
        self.check_retained_lifetime('renewed-04', 'renewed-04')

    def test_retained17_uses_exact_successor_native_selection(self):
        self.check_retained_lifetime('renewed-05', 'renewed-05')

    def test_storage_recovery01_preserves_exact_retained_host_scope(self):
        self.check_retained_lifetime('storage-recovery-01','gated-storage-recovery-01',runtime_family='gated')

    def test_storage_recovery03_uses_exact_retained_host_scope_and_review(self):
        self.check_retained_lifetime('storage-recovery-03','gated-storage-recovery-03',runtime_family='gated')

    def test_storage_recovery04_uses_exact_retained_host_scope_and_review(self):
        self.check_retained_lifetime('storage-recovery-04','gated-storage-recovery-04',runtime_family='gated')

    def test_storage_recovery05_uses_exact_retained_host_scope_and_review(self):
        self.check_retained_lifetime('storage-recovery-05','gated-storage-recovery-05',runtime_family='gated')

    def test_storage_recovery06_uses_exact_retained_host_scope_and_review(self):
        self.check_retained_lifetime('storage-recovery-06','gated-storage-recovery-06',runtime_family='gated')

    def check_retained_lifetime(self, runtime_suffix, review_suffix, selection_suffix=None, *, runtime_family='rescue'):
        root = self.root / 'retained'
        control = root / 'control'
        control.mkdir(parents=True, mode=0o700)
        selection = control / f'native-runtime-{runtime_family}-{selection_suffix or runtime_suffix}.json'
        self.write(selection, json.dumps({'schema': 'cec-pndr-s23-executable-selection-v1',
            'run': str(root / 'n'), 'original_manifest_sha256': '0' * 64,
            'reviewed_selection_file': f'runtime-selection-review-{review_suffix}.json'}).encode())
        selected_sha = hashlib.sha256(selection.read_bytes()).hexdigest()
        config = control / f'runtime-{runtime_family}-{runtime_suffix}.json'
        self.write(config, json.dumps({'schema': 'cec-pndr-s23-rescue-runtime-v1',
            'root': str(root), 'run': str(root / 'n'), 'private_api_root': str(root / 'a'),
            'runtime_selection': str(selection), 'runtime_selection_sha256': selected_sha}).encode())
        optin = {'path': str(config), 'sha256': hashlib.sha256(config.read_bytes()).hexdigest()}
        self.value['roles'] = {'validator': {'run': str(root / 'n'), 'operator_index': 0,
            'manifest_sha256': '0' * 64, 'budget': self.value['roles']['mailbox']['budget']}}
        with mock.patch.object(host, 'S23_NODE_TRACE_RUN', root / 'n'):
            for index in range(4):
                self.value['roles']['validator']['operator_index'] = index
                ordinary = self.manifest()
                raw = ordinary.path.read_bytes()
                selected = host.Manifest(ordinary.path, runtime_selection=selection,
                    runtime_selection_sha256=selected_sha, retained_runtime=optin)
                manager = host.Host(selected, retained_limit=2)
                self.assertEqual(manager.manifest.retained_runtime,optin)
                self.assertEqual(manager.state['retained_starts'],0)
                with mock.patch.object(host.subprocess, 'run', return_value=mock.Mock(returncode=0)) as launch:
                    host.start_scope(ordinary, 'validator', f'cec-host-{index + 1:032x}-validator.service')
                    self.assertIn('--property=RuntimeMaxSec=3600s', launch.call_args.args[0])
                    host.start_scope(selected, 'validator', f'cec-host-{index + 5:032x}-validator.service')
                    command = launch.call_args.args[0]
                    self.assertIn('--property=RuntimeMaxSec=25200s', command)
                    self.assertEqual(command[-4:], ['--retained-runtime-config', str(config),
                                                   '--retained-runtime-sha256', optin['sha256']])
                self.assertEqual(selected.path.read_bytes(), raw)
            for field, wrong in [('run', str(root / 'other')), ('operator_index', 4)]:
                prior = self.value['roles']['validator'][field]
                self.value['roles']['validator'][field] = wrong
                original = self.manifest()
                with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_SCOPE'):
                    host.Manifest(original.path, runtime_selection=selection,
                        runtime_selection_sha256=selected_sha, retained_runtime=optin)
                self.value['roles']['validator'][field] = prior
            with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_PIN'):
                host.Manifest(self.manifest().path, runtime_selection=selection,
                    runtime_selection_sha256=selected_sha, retained_runtime={**optin, 'sha256': '0' * 64})
            with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_SCOPE'):
                host.Manifest(self.manifest().path, retained_runtime=optin)
            # A renewed config cannot borrow the historical selection or vice versa.
            other_names = [name for name in ('native-runtime-rescue-completion-09.json',
                'native-runtime-rescue-renewed-01.json', 'native-runtime-rescue-renewed-02.json',
                'native-runtime-rescue-renewed-03.json',
                'native-runtime-rescue-renewed-04.json',
                'native-runtime-rescue-renewed-05.json',
                'native-runtime-gated-completion-01.json',
                'native-runtime-gated-storage-recovery-01.json',
                'native-runtime-gated-storage-recovery-03.json',
                'native-runtime-gated-storage-recovery-04.json',
                'native-runtime-gated-storage-recovery-05.json',
                'native-runtime-gated-storage-recovery-06.json') if name != selection.name]
            for name in other_names:
                other = control / name
                self.write(other, selection.read_bytes())
                with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_SCOPE'):
                    host.Manifest(self.manifest().path, runtime_selection=other,
                        runtime_selection_sha256=selected_sha, retained_runtime=optin)
            # The config/selection names alone cannot authorize a different review.
            original_selection = selection.read_bytes()
            wrong_selected = json.loads(original_selection)
            wrong_selected['reviewed_selection_file'] = 'runtime-selection-review-unrelated.json'
            self.write(selection,json.dumps(wrong_selected).encode())
            wrong_sha = hashlib.sha256(selection.read_bytes()).hexdigest()
            original_config = config.read_bytes()
            wrong_config = json.loads(original_config)
            wrong_config['runtime_selection_sha256'] = wrong_sha
            self.write(config,json.dumps(wrong_config).encode())
            with self.assertRaisesRegex(host.Refused,'HOST_RETAINED_RUNTIME_BINDING'):
                host.Manifest(self.manifest().path,runtime_selection=selection,
                    runtime_selection_sha256=wrong_sha,retained_runtime={
                        'path':str(config),'sha256':hashlib.sha256(config.read_bytes()).hexdigest()})
            self.write(selection,original_selection)
            self.write(config,original_config)
            wrong = json.loads(config.read_bytes())
            wrong['private_api_root'] = str(root / 'p')
            self.write(config, json.dumps(wrong).encode())
            with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_BINDING'):
                host.Manifest(self.manifest().path, runtime_selection=selection,
                    runtime_selection_sha256=selected_sha, retained_runtime={
                        'path': str(config), 'sha256': hashlib.sha256(config.read_bytes()).hexdigest()})

    def test_mailbox_cannot_opt_in_to_selected_validator_lifetime(self):
        manifest = self.manifest()
        with self.assertRaisesRegex(host.Refused, 'HOST_RETAINED_RUNTIME_SCOPE'):
            host.Manifest(manifest.path, retained_runtime={'path': str(self.root / 'config'), 'sha256': '0' * 64})

    def traced_manifest(self):
        self.value['roles'] = {'validator': {'run': str(self.opposite), 'operator_index': 0,
            'manifest_sha256': '0' * 64, 'budget': self.value['roles']['mailbox']['budget']}}
        original = self.manifest()
        selection = self.root / 'selection.json'
        self.write(selection, b'{"public":"synthetic selected-runtime forwarding"}')
        trace = self.root / 'scenario-completion-submit-04/captures/node-network-trace'
        trace.mkdir(parents=True, mode=0o700)
        config = {'directory': str(trace), 'strace': {'path': '/usr/bin/strace',
            'sha256': host.digest(Path('/usr/bin/strace'))}}
        with mock.patch.object(host, 'S23_NODE_TRACE_RUN', self.opposite):
            manifest = host.Manifest(original.path, runtime_selection=selection,
                runtime_selection_sha256=host.digest(selection), node_trace=config)
        return original, manifest, selection, config

    def test_s23_node_trace_forwarding_preserves_manifest_and_rejects_other_scope(self):
        original, manifest, selection, config = self.traced_manifest()
        raw = original.path.read_bytes()
        with mock.patch.object(host.subprocess, 'run', return_value=mock.Mock(returncode=0)) as launch:
            host.start_scope(manifest, 'validator', 'cec-host-' + '2' * 32 + '-validator.service')
            self.assertEqual(launch.call_args.args[0][-4:], ['--node-trace-directory', config['directory'],
                '--node-trace-strace-sha256', config['strace']['sha256']])
        self.assertEqual(original.path.read_bytes(), raw)
        for operator in (1, True):
            self.value['roles']['validator']['operator_index'] = operator
            self.manifest()
            with mock.patch.object(host, 'S23_NODE_TRACE_RUN', self.opposite):
                with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_SCOPE'):
                    host.Manifest(original.path, runtime_selection=selection,
                        runtime_selection_sha256=host.digest(selection), node_trace=config)
        self.value['roles']['validator']['operator_index'] = 0
        self.manifest()
        with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_SCOPE'):
            host.Manifest(original.path, runtime_selection=selection,
                runtime_selection_sha256=host.digest(selection), node_trace=config)
        with mock.patch.object(host, 'S23_NODE_TRACE_RUN', self.opposite):
            bad = {**config, 'strace': {**config['strace'], 'sha256': '0' * 64}}
            with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACER_PIN'):
                host.Manifest(original.path, runtime_selection=selection,
                    runtime_selection_sha256=host.digest(selection), node_trace=bad)
            Path(config['directory'], 'retained-output').write_bytes(b'public synthetic old evidence')
            with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_FRESH_DIRECTORY'):
                host.Manifest(original.path, runtime_selection=selection,
                    runtime_selection_sha256=host.digest(selection), node_trace=config)

    def test_s23_node_trace_accepts_only_exact_gated_phase_paths(self):
        original, _manifest, selection, config = self.traced_manifest()
        def admitted(name, *, parent=None):
            trace = (parent or self.root) / name / 'captures/node-network-trace'
            trace.mkdir(parents=True, mode=0o700)
            candidate = dict(config, directory=str(trace))
            return trace, candidate
        with mock.patch.object(host, 'S23_NODE_TRACE_RUN', self.opposite):
            for name in ('scenario-gated-completion-19',
                         'scenario-gated-receive-accounting-20', 'scenario-gated-cold-21',
                         'scenario-gated-completion-recovery-0003',
                         'scenario-gated-receive-accounting-recovery-0004',
                         'scenario-gated-cold-recovery-10000'):
                trace, candidate = admitted(name)
                manifest = host.Manifest(original.path, runtime_selection=selection,
                    runtime_selection_sha256=host.digest(selection), node_trace=candidate)
                self.assertEqual(manifest.node_trace['directory'], str(trace))
            for name in ('scenario-gated-completion-20', 'scenario-gated-receive-accounting-19',
                         'scenario-gated-cold-20', 'scenario-gated-unknown-21',
                         'scenario-gated-completion-019', 'scenario-gated-completion-19-extra',
                         'scenario-gated-storage-audit-recovery-0001',
                         'scenario-gated-recovery-observation-recovery-0002',
                         'scenario-gated-completion-recovery-0000',
                         'scenario-gated-completion-recovery-00003',
                         'scenario-gated-completion-recovery-3'):
                _trace, candidate = admitted(name)
                with self.subTest(name=name), self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_FRESH_DIRECTORY'):
                    host.Manifest(original.path, runtime_selection=selection,
                        runtime_selection_sha256=host.digest(selection), node_trace=candidate)
            trace, candidate = admitted('scenario-gated-completion-19', parent=self.root/'other-scope')
            with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_FRESH_DIRECTORY'):
                host.Manifest(original.path, runtime_selection=selection,
                    runtime_selection_sha256=host.digest(selection), node_trace=candidate)
            trace = self.root/'scenario-gated-completion-19/captures/node-network-trace'
            candidate = dict(config, directory=str(trace))
            self.write(trace/'retained-output', b'public synthetic retained evidence')
            with self.assertRaisesRegex(host.Refused, 'HOST_NODE_TRACE_FRESH_DIRECTORY'):
                host.Manifest(original.path, runtime_selection=selection,
                    runtime_selection_sha256=host.digest(selection), node_trace=candidate)

    def test_s23_node_trace_keeps_actual_node_record_and_engine_namespace_peer(self):
        _original, manifest, _selection, config = self.traced_manifest()
        # Execute only the existing spawn closure with mocked OS launch/census.
        # No validator, signer, sandbox, strace or native service is executed.
        tree = ast.parse(inspect.getsource(host.role_worker))
        spawn = next(node for node in tree.body[0].body
                     if isinstance(node, ast.FunctionDef) and node.name == 'spawn')
        calls, records, children = [], [], []
        @contextlib.contextmanager
        def sandbox(mounts, argv, cpus, environment, *, peer_process):
            calls.append((mounts, argv, peer_process))
            yield argv, ()
        child = mock.Mock()
        child.poll.return_value = None
        scope = dict(host.__dict__, stopped=False, adapter=None, manifest=manifest,
            role='validator', mounts={'writable_directories': [str(self.opposite)]},
            row={'budget': {'cpus': [self.cpus[0]]}}, sandbox=sandbox,
            records=records, children=children,
            subprocess=mock.Mock(Popen=mock.Mock(return_value=child)),
            exact_child=lambda executable: {'executable': executable, 'pid': len(records) + 100})
        exec(compile(ast.Module(body=[spawn], type_ignores=[]), '<public-spawn-contract>', 'exec'), scope)
        node_argv = ['/synthetic/selected-node', '--config', '/synthetic/original-node.json']
        scope['spawn'](node_argv, trace_node=True)
        self.assertEqual(records[0]['executable'], node_argv[0])
        self.assertEqual(calls[0][1][-len(node_argv):], node_argv)
        self.assertEqual(calls[0][1][0], '/usr/bin/strace')
        self.assertIn(config['directory'], calls[0][0]['writable_directories'])
        self.assertIsNone(calls[0][2])
        self.assertEqual(Path(config['directory'], 'node-network.trace').stat().st_mode & 0o777, 0o600)
        self.assertIn('raw=sendto,sendmsg,execve', calls[0][1])
        self.assertIn('trace=socket,socketpair,bind,listen,clone,clone3,connect,accept,accept4,getsockname,getpeername,shutdown,sendto,sendmsg,execve', calls[0][1])
        scope['spawn'](['/synthetic/engine-guard', 'start'])
        self.assertEqual(calls[1][1], ['/synthetic/engine-guard', 'start'])
        self.assertIs(calls[1][2], records[0])
        self.assertEqual(len(children), 2)

    def test_single_role_cannot_mount_controller_state(self):
        self.value["roles"]["mailbox"]["root"] = str(self.state)
        with self.assertRaisesRegex(host.Refused, "HOST_ROLE_PATH_OVERLAP"):
            self.manifest()

    def test_cross_role_cpu_and_path_overlap_refuse_before_secrets(self):
        self.value["roles"]["validator"] = {"run": str(self.opposite), "operator_index": 0,
            "manifest_sha256": "0" * 64, "budget": dict(self.value["roles"]["mailbox"]["budget"])}
        with self.assertRaisesRegex(host.Refused, "HOST_CPU_OVERLAP"):
            self.manifest()
        self.value["roles"]["validator"]["budget"]["cpus"] = [self.cpus[1]]
        self.value["roles"]["validator"]["run"] = str(self.mailbox / "nested")
        with self.assertRaisesRegex(host.Refused, "HOST_ROLE_PATH_OVERLAP"):
            self.manifest()

    def test_private_hardlinks_and_symlinks_refuse(self):
        alias = self.mailbox / "alias"
        os.link(self.secret, alias)
        with self.assertRaisesRegex(host.Refused, "HOST_PRIVATE_ALIAS"):
            self.manifest().preflight("mailbox-only")
        alias.unlink()
        alias.symlink_to(self.secret)
        with self.assertRaisesRegex(host.Refused, "HOST_STATE_OWNER"):
            self.manifest().preflight("mailbox-only")

    def test_private_fifo_refuses_without_waiting_for_writer(self):
        fifo = self.state / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(host.Refused, "HOST_PRIVATE_FILE"):
            host.private_file(fifo)

    def test_mutable_executable_and_changed_pin_refuse(self):
        self.exe.chmod(0o700)
        with self.assertRaisesRegex(host.Refused, "HOST_EXECUTABLE_PIN"):
            self.manifest().preflight("mailbox-only")
        self.exe.chmod(0o500)
        self.value["roles"]["mailbox"]["executable"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(host.Refused, "HOST_EXECUTABLE_PIN"):
            self.manifest().preflight("mailbox-only")

    def test_mailbox_status_is_typed_and_never_echoes_peer_bytes(self):
        raw = bytearray(72)
        raw[:8] = b"CECMBOX1"
        raw[8:11] = bytes([1, 1, 1])
        raw[64:72] = (1024**3).to_bytes(8, "big")
        result = host.decode_mailbox_status(raw)
        self.assertEqual(result["state"], "DRAINING")
        self.assertFalse(result["disable_complete"])
        for mutation in (bytes(raw) + b"x", b"private-invalid-reply", bytes(raw[:11]) + b"x" + bytes(raw[12:])):
            with self.assertRaises(host.Refused):
                host.decode_mailbox_status(mutation)

    def test_failed_role_launch_stops_new_unit(self):
        self.value["enabled"] = True
        manager = host.Host(self.manifest())
        with mock.patch.object(manager, "role_status", return_value={"state": "STOPPED"}), \
             mock.patch.object(host, "start_scope", side_effect=host.Refused("FIXTURE_START_FAILURE")), \
             mock.patch.object(host, "systemctl") as control:
            with self.assertRaisesRegex(host.Refused, "FIXTURE_START_FAILURE"):
                manager.change("mailbox-only")
            self.assertEqual(control.call_count, 1)
            self.assertEqual(control.call_args.args[0], "stop")

    def test_retirement_failure_does_not_skip_other_children(self):
        children = [mock.Mock(), mock.Mock()]
        for child in children:
            child.poll.return_value = None
        with mock.patch.object(host, "terminate_application", side_effect=[host.Refused("FIXTURE_IDENTITY"), None]) as terminate:
            self.assertTrue(host.retire_children(children, [{"pid": 1}, {"pid": 2}]))
        self.assertEqual(terminate.call_count, 2)
        for child in children:
            child.wait.assert_called_once_with(timeout=15)

    def test_pidfd_exit_race_is_already_stopped(self):
        with mock.patch("cec_host_validator.process_alive", return_value=True), \
             mock.patch.object(host.os, "pidfd_open", side_effect=ProcessLookupError):
            host.terminate_application({"pid": 1})

    def test_real_lab_lock_contention_waits_without_serializing_peer_readiness(self):
        from cec_host_validator import load_lab
        lab = load_lab()
        run = object.__new__(lab.Run)
        run.path = self.root
        self.write(self.root / "operation.lock", b"")
        def contender():
            with host.validator_operation_lock(run, seconds=1):
                return "ACQUIRED"
        with ThreadPoolExecutor(max_workers=1) as pool:
            with run.lock():
                result = pool.submit(contender)
                time.sleep(.1)
                self.assertFalse(result.done())
            self.assertEqual(result.result(timeout=1), "ACQUIRED")
        with run.lock():
            with self.assertRaisesRegex(host.Refused, "HOST_VALIDATOR_LOCK_DEADLINE"):
                with host.validator_operation_lock(run, seconds=.01):
                    self.fail("LOCK_WAS_BYPASSED")

    def test_collected_scope_requires_exact_observed_stop(self):
        manifest = self.manifest()
        manager = host.Host(manifest)
        unit = "cec-host-" + uuid.uuid4().hex + "-mailbox.service"
        manager.state["roles"]["mailbox"] = {"unit": unit}
        runtime = self.state / "mailbox.runtime.json"
        record = {"manifest": manifest.pin, "unit": unit, "state": "STOPPED", "scope_children_gone": True,
                  "scope": "/sys/fs/cgroup/cec-test-missing-" + uuid.uuid4().hex}
        host.write_json(runtime, record)
        with mock.patch.object(host, "properties", return_value={"LoadState": "not-found"}):
            self.assertEqual(manager.role_status("mailbox"), {"state": "STOPPED"})
            record["scope_children_gone"] = False
            host.write_json(runtime, record)
            with self.assertRaisesRegex(host.Refused, "HOST_STOP_UNOBSERVED"):
                manager.role_status("mailbox")

    def test_eighth_explicit_retained_start_debits_before_launch_and_ninth_refuses(self):
        self.value["enabled"] = True
        manifest = self.manifest()
        self.assertEqual(host.Host(manifest).retained_limit, 1)
        for invalid in (0, -1, True, 8.0):
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_LIMIT"):
                host.Host(manifest, retained_limit=invalid)
        manager = host.Host(manifest, retained_limit=8)
        manager.state["roles"]["validator"] = {"unit": "cec-host-fixture-validator.service"}
        manager.state["retained_starts"] = 7
        def launch(*args):
            self.assertEqual(manager.state["retained_starts"], 8)
            self.assertEqual(json.loads(manager.path.read_bytes())["retained_starts"], 8)
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", side_effect=[{"state": "STOPPED"}, {"state": "STOPPED"}, {"state": "RUNNING"}]), \
             mock.patch.object(manager, "status", return_value={"checked": True}), \
             mock.patch.object(host, "start_scope", side_effect=launch) as start:
            self.assertEqual(manager._change("validator-only"), {"checked": True})
            start.assert_called_once()
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", return_value={"state": "STOPPED"}), \
             mock.patch.object(host, "start_scope") as start:
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_ALLOWANCE"):
                manager._change("validator-only")
            start.assert_not_called()
        self.assertEqual(manager.state["retained_starts"], 8)

    def test_ninth_explicit_retained_start_debits_before_launch_and_tenth_refuses(self):
        self.value["enabled"] = True
        manifest = self.manifest()
        self.assertEqual(host.Host(manifest).retained_limit, 1)
        for invalid in (0, -1, True, 8.0):
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_LIMIT"):
                host.Host(manifest, retained_limit=invalid)
        manager = host.Host(manifest, retained_limit=9)
        manager.state["roles"]["validator"] = {"unit": "cec-host-fixture-validator.service"}
        manager.state["retained_starts"] = 8
        def launch(*args):
            self.assertEqual(manager.state["retained_starts"], 9)
            self.assertEqual(json.loads(manager.path.read_bytes())["retained_starts"], 9)
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", side_effect=[{"state": "STOPPED"}, {"state": "STOPPED"}, {"state": "RUNNING"}]), \
             mock.patch.object(manager, "status", return_value={"checked": True}), \
             mock.patch.object(host, "start_scope", side_effect=launch) as start:
            self.assertEqual(manager._change("validator-only"), {"checked": True})
            start.assert_called_once()
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", return_value={"state": "STOPPED"}), \
             mock.patch.object(host, "start_scope") as start:
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_ALLOWANCE"):
                manager._change("validator-only")
            start.assert_not_called()
        self.assertEqual(manager.state["retained_starts"], 9)

    def test_tenth_explicit_retained_start_debits_before_launch_and_eleventh_refuses(self):
        self.value["enabled"] = True
        manifest = self.manifest()
        self.assertEqual(host.Host(manifest).retained_limit, 1)
        for invalid in (0, -1, True, 8.0):
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_LIMIT"):
                host.Host(manifest, retained_limit=invalid)
        manager = host.Host(manifest, retained_limit=10)
        manager.state["roles"]["validator"] = {"unit": "cec-host-fixture-validator.service"}
        manager.state["retained_starts"] = 9
        def launch(*args):
            self.assertEqual(manager.state["retained_starts"], 10)
            self.assertEqual(json.loads(manager.path.read_bytes())["retained_starts"], 10)
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", side_effect=[{"state": "STOPPED"}, {"state": "STOPPED"}, {"state": "RUNNING"}]), \
             mock.patch.object(manager, "status", return_value={"checked": True}), \
             mock.patch.object(host, "start_scope", side_effect=launch) as start:
            self.assertEqual(manager._change("validator-only"), {"checked": True})
            start.assert_called_once()
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", return_value={"state": "STOPPED"}), \
             mock.patch.object(host, "start_scope") as start:
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_ALLOWANCE"):
                manager._change("validator-only")
            start.assert_not_called()
        self.assertEqual(manager.state["retained_starts"], 10)

    def test_eleventh_explicit_retained_start_debits_before_launch_and_twelfth_refuses(self):
        self.value["enabled"] = True
        manifest = self.manifest()
        self.assertEqual(host.Host(manifest).retained_limit, 1)
        for invalid in (0, -1, True, 8.0):
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_LIMIT"):
                host.Host(manifest, retained_limit=invalid)
        manager = host.Host(manifest, retained_limit=11)
        manager.state["roles"]["validator"] = {"unit": "cec-host-fixture-validator.service"}
        manager.state["retained_starts"] = 10
        def launch(*args):
            self.assertEqual(manager.state["retained_starts"], 11)
            self.assertEqual(json.loads(manager.path.read_bytes())["retained_starts"], 11)
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", side_effect=[{"state": "STOPPED"}, {"state": "STOPPED"}, {"state": "RUNNING"}]), \
             mock.patch.object(manager, "status", return_value={"checked": True}), \
             mock.patch.object(host, "start_scope", side_effect=launch) as start:
            self.assertEqual(manager._change("validator-only"), {"checked": True})
            start.assert_called_once()
        with mock.patch.object(manifest, "preflight"), \
             mock.patch.object(manager, "role_status", return_value={"state": "STOPPED"}), \
             mock.patch.object(host, "start_scope") as start:
            with self.assertRaisesRegex(host.Refused, "HOST_RETAINED_ALLOWANCE"):
                manager._change("validator-only")
            start.assert_not_called()
        self.assertEqual(manager.state["retained_starts"], 11)

    def test_explicit_failed_stop_acknowledgment_preserves_receipt_and_requires_empty_scope(self):
        self.value["roles"]["validator"] = {"run": str(self.opposite), "operator_index": 0,
            "manifest_sha256": "0" * 64, "budget": {**self.value["roles"]["mailbox"]["budget"], "cpus": [self.cpus[1]]}}
        manifest = self.manifest()
        manager = host.Host(manifest, retained_limit=2)
        unit = "cec-host-" + uuid.uuid4().hex + "-validator.service"
        manager.state["roles"]["validator"] = {"unit": unit}
        runtime = self.state / "validator.runtime.json"
        record = {"manifest": manifest.pin, "unit": unit, "state": "REFUSED", "scope_children_gone": True,
                  "scope": "/sys/fs/cgroup/cec-fixture-missing", "process_records": [{}, {}]}
        host.write_json(runtime, record)
        original = runtime.read_bytes()
        with mock.patch.object(host, "recorded_scope_empty", return_value=False):
            with self.assertRaisesRegex(host.Refused, "HOST_FAILURE_NOT_STOPPED"):
                manager.acknowledge_stopped_validator_failure()
        adapter = mock.Mock()
        adapter.run.lock.return_value = contextlib.nullcontext()
        adapter.lab.read_json.return_value = {"engine_may_have_signed": False, "event": "observed_owned_host_stop"}
        with mock.patch.object(host, "recorded_scope_empty", return_value=True), \
             mock.patch.object(host, "properties", return_value={"ActiveState": "failed", "Result": "exit-code"}), \
             mock.patch("cec_host_validator.process_alive", return_value=False), \
             mock.patch.object(host, "Validator", return_value=adapter):
            manager.acknowledge_stopped_validator_failure()
            self.assertEqual(manager.role_status("validator"), {"state": "STOPPED"})
        self.assertEqual(runtime.read_bytes(), original)
        self.assertEqual((self.state / (unit + ".failed-runtime.json")).read_bytes(), original)
        self.assertEqual(manager.state["retained_starts"], 0)

    def test_actual_transient_scope_enforces_cpu_memory_and_tasks(self):
        unit = "cec-host-" + uuid.uuid4().hex + "-mailbox.service"
        selected = {"cpus": [self.cpus[0]], "memory_bytes": 128 * 1024**2, "tasks": 16}
        result = subprocess.run(["/usr/bin/systemd-run", "--user", "--quiet", "--unit=" + unit,
            "--service-type=exec", "--property=AllowedCPUs=" + str(self.cpus[0]),
            "--property=CPUAffinity=" + str(self.cpus[0]), "--property=MemoryMax=" + str(selected["memory_bytes"]),
            "--property=TasksMax=16", "--property=RuntimeMaxSec=30s", "--property=StandardOutput=null",
            "--property=StandardError=null", "--property=SystemCallFilter=~sched_setaffinity",
            "--property=SystemCallErrorNumber=EPERM", "/usr/bin/sleep", "25"],
            env=host.systemd_environment(), capture_output=True, close_fds=True, timeout=10)
        try:
            self.assertEqual(result.returncode, 0, "RESOURCE_SCOPE_START_FAILED")
            self.assertTrue(host.cgroup_readback(unit, selected)["verified"])
        finally:
            host.systemctl("stop", unit)
        observed = host.properties(unit)
        self.assertIn(observed.get("ActiveState"), (None, "inactive"))

    def test_unix_only_denies_inet_and_inherited_helper_bypass(self):
        mounts = self.manifest().preflight("mailbox-only")["mailbox"]
        mounts["network"] = "unix_only"
        code = '''import errno,socket,subprocess,sys
for family in (socket.AF_INET,socket.AF_INET6,socket.AF_NETLINK,socket.AF_PACKET):
 try: socket.socket(family,socket.SOCK_STREAM)
 except OSError as error: assert error.errno==errno.EAFNOSUPPORT
 else: raise RuntimeError('INET_SOCKET_ALLOWED')
a,b=socket.socketpair(socket.AF_UNIX);a.sendall(b'local');assert b.recv(5)==b'local';a.close();b.close()
child="import socket,errno;\\ntry: socket.socket(socket.AF_INET6)\\nexcept OSError as e: assert e.errno==errno.EAFNOSUPPORT\\nelse: raise RuntimeError('HELPER_BYPASS')"
subprocess.run([sys.executable,'-c',child],check=True)
print('UNIX_ONLY_PASS')
'''
        with host.sandbox(mounts, ["/usr/bin/python3", "-c", code], [self.cpus[0]]) as (argv, fds):
            result = subprocess.run(argv, pass_fds=fds, close_fds=True,
                                    capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, "UNIX_ONLY_CHILD_FAILED")
        self.assertEqual(result.stdout.strip(), b"UNIX_ONLY_PASS")

    def test_actual_child_cannot_open_opposite_store_socket_or_inherited_fd(self):
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        endpoint = self.opposite / "fixture.sock"
        sock.bind(str(endpoint))
        endpoint.chmod(0o600)
        sock.listen(1)
        secret_fd = os.open(self.secret, os.O_RDONLY)
        self.addCleanup(os.close, secret_fd)
        os.set_inheritable(secret_fd, True)
        code = '''import os,socket,sys
assert set(os.sched_getaffinity(0))=={int(sys.argv[4])}
try: os.sched_setaffinity(0,{int(sys.argv[4])})
except PermissionError: pass
else: raise RuntimeError('AFFINITY_NOT_LOCKED')
for path in sys.argv[1:3]:
 try: fd=os.open(path,os.O_RDONLY)
 except OSError: pass
 else: os.close(fd);raise RuntimeError('CROSS_ROLE_PATH_VISIBLE')
s=socket.socket(socket.AF_UNIX)
try: s.connect(sys.argv[3])
except OSError: pass
else: raise RuntimeError('CROSS_ROLE_SOCKET_VISIBLE')
for fd in range(3,256):
 try: target=os.readlink('/proc/self/fd/'+str(fd))
 except OSError: continue
 assert sys.argv[1] not in target and sys.argv[2] not in target
assert not any(k.startswith('CEC_TEST_SECRET') for k in os.environ)
print('CHILD_BOUNDARY_PASS')
'''
        mounts = self.manifest().preflight("mailbox-only")["mailbox"]
        command = ["/usr/bin/python3", "-c", code, str(self.secret), str(self.state / "manifest.json"), str(endpoint), str(self.cpus[0])]
        with host.sandbox(mounts, command, [self.cpus[0]]) as (argv, fds):
            result = subprocess.run(argv, pass_fds=fds, close_fds=True, capture_output=True,
                                    timeout=15, env={"CEC_TEST_SECRET": "fixture"})
        self.assertEqual(result.returncode, 0, "REAL_SANDBOX_PROBE_FAILED")
        self.assertEqual(result.stdout, b"CHILD_BOUNDARY_PASS\n")

    def test_same_role_namespace_preserves_positive_peer_pid_without_cross_role_access(self):
        from cec_host_validator import process_identity
        mounts = self.manifest().preflight("mailbox-only")["mailbox"]
        server_code = '''import socket,struct,os,json,time,sys
from pathlib import Path
p=Path(sys.argv[1]);s=socket.socket(socket.AF_UNIX);s.bind(str(p/'auth.sock'));s.listen(2)
(p/'ready').write_text('READY');rows=[]
for _ in range(2):
 c,_=s.accept();c.recv(1);pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 rows.append({'positive_pid':pid>0,'same_uid':uid==os.getuid()});c.sendall(b'OK');c.close()
(p/'observed').write_text(json.dumps(rows))
while not (p/'stop').exists(): time.sleep(.02)
'''
        client_code = '''import socket,os,sys,signal
try: os.open(sys.argv[2],os.O_RDONLY)
except OSError: pass
else: raise RuntimeError('CROSS_ROLE_PATH_VISIBLE')
for fd in range(3,256):
 try: target=os.readlink('/proc/self/fd/'+str(fd))
 except OSError: continue
 assert not target.startswith(('user:[','pid:[')), 'NAMESPACE_FD_LEAK'
s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);s.sendall(b'X');assert s.recv(2)==b'OK','SOCKET_ACK'
signal.signal(signal.SIGTERM,lambda *_:sys.exit(0));os.kill(os.getpid(),signal.SIGTERM)
'''
        info = self.state / "namespace-info"
        self.write(info, b"")
        fd = os.open(info, os.O_WRONLY)
        log = tempfile.TemporaryFile()
        self.addCleanup(log.close)
        server = None
        try:
            with host.sandbox(mounts, ["/usr/bin/python3", "-c", server_code, str(self.mailbox)], [self.cpus[0]]) as (argv, fds):
                at = argv.index("/usr/bin/bwrap") + 1
                argv[at:at] = ["--info-fd", str(fd)]
                server = subprocess.Popen(argv, pass_fds=(*fds, fd), close_fds=True, stdout=log, stderr=log)
            os.close(fd)
            fd = None
            deadline = time.monotonic() + 5
            while not (self.mailbox / "ready").exists():
                self.assertIsNone(server.poll(), "NAMESPACE_SERVER_FAILED")
                self.assertLess(time.monotonic(), deadline, "NAMESPACE_SERVER_DEADLINE")
                time.sleep(.02)
            pid = json.loads(info.read_bytes())["child-pid"]
            peer = process_identity(pid, (Path("/proc") / str(pid) / "exe").resolve(strict=True))
            for selected in (None, peer):
                with host.sandbox(mounts, ["/usr/bin/python3", "-c", client_code,
                                  str(self.mailbox / "auth.sock"), str(self.secret)], [self.cpus[0]],
                                  peer_process=selected) as (argv, fds):
                    result = subprocess.run(argv, pass_fds=fds, close_fds=True, stdout=log, stderr=log, timeout=5)
                if result.returncode != 0:
                    log.seek(0)
                    diagnostic = log.read()
                    fixed = {"permission_denied": b"Permission denied" in diagnostic,
                             "operation_not_permitted": b"Operation not permitted" in diagnostic,
                             "invalid_argument": b"Invalid argument" in diagnostic,
                             "child_assertion": b"AssertionError" in diagnostic,
                             "namespace_fd_leak": b"NAMESPACE_FD_LEAK" in diagnostic,
                             "socket_ack": b"SOCKET_ACK" in diagnostic}
                    self.fail("NAMESPACE_CLIENT_FAILED " + json.dumps(fixed, sort_keys=True))
                self.assertIsNone(server.poll(), "JOINED_CHILD_STOP_KILLED_SERVER")
            rows = json.loads((self.mailbox / "observed").read_bytes())
            self.assertEqual(rows, [{"positive_pid": False, "same_uid": True}, {"positive_pid": True, "same_uid": True}])
            self.write(self.mailbox / "stop", b"STOP")
            self.assertEqual(server.wait(timeout=5), 0)
            with self.assertRaisesRegex(host.Refused, "HOST_NAMESPACE_PEER"):
                with host.sandbox(mounts, ["/usr/bin/true"], [self.cpus[0]], peer_process=peer):
                    self.fail("STALE_NAMESPACE_ACCEPTED")
        finally:
            if fd is not None:
                os.close(fd)
            if server is not None and server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
