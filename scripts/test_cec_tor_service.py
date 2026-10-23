"""Public component controls; no Tor, native service or private runtime reads."""
import json
import os
import copy
import hashlib
from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import cec_tor_service as service


class ServiceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='cec-tor-component-')
        self.root = Path(self.directory.name)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        self.mapping = self.root / 'mapping.json'
        self.paths = {str(p): str(self.root / f'p{p}.sock') for p in service.PORTS}
        self.write_mapping(self.paths)
        self.sockets = []

    def tearDown(self):
        for value in self.sockets:
            value.close()
        self.directory.cleanup()

    def write_mapping(self, values):
        self.mapping.write_text(json.dumps(values))
        self.mapping.chmod(0o600)

    def listen(self):
        for path in self.paths.values():
            stream = socket.socket(socket.AF_UNIX)
            stream.bind(path)
            Path(path).chmod(0o600)
            stream.listen(1)
            self.sockets.append(stream)

    def test_outer_mapping_is_pinned_before_namespace_start(self):
        with patch.object(service.tor, 'namespace_command', return_value=['bwrap']), \
             patch.object(service.subprocess, 'run') as run:
            run.return_value.returncode = 0
            self.assertEqual(service.host(self.state, self.mapping, 30, True), 0)
            self.listen()
            self.assertEqual(service.host(self.state, self.mapping, 30, False), 0)
            calls = run.call_count
            changed = dict(self.paths)
            changed['81'], changed['82'] = changed['82'], changed['81']
            self.write_mapping(changed)
            with self.assertRaisesRegex(RuntimeError, 'TOR_BACKEND_MAPPING_CHANGED'):
                service.host(self.state, self.mapping, 30, False)
            self.assertEqual(run.call_count, calls)

    def test_outer_mapping_preflight_distinguishes_preserved_v9_and_new_v10(self):
        old = self.state / 'service-backends-v9.json'
        old.write_text(json.dumps(self.paths))
        old.chmod(0o600)
        changed = dict(self.paths, **{'85': str(self.root / 'history.sock')})
        new = self.state / 'service-backends-v10.json'
        before = old.read_bytes()
        self.assertEqual(service.checked_outer_mapping(self.state, 9, self.paths), old)
        with self.assertRaises(FileNotFoundError):
            service.checked_outer_mapping(self.state, 10, changed)
        self.assertFalse(new.exists())
        new.write_text(json.dumps(changed))
        new.chmod(0o600)
        self.assertEqual(service.checked_outer_mapping(self.state, 10, changed), new)
        for generation, exact in ((9, changed), (10, self.paths)):
            with self.subTest(generation=generation), self.assertRaisesRegex(
                    RuntimeError, 'TOR_BACKEND_MAPPING_CHANGED'):
                service.checked_outer_mapping(self.state, generation, exact)
        self.assertEqual(old.read_bytes(), before)
        self.assertEqual(json.loads(new.read_bytes()), changed)
        for generation in (True, 0, 100):
            with self.subTest(generation=generation), self.assertRaisesRegex(
                    RuntimeError, 'TOR_MAPPING_GENERATION'):
                service.checked_outer_mapping(self.state, generation, changed)

    def test_alias_non_socket_and_world_permissions_refuse(self):
        aliases = dict(self.paths)
        aliases['82'] = aliases['81']
        self.write_mapping(aliases)
        with self.assertRaisesRegex(RuntimeError, 'TOR_BACKEND_ALIAS'):
            service.mapping(self.mapping, False)
        self.write_mapping(self.paths)
        self.listen()
        Path(self.paths['81']).chmod(0o666)
        with self.assertRaisesRegex(RuntimeError, 'TOR_BACKEND_SOCKET'):
            service.mapping(self.mapping, True)

    def test_default_lifetime_and_unbound_extension_refuse(self):
        service.checked_lifetime(14400, False, 'service-control-01', 1, 1)
        for seconds in (14401, 25200, True):
            with self.assertRaisesRegex(RuntimeError, 'TOR_SERVICE_TIMEOUT'):
                service.checked_lifetime(seconds, False, 'service-control-01', 1, 1)

    def test_retained_lifetime_rechecks_pins_and_reaches_inside_without_repair_flag(self):
        self.check_retained_lifetime('completion-09', '09')

    def test_renewed_lifetime_rechecks_pins_and_reaches_inside_without_repair_flag(self):
        self.check_retained_lifetime('renewed-01', 'renewed-01')

    def test_renewed_wallet_repair_mounts_prospective_native_selection_on_both_sides(self):
        self.check_retained_lifetime('renewed-02', 'renewed-02')

    def test_pending_history_repair_mounts_prospective_native_selection_on_both_sides(self):
        self.check_retained_lifetime('renewed-03', 'renewed-03')

    def test_retained16_mounts_exact_selection_at_actual_launch_boundary(self):
        self.check_retained_lifetime('renewed-04', 'renewed-04', control_name='service-control-63')

    def test_retained17_mounts_exact_successor_at_actual_launch_boundary(self):
        self.check_retained_lifetime('renewed-05', 'renewed-05', control_name='service-control-64')

    def check_retained_lifetime(self, runtime_suffix, review_suffix, selection_suffix=None,
                                control_name='service-control-70'):
        control = self.root / 'control'
        control.mkdir(mode=0o700)
        config_path = control / f'runtime-rescue-{runtime_suffix}.json'
        selection_path = control / f'native-runtime-rescue-{selection_suffix or runtime_suffix}.json'
        repair_path = control / 'synthetic-repair-pin.json'
        def write(path, value):
            path.write_bytes(json.dumps(value).encode())
            path.chmod(0o600)
        write(repair_path, {'synthetic': 'already-reviewed outer repair fixture'})
        write(selection_path, {'schema': 'cec-pndr-s23-executable-selection-v1',
            'run': str(self.root / 'n'), 'reviewed_selection_file': f'runtime-selection-review-{review_suffix}.json'})
        config = {'schema': 'cec-pndr-s23-rescue-runtime-v1', 'root': str(self.root),
            'run': str(self.root / 'n'), 'private_api_root': str(self.root / 'a'),
            'tor_state': str(self.state), 'tor_backends_file': str(control / 'mapping.json'),
            'mapping_generation': 9, 'runtime_selection': str(selection_path),
            'runtime_selection_sha256': hashlib.sha256(selection_path.read_bytes()).hexdigest(),
            'tor_repair_pin': str(repair_path),
            'tor_repair_pin_sha256': hashlib.sha256(repair_path.read_bytes()).hexdigest()}
        write(config_path, config)
        digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
        endpoints = control / 'mapping.json'
        endpoints.write_bytes(self.mapping.read_bytes())
        endpoints.chmod(0o600)
        (self.state / 'service-backends-v9.json').write_bytes(endpoints.read_bytes())
        self.listen()
        with patch.object(service, 'RETAINED_ROOT', self.root), \
             patch.object(service, 'RETAINED_CONFIG', control / 'runtime-rescue-completion-09.json'), \
             patch.object(service, 'RETAINED_SELECTION', control / 'native-runtime-rescue-completion-09.json'), \
             patch.object(service, 'RETAINED_REPAIR', repair_path), \
             patch.object(service.tor, 'namespace_command', return_value=['bwrap']) as namespace, \
             patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as launch:
            self.assertEqual(service.host(self.state, endpoints, 25200, False,
                control_name, 9, 3, repair_path, config_path, digest), 0)
            namespace.assert_called_once_with(self.state, repair_path)
            command = launch.call_args.args[0]
            self.assertEqual(launch.call_args.kwargs['timeout'], 25900)
            self.assertEqual(command[-4:], ['--retained-runtime-config', str(config_path),
                                            '--retained-runtime-sha256', digest])
            self.assertNotIn('--tor-repair-pin', command)
            for path in (config_path, selection_path, repair_path):
                start = command.index(str(path))
                self.assertEqual(command[start - 1:start + 2], ['--ro-bind', str(path), str(path)])
            service.checked_lifetime(25200, False, control_name, 9, 3,
                config_path, digest, inside_namespace=True)
            for changes in ({'seconds': 25201}, {'prepare': True}, {'config_generation': 2},
                            {'tor_repair_pin': None}, {'endpoints': self.mapping},
                            {'runtime_sha256': '0' * 64}):
                args = dict(seconds=25200, prepare=False, control_name=control_name,
                    mapping_generation=9, config_generation=3, runtime_config=config_path,
                    runtime_sha256=digest, state=self.state, endpoints=endpoints, tor_repair_pin=repair_path)
                args.update(changes)
                with self.assertRaisesRegex(RuntimeError, 'TOR_RETAINED_RUNTIME_'):
                    service.checked_lifetime(**args)
            write(config_path, {**config, 'private_api_root': str(self.root / 'p')})
            with self.assertRaisesRegex(RuntimeError, 'TOR_RETAINED_RUNTIME_BINDING'):
                service.checked_lifetime(25200, False, control_name, 9, 3,
                    config_path, hashlib.sha256(config_path.read_bytes()).hexdigest(), inside_namespace=True)
            write(config_path, config)
            wrong_selection = ('native-runtime-rescue-renewed-04.json' if runtime_suffix == 'renewed-05'
                else 'native-runtime-rescue-renewed-05.json' if runtime_suffix == 'renewed-04'
                else 'native-runtime-rescue-renewed-01.json' if runtime_suffix == 'renewed-02'
                else 'native-runtime-rescue-renewed-02.json')
            write(config_path, {**config, 'runtime_selection': str(control/wrong_selection)})
            with self.assertRaisesRegex(RuntimeError, 'TOR_RETAINED_RUNTIME_BINDING'):
                service.retained_runtime(config_path, hashlib.sha256(config_path.read_bytes()).hexdigest())
            write(config_path, config)
            wrong_review = '09' if review_suffix == 'renewed-01' else 'renewed-01'
            write(selection_path, {'schema': 'cec-pndr-s23-executable-selection-v1',
                'run': str(self.root / 'n'), 'reviewed_selection_file': f'runtime-selection-review-{wrong_review}.json'})
            wrong_config = {**config, 'runtime_selection_sha256': hashlib.sha256(selection_path.read_bytes()).hexdigest()}
            write(config_path, wrong_config)
            with self.assertRaisesRegex(RuntimeError, 'TOR_RETAINED_RUNTIME_BINDING'):
                service.retained_runtime(config_path, hashlib.sha256(config_path.read_bytes()).hexdigest())
            write(config_path, config)
            write(selection_path, {'schema': 'wrong revision'})
            with self.assertRaisesRegex(RuntimeError, 'TOR_RETAINED_RUNTIME_BINDING'):
                service.checked_lifetime(25200, False, control_name, 9, 3,
                    config_path, digest, inside_namespace=True)

    def test_stopped_socket_inode_is_unavailable_but_listener_is_not(self):
        path = self.root / 'socks'
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen(1)
            with self.assertRaisesRegex(RuntimeError, 'TOR_SOCKET_STILL_AVAILABLE'):
                service.tor.require_unavailable_unix(path)
        self.assertTrue(path.is_socket())
        service.tor.require_unavailable_unix(path)

    def test_stale_control_refuses_before_any_start(self):
        control = self.state / 'service-control-02'
        control.mkdir(mode=0o700)
        (control / '01.request').write_bytes(b'STOP\n')
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'pinned_configuration'), \
             patch.object(service.socket, 'if_nameindex', return_value=[(1, 'lo')]), \
             patch.object(service.Path, 'read_text', return_value='header\n'), \
             patch.object(service.Path, 'exists', return_value=False), \
             patch.object(service.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'TOR_CONTROL_GENERATION_NOT_EMPTY'):
                service.inside(30, False, 'service-control-02')
            run.assert_not_called()

    def test_full_start_preserves_stopped_logs_and_refuses_unsafe_inputs(self):
        for mutation in ('valid', 'live', 'alias', 'permissions', 'archive', 'hardlink', 'late-unsafe', 'deadline', 'node-root-alias', 'control-ancestor-alias'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                nodes = root / 'net/nodes'
                nodes.mkdir(parents=True, mode=0o700)
                control = root / 'control'
                control.mkdir(mode=0o700)
                for index in range(9):
                    node = nodes / f'{index:03}a'
                    node.mkdir(mode=0o700)
                    for name, raw in [('torrc', b'configuration'), ('state', b'state'),
                                      ('identity', b'identity'), ('notice.log', b'Bootstrapped100'),
                                      ('info.log', b'old descriptor'), ('tor.stdout', b'old stdout'),
                                      ('tor.stderr', b'old stderr')]:
                        (node / name).write_bytes(raw)
                        (node / name).chmod(0o600)
                original = {str(p.relative_to(root)): p.read_bytes() for p in nodes.glob('*/*')}
                if mutation == 'alias':
                    (nodes / '000a/notice.log').unlink()
                    (nodes / '000a/notice.log').symlink_to(nodes / '000a/state')
                if mutation == 'permissions':
                    (nodes / '000a/notice.log').chmod(0o644)
                if mutation == 'hardlink':
                    os.link(nodes / '000a/notice.log', root / 'alias')
                if mutation == 'late-unsafe':
                    (nodes / '008a/tor.stderr').chmod(0o644)
                if mutation == 'node-root-alias':
                    nodes.rename(root / 'other-nodes')
                    nodes.symlink_to(root / 'other-nodes')
                if mutation == 'control-ancestor-alias':
                    (root / 'alias-root').symlink_to(root)
                    control = root / 'alias-root/control'
                if mutation == 'archive':
                    (control / 'start-01-logs').mkdir(mode=0o700)
                with patch.object(service.tor, 'RUN', root), \
                     patch.object(service.os, 'readlink', return_value='/tools/tor' if mutation == 'live' else '/usr/bin/python3'):
                    if mutation != 'valid':
                        with self.assertRaises(RuntimeError):
                            service.preserve_stopped_start_logs(control, 1, deadline=0 if mutation == 'deadline' else None)
                        self.assertTrue((nodes / '008a/notice.log').exists())
                        continue
                    service.preserve_stopped_start_logs(control, 1)
                for index in range(9):
                    node = nodes / f'{index:03}a'
                    for name in ('torrc', 'state', 'identity'):
                        self.assertEqual((node / name).read_bytes(), original[str((node / name).relative_to(root))])
                    for name in ('notice.log', 'info.log', 'tor.stdout', 'tor.stderr'):
                        self.assertFalse((node / name).exists())
                        self.assertEqual((control / f'start-01-logs/{index:02}-{name}').read_bytes(), original[str((node / name).relative_to(root))])
                with patch.object(service.tor, 'RUN', root), \
                     patch.object(service.os, 'readlink', return_value='/usr/bin/python3'):
                    with self.assertRaisesRegex(RuntimeError, 'TOR_START_LOG_ARCHIVE'):
                        service.preserve_stopped_start_logs(control, 1)

    def test_sparse_stopped_log_metadata_preflight_and_partial_archive(self):
        nodes = self.state / 'net/nodes'
        nodes.mkdir(parents=True, mode=0o700)
        control = self.state / 'control'
        control.mkdir(mode=0o700)
        for index in range(9):
            node = nodes / f'{index:03}a'
            node.mkdir(mode=0o700)
            (node / 'torrc').write_bytes(b'configuration')
        small = nodes / '000a/notice.log'
        small.write_bytes(b'unchanged')
        small.chmod(0o600)
        large = nodes / '008a/info.log'
        with large.open('xb') as stream:
            stream.write(b'first')
            stream.truncate(64 * 1024 * 1024 + 1)
            stream.seek(-4, 2)
            stream.write(b'last')
        large.chmod(0o600)
        before = service.start_log_identity(large.stat())
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service.os, 'readlink', return_value='/usr/bin/python3'), \
             patch.object(Path, 'read_bytes', side_effect=AssertionError('no body read')):
            writer = os.open(large, os.O_WRONLY)
            try:
                with self.assertRaisesRegex(RuntimeError, 'TOR_START_LOG_WRITER'):
                    service.stopped_start_log_inventory(control, 1)
            finally:
                os.close(writer)
            saved, inventory = service.stopped_start_log_inventory(control, 1)
            self.assertEqual(len(inventory), 2)
            self.assertFalse(saved.exists())
            service.preserve_stopped_start_logs(control, 1)
        moved = saved / '08-info.log'
        self.assertEqual(service.start_log_identity(moved.stat()), before)
        self.assertEqual((saved / '00-notice.log').read_bytes(), b'unchanged')
        with moved.open('rb') as stream:
            self.assertEqual(stream.read(5), b'first')
            stream.seek(-4, 2)
            self.assertEqual(stream.read(4), b'last')
        records = [json.loads(line) for line in (saved / 'inventory.jsonl').read_text().splitlines()]
        self.assertEqual(records[-1], {'complete': True})
        # Fail the second move; retain first move and complete intended inventory.
        small.write_bytes(b'next')
        small.chmod(0o600)
        large.write_bytes(b'next-large')
        large.chmod(0o600)
        rename = Path.rename
        def fail_second(source, target):
            if source == large:
                raise OSError('injected rename failure')
            return rename(source, target)
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service.os, 'readlink', return_value='/usr/bin/python3'), \
             patch.object(Path, 'rename', fail_second):
            with self.assertRaisesRegex(OSError, 'injected'):
                service.preserve_stopped_start_logs(control, 2)
            with self.assertRaisesRegex(RuntimeError, 'TOR_START_LOG_ARCHIVE'):
                service.preserve_stopped_start_logs(control, 2)
        partial = control / 'start-02-logs'
        self.assertEqual((partial / '00-notice.log').read_bytes(), b'next')
        self.assertEqual(large.read_bytes(), b'next-large')
        records = [json.loads(line) for line in (partial / 'inventory.jsonl').read_text().splitlines()]
        self.assertEqual(len(records[0]['inputs']), 2)
        self.assertEqual(records[-1], {'moved': '00-notice.log'})

    def test_log_writer_probe_restores_signal_mask_and_releases_on_failure(self):
        path = self.root / 'lease-test'
        path.write_bytes(b'log')
        fd = os.open(path, os.O_RDONLY)
        original = service.fcntl.fcntl
        mask = service.signal.pthread_sigmask(service.signal.SIG_BLOCK, set())
        try:
            for failure in ('break', 'get-failure'):
                def inject(descriptor, command, argument=0):
                    if command == service.fcntl.F_GETLEASE:
                        if failure == 'get-failure':
                            raise OSError('injected check failure')
                        os.kill(os.getpid(), service.signal.SIGIO)
                    return original(descriptor, command, argument)
                with patch.object(service.fcntl, 'fcntl', inject):
                    with self.assertRaisesRegex(RuntimeError, 'TOR_START_LOG_WRITER'):
                        service.require_no_log_writer(fd)
                self.assertEqual(original(fd, service.fcntl.F_GETLEASE), service.fcntl.F_UNLCK)
                self.assertEqual(service.signal.pthread_sigmask(service.signal.SIG_BLOCK, set()), mask)
                self.assertNotIn(service.signal.SIGIO, service.signal.sigpending())
        finally:
            os.close(fd)

    def test_previous_namespace_pid_preserved_without_touching_state(self):
        node = self.state / 'net/nodes/000a'
        node.mkdir(parents=True, mode=0o700)
        (node / 'torrc').write_text('RunAsDaemon 0\n')
        (node / 'pid').write_text('123\n')
        (node / 'pid').chmod(0o600)
        (node / 'state').write_bytes(b'retained-state')
        control = self.state / 'control'
        control.mkdir(mode=0o700)
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service.os, 'readlink', return_value='/usr/bin/python3'):
            service.retire_previous_namespace_pids(control)
        self.assertFalse((node / 'pid').exists())
        self.assertEqual((control / 'previous-namespace-pids/00.pid').read_bytes(), b'123\n')
        self.assertEqual((node / 'state').read_bytes(), b'retained-state')

    def test_v2_preparation_requires_exact_snapshot_and_empty_private_client(self):
        for mutation in ('matching', 'snapshot', 'nonempty', 'permissions', 'symlink'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                nodes = root / 'net/nodes'
                nodes.mkdir(parents=True, mode=0o700)
                (root / 'topology.py').write_text('fixture topology')
                common = ('Sandbox 1\nUseDefaultFallbackDirs 0\nServerDNSResolvConfFile /dev/null\n'
                          'TestingTorNetwork 1\n')
                for name in ('000a','001a','002a','003a','004r','005r','006r','007c','008h'):
                    node = nodes / name
                    node.mkdir(mode=0o700)
                    suffix = 'SocksPort unix:/run/s23/socks OnionTrafficOnly IsolateSOCKSAuth\n' if name.endswith('c') else ''
                    if name.endswith('h'):
                        suffix = ''.join(f'HiddenServicePort {port} unix:/backends/p{port}.sock\n' for port in service.PORTS)
                    (node / 'torrc').write_text(common + suffix)
                paths = [root / 'topology.py', *sorted(nodes.glob('*/torrc'))]
                old = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
                (root / 'service-config.json').write_text(json.dumps(old))
                client = nodes / '007c/torrc'
                before = client.read_bytes()
                saved = root / 'service-v1-client-torrc'
                saved.write_bytes(before if mutation != 'snapshot' else b'changed')
                saved.chmod(0o600)
                directory = root / 'client'
                if mutation == 'symlink':
                    target = root / 'other'; target.mkdir(mode=0o700); directory.symlink_to(target)
                else:
                    directory.mkdir(mode=0o700)
                if mutation == 'nonempty': (directory / 'foreign').write_bytes(b'present')
                if mutation == 'permissions': directory.chmod(0o755)
                with patch.object(service.tor, 'RUN', root), patch.object(service.subprocess, 'run'):
                    if mutation == 'matching':
                        service.pinned_configuration(True, 2)
                        service.pinned_configuration(False, 2)
                        self.assertIn(b'/client/socks ', client.read_bytes())
                    else:
                        with self.assertRaises(RuntimeError): service.pinned_configuration(True, 2)
                        self.assertEqual(client.read_bytes(), before)
                        self.assertFalse((root / 'service-config-v2.json').exists())

    def test_authority_reachability_revision_preserves_previous_configuration(self):
        nodes = self.state / 'net/nodes'
        nodes.mkdir(parents=True, mode=0o700)
        (self.state / 'client').mkdir(mode=0o700)
        (self.state / 'topology.py').write_text('retained topology')
        common = ('Sandbox 1\nUseDefaultFallbackDirs 0\nServerDNSResolvConfFile /dev/null\n'
                  'TestingTorNetwork 1\n')
        for name in ('000a','001a','002a','003a','004r','005r','006r','007c','008h'):
            node = nodes / name
            node.mkdir(mode=0o700)
            (node / 'torrc').write_text(common + ('AssumeReachable 1\n' if name.endswith('a') else ''))
        paths = [self.state / 'topology.py', *sorted(nodes.glob('*/torrc'))]
        old = {str(p.relative_to(self.state)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
        pin = self.state / 'service-config-v2.json'
        pin.write_text(json.dumps(old))
        (self.state / 'service-config.json').write_text(json.dumps(old))
        retained = pin.read_bytes()
        with patch.object(service.tor, 'RUN', self.state), patch.object(service.subprocess, 'run'):
            service.pinned_configuration(True, 3)
            service.pinned_configuration(False, 3)
        self.assertEqual(pin.read_bytes(), retained)
        self.assertEqual(len(list((self.state / 'service-v2-authority-config').glob('*.torrc'))), 4)
        self.assertTrue(all('AuthDirTestReachability 0' in p.read_text() for p in nodes.glob('*a/torrc')))

    def test_s25_stable_revision_preserves_gen3_and_only_changes_four_authorities(self):
        for mutation in ('valid', 'uptime', 'existing-mtbf'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                root.chmod(0o700)
                nodes = root / 'net/nodes'
                nodes.mkdir(parents=True, mode=0o700)
                (root / 'client').mkdir(mode=0o700)
                (root / 'topology.py').write_text('retained topology')
                common = ('Sandbox 1\nUseDefaultFallbackDirs 0\nServerDNSResolvConfFile /dev/null\n'
                          'TestingTorNetwork 1\n')
                for name in ('000a','001a','002a','003a','004r','005r','006r','007c','008h'):
                    node = nodes / name
                    node.mkdir(mode=0o700)
                    extra = ''
                    if name.endswith('a'):
                        extra = ('AssumeReachable 1\nAuthDirTestReachability 0\n'
                                 'AuthDirVoteStableGuaranteeMinUptime 0\n')
                        if mutation == 'uptime':
                            extra = extra.replace('MinUptime 0', 'MinUptime 1')
                        if mutation == 'existing-mtbf':
                            extra += 'AuthDirVoteStableGuaranteeMTBF 5 days\n'
                    (node / 'torrc').write_text(common + extra)
                paths = [root / 'topology.py', *sorted(nodes.glob('*/torrc'))]
                before = {path: path.read_bytes() for path in paths}
                hashes = {str(path.relative_to(root)): hashlib.sha256(raw).hexdigest()
                          for path, raw in before.items()}
                for filename in ('service-config.json','service-config-v2.json','service-config-v3.json'):
                    (root / filename).write_text(json.dumps(hashes))
                old_pin = (root / 'service-config-v3.json').read_bytes()
                with patch.object(service.tor, 'RUN', root), patch.object(service.subprocess, 'run'):
                    with self.assertRaisesRegex(RuntimeError, 'TOR_S25_STABLE_PROFILE'):
                        service.pinned_configuration(True, 4)
                    if mutation != 'valid':
                        with self.assertRaisesRegex(RuntimeError, 'TOR_TEST_AUTHORITY_CONFIG'):
                            service.pinned_configuration(True, 4, s25_stable_prepare=True)
                        self.assertEqual(before, {path:path.read_bytes() for path in paths})
                        self.assertFalse((root / 'service-config-v4.json').exists())
                        continue
                    service.pinned_configuration(True, 4, s25_stable_prepare=True)
                    service.pinned_configuration(False, 4)
                    self.assertEqual((root / 'service-config-v3.json').read_bytes(), old_pin)
                    for index, authority in enumerate(sorted(nodes.glob('*a/torrc'))):
                        self.assertEqual((root / 'service-v3-authority-config' / f'{index:02}.torrc').read_bytes(), before[authority])
                    for path in paths:
                        suffix = b'AuthDirVoteStableGuaranteeMTBF 0\n' if path.parent.name.endswith('a') else b''
                        self.assertEqual(path.read_bytes(), before[path] + suffix)
                    changed = nodes / '000a/torrc'
                    changed.write_bytes(changed.read_bytes() + b'UseEntryGuards 0\n')
                    with self.assertRaisesRegex(RuntimeError, 'TOR_SERVICE_CONFIG_CHANGED'):
                        service.pinned_configuration(False, 4)

    def test_s25_config4_is_exact_control07_with_unchanged_finite_limits(self):
        arguments = dict(seconds=1800, prepare=False, control_name='service-control-07',
            mapping_generation=1, config_generation=4, inside_namespace=True, s25_retained=True)
        with patch.object(service, 's25_retained_identity') as retained:
            service.checked_lifetime(**arguments)
            retained.assert_called_once_with(service.tor.RUN, 'service-control-07')
            service.checked_lifetime(**(arguments | {'seconds':60, 'prepare':True}))
            service.checked_lifetime(**(arguments | {'control_name':'service-control-08'}))
            for change in ({'control_name':'service-control-08','seconds':60,'prepare':True},
                           {'control_name':'service-control-08','config_generation':3}):
                with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'TOR_S25_RETAINED_PROFILE'):
                    service.checked_lifetime(**(arguments | change))
            for change in ({'control_name':'service-control-06'}, {'config_generation':3},
                           {'seconds':1801}, {'mapping_generation':2},
                           {'seconds':1800,'prepare':True}):
                with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'TOR_S25_RETAINED_PROFILE'):
                    service.checked_lifetime(**(arguments | change))
            service.checked_lifetime(**(arguments | {'control_name':'service-control-06','config_generation':3}))

    def test_control_reply_accepts_fragmentation_and_refuses_error_or_bound(self):
        stream = Mock()
        stream.recv.side_effect = [b'2', b'50 O', b'K\r\n']
        with patch.object(service.time, 'monotonic', return_value=1):
            self.assertEqual(service.control_reply(stream, b'GETINFO fixture', 2), b'250 OK\r\n')
        stream.sendall.assert_called_once_with(b'GETINFO fixture\r\n')
        stream.recv.side_effect = [b'']
        with patch.object(service.time, 'monotonic', return_value=1):
            self.assertEqual(service.control_reply(stream, b'SIGNAL SHUTDOWN', 2, shutdown_eof=True), b'')
        stream.recv.side_effect = [b'']
        with patch.object(service.time, 'monotonic', return_value=1), \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONTROL'):
            service.control_reply(stream, b'GETINFO fixture', 2)
        for parts in ([b'515 Authentication failed\r\n'], [b'250+' + b'a' * (2 * 1024 * 1024)]):
            stream.recv.side_effect = parts
            with patch.object(service.time, 'monotonic', return_value=1), \
                 self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONTROL'):
                service.control_reply(stream, b'GETINFO fixture', 2)

    def test_consensus_requires_current_fresh_interval_and_complete_signed_content(self):
        raw = (b'network-status-version 3 microdesc\n'
               b'valid-after 2026-10-18 00:00:00\n'
               b'fresh-until 2026-10-18 00:00:20\n'
               b'valid-until 2026-10-18 00:00:40\n'
               b'shared-rand-current-value 4 fixture\n'
               b'directory-signature fixture\n')
        now = service.datetime(2026, 10, 18, tzinfo=service.timezone.utc).timestamp()
        stamp = service.consensus_stamp(raw, now + 1)
        self.assertEqual(stamp, service.consensus_stamp(raw.replace(b'\n', b'\r\n'), now + 1))
        self.assertNotEqual(stamp, service.consensus_stamp(raw.replace(b'4 fixture', b'4 other'), now + 1))
        for moment in (now - 1, now + 20, now + 41):
            with self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONSENSUS'):
                service.consensus_stamp(raw, moment)
        with self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONSENSUS'):
            service.consensus_stamp(raw.replace(b'directory-signature fixture\n', b''), now + 1)

    def test_fresh_pair_waits_for_both_owned_tor_instances_to_agree(self):
        hs, client = object(), object()
        with patch.object(service, 'authenticated_consensus', side_effect=['old', 'new', 'new', 'new']) as query, \
             patch.object(service.time, 'monotonic', return_value=1), \
             patch.object(service.time, 'sleep'):
            service.fresh_pair(hs, client, 2)
        self.assertEqual(query.call_args_list, [unittest.mock.call(hs, 2), unittest.mock.call(client, 2)] * 2)
        with patch.object(service, 'authenticated_consensus') as query, \
             patch.object(service.time, 'monotonic', return_value=2), \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_DEADLINE'):
            service.fresh_pair(hs, client, 2)
        query.assert_not_called()

    def test_directory_convergence_requires_all_seven_owned_fresh_sources(self):
        network, _hs, _client = self.refresh_fixture()
        directories = network.nodes[:7]
        # The final source first disagrees, then is stale, before every source
        # satisfies the existing authenticated-consensus contract together.
        replies = ['new'] * 6 + ['old'] + ['new'] * 6 + [RuntimeError('TOR_REFRESH_CONSENSUS')] + ['new'] * 7
        with patch.object(service, 'authenticated_consensus', side_effect=replies) as query, \
             patch.object(service.time, 'monotonic', return_value=1), \
             patch.object(service.time, 'sleep') as sleep:
            service.fresh_directories(directories, 2)
        self.assertEqual(query.call_args_list,
                         [unittest.mock.call(node, 2) for node in directories] * 3)
        self.assertEqual(sleep.call_count, 2)
        for invalid in (directories[:-1], directories[:6] + [_client]):
            with self.subTest(tags=[node.tag for node in invalid]), \
                 patch.object(service, 'authenticated_consensus') as query, \
                 self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_TOPOLOGY'):
                service.fresh_directories(invalid, 2)
            query.assert_not_called()

    def test_directory_deadline_never_starts_phase2_or_restarts_service(self):
        network, hs, client = self.refresh_fixture()
        for node in network.nodes:
            node.config.launch_phase = 2 if node in (hs, client) else 1
            node._controller.isRunning.return_value = False
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'node_identity', return_value=(123, 'tick')), \
             patch.object(service, 'authenticated_consensus',
                          side_effect=RuntimeError('TOR_REFRESH_CONSENSUS')) as query, \
             patch.object(service.time, 'monotonic', side_effect=[1, 1.1, 2]), \
             patch.object(service.time, 'sleep') as sleep, \
             patch.object(service, 'restart_fresh_service') as restart:
            with self.assertRaises(service.RefreshDeadline) as raised:
                service.start_fenced_service(network, 2, self.state / 'refresh', 'known-bin')
        self.assertEqual(raised.exception.last_stage, 'TOR_REFRESH_CONSENSUS')
        query.assert_called_once_with(network.nodes[0], 2)
        self.assertLessEqual(sleep.call_args.args[0], .2)
        client._controller.start.assert_not_called()
        hs._controller._launcher.launch_detached.assert_not_called()
        hs._controller.start.assert_not_called()
        restart.assert_not_called()
        self.assertFalse(getattr(hs, '_s23_initial_publication_fence', False))
        self.assertFalse((self.state / 'refresh').exists())

    def test_authenticated_consensus_requires_cookie_bootstrap_and_exact_owned_peer(self):
        endpoint = self.state / 'control'
        peer_socket = socket.socket(socket.AF_UNIX)
        peer_socket.bind(str(endpoint))
        endpoint.chmod(0o600)
        self.sockets.append(peer_socket)
        node = SimpleNamespace(dir=self.state, controlsocket=endpoint)
        raw = (b'network-status-version 3 microdesc\nvalid-after 2026-10-18 00:00:00\n'
               b'fresh-until 2026-10-18 00:00:20\nvalid-until 2026-10-18 00:00:40\n'
               b'directory-signature fixture\n')
        now = service.datetime(2026, 10, 18, tzinfo=service.timezone.utc).timestamp() + 1
        replies = [b'250 OK\r\n',
                   b'250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n',
                   b'250-status/enough-dir-info=1\r\n250 OK\r\n',
                   b'250+' + service.CONSENSUS_KEY + b'=\r\n' + raw.replace(b'\n', b'\r\n') + b'.\r\n250 OK\r\n']
        for bootstrapped, owned in ((True, True), (False, True), (True, False)):
            stream = MagicMock()
            stream.__enter__.return_value = stream
            stream.getsockopt.return_value = service.struct.pack('3i', 123 if owned else 124,
                                                                 service.os.getuid(), service.os.getgid())
            values = replies.copy()
            if not bootstrapped:
                values[1] = values[1].replace(b'PROGRESS=100', b'PROGRESS=80')
            with patch.object(service.socket, 'socket', return_value=stream), \
                 patch.object(service, 'node_identity', return_value=(123, 'tick')), \
                 patch.object(service, 'retained_file', side_effect=lambda path, _: b'x' * 32 if path.name == 'control_auth_cookie' else raw), \
                 patch.object(service, 'control_reply', side_effect=values) as query, \
                 patch.object(service.time, 'time', return_value=now), \
                 patch.object(service.time, 'monotonic', return_value=1):
                if bootstrapped and owned:
                    self.assertEqual(service.authenticated_consensus(node, 2), service.consensus_stamp(raw, now))
                    self.assertEqual(query.call_args_list[0].args[1], b'AUTHENTICATE ' + (b'x' * 32).hex().encode())
                else:
                    with self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_BOOTSTRAP' if owned else 'TOR_REFRESH_CONTROL'):
                        service.authenticated_consensus(node, 2)
                    self.assertEqual(query.call_count, 2 if owned else 0)

    def refresh_fixture(self):
        nodes = []
        for index, tag in enumerate(['a'] * 4 + ['r'] * 3 + ['c', 'h']):
            directory = self.state / 'net/nodes' / f'{index:03}{tag}'
            directory.mkdir(mode=0o700, parents=True)
            config = directory / 'torrc'
            config.write_text('retained fixture configuration\n')
            config.chmod(0o600)
            node = SimpleNamespace(
                dir=directory, torrc_path=config, tag=tag, is_hs=tag == 'h', is_client=tag == 'c',
                config=SimpleNamespace(tor=str(service.TOR_BINARY),
                                       backend=SimpleNamespace(name='TOR'),
                                       launcher_backend=SimpleNamespace(name='LOCAL')),
                _controller=Mock())
            nodes.append(node)
        hs, client = nodes[-1], nodes[-2]
        original = hs.dir / 'hidden_service'
        original.mkdir(mode=0o700)
        (original / 'hostname').write_bytes(b'original-onion-fixture\n')
        (original / 'hostname').chmod(0o600)
        (original / 'retained-key').write_bytes(b'never opened or replaced')
        return SimpleNamespace(nodes=nodes), hs, client

    def test_only_service_restarts_once_between_two_authenticated_fresh_checks(self):
        network, hs, client = self.refresh_fixture()
        restarted = False
        def identity(node):
            return (100 + network.nodes.index(node) + (100 if node is hs and restarted else 0), 'tick')
        def start():
            nonlocal restarted
            restarted = True
        hs._controller.start.side_effect = start
        before = {node.torrc_path: node.torrc_path.read_bytes() for node in network.nodes}
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'node_identity', side_effect=identity), \
             patch.object(service, 'stop_one_service') as stop, \
             patch.object(service, 'fresh_pair') as fresh:
            service.restart_fresh_service(network, 200, self.state / 'refresh')
        stop.assert_called_once_with(hs, (108, 'tick'), 200, self.state / 'refresh')
        hs._controller.start.assert_called_once_with()
        self.assertEqual(fresh.call_args_list, [unittest.mock.call(hs, client, 200)] * 2)
        for node in network.nodes[:-1]:
            node._controller.start.assert_not_called()
        self.assertEqual(before, {node.torrc_path: node.torrc_path.read_bytes() for node in network.nodes})
        self.assertEqual((hs.dir / 'hidden_service/retained-key').read_bytes(), b'never opened or replaced')

    def test_fresh_fence_suppresses_retired_incarnation_before_same_budgeted_restart(self):
        network, hs, client = self.refresh_fixture()
        events, restarted = [], False
        for node in network.nodes:
            node.config.launch_phase = 2 if node in (hs, client) else 1
            node._controller.isRunning.return_value = False
            node.pidfile = node.dir / 'pid'
        before = {path: path.read_bytes() for path in self.state.glob('net/nodes/*/*') if path.is_file()}
        key = hs.dir / 'hidden_service/retained-key'
        original_key = key.read_bytes()
        def identity(node):
            return (100 + network.nodes.index(node) + (100 if node is hs and restarted else 0), 'tick')
        def restart():
            nonlocal restarted
            events.append('restart-default-publication')
            restarted = True
        def query(_stream, command, _deadline):
            self.assertEqual(command, b'GETCONF PublishHidServDescriptors')
            disabled = getattr(hs, '_s23_initial_publication_fence', False)
            events.append('publication0' if disabled else 'publication1')
            return b'250 PublishHidServDescriptors=' + (b'0' if disabled else b'1') + b'\r\n'
        def fresh(_hs, _client, deadline):
            self.assertEqual(deadline, 200)
            self.assertIs(_hs, hs)
            self.assertIs(_client, client)
            events.append('fresh-before' if not restarted else 'fresh-after')
        def directory_consensus(node, deadline):
            self.assertIn(node, network.nodes[:7])
            self.assertEqual(deadline, 200)
            events.append('directory-fresh')
            return 'same fresh signed body'
        client._controller.start.side_effect = lambda: events.append('client-start')
        hs._controller._launcher.launch_detached.side_effect = lambda **_: events.append('hs-start-publication0')
        hs._controller.start.side_effect = restart
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'node_identity', side_effect=identity), \
             patch.object(service, 'authenticated_control', return_value=MagicMock()), \
             patch.object(service, 'control_reply', side_effect=query), \
             patch.object(service, 'stop_one_service', side_effect=lambda *_: events.append('stop-reap')) as stop, \
             patch.object(service, 'fresh_pair', side_effect=fresh), \
             patch.object(service, 'authenticated_consensus', side_effect=directory_consensus) as directories, \
             patch.object(service.time, 'monotonic', return_value=1):
            service.start_fenced_service(network, 200, self.state / 'refresh', 'known-bin')
        self.assertEqual(directories.call_args_list,
                         [unittest.mock.call(node, 200) for node in network.nodes[:7]])
        self.assertEqual(events, ['directory-fresh'] * 7 + ['client-start', 'hs-start-publication0', 'publication0',
            'fresh-before', 'publication0', 'stop-reap', 'restart-default-publication',
            'fresh-after', 'publication1'])
        stop.assert_called_once_with(hs, (108, 'tick'), 200, self.state / 'refresh')
        hs._controller.start.assert_called_once_with()
        hs._controller._launcher.launch_detached.assert_called_once_with(cmd=service.TOR_BINARY,
            args=['-f', str(hs.torrc_path), '--PublishHidServDescriptors', '0'],
            known_bin='known-bin', stdout_path=hs.dir / 'tor.stdout',
            stderr_path=hs.dir / 'tor.stderr', pid_path=hs.pidfile)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertEqual(key.read_bytes(), original_key)
        evidence = json.loads((self.state / 'refresh/publication-fence.json').read_bytes())
        self.assertEqual(evidence['service_restarts'], 1)
        self.assertIs(evidence['initial_publication_disabled'], True)
        self.assertIs(evidence['replacement_publication_enabled'], True)

    def test_fenced_publication_setting_refuses_wrong_value_before_stop_or_restart(self):
        network, hs, _client = self.refresh_fixture()
        hs._s23_initial_publication_fence = True
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'node_identity', return_value=(123, 'tick')), \
             patch.object(service, 'authenticated_control', return_value=MagicMock()), \
             patch.object(service, 'control_reply', return_value=b'250 PublishHidServDescriptors=1\r\n'), \
             patch.object(service.time, 'monotonic', return_value=1), \
             patch.object(service, 'stop_one_service') as stop, \
             patch.object(service, 'fresh_pair') as fresh, \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONFIGURATION'):
            service.restart_fresh_service(network, 200, self.state / 'refresh')
        stop.assert_not_called()
        fresh.assert_not_called()
        hs._controller.start.assert_not_called()

    def test_publication_reply_is_fixed_single_value_and_never_an_event_stream(self):
        for pieces in ([b'250 PublishHid', b'ServDescriptors=0\r\n'],
                       [b'250 PublishHidServDescriptors=1\r\n']):
            stream = Mock()
            stream.recv.side_effect = pieces
            with patch.object(service.time, 'monotonic', return_value=1):
                self.assertIn(service.control_reply(stream, b'GETCONF PublishHidServDescriptors', 2),
                              (b'250 PublishHidServDescriptors=0\r\n', b'250 PublishHidServDescriptors=1\r\n'))
        for reply in (b'650 STREAM secret\r\n', b'250 PublishHidServDescriptors=2\r\n',
                      b'250 PublishHidServDescriptors=0\r\n650 STREAM secret\r\n'):
            stream = Mock()
            stream.recv.side_effect = [reply, b'']
            with patch.object(service.time, 'monotonic', return_value=1), \
                 self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_CONTROL'):
                service.control_reply(stream, b'GETCONF PublishHidServDescriptors', 2)

    def test_process_identity_accepts_only_exact_fenced_or_default_argv(self):
        process = self.state / 'proc/123'
        process.mkdir(mode=0o700, parents=True)
        binary = self.state / 'tor'
        binary.write_bytes(b'synthetic executable identity')
        (process / 'exe').symlink_to(binary)
        (process / 'stat').write_text('123 (fixture) ' + ' '.join(['S'] + ['0'] * 18 + ['tick']))
        node = SimpleNamespace(torrc_path=self.state / 'torrc', is_hs=True, _controller=Mock())
        node._controller.getPid.return_value = 123
        normal = [service.os.fsencode(binary), b'-f', service.os.fsencode(node.torrc_path)]
        for fenced, arguments, accepted in (
                (False, normal, True), (True, normal + [b'--PublishHidServDescriptors', b'0'], True),
                (False, normal + [b'--PublishHidServDescriptors', b'0'], False),
                (True, normal, False), (True, normal + [b'--PublishHidServDescriptors', b'1'], False)):
            node._s23_initial_publication_fence = fenced
            (process / 'cmdline').write_bytes(b'\0'.join(arguments + [b'']))
            with self.subTest(fenced=fenced, arguments=arguments), \
                 patch.object(service, 'TOR_BINARY', binary), \
                 patch.object(service, 'Path', side_effect=lambda path: self.state / 'proc' if path == '/proc' else Path(path)):
                if accepted:
                    self.assertEqual(service.node_identity(node), (123, 'tick'))
                else:
                    with self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_PROCESS'):
                        service.node_identity(node)

    def test_fresh_startup_runs_fence_before_phase2_bootstrap_and_cleans_up_on_failure(self):
        for fenced, fail in ((False, False), (True, False), (True, True)):
            control = self.state / f'control-{fenced}-{fail}'
            control.mkdir(mode=0o700)
            client_dir = self.state / 'client'
            client_dir.mkdir(mode=0o700, exist_ok=True)
            client_socket = client_dir / 'socks'
            if not client_socket.exists():
                listener = socket.socket(socket.AF_UNIX)
                listener.bind(str(client_socket))
                self.sockets.append(listener)
            commands = []
            def run(command, **_):
                commands.append(command)
                if '--start-fenced-service' in command and fail:
                    raise service.subprocess.CalledProcessError(1, command)
                request = control / '01.request'
                if not request.exists():
                    request.write_bytes(b'STOP\n')
                    request.chmod(0o600)
                return SimpleNamespace(returncode=0)
            original_exists = Path.exists
            with self.subTest(fenced=fenced, fail=fail), \
                 patch.object(service.tor, 'RUN', self.state), \
                 patch.object(service, 'pinned_configuration'), \
                 patch.object(service, 'retire_previous_namespace_pids'), \
                 patch.object(service, 'preserve_stopped_start_logs'), \
                 patch.object(service.socket, 'if_nameindex', return_value=[(1, 'lo')]), \
                 patch.object(service.Path, 'read_text', return_value='header\n'), \
                 patch.object(service.Path, 'exists', autospec=True,
                    side_effect=lambda path: False if path == Path('/etc/resolv.conf') else original_exists(path)), \
                 patch.object(service.subprocess, 'run', side_effect=run):
                if fail:
                    with self.assertRaises(service.subprocess.CalledProcessError):
                        service.inside(1800, False, control.name, 3, fenced)
                else:
                    self.assertEqual(service.inside(1800, False, control.name, 3, fenced), 0)
            operations = []
            for command in commands:
                if '--start-fenced-service' in command:
                    operations.append('fence')
                    self.assertEqual(command[command.index('--seconds') + 1], '180')
                elif '--restart-fresh-service' in command:
                    operations.append('refresh')
                else:
                    tail = command[command.index(str(self.state / 'net')) + 1:]
                    operations.append(' '.join(tail))
            self.assertEqual(operations[:2], ['start --launch-phase 1', 'wait_for_bootstrap --launch-phase 1'])
            if fenced:
                self.assertEqual(operations[2], 'fence')
                self.assertNotIn('refresh', operations)
                self.assertNotIn('start --launch-phase 2', operations)
                self.assertEqual(operations[3], 'stop' if fail else 'wait_for_bootstrap --launch-phase 2')
            else:
                self.assertEqual(operations[2:5], ['start --launch-phase 2', 'wait_for_bootstrap --launch-phase 2', 'refresh'])
            self.assertEqual(operations[-1], 'stop')
            self.assertTrue((control / 'closed').exists())
            self.assertFalse((control / 'ready').exists())

    def test_duplicate_service_or_unowned_process_refuses_before_signal(self):
        network, hs, client = self.refresh_fixture()
        client.is_hs = True
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'stop_one_service') as stop, \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_TOPOLOGY'):
            service.restart_fresh_service(network, 200, self.state / 'refresh')
        stop.assert_not_called()
        client.is_hs = False
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service, 'node_identity', side_effect=RuntimeError('TOR_REFRESH_PROCESS')), \
             patch.object(service, 'stop_one_service') as stop, \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_PROCESS'):
            service.restart_fresh_service(network, 200, self.state / 'refresh')
        stop.assert_not_called()

    def test_shutdown_uses_authenticated_control_and_identity_bound_exit_proof(self):
        for index, reply in enumerate((b'250 OK\r\n', b'')):
            evidence = self.state / f'stop-{index}'
            evidence.mkdir(mode=0o700)
            node = SimpleNamespace(_controller=Mock())
            connection = MagicMock()
            stream = connection.__enter__.return_value
            poller = Mock()
            poller.poll.return_value = [(55, service.select.POLLIN)]
            with patch.object(service.os, 'pidfd_open', return_value=55), \
                 patch.object(service.os, 'close') as close, \
                 patch.object(service, 'node_identity', return_value=(123, 'tick')), \
                 patch.object(service, 'shutdown_state', return_value={'state': 'S', 'sigint_blocked': False}), \
                 patch.object(service, 'authenticated_control', return_value=connection) as authenticate, \
                 patch.object(service, 'control_reply', return_value=reply) as command, \
                 patch.object(service.select, 'poll', return_value=poller), \
                 patch.object(service.Path, 'exists', return_value=False), \
                 patch.object(service.time, 'monotonic', return_value=1), \
                 patch.object(service.signal, 'pidfd_send_signal') as os_signal:
                service.stop_one_service(node, (123, 'tick'), 30, evidence)
            authenticate.assert_called_once_with(node, (123, 'tick'), 16)
            command.assert_called_once_with(stream, b'SIGNAL SHUTDOWN', 16, shutdown_eof=True)
            poller.register.assert_called_once_with(55, service.select.POLLIN)
            node._controller.cleanupRunFiles.assert_called_once_with()
            close.assert_called_once_with(55)
            os_signal.assert_not_called()

    def test_shutdown_identity_mismatch_never_sends_command(self):
        evidence = self.state / 'stop-identity'
        evidence.mkdir(mode=0o700)
        node = SimpleNamespace(_controller=Mock())
        with patch.object(service.os, 'pidfd_open', return_value=55), \
             patch.object(service.os, 'close'), \
             patch.object(service, 'node_identity', return_value=(124, 'other')), \
             patch.object(service, 'shutdown_state', return_value={'state': 'IDENTITY_CHANGED', 'sigint_blocked': None}), \
             patch.object(service, 'authenticated_control') as authenticate, \
             patch.object(service, 'control_reply') as command, \
             self.assertRaisesRegex(RuntimeError, 'TOR_REFRESH_PROCESS'):
            service.stop_one_service(node, (123, 'tick'), 30, evidence)
        authenticate.assert_not_called()
        command.assert_not_called()
        node._controller.cleanupRunFiles.assert_not_called()
        self.assertEqual(json.loads((evidence / 'shutdown-failure.json').read_bytes())['stage'], 'TOR_REFRESH_PROCESS')

    def test_shutdown_eof_without_exit_or_reaping_is_not_stop_success(self):
        for stage, events, visible in (('TOR_REFRESH_STOP_WAIT', [], False),
                                       ('TOR_REFRESH_STOP_REAP', [(55, service.select.POLLIN)], True)):
            evidence = self.state / stage
            evidence.mkdir(mode=0o700)
            node = SimpleNamespace(_controller=Mock())
            poller = Mock()
            poller.poll.return_value = events
            with patch.object(service.os, 'pidfd_open', return_value=55), \
                 patch.object(service.os, 'close'), \
                 patch.object(service, 'node_identity', return_value=(123, 'tick')), \
                 patch.object(service, 'shutdown_state', return_value={'state': 'Z' if visible else 'S', 'sigint_blocked': False}), \
                 patch.object(service, 'authenticated_control', return_value=MagicMock()), \
                 patch.object(service, 'control_reply', return_value=b''), \
                 patch.object(service.select, 'poll', return_value=poller), \
                 patch.object(service.Path, 'exists', return_value=visible), \
                 patch.object(service.time, 'monotonic', side_effect=[0, 16]), \
                 self.assertRaisesRegex(RuntimeError, stage):
                service.stop_one_service(node, (123, 'tick'), 30, evidence)
            node._controller.cleanupRunFiles.assert_not_called()
            retained = json.loads((evidence / 'shutdown-failure.json').read_bytes())
            self.assertEqual(retained['stage'], stage)
            self.assertEqual(retained['after']['state'], 'Z' if visible else 'S')


class FreshRepairSelectionTests(unittest.TestCase):
    """Synthetic public files only; never use a retained runtime or start Tor."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='cec-fresh-')
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.roots = tuple(self.base / name for name in ('c23t01', 'c23t02'))
        self.selection = self.base / 'selection.json'
        self.pin = self.base / 'repair.json'
        self.write(self.pin, {'synthetic': 'repair consumer validates evidence'})
        self.rows = []
        self.listeners = []
        self.addCleanup(lambda: [value.close() for value in self.listeners])
        for root in self.roots:
            root.mkdir(mode=0o700)
            (root / 't').mkdir(mode=0o700)
            self.write(root / 'fresh-origin.json', {
                'schema': 'cec-pndr-s23-fresh-tor-root-v1', 'profile': service.FRESH_PROFILE,
                'root': str(root), 'state': str(root / 't'), 'created_before_tor': True})
            self.write(root / 'mapping.json', {
                str(port): str(root / f'p{port}.sock') for port in service.PORTS})
            self.rows.append({'root': str(root), 'state': str(root / 't'),
                'backends_file': str(root / 'mapping.json'),
                'backends_sha256': self.digest(root / 'mapping.json'),
                'origin_file': str(root / 'fresh-origin.json'),
                'origin_sha256': self.digest(root / 'fresh-origin.json')})
        self.record = {'schema': 'cec-pndr-s23-fresh-tor-repair-selection-v1',
            'profile': service.FRESH_PROFILE, 'tor_repair_pin': str(self.pin),
            'tor_repair_pin_sha256': self.digest(self.pin),
            'repaired_tor_sha256': service.FRESH_TOR_SHA256,
            'mapping_generation': 1, 'config_generation': 3,
            'control_name': 'service-control-01', 'fixtures': self.rows}
        self.write(self.selection, self.record)
        self.stack = self.enterContext(ExitStack())
        for owner, name, value in ((service, 'FRESH_SELECTION', self.selection),
                (service, 'FRESH_ROOTS', self.roots), (service.tor, 'REPAIR_PIN', self.pin)):
            self.stack.enter_context(patch.object(owner, name, value))
        self.repair = self.stack.enter_context(patch.object(service.tor, 'repair_executable',
            return_value=self.base / service.FRESH_TOR_SHA256))

    @staticmethod
    def write(path, value):
        path.write_bytes((json.dumps(value, sort_keys=True) + '\n').encode())
        path.chmod(0o600)

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def arguments(self, index=0, prepare=True):
        root = self.roots[index]
        return dict(seconds=60 if prepare else 1800, prepare=prepare,
            control_name='service-control-01', mapping_generation=1, config_generation=3,
            state=root / 't', endpoints=root / 'mapping.json', fresh_selection=self.selection)

    def test_prepare_and_service_share_exact_state_and_only_existing_mounts(self):
        for root in self.roots:
            with self.subTest(root=root.name), \
                 patch.object(service.tor, 'namespace_command', side_effect=lambda *_: ['bwrap']) as namespace, \
                 patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
                for prepare in (True, False):
                    if not prepare:
                        for port in service.PORTS:
                            stream = socket.socket(socket.AF_UNIX)
                            stream.bind(str(root / f'p{port}.sock'))
                            (root / f'p{port}.sock').chmod(0o600)
                            stream.listen(1)
                            self.listeners.append(stream)
                    self.assertEqual(service.host(root / 't', root / 'mapping.json',
                        60 if prepare else 1800, prepare, config_generation=3,
                        fresh_selection=self.selection), 0)
                    namespace.assert_called_with(root / 't', self.pin)
                    command = run.call_args.args[0]
                    self.assertEqual(run.call_args.kwargs['timeout'], (60 if prepare else 1800) + 700)
                    self.assertNotIn('--fresh-repair-selection', command)
                    self.assertNotIn('--tor-repair-pin', command)
                    self.assertNotIn(str(self.selection), command)
                    self.assertNotIn(str(self.pin), command)
                    self.assertNotIn(str(root / 'fresh-origin.json'), command)
                    self.assertEqual('--fresh-publication-fence' in command, not prepare)
                    mounts = [command[i + 1:i + 3] for i, value in enumerate(command)
                              if value == '--ro-bind']
                    expected = [[str(Path(service.__file__).resolve()), '/cec_tor_service.py']]
                    if not prepare:
                        expected += [[str(root / f'p{port}.sock'), f'/backends/p{port}.sock']
                                     for port in service.PORTS]
                    self.assertEqual(mounts, expected)
        self.assertEqual(self.repair.call_count, 4)
        self.repair.assert_called_with(self.pin)

    def test_inside_retained_flags_and_nonexact_profiles_refuse_before_validation(self):
        variants = ({'inside_namespace': True}, {'tor_repair_pin': self.pin},
            {'runtime_config': self.base / 'retained.json'}, {'runtime_sha256': '0' * 64},
            {'seconds': 61}, {'seconds': True}, {'config_generation': 1},
            {'mapping_generation': 9}, {'mapping_generation': True},
            {'control_name': 'service-control-46'}, {'prepare': 1})
        for change in variants:
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_'):
                service.checked_lifetime(**(self.arguments() | change))
        self.repair.assert_not_called()

    def test_scope_cannot_borrow_retained_or_unknown_roots_or_alias_manifest(self):
        variants = ({'state': service.RETAINED_ROOT / 't'},
            {'state': self.base / 'c23t03/t'}, {'endpoints': self.roots[1] / 'mapping.json'},
            {'fresh_selection': self.base / 'other.json'}, {'state': None})
        for change in variants:
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_'):
                service.checked_lifetime(**(self.arguments() | change))
        self.selection.rename(self.base / 'actual.json')
        self.selection.symlink_to(self.base / 'actual.json')
        with self.assertRaisesRegex(RuntimeError, 'TOR_REPAIR_INPUT_PATH'):
            service.checked_lifetime(**self.arguments())
        self.repair.assert_not_called()

    def test_strict_schema_profile_root_numbers_and_binary_binding(self):
        variants = ({'extra': True}, {'profile': service.tor.REPAIR_PROFILE},
            {'mapping_generation': True}, {'config_generation': 4},
            {'repaired_tor_sha256': service.tor.EXECUTABLES['tor'][1]},
            {'tor_repair_pin': str(self.base / 'other.json')},
            {'tor_repair_pin_sha256': '0' * 64}, {'fixtures': list(reversed(self.rows))},
            {'fixtures': [self.rows[0]]},
            {'fixtures': [{**self.rows[0], 'root': str(service.RETAINED_ROOT)}, self.rows[1]]})
        for change in variants:
            self.write(self.selection, self.record | change)
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_'):
                service.checked_lifetime(**self.arguments())
        self.repair.assert_not_called()
        self.write(self.selection, self.record)
        self.repair.return_value = self.base / ('0' * 64)
        with self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_EXECUTABLE'):
            service.checked_lifetime(**self.arguments())

    def test_backend_origin_and_pin_tampering_refuse(self):
        for filename, expected in (('mapping.json', 'BACKENDS'), ('fresh-origin.json', 'ORIGIN')):
            path = self.roots[0] / filename
            original = path.read_bytes()
            path.write_bytes(original + b' ')
            with self.subTest(filename=filename), \
                 self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_' + expected):
                service.checked_lifetime(**self.arguments())
            path.write_bytes(original)
        self.pin.write_bytes(b'{"changed":true}\n')
        with self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_REPAIR_PIN'):
            service.checked_lifetime(**self.arguments())
        self.repair.assert_not_called()

    def test_pinned_mapping_cannot_mount_retained_or_other_fixture_sockets(self):
        path = self.roots[0] / 'mapping.json'
        original = json.loads(path.read_bytes())
        for socket_path in (service.RETAINED_ROOT / 'a/service.sock',
                            self.roots[1] / 'p81.sock', self.roots[0] / '../outside.sock'):
            self.write(path, original | {'81': str(socket_path)})
            self.rows[0]['backends_sha256'] = self.digest(path)
            self.write(self.selection, self.record)
            with self.subTest(socket_path=socket_path), \
                 self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_BACKENDS'):
                service.checked_lifetime(**self.arguments())
        self.repair.assert_not_called()

    def test_origin_claim_requires_literal_true_and_owner_only_immutable_input(self):
        path = self.roots[0] / 'fresh-origin.json'
        original = json.loads(path.read_bytes())
        self.write(path, original | {'created_before_tor': 1})
        self.rows[0]['origin_sha256'] = self.digest(path)
        self.write(self.selection, self.record)
        with self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_ORIGIN'):
            service.checked_lifetime(**self.arguments())
        self.write(path, original)
        self.rows[0]['origin_sha256'] = self.digest(path)
        self.write(self.selection, self.record)
        self.selection.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, 'TOR_FRESH_SELECTION_METADATA'):
            service.checked_lifetime(**self.arguments())
        self.repair.assert_not_called()

    def test_existing_repair_validator_failure_propagates_without_launch(self):
        self.repair.side_effect = RuntimeError('TOR_REPAIR_BUILD_PROVENANCE')
        with patch.object(service.tor, 'namespace_command') as namespace, \
             patch.object(service.subprocess, 'run') as run, \
             self.assertRaisesRegex(RuntimeError, 'TOR_REPAIR_BUILD_PROVENANCE'):
            service.host(self.roots[0] / 't', self.roots[0] / 'mapping.json',
                         60, True, config_generation=3, fresh_selection=self.selection)
        namespace.assert_not_called()
        run.assert_not_called()

    def test_default_and_retained_repair_refusals_unchanged(self):
        with patch.object(service.tor, 'namespace_command', return_value=['bwrap']) as namespace, \
             patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=0)):
            service.host(self.roots[0] / 't', self.roots[0] / 'mapping.json', 60, True)
            namespace.assert_called_once_with(self.roots[0] / 't', None)
        with self.assertRaisesRegex(RuntimeError, 'TOR_REPAIR_SERVICE_PROFILE'):
            service.host(self.roots[0] / 't', self.roots[0] / 'mapping.json',
                         1800, False, config_generation=3, tor_repair_pin=self.pin)
        self.repair.assert_not_called()



class ConfigureOnlyTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory(prefix='ctc-'))
        self.root = Path(self.directory)
        self.state = self.root / 't'
        self.state.mkdir(mode=0o700)
        self.origin = self.root / 'origin.json'
        GatedSelectionTests.write(self.origin, {
            'schema': 'cec-pndr-s23-gated-disposable-origin-v1',
            'root': str(self.root), 'created_before_tor': True})
        self.enterContext(patch.object(service.tor, 'GATED_FRESH_ROOT', self.root))

    def test_exact_fresh_configure_namespace_has_no_start_and_rejects_reentry(self):
        with patch.object(service.tor, 'namespace_command', return_value=['bwrap']) as namespace, \
             patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
            digest = GatedSelectionTests.digest(self.origin)
            self.assertEqual(service.tor.configure_fresh(self.state, digest), 0)
            namespace.assert_called_once_with(self.state, service.tor.REPAIR_PIN)
            command = run.call_args.args[0]
            self.assertEqual(command[-4:], ['--inside', '--gated-configure-only', '--origin-sha256', digest])
            self.assertNotIn('start', command)
            (self.state / 'retained').write_bytes(b'preserve')
            with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_CONFIGURE_NOT_FRESH'):
                service.tor.configure_fresh(self.state, digest)
            with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_CONFIGURE_SCOPE'):
                service.tor.configure_fresh(self.root, digest)
            self.assertEqual(run.call_count, 1)

    def test_shared_generator_initializes_configures_and_verifies_only(self):
        upstream = Path('/tools/chutney/networks/hs-v3-min')
        actual_read = Path.read_text
        calls = []
        def chutney(*args, **kwargs):
            calls.append(args)
            if args[0] == 'configure':
                for index, tag in enumerate('aaaarrrch'):
                    node = self.state / f'net/nodes/{index:03}{tag}'
                    node.mkdir(parents=True)
                    (node / 'torrc').write_text('Sandbox 1\nSocksPort 0\nHiddenServicePort 80 old\n')
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(Path, 'read_text', autospec=True, side_effect=lambda path, *args, **kwargs:
                'Authority.getN(4) + NonExitRelay.getN(3)' if path == upstream else actual_read(path, *args, **kwargs)), \
             patch.object(service.subprocess, 'run') as run:
            service.tor.configure(chutney)
        self.assertEqual([call[0] for call in calls], ['init', 'configure'])
        self.assertEqual(run.call_count, 9)
        self.assertTrue(all('--verify-config' in call.args[0] for call in run.call_args_list))
        self.assertTrue((self.state / 'reviewed-config.json').exists())
        self.assertFalse((self.state / 'backend.sock').exists())
        self.assertFalse((self.state / 'roundtrip.json').exists())

    def test_configure_only_inside_returns_before_backend_or_service_start(self):
        def connection(family, *_):
            self.assertIn(family, (socket.AF_INET, socket.AF_INET6))
            stream = MagicMock()
            stream.__enter__.return_value = stream
            stream.connect.side_effect = OSError('expected isolated egress denial')
            return stream
        with patch.object(service.tor, 'RUN', self.state), \
             patch.object(service.socket, 'if_nameindex', return_value=[(1, 'lo')]), \
             patch.object(Path, 'read_text', return_value='header\n'), \
             patch.object(Path, 'exists', return_value=False), \
             patch.object(service.socket, 'socket', side_effect=connection) as sockets, \
             patch.object(service.tor, 'fresh_origin') as origin, \
             patch.object(service.tor, 'configure') as configure, \
             patch.object(service.tor, 'roundtrip') as roundtrip:
            self.assertEqual(service.tor.inside(True, 'a' * 64), 0)
        origin.assert_called_once_with(Path('/gated-origin.json'), 'a' * 64)
        configure.assert_called_once()
        self.assertEqual(sockets.call_count, 2)
        roundtrip.assert_not_called()


class GatedSelectionTests(unittest.TestCase):
    """Disposable DATA fixtures; no retained reads, Tor processes or namespaces."""
    def setUp(self):
        import cec_s23_gated_tor as gate
        self.gate = gate
        self.directory = self.enterContext(tempfile.TemporaryDirectory(prefix='cgt-'))
        self.base = Path(self.directory)
        self.original = self.base / 'r'
        self.disposable = self.base / 'q'
        self.pin = self.base / 'repair.json'
        (self.base / 'scripts').mkdir()
        for name in gate.SOURCES:
            (self.base / name).write_bytes((Path(service.__file__).parent.parent / name).read_bytes())
        tool = self.base / '.local/tools/s23-acquisition/chutney/lib/chutney/main.py'
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b'synthetic reviewed tool source')
        self.enterContext(patch.object(gate, 'WORKSPACE', self.base))
        self.enterContext(patch.object(gate, 'TOOL_ALIASES', {}))
        self.enterContext(patch.object(gate, 'TOOL_SHA256', {
            'chutney/lib/chutney/main.py': self.digest(tool)}))
        self.write(self.pin, {'reviewed': 'synthetic'})
        self.profiles = {}
        self.records = {}
        for phase, root in (('observer', self.original), ('qualification', self.disposable)):
            root.mkdir(mode=0o700)
            state = root / 't'
            state.mkdir(mode=0o700)
            profile = {'selection': root / 'selection.json', 'root': root,
                'state': state, 'backends_file': root / 'mapping.json',
                'runtime_config': root / 'runtime.json', 'runtime_selection': root / 'origin.json',
                'control_name': 'gated-observe-01' if phase == 'observer' else 'gated-qualify-01',
                'mapping_generation': 9 if phase == 'observer' else 1,
                'service_mapping_generation': 8 if phase == 'observer' else 1,
                'full_starts': 1 if phase == 'observer' else 2}
            self.profiles[phase] = profile
            if phase == 'observer':
                mapping = {str(port): str(root / 'p' / role / 'm.sock')
                           for port, role in ((81, 'sa'), (82, 'ra'), (83, 'sb'), (84, 'rb'))}
                mapping.update({'85': str(root / 'a/v000/api.sock'), '86': str(root / 'u/public.sock')})
                selection = {'schema': 'cec-pndr-s23-executable-selection-v1',
                             'run': str(root / 'n'),
                             'reviewed_selection_file': 'runtime-selection-review-renewed-05.json'}
                self.write(profile['runtime_selection'], selection)
                runtime = {'schema': 'cec-pndr-s23-rescue-runtime-v1', 'root': str(root),
                    'run': str(root / 'n'), 'private_api_root': str(root / 'a'),
                    'tor_state': str(state), 'tor_backends_file': str(profile['backends_file']),
                    'mapping_generation': 9, 'service_mapping_generation': 8,
                    'runtime_selection': str(profile['runtime_selection']),
                    'runtime_selection_sha256': self.digest(profile['runtime_selection']),
                    'tor_repair_pin': str(self.pin), 'tor_repair_pin_sha256': self.digest(self.pin)}
            else:
                mapping = {str(port): str(root / 'p' / role / 'm.sock')
                           for port, role in ((81, 'sa'), (82, 'ra'), (83, 'sb'), (84, 'rb'))}
                mapping.update({'85': str(root / 'a/v000/api.sock'), '86': str(root / 'u/public.sock')})
                self.write(profile['runtime_selection'], {
                    'schema': 'cec-pndr-s23-gated-disposable-origin-v1',
                    'root': str(root), 'created_before_tor': True})
                runtime = {'schema': 'cec-pndr-s23-gated-disposable-runtime-v1',
                           'root': str(root), 'state': str(state),
                           'backends_file': str(profile['backends_file'])}
            self.write(profile['runtime_config'], runtime)
            self.write(profile['backends_file'], mapping)
            (state / ('service-backends-v9.json' if phase == 'observer' else
                      'service-backends.json')).write_bytes(profile['backends_file'].read_bytes())
            self.records[phase] = {'schema': 'cec-pndr-s23-gated-tor-selection-v1', 'phase': phase,
                **{name: str(profile[name]) for name in ('root', 'state', 'backends_file',
                   'runtime_config', 'runtime_selection')},
                **{name: profile[name] for name in ('control_name', 'mapping_generation',
                   'service_mapping_generation', 'full_starts')},
                'config_generation': 3, 'seconds': 1800, 'ports': [81, 83],
                'refresh_restarts_per_start': 1, 'tor_repair_pin': str(self.pin),
                'repaired_tor_sha256': gate.TOR_SHA256,
                **{name + '_sha256': self.digest(profile[field]) for name, field in
                   (('backends', 'backends_file'), ('runtime_config', 'runtime_config'),
                    ('runtime_selection', 'runtime_selection'))},
                'tor_repair_pin_sha256': self.digest(self.pin),
                'source_sha256': {name: self.digest(Path(service.__file__).parent.parent / name)
                                  for name in gate.SOURCES}}
            self.write(profile['selection'], self.records[phase])
        for name, value in (('ORIGINAL', self.original), ('DISPOSABLE', self.disposable),
                            ('REPAIR', self.pin), ('PROFILES', self.profiles)):
            self.enterContext(patch.object(gate, name, value))
        self.repair = self.enterContext(patch.object(service.tor, 'repair_executable',
            return_value=self.base / gate.TOR_SHA256))
        self.listeners = []
        self.addCleanup(lambda: [stream.close() for stream in self.listeners])

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value, sort_keys=True) + '\n')
        path.chmod(0o600)

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def admit(self, phase='observer'):
        profile = self.profiles[phase]
        return self.gate.admit(profile['selection'], self.digest(profile['selection']))

    def test_exact_profiles_bind_all_inputs_and_fixed_argument_types(self):
        for phase in self.profiles:
            profile = self.profiles[phase]
            record = self.admit(phase)
            args = dict(seconds=1800, prepare=False, control_name=profile['control_name'],
                mapping_generation=profile['mapping_generation'], config_generation=3,
                state=profile['state'], endpoints=profile['backends_file'])
            self.gate.arguments(record, **args)
            for change in ({'seconds': 1801}, {'seconds': True}, {'prepare': 0},
                    {'mapping_generation': True}, {'mapping_generation': 8},
                    {'config_generation': 2}, {'control_name': 'service-control-99'},
                    {'state': self.original}, {'endpoints': self.pin}):
                with self.subTest(phase=phase, change=change), self.assertRaisesRegex(
                        RuntimeError, 'TOR_GATED_ARGUMENTS'):
                    self.gate.arguments(record, **(args | change))

    def test_wrong_manifest_or_digest_cannot_enter_candidate(self):
        profile = self.profiles['observer']
        for path, digest in ((self.pin, self.digest(self.pin)),
                             (profile['selection'], '0' * 64), (None, None)):
            with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_'):
                self.gate.admit(path, digest)

    def test_changed_profile_source_mapping_runtime_and_binary_refuse(self):
        profile = self.profiles['observer']
        original = self.records['observer']
        for changes in ({'root': str(self.disposable)}, {'mapping_generation': 8},
                        {'service_mapping_generation': 9}, {'full_starts': 2},
                        {'full_starts': True}, {'ports': [81, 83, 85]}, {'ports': [81.0, 83]},
                        {'source_sha256': dict.fromkeys(self.gate.SOURCES, '0' * 64)},
                        {'backends_sha256': '0' * 64}, {'runtime_config_sha256': '0' * 64},
                        {'runtime_selection_sha256': '0' * 64}, {'tor_repair_pin_sha256': '0' * 64},
                        {'unknown_authority': True}):
            self.write(profile['selection'], original | changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, 'TOR_GATED_'):
                self.admit()
        self.write(profile['selection'], original)
        self.repair.return_value = self.base / ('0' * 64)
        with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_BINARY'):
            self.admit()

    def test_changed_retained_tool_source_refuses(self):
        tool = self.base / '.local/tools/s23-acquisition/chutney/lib/chutney/main.py'
        tool.write_bytes(b'changed tool source')
        with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_SOURCE'):
            self.admit()

    def financial_fixture(self, name):
        phase, index, work, protected, capture = self.gate.FINANCIAL[name]
        old = self.profiles['observer']
        profile = {**old, 'selection': self.original / f'{name}-selection.json',
                   'control_name': {'completion19': 'gated-complete-19',
                                    'receive20': 'gated-receive-20', 'cold21': 'gated-cold-21'}[name],
                   'authority_phase': phase, 'debit_index': index, 'workload_seconds': work,
                   'seconds': protected, 'outer_capture_seconds': capture,
                   'ports': list(service.PORTS)}
        self.profiles[name] = profile
        controller = self.base / 'controller.py'
        controller.write_bytes(b'synthetic reviewed controller source')
        authority_path = self.base / 'authority.json'
        self.enterContext(patch.object(self.gate, 'CONTROLLER', controller))
        self.enterContext(patch.object(self.gate, 'AUTHORITY', authority_path))
        selection = json.loads(profile['runtime_selection'].read_bytes())
        selection['reviewed_selection_file'] = 'runtime-selection-review-gated-completion-01.json'
        self.write(profile['runtime_selection'], selection)
        config = json.loads(profile['runtime_config'].read_bytes())
        config['runtime_selection_sha256'] = self.digest(profile['runtime_selection'])
        self.write(profile['runtime_config'], config)
        record = self.records['observer'] | {
            'phase': name, 'control_name': profile['control_name'], 'seconds': protected,
            'ports': list(service.PORTS), 'debit_index': index, 'workload_seconds': work,
            'outer_capture_seconds': capture, 'authority_file': str(authority_path),
            'controller_file': str(controller), 'controller_sha256': self.digest(controller),
            'candidate_sha256': 'c' * 64, 'execution_sources_sha256': 'd' * 64,
            'runtime_selection_sha256': self.digest(profile['runtime_selection']),
            'runtime_config_sha256': self.digest(profile['runtime_config'])}
        bindings = {key: record[key] for key in ('runtime_config_sha256',
            'runtime_selection_sha256', 'candidate_sha256', 'execution_sources_sha256')}
        admission = {'schema': 'cec-pndr-s23-gated-phase-admission-v1', 'phase': phase,
            'continuation_index': index, 'phase_limits_seconds': [work, protected, capture],
            'bindings': bindings, 'independent_review_resolved': True,
            'automatic_retry_authorized': False, 'payment_submissions_authorized': 0}
        encoded = (json.dumps(admission, sort_keys=True, separators=(',', ':')) + '\n').encode()
        authority = {'schema': 'cec-pndr-s23-gated-authority-v1',
            'selected_root': 'C/.local/CEC-PNDR/S23/attempt-01/rescue-01',
            'state': 'RUNNING', 'execution_authorized': True, 'phase': phase,
            'retained_continuations': {'maximum': 21, 'debited': index},
            'payment_submissions_authorized': 0, 'completion_invocations_maximum': 1,
            'bindings': bindings, 'events': [{} for _ in range(index - 17)] + [
                {'phase': phase, 'admission': admission, 'admission_sha256': hashlib.sha256(encoded).hexdigest(),
                 'result': None, 'result_sha256': None}]}
        self.write(authority_path, authority)
        record['authority_sha256'] = self.digest(authority_path)
        self.records[name] = record
        self.write(profile['selection'], record)
        return record, authority

    def test_financial_profiles_bind_reserved_phase_debit_controller_and_protected_bounds(self):
        for name in self.gate.FINANCIAL:
            with self.subTest(phase=name):
                record, authority = self.financial_fixture(name)
                self.assertEqual(self.admit(name), record)
                self.gate.financial_authority(authority, record)
                self.assertLessEqual(record['seconds'], service.RETAINED_SECONDS)
                self.assertEqual(record['seconds'], record['workload_seconds'] + 1260)
                self.assertEqual(record['full_starts'], 1)
                for changes in ({'phase': 'provider-observation'}, {'state': 'READY'},
                        {'execution_authorized': False}, {'completion_invocations_maximum': 2},
                        {'retained_continuations': {'maximum': 22, 'debited': record['debit_index']}},
                        {'retained_continuations': {'maximum': 21, 'debited': 18}},
                        {'bindings': authority['bindings'] | {'candidate_sha256': 'e' * 64}}):
                    with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_AUTHORITY'):
                        self.gate.financial_authority(authority | changes, record)
                changed = copy.deepcopy(authority)
                changed['events'][-1]['admission']['continuation_index'] += 1
                with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_AUTHORITY'):
                    self.gate.financial_authority(changed, record)
                changed = copy.deepcopy(authority)
                changed['events'][-1]['result'] = {'status': 'PASS'}
                with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_AUTHORITY'):
                    self.gate.financial_authority(changed, record)

    def test_namespace_rechecks_exact_sources_binary_and_all_data_pins(self):
        real_check = self.gate.checked_bytes
        def checked(path, maximum, digest=None, private=True):
            if str(path) == '/tools/tor-0.4.9.14/src/app/tor':
                self.assertEqual(digest, self.gate.TOR_SHA256)
                return b'synthetic already-pinned executable'
            return real_check(path, maximum, digest, private)
        profile = self.profiles['observer']
        with patch.object(self.gate, 'source_bytes') as source, \
             patch.object(self.gate, 'checked_bytes', side_effect=checked):
            record = self.gate.admit(profile['selection'], self.digest(profile['selection']), inside=True)
        self.assertEqual(record, self.records['observer'])
        self.assertEqual([call.args[0] for call in source.call_args_list],
            [Path('/' + Path(name).name) for name in self.gate.SOURCES] +
            [Path('/tools/chutney/lib/chutney/main.py')])
        self.repair.assert_not_called()

    def test_forged_runtime_labels_do_not_replace_exact_runtime_relations(self):
        profile = self.profiles['observer']
        config = json.loads(profile['runtime_config'].read_bytes())
        for changes in ({'root': str(self.disposable)}, {'mapping_generation': 8},
                        {'service_mapping_generation': 9}, {'runtime_selection_sha256': '0' * 64}):
            self.write(profile['runtime_config'], config | changes)
            self.write(profile['selection'], self.records['observer'] | {
                'runtime_config_sha256': self.digest(profile['runtime_config'])})
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, 'TOR_GATED_RUNTIME'):
                self.admit()

    def test_only_sender_sockets_are_mounted_and_no_lifetime_margin_is_added(self):
        for phase, profile in self.profiles.items():
            mapping = json.loads(profile['backends_file'].read_bytes())
            for port in (81, 83):
                path = Path(mapping[str(port)])
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                stream = socket.socket(socket.AF_UNIX)
                stream.bind(str(path))
                path.chmod(0o600)
                stream.listen(1)
                self.listeners.append(stream)
                if phase == 'qualification':
                    directory = service.endpoint_export(profile['root'], port)
                    directory.mkdir(mode=0o700, parents=True)
                    os.link(path, directory / 'm.sock')
            with patch.object(service.tor, 'namespace_command', return_value=['bwrap']), \
                 patch.object(service.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
                self.assertEqual(service.host(profile['state'], profile['backends_file'],
                    1800, False, profile['control_name'], profile['mapping_generation'], 3,
                    gated_selection=profile['selection'], gated_sha256=self.digest(profile['selection'])), 0)
            command = run.call_args.args[0]
            destinations = [command[index + 2] for index, value in enumerate(command) if value == '--ro-bind']
            for port in (81, 83):
                if phase == 'qualification':
                    self.assertIn(f'/backends/p{port}', destinations)
                    self.assertIn(f'p{port}/m.sock', command)
                    self.assertNotIn(mapping[str(port)], command)
                else:
                    self.assertIn(f'/backends/p{port}.sock', destinations)
            for port in (82, 84, 85, 86):
                self.assertNotIn(f'/backends/p{port}.sock', destinations)
            self.assertIn('--gated-deadline', command)
            self.assertLessEqual(run.call_args.kwargs['timeout'], 1800)
            self.assertNotIn('--fresh-publication-fence', command)

    def test_legacy_selection_mixing_refuses_before_namespace(self):
        profile = self.profiles['observer']
        with patch.object(service.tor, 'namespace_command') as namespace, \
             self.assertRaisesRegex(RuntimeError, 'TOR_GATED_PROFILE_CONFLICT'):
            service.host(profile['state'], profile['backends_file'], 1800, False,
                profile['control_name'], 9, 3, tor_repair_pin=self.pin,
                gated_selection=profile['selection'], gated_sha256=self.digest(profile['selection']))
        namespace.assert_not_called()

    def test_direct_gated_refresh_without_exact_candidate_refuses_before_any_launch(self):
        result = service.subprocess.run([sys.executable, '-B', service.__file__,
            '--start-fenced-service', '--seconds', '1', '--config-generation', '3',
            '--gated-refresh-control', 'gated-observe-01', '--refresh-evidence',
            '/run/s23/gated-observe-01/refresh-01'], capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('TOR_REFRESH_ARGUMENTS', result.stderr)

    def test_observer_outage_refuses_after_one_fence_and_qualification_resumes_once(self):
        for phase, profile in self.profiles.items():
            state = profile['state']
            control = state / profile['control_name']
            control.mkdir(mode=0o700)
            (state / 'client').mkdir(mode=0o700)
            stream = socket.socket(socket.AF_UNIX)
            stream.bind(str(state / 'client/socks'))
            self.listeners.append(stream)
            commands = []
            def run(command, **kwargs):
                commands.append(command)
                if not (control / '01.request').exists():
                    for index, action in enumerate(('OUTAGE', 'RESUME', 'STOP'), 1):
                        (control / f'{index:02}.request').write_bytes((action + '\n').encode())
                        (control / f'{index:02}.request').chmod(0o600)
                return SimpleNamespace(returncode=0)
            original_exists = Path.exists
            with self.subTest(phase=phase), ExitStack() as stack:
                for owner, name, value in ((service.tor, 'RUN', state),
                        (service, 'pinned_configuration', Mock()),
                        (service, 'retire_previous_namespace_pids', Mock()),
                        (service, 'preserve_stopped_start_logs', Mock())):
                    stack.enter_context(patch.object(owner, name, value))
                stack.enter_context(patch.object(service.socket, 'if_nameindex', return_value=[(1, 'lo')]))
                stack.enter_context(patch.object(service.Path, 'read_text', return_value='header\n'))
                stack.enter_context(patch.object(service.Path, 'exists', autospec=True,
                    side_effect=lambda path: False if path == Path('/etc/resolv.conf') else original_exists(path)))
                stack.enter_context(patch.object(service.subprocess, 'run', side_effect=run))
                args = (1800, False, profile['control_name'], 3, False, self.records[phase],
                        float(service.time.monotonic() + 1799),
                        (profile['selection'], self.digest(profile['selection'])))
                if phase == 'observer':
                    with self.assertRaisesRegex(RuntimeError, 'TOR_GATED_OBSERVER_TRANSITION'):
                        service.inside(*args)
                else:
                    self.assertEqual(service.inside(*args), 0)
            fences = [command for command in commands if '--start-fenced-service' in command]
            self.assertEqual(len(fences), profile['full_starts'])
            self.assertTrue(all('--gated-refresh-control' in command for command in fences))
            for command in fences:
                self.assertEqual(command[command.index('--gated-selection') + 1], str(profile['selection']))
                self.assertEqual(command[command.index('--gated-sha256') + 1], self.digest(profile['selection']))
            self.assertFalse(any('--restart-fresh-service' in command for command in commands))
            self.assertTrue((control / 'closed').exists())
            self.assertFalse((control / 'ready').exists())


if __name__ == '__main__':
    unittest.main()
