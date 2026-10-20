"""Public component controls; no Tor, native service or private runtime reads."""
import json
import hashlib
from pathlib import Path
import socket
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
        for mutation in ('valid', 'live', 'alias', 'permissions', 'archive'):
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
                if mutation == 'archive':
                    (control / 'start-01-logs').mkdir(mode=0o700)
                with patch.object(service.tor, 'RUN', root), \
                     patch.object(service.os, 'readlink', return_value='/tools/tor' if mutation == 'live' else '/usr/bin/python3'):
                    if mutation != 'valid':
                        with self.assertRaises(RuntimeError):
                            service.preserve_stopped_start_logs(control, 1)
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


if __name__ == '__main__':
    unittest.main()
