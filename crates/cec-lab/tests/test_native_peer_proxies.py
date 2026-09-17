"""Finite public topology fixtures and owned loopback listeners; no native run."""
import copy
import io
import os
import socket
import sys
import unittest
from unittest.mock import patch

import test_anchor_sync_config as A

lab = A.lab


class NativePeerProxies(unittest.TestCase):
    setUp = A.AnchorConfig.setUp
    fixture = A.AnchorConfig.fixture
    put = A.AnchorConfig.put
    expect = A.AnchorConfig.expect

    def proxy_fixture(self, listening=True):
        run, roster = self.fixture(4)
        sockets = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(32)]
        for stream in sockets:
            self.addCleanup(stream.close)
            stream.bind(('127.0.0.1', 0))
        if listening:
            for stream in sockets[20:]:
                stream.listen(4)
        choices = [stream.getsockname()[1] for stream in sockets]
        rows = lab.fresh_native_peer_proxies(4, choices)
        for index, item in enumerate(roster):
            item['engine_rpc'] = f'127.0.0.1:{choices[index * 5 + 2]}'
            item['engine_p2p'] = f'127.0.0.1:{choices[index * 5 + 3]}'
        generated = []
        for index, (native, operator) in enumerate(zip(roster, run.manifest['validators'])):
            name = native['operator_id']
            operator.update(engine_rpc=native['engine_rpc'],
                api_address=f'127.0.0.1:{choices[index * 5 + 1]}', abci_address=f'127.0.0.1:{choices[index * 5]}')
            validator = dict(native, api_listen_address=operator['api_address'], abci_listen_address=operator['abci_address'])
            self.put(run, operator['node_config'], lab.fresh_node_config(run.path, A.RUN_ID, validator, roster,
                A.LOCAL, A.GENESIS, A.CONFIG, []))
            self.put(run, f'validators/{name}/comet-home/config/config.toml', (
                f'[rpc]\nladdr="tcp://{native["engine_rpc"]}"\n[p2p]\nladdr="tcp://{native["engine_p2p"]}"\n'
                f'persistent_peers="{lab.native_persistent_peers(name, roster, rows)}"\n'
                'external_address=""\nseeds=""\npex=false\n').encode())
            generated.append({'operator_id': name, 'listen_multiaddress': f'/ip4/127.0.0.1/tcp/{choices[index * 5 + 4]}'})
        self.put(run, 'generated-public.json', {'validators': generated})
        self.put(run, 'RUN-SENTINEL.json', {'schema': 'cec-lab-run-v0', 'run_id': A.RUN_ID,
                                          'canonical_path': str(run.path), 'scope': 'public topology fixture'})
        run.manifest['sentinel_sha256'] = lab.digest(run.path / 'RUN-SENTINEL.json')
        run.manifest['native_peer_proxies'] = rows
        self.put(run, 'native-peer-proxies.json', lab.native_proxy_document(A.RUN_ID,
            run.manifest['sentinel_sha256'], rows))
        (run.path / 'manifest.json').write_bytes(lab.encoded(run.manifest))
        run.manifest_hash = lab.digest(run.path / 'manifest.json')
        mapping = {(row['source_operator'], row['target_operator']): stream.fileno()
                   for row, stream in zip(rows, sockets[20:])}
        return run, roster, choices, sockets, mapping

    def check_rows(self, rows, roster, choices):
        return lab.checked_native_peer_proxies(rows, roster, [f'127.0.0.1:{port}' for port in choices[:20]])

    def test_only_explicit_n4_adds_twelve_ports(self):
        for count in [1, 4, 16]:
            self.assertEqual(lab.native_proxy_port_count(count, False), count * 5)
        self.assertEqual(lab.native_proxy_port_count(4, True), 32)
        for count in [1, 3, 5, 16]:
            self.expect('NATIVE_PROXY_REQUIRES_FRESH_N4', lab.native_proxy_port_count, count, True)
        for count, enabled in [(True, True), (0, False), (17, False), (4, 1)]:
            self.expect('NATIVE_PROXY_CONFIGURATION', lab.native_proxy_port_count, count, enabled)

    def test_full_sorted_route_map_and_rpc_sources_stay_actual(self):
        run, roster, choices, _, _ = self.proxy_fixture()
        run.validate_anchor_sync()
        rows = run.manifest['native_peer_proxies']
        self.assertEqual(len(rows), 12)
        self.assertEqual([(item['source_operator'], item['target_operator']) for item in rows],
            [(f'v{source:03}', f'v{target:03}') for source in range(4) for target in range(4) if source != target])
        self.assertEqual(len({row['listen_address'] for row in rows}), 12)
        self.assertFalse({row['listen_address'] for row in rows} & {f'127.0.0.1:{port}' for port in choices[:20]})
        for operator in roster:
            config = lab.read_json(run.path / 'validators' / operator['operator_id'] / 'node.json')
            self.assertEqual(config['anchor_sync']['sources'], [{'node_id': item['engine_node_id'], 'rpc': item['engine_rpc']}
                for item in roster if item != operator])
            peers = lab.native_persistent_peers(operator['operator_id'], roster, rows)
            self.assertEqual(peers.split(','), [next(item['engine_node_id'] for item in roster
                if item['operator_id'] == row['target_operator']) + '@' + row['listen_address']
                for row in rows if row['source_operator'] == operator['operator_id']])

    def test_default_peer_config_stays_direct(self):
        _, roster, _, _, _ = self.proxy_fixture()
        self.assertEqual(lab.native_persistent_peers('v000', roster, None),
            ','.join(f'{item["engine_node_id"]}@{item["engine_p2p"]}' for item in roster[1:]))

    def test_allocator_rejects_duplicate_invalid_and_missing_ports(self):
        for ports in [list(range(20000, 20031)), [20000] * 32, list(range(20000, 20031)) + [0],
                      list(range(20000, 20031)) + [65536], list(range(20000, 20031)) + [True]]:
            self.expect('NATIVE_PROXY_PORT_ALLOCATION', lab.fresh_native_peer_proxies, 4, ports)
        ports = lab.choose_ports(32)
        self.assertEqual(len(ports), len(set(ports)))
        self.assertEqual(len(lab.fresh_native_peer_proxies(4, ports)), 12)

    def test_missing_duplicate_diagonal_unknown_and_unordered_routes_fail(self):
        run, roster, choices, _, _ = self.proxy_fixture()
        original = run.manifest['native_peer_proxies']
        for kind in ['missing', 'duplicate', 'diagonal', 'unknown', 'unordered']:
            rows = copy.deepcopy(original)
            if kind == 'missing': rows.pop()
            elif kind == 'duplicate': rows[1] = rows[0]
            elif kind == 'diagonal': rows[0]['target_operator'] = rows[0]['source_operator']
            elif kind == 'unknown': rows[0]['source_operator'] = 'v999'
            else: rows.reverse()
            self.expect('NATIVE_PROXY_ROUTE_CENSUS', self.check_rows, rows, roster, choices)
        rows = copy.deepcopy(original); rows[0]['extra'] = 'public'
        self.expect('NATIVE_PROXY_ROUTE_FIELDS', self.check_rows, rows, roster, choices)

    def test_address_collision_destination_and_loopback_bounds(self):
        run, roster, choices, _, _ = self.proxy_fixture()
        original = run.manifest['native_peer_proxies']
        for address in [f'127.0.0.1:{port}' for port in choices[:20]] + [original[1]['listen_address']]:
            rows = copy.deepcopy(original); rows[0]['listen_address'] = address
            self.expect('NATIVE_PROXY_PORT_COLLISION', self.check_rows, rows, roster, choices)
        for field in ['listen_address', 'target_address']:
            for value in ['localhost:1234', '0.0.0.0:1234', '192.0.2.1:1234', '127.0.0.2:1234',
                          '[::1]:1234', '127.0.0.1:0', '127.0.0.1:01234', '127.0.0.1:65536', 1234]:
                rows = copy.deepcopy(original); rows[0][field] = value
                self.expect('NATIVE_PROXY_LOOPBACK_ADDRESS', self.check_rows, rows, roster, choices)
        rows = copy.deepcopy(original); rows[0]['target_address'] = roster[0]['engine_p2p']
        self.expect('NATIVE_PROXY_TARGET_MISMATCH', self.check_rows, rows, roster, choices)

    def test_map_file_is_bound_to_sentinel_and_prebind_snapshot(self):
        run, _, _, _, _ = self.proxy_fixture()
        path = run.path / 'native-peer-proxies.json'; before = lab.digest(path)
        lab.frozen_native_proxy_map(run.path, A.RUN_ID, run.manifest['native_peer_proxies'], before)
        with path.open('ab') as stream: stream.write(b' ')
        self.expect('NATIVE_PROXY_PREBIND_MAP_CHANGED', lab.frozen_native_proxy_map,
                    run.path, A.RUN_ID, run.manifest['native_peer_proxies'], before)
        self.expect('NATIVE_PROXY_MAP_PIN', run.validate_anchor_sync)
        value = lab.read_json(path); value['sentinel_sha256'] = 'f' * 64
        self.put(run, 'native-peer-proxies.json', value)
        self.expect('NATIVE_PROXY_MAP_CONTEXT', run.validate_anchor_sync)

    def test_manifest_cannot_omit_proxy_map_or_hash_pin(self):
        run, _, _, _, _ = self.proxy_fixture()
        del run.manifest['native_peer_proxies']
        self.expect('NATIVE_PROXY_MANIFEST_REQUIRED', run.validate_anchor_sync)
        run, _, _, _, _ = self.proxy_fixture()
        del run.manifest['immutable_files_sha256']['native-peer-proxies.json']
        self.expect('NATIVE_PROXY_MAP_PIN', run.validate_anchor_sync)

    def test_native_persistent_routes_and_discovery_settings_are_exact(self):
        for field, replacement in [('persistent_peers', '""'), ('external_address', '"127.0.0.1:1234"'),
                                   ('seeds', '"unexpected"'), ('pex', 'true')]:
            run, _, _, _, _ = self.proxy_fixture()
            relative = 'validators/v000/comet-home/config/config.toml'
            content = (run.path / relative).read_text()
            changed = '\n'.join(field + '=' + replacement if line.startswith(field + '=') else line
                                for line in content.splitlines()) + '\n'
            self.put(run, relative, changed.encode())
            self.expect('NATIVE_PROXY_ENGINE_CONFIG', run.validate_anchor_sync)

    def test_ordinary_start_and_direct_spawn_need_owned_live_listeners(self):
        run, _, _, _, _ = self.proxy_fixture()
        with patch.object(run, 'processes', side_effect=AssertionError('no process observation')) as observed, \
             patch.object(lab.subprocess, 'Popen', side_effect=AssertionError('no child')) as child:
            self.expect('NATIVE_PROXY_HARNESS_LISTENERS_REQUIRED', run.start)
            self.expect('NATIVE_PROXY_HARNESS_LISTENERS_REQUIRED', run.spawn, run.manifest['validators'][0], 'node', [])
            observed.assert_not_called(); child.assert_not_called()

    def test_attach_requires_complete_live_listeners_and_preserves_files(self):
        run, _, _, _, mapping = self.proxy_fixture()
        before = {str(p.relative_to(run.path)): p.read_bytes() for p in run.path.rglob('*') if p.is_file()}
        bad = dict(mapping); bad.pop(next(iter(bad)))
        self.expect('NATIVE_PROXY_LISTENER_CENSUS', run.attach_native_peer_proxies, bad)
        lab.Run.attach_native_peer_proxies(run, mapping)
        # Profile qualification has its independent new component suite; this
        # synthetic test continues to exercise actual listener ownership only.
        with patch.object(run, 'require_active_profile') as profile:
            run.require_reference_signing()
            profile.assert_called_once_with()
        self.expect('NATIVE_PROXY_ALREADY_ATTACHED', run.attach_native_peer_proxies, mapping)
        self.assertEqual(before, {str(p.relative_to(run.path)): p.read_bytes() for p in run.path.rglob('*') if p.is_file()})

    def test_nonlistening_wrong_endpoint_and_foreign_owner_are_refused(self):
        run, _, _, sockets, mapping = self.proxy_fixture(False)
        self.expect('NATIVE_PROXY_LISTENER_REQUIRED', run.attach_native_peer_proxies, mapping)
        for stream in sockets[20:]: stream.listen(4)
        bad = dict(mapping); keys = list(bad); bad[keys[0]] = bad[keys[1]]
        self.expect('NATIVE_PROXY_LISTENER_ADDRESS', run.attach_native_peer_proxies, bad)
        run.attach_native_peer_proxies(mapping)
        with patch.object(lab.os, 'getpid', return_value=os.getpid() + 1):
            self.expect('NATIVE_PROXY_RUN_IDENTITY', run.require_native_peer_proxy_listeners)

    def test_closed_listener_and_reused_descriptor_are_refused(self):
        run, _, _, sockets, mapping = self.proxy_fixture()
        run.attach_native_peer_proxies(mapping)
        old = sockets[20]; descriptor = old.fileno(); address = old.getsockname(); old.close()
        self.expect('NATIVE_PROXY_LISTENER_UNAVAILABLE', run.require_native_peer_proxy_listeners)
        replacement = socket.socket(socket.AF_INET, socket.SOCK_STREAM); self.addCleanup(replacement.close)
        replacement.bind(address); replacement.listen(4)
        if replacement.fileno() != descriptor:
            os.dup2(replacement.fileno(), descriptor); self.addCleanup(os.close, descriptor)
        self.expect('NATIVE_PROXY_LISTENER_REPLACED', run.require_native_peer_proxy_listeners)

    def test_changed_run_identity_after_attachment_is_refused(self):
        run, _, _, _, mapping = self.proxy_fixture(); run.attach_native_peer_proxies(mapping)
        with (run.path / 'manifest.json').open('ab') as stream: stream.write(b' ')
        self.expect('NATIVE_PROXY_RUN_IDENTITY', run.require_native_peer_proxy_listeners)

    def test_flag_is_rejected_outside_init_without_loading_a_run(self):
        with patch.object(sys, 'argv', ['cec-lab', 'start', '--run-dir', 'unused', '--native-peer-proxies']), \
             patch.object(lab, 'Run', side_effect=AssertionError('no run may load')) as load, \
             patch('sys.stderr', new_callable=io.StringIO) as output:
            self.assertEqual(lab.main(), 1)
            self.assertIn('NATIVE_PROXY_SELECTION_REQUIRES_FRESH_INIT', output.getvalue())
            load.assert_not_called()


if __name__ == '__main__':
    unittest.main()
