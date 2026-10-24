#!/usr/bin/env python3
"""Fixed public component fixtures. No CEC keys, netns or child execution.

Root must run this only under the reviewed RAM-only wrapper. Process operations
below are mocked at their syscall boundary. One bounded loopback byte fixture
uses a public protocol stub, not a native node or native/proof success claim.
"""
from __future__ import annotations

import copy
import base64
import contextlib
import errno
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


CF = module('checkpoint_fixture_smoke', HERE.parent / 'crates/cec-lab/tests/checkpoint_fixture.py')
S = module('native_namespace_smoke_tested', HERE / 'ironwood-native-namespace-smoke.py')
R = module('native_namespace_smoke_routes', HERE / 'cec-net-routing.py')
T = module('native_namespace_smoke_topology', HERE / 'cec-net-topology.py')

# Historical field names were captured from fresh native-cec-01. The current
# capacity field and source binding are requalified against the exact reviewed
# Rust producer below. Fixture values remain public synthetic data; this component
# test does not claim native generation or verification.
GENERATOR_SOURCE_SHA256 = 'c8c2f3047760479eb9a0bce8c68623f59d847f1e89aadab93f2f617220267281'
GENERATED_PUBLIC_FIELDS = {'chain_id', 'config_hash_hex', 'genesis_hash_hex', 'genesis_root_hex',
                           'genesis_state_hash_hex', 'issued_atomic', 'mode', 'network_id_hex',
                           'profile_id_hex', 'schema', 'tree_size', 'validators', 'wallet_names', 'capacity'}
VALIDATION_PUBLIC_FIELDS = {'config_hash_hex', 'genesis_state_hash_hex', 'status', 'validators'}
# Independently derived from locked v0_38 Response.Info and the qualified
# CecApplication producer. Fields3/4 are genuinely omitted at zero. Hash is a
# public synthetic32-byte value; this is not a captured native response.
PUBLIC_INFO_FRAME = b'\x3d\x22\x3b\x0a\x10cec-v0-reference\x12\x050.1.0\x2a\x20' + b'\xaa' * 32


def public_varint(value):
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def public_info_frame(inner):
    response = b'\x22' + public_varint(len(inner)) + inner
    return public_varint(len(response)) + response


def fixtures():
    profile = {'schema': 'cec-lab-profile-identity-v1', 'profile_name': 'CEC-IRONWOOD-V3',
               'profile_id_hex': 'aa' * 32, 'artifact_sha256': {name: 'bb' * 32 for name in S.PROFILE_FILES},
               'driver_sha256': S.PINS['cec-lab']}
    manifest = {'validators': [], 'mode': 'cec', 'profile_id_hex': profile['profile_id_hex'],
                'binaries': {'node': {'sha256': 'cc' * 32}}, 'config_hash_hex': 'dd' * 32}
    generated = {'schema': 'cec-lab-generated-v0', 'mode': 'cec', 'network_id_hex': '01' * 32,
                 'config_hash_hex': manifest['config_hash_hex'], 'profile_id_hex': profile['profile_id_hex'],
                 'genesis_hash_hex': '02' * 32, 'genesis_state_hash_hex': 'aa' * 32,
                 'genesis_root_hex': '03' * 32, 'issued_atomic': '100', 'validators': [],
                 'wallet_names': ['public-alice'], 'chain_id': 'public-component-fixture', 'tree_size': 2, 'capacity': {}}
    original, descriptor, configs, native = {'validators': []}, {'mode': 'cec', 'profile_id_hex': profile['profile_id_hex'], 'roster': []}, {}, {}
    for index, name in enumerate(S.VALIDATORS):
        port = 24000 + index * 5
        row = {'operator_id': name, 'engine_node_id': f'{index + 1:040x}',
               'engine_rpc': f'127.0.0.1:{port + 2}', 'api_address': f'127.0.0.1:{port + 3}',
               'abci_address': f'127.0.0.1:{port + 4}'}
        member = {'operator_id': name, 'libp2p_peer_id': '12D3KooW' + ('ABCD'[index] * 32),
                  'listen_multiaddress': f'/ip4/127.0.0.1/tcp/{port}',
                  'cec_public_key_hex': f'{index + 16:064x}', 'comet_public_key_hex': f'{index + 32:064x}',
                  'api_listen_address': row['api_address'], 'abci_listen_address': row['abci_address']}
        manifest['validators'].append(row)
        generated['validators'].append(member)
        original['validators'].append({**member, 'engine_node_id': row['engine_node_id']})
        descriptor['roster'].append({'transport_peer_id': member['libp2p_peer_id'],
                                    'cec_public_key_hex': member['cec_public_key_hex'],
                                    'comet_public_key_hex': member['comet_public_key_hex']})
        configs[name] = {'engine_node_id': row['engine_node_id'], 'engine_rpc': row['engine_rpc'],
                         'api_address': row['api_address'], 'abci_address': row['abci_address'], 'anchor_sync': {}}
        native[name] = {'proxy_app': 'tcp://' + row['abci_address'], 'rpc': {'laddr': 'tcp://' + row['engine_rpc']},
                        'p2p': {'laddr': f'tcp://127.0.0.1:{port + 1}', 'persistent_peers': '', 'external_address': '',
                                'seeds': '', 'pex': False, 'addr_book_strict': False, 'allow_duplicate_ip': True}}
    for row in manifest['validators']:
        name = row['operator_id']
        configs[name]['routes'] = [{'peer_id': item['libp2p_peer_id'], 'address': item['listen_multiaddress']}
                                   for item in generated['validators']]
        configs[name]['anchor_sync']['sources'] = [{'node_id': other['engine_node_id'], 'rpc': other['engine_rpc']}
                                                   for other in manifest['validators'] if other != row]
        native[name]['p2p']['persistent_peers'] = ','.join(other['engine_node_id'] + '@' + native[other['operator_id']]['p2p']['laddr'][6:]
                                                          for other in manifest['validators'] if other != row)
    value = {'schema': 'cec-ironwood-namespace-smoke-input-v1', 'run': '/public/never-used', 'run_id': '11' * 16,
             'manifest_sha256': '22' * 32, 'sentinel_sha256': '33' * 32, 'generated_public_sha256': '44' * 32,
             'profile_identity': profile, 'config_hash_hex': manifest['config_hash_hex'],
             'engine_genesis_sha256': '55' * 32, 'mode': 'cec',
             'binary_sha256': {name: '66' * 32 for name in S.BINARY_NAMES},
             'route_plan': '/public/never-used/namespace-routes.json', 'route_plan_sha256': '77' * 32,
             'build_freeze': {'path': '/public/never-used/build.json', 'sha256': '88' * 32},
             'tool_images': {name: {'path': '/public/never-used/' + name, 'sha256': '99' * 32, 'bytes': 8}
                             for name in ('python', 'unshare', 'ip', 'ethtool')},
             'source_sha256': {**S.PINS, S.SELF.name: 'ee' * 32}, 'cpus': [16, 17, 18, 19]}
    value['binary_sha256'].update(engine=S.ORIGINAL_ENGINE, engine_guard=S.GUARD, driver=S.PINS['cec-lab'],
                                  artifact_helper=S.PINS['cec_artifacts.py'])
    context = {'run_id': value['run_id'], 'manifest_sha256': value['manifest_sha256'],
               'generated_public_sha256': value['generated_public_sha256'], 'config_sha256': value['config_hash_hex'],
               'engine_genesis_sha256': value['engine_genesis_sha256'], 'mode': value['mode']}
    roster = S.derive_roster(manifest, generated, original, descriptor, configs, native)
    limits = {'live_pairs_per_forwarder': 64, 'pending_bytes_per_direction': 65536,
              'accept_attempts_per_forwarder': 4096, 'forwarded_bytes_per_forwarder': 1024**3}
    return value, manifest, generated, original, descriptor, configs, native, R.build_route_plan(context, roster, limits)


class NamespaceSmokeComponents(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='cec-public-namespace-components-')
        self.directory = Path(self.temporary.name)
        self.directory.chmod(0o700)
        self.original_globals = {name: getattr(S, name) for name in ('MODULES', 'OWNED', 'DIRECTORY', 'PLAN', 'STOP',
                                                                    'CLEANING', 'CLEANUP_UNTIL_NS', 'AUXILIARY',
                                                                    'READINESS_EVIDENCE_FAILURES', 'RUN')}
        S.MODULES = {'cec-net-routing.py': R}
        S.OWNED, S.DIRECTORY, S.STOP, S.CLEANING = [], self.directory, False, False
        S.CLEANUP_UNTIL_NS, S.AUXILIARY = None, False
        S.READINESS_EVIDENCE_FAILURES = []
        S.RUN = None
        S.PLAN = {'clock': {'boot_id': 'public-fixture'}, 'work_deadline_ns': 1000 * 10**9,
                  'stop_deadline_ns': 1045 * 10**9, 'resources': {'cgroup': '/public-never-used'}}
        self.fx = fixtures()

    def tearDown(self):
        for item in S.OWNED:
            for field in ('stdout', 'stderr'):
                stream = item.get(field)
                if stream is not None:
                    stream.close()
        for name, value in self.original_globals.items():
            setattr(S, name, value)
        self.temporary.cleanup()

    def failure(self, code, function, *arguments):
        with self.assertRaisesRegex(S.Failure, '^' + code + '$'):
            function(*arguments)

    def join(self, fx=None):
        return S.route_join(*(self.fx if fx is None else fx))

    def test_full_68_routes_and_exact_four_node_join(self):
        plan = self.join()
        self.assertEqual(len(plan['routes']), 68)
        self.assertEqual([sum(row['namespace'] == role for row in plan['routes']) for role in S.ROLES], [14, 14, 14, 14, 12])
        self.assertEqual(sum(row['direction'] == 'ingress' for row in plan['routes']), 20)
        self.assertEqual(plan['maximum_pending_userspace_bytes'], 40 * 1024**2)
        self.assertFalse(plan['separate_native_fault_proxy'])

    def test_missing_or_changed_cec_peer_map_refused(self):
        for replacement in ([], [{'peer_id': 'untrusted', 'address': '/ip4/127.0.0.1/tcp/1'}]):
            fx = copy.deepcopy(self.fx)
            fx[5]['v002']['routes'] = replacement
            self.failure('PEER_IDENTITY_OR_ROUTES', self.join, fx)

    def test_native_peer_identity_and_fixed_options_refused(self):
        fx = copy.deepcopy(self.fx)
        fx[6]['v001']['p2p']['persistent_peers'] = fx[6]['v001']['p2p']['persistent_peers'].replace('0001@', 'ffff@')
        self.failure('NATIVE_COMPLETE_PERSISTENT_PEERS', self.join, fx)
        for field, bad in (('pex', True), ('addr_book_strict', True), ('allow_duplicate_ip', False), ('pex', 0)):
            fx = copy.deepcopy(self.fx)
            fx[6]['v000']['p2p'][field] = bad
            self.failure('NATIVE_FIXED_PEER_POLICY', self.join, fx)

    def test_missing_foreign_rpc_and_self_source_refused(self):
        for sources in ([], [{'node_id': self.fx[1]['validators'][0]['engine_node_id'], 'rpc': '127.0.0.1:24002'}]):
            fx = copy.deepcopy(self.fx)
            fx[5]['v000']['anchor_sync']['sources'] = sources
            self.failure('COMPLETE_NATIVE_RPC_SOURCES', self.join, fx)

    def test_native_abci_cannot_be_a_foreign_front_address(self):
        fx = copy.deepcopy(self.fx)
        fx[6]['v000']['proxy_app'] = 'tcp://' + fx[1]['validators'][1]['abci_address']
        self.failure('NATIVE_LOCAL_ENDPOINT_JOIN', self.join, fx)

    def test_generated_public_is_not_invented_native_id_authority(self):
        self.assertNotIn('engine_node_id', self.fx[2]['validators'][0])
        fx = copy.deepcopy(self.fx)
        fx[3]['validators'][0]['engine_node_id'] = 'ff' * 20
        self.failure('PEER_IDENTITY_OR_ROUTES', self.join, fx)
        fx = copy.deepcopy(self.fx)
        fx[4]['roster'].reverse()
        self.failure('DESCRIPTOR_MEMBER', self.join, fx)

    def test_captured_public_field_census_matches_exact_rust_producer(self):
        path = HERE.parent / 'crates/cec-lab/src/lib.rs'
        with path.open('rb') as source:
            raw = source.read(1024 * 1024 + 1)
        self.assertLessEqual(len(raw), 1024 * 1024)
        self.assertEqual(S.sha(raw), GENERATOR_SOURCE_SHA256)
        text = raw.decode('utf-8')
        public = text.split('let public = json!(', 1)[1].split('json_new(&run.join("generated-public.json")', 1)[0]
        validation = text.split('pub fn validate_run(', 1)[1].split('pub fn replay(', 1)[0]
        fields = lambda value: set(re.findall(r'"([a-z_]+)"\s*:', value))
        # Capacity is a nested public aggregate; this census checks the outer
        # producer fields separately from its actual structural-size reporting.
        self.assertEqual(fields(public.split('"capacity":', 1)[0]) | {'capacity'}, GENERATED_PUBLIC_FIELDS)
        self.assertEqual(fields(validation), VALIDATION_PUBLIC_FIELDS)
        self.assertEqual(set(self.fx[2]), GENERATED_PUBLIC_FIELDS)
        self.assertNotIn('state_hash_hex', self.fx[2])

    def test_fresh_run_joins_captured_validate_schema_to_generated_genesis(self):
        value, manifest, generated = copy.deepcopy(self.fx[:3])
        value['sentinel_sha256'] = S.sha(b'public-sentinel')
        manifest.update(run_id=value['run_id'], engine_genesis_sha256=value['engine_genesis_sha256'],
                        binaries={name: {'sha256': expected} for name, expected in value['binary_sha256'].items()},
                        immutable_files_sha256={'engine-genesis.json': value['engine_genesis_sha256'],
                                                'engine-guard-candidate.json': S.CANDIDATE})
        run = types.SimpleNamespace(path=self.directory, manifest=manifest, manifest_hash=value['manifest_sha256'],
                                    processes=Mock(return_value=[]), require_reference_signing=Mock(),
                                    native_preflight=Mock(return_value={'height': 0, 'round': 0, 'step': 0}),
                                    guard_path=Mock(return_value=self.directory / 'public-guard.json'),
                                    binary=Mock(return_value='/public/generator-never-executed'))
        guard = {'engine_may_have_signed': False, 'event': 'fresh_native_identity'}
        S.MODULES['cec-lab'] = types.SimpleNamespace(read_json=Mock(return_value=guard))
        S.PLAN['input'] = value
        validated = {'status': 'VALIDATED', 'validators': 4, 'config_hash_hex': value['config_hash_hex'],
                     'genesis_state_hash_hex': generated['genesis_state_hash_hex']}
        self.assertEqual(set(validated), VALIDATION_PUBLIC_FIELDS)
        with patch.object(S, 'read', return_value=b'public-sentinel'), \
             patch.object(S, 'immutable_json', return_value=generated), \
             patch.object(S, 'command', return_value=(json.dumps(validated).encode(), b'')) as command:
            S.fresh_run(run)
            command.assert_called_once_with('native-genesis-validate',
                ['/public/generator-never-executed', '__validate', str(self.directory)],
                value['binary_sha256']['generator'], 120)
            for key, bad in (('genesis_state_hash_hex', 'ff' * 32), ('config_hash_hex', 'ee' * 32), ('validators', 3)):
                changed = dict(validated); changed[key] = bad
                command.return_value = (json.dumps(changed).encode(), b'')
                self.failure('GENUINE_GENESIS_VALIDATION_RESULT', S.fresh_run, run)

    def test_sidecar_missing_route_wrong_mode_or_fault_proxy_refused(self):
        fx = copy.deepcopy(self.fx)
        fx[-1]['routes'].pop()
        self.failure('COMPLETE_IMMUTABLE_ROUTE_JOIN', self.join, fx)
        fx = copy.deepcopy(self.fx)
        fx[-1]['context']['mode'] = 'bft-control'
        self.failure('COMPLETE_IMMUTABLE_ROUTE_JOIN', self.join, fx)
        fx = copy.deepcopy(self.fx)
        fx[1]['native_peer_proxies'] = []
        self.failure('FAULT_PROXY_NOT_THIS_TOPOLOGY', self.join, fx)

    def test_old_or_partial_compiled_profile_refused(self):
        profile = self.fx[0]['profile_identity']
        S.profile_shape(profile, profile['artifact_sha256'], S.PINS['cec-lab'])
        for field, bad in (('profile_name', 'CEC-ORCHARD-FIXED-V2'), ('driver_sha256', '00' * 32),
                           ('schema', 'old'), ('profile_id_hex', 'private-canary')):
            changed = copy.deepcopy(profile)
            changed[field] = bad
            self.failure('COMPILED_PROFILE_CONTEXT', S.profile_shape, changed, profile['artifact_sha256'], S.PINS['cec-lab'])
        changed = copy.deepcopy(profile)
        changed['artifact_sha256'].pop('verification-key.bin')
        self.failure('COMPILED_PROFILE_CONTEXT', S.profile_shape, changed, profile['artifact_sha256'], S.PINS['cec-lab'])

    def test_input_unknown_fields_old_candidate_and_cpu_bool_refused(self):
        S.input_shape(self.fx[0])
        value = copy.deepcopy(self.fx[0]); value['canary'] = 'never-export'
        self.failure('INPUT_FIELDS', S.input_shape, value)
        value = copy.deepcopy(self.fx[0]); value['binary_sha256']['engine_guard'] = '00' * 32
        self.failure('INPUT_NATIVE_AUTHORITY', S.input_shape, value)
        value = copy.deepcopy(self.fx[0]); value['binary_sha256']['artifact_helper'] = '00' * 32
        self.failure('INPUT_ARTIFACT_HELPER_PIN', S.input_shape, value)
        value = copy.deepcopy(self.fx[0]); value['cpus'] = [True]
        self.failure('CPU_INPUT', S.input_shape, value)
        value = copy.deepcopy(self.fx[0]); value['source_sha256']['cec-lab'] = '00' * 32
        self.failure('INPUT_SOURCE_CENSUS', S.input_shape, value)

    def health(self):
        profile = self.fx[0]['profile_identity']
        return {'config_hash_hex': self.fx[1]['config_hash_hex'], 'profile_id_hex': profile['profile_id_hex'],
                'ready': True, 'signing_halted': False, 'height': 2, 'reserve_count': 0, 'backlog': 0,
                'version_hashes': {'node_binary_sha256': self.fx[1]['binaries']['node']['sha256'],
                                   'cargo_lock_sha256': profile['artifact_sha256']['Cargo.lock'],
                                   'crypto_profile_sha256': profile['artifact_sha256']['crypto-profile.json'],
                                   'crypto_lock_sha256': profile['artifact_sha256']['crypto-lock.json']}}

    def test_health_actual_image_context_and_ready_state(self):
        value = self.health()
        self.assertTrue(S.health_context(value, self.fx[1], self.fx[0]['profile_identity']))
        value['ready'] = False
        self.assertFalse(S.health_context(value, self.fx[1], self.fx[0]['profile_identity']))
        value['version_hashes']['node_binary_sha256'] = '00' * 32
        self.failure('HEALTH_IMAGE_OR_PROFILE', S.health_context, value, self.fx[1], self.fx[0]['profile_identity'])
        value = self.health(); value['config_hash_hex'] = '00' * 32
        self.failure('HEALTH_CONTEXT', S.health_context, value, self.fx[1], self.fx[0]['profile_identity'])

    def replay(self):
        summary = {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 2, 'state_hash_hex': 'aa' * 32,
                   'root_hex': 'bb' * 32, 'tree_size': 4, 'spent_count': 2, 'issued_atomic': '100',
                   'burned_atomic': '0', 'native_tip_hex': 'cc' * 32, 'verified_blocks': 2,
                   'engine_genesis_sha256': self.fx[0]['engine_genesis_sha256']}
        checkpoint = CF.checkpoint(2,metadata=CF.replay('a','b',4,'c'))
        return summary, checkpoint

    def test_signed_h2_requires_full_replay_and_matching_native_state(self):
        summary, checkpoint = self.replay()
        for field, bad in (('status', 'FRAME_ONLY'), ('height', 1), ('verified_blocks', True),
                           ('engine_genesis_sha256', '00' * 32)):
            changed = dict(summary); changed[field] = bad
            self.failure('SIGNED_H2_REPLAY_SCOPE', S.replay_summary, changed, checkpoint, summary['engine_genesis_sha256'])
        changed = checkpoint._replace(replay=checkpoint.replay._replace(root=bytes.fromhex('ff'*32)))
        self.failure('SIGNED_H2_NODE_DISAGREEMENT', S.replay_summary, summary, changed, summary['engine_genesis_sha256'])
        changed = checkpoint._replace(replay=checkpoint.replay._replace(engine_block_hash=bytes.fromhex('ff'*32)))
        self.failure('SIGNED_H2_NATIVE_ID', S.replay_summary, summary, changed, summary['engine_genesis_sha256'])

    def test_public_replay_projection_omits_amounts_spends_and_tree_size(self):
        summary, checkpoint = self.replay()
        projection = S.replay_summary(summary, checkpoint, summary['engine_genesis_sha256'])
        self.assertEqual(set(projection), {'status', 'height', 'verified_blocks', 'state_hash_hex', 'root_hex',
                                          'native_tip_hex', 'engine_genesis_sha256'})
        self.assertNotIn('issued_atomic', projection)
        self.assertNotIn('spent_count', projection)

    def test_fixed_tools_forbid_host_routes_firewall_and_wrong_target(self):
        for role, arguments in (('client', ['ip', 'route', 'add', 'default', 'via', '172.28.99.1']),
                                 ('v000', ['ip', 'link', 'set', 'lo', 'down']),
                                 ('bridge', ['ip', 'address', 'add', '172.28.99.1/24', 'dev', 'br0']),
                                 ('client', ['iptables', '-F'])):
            with self.assertRaises(S.Failure):
                S.validate_tool(role, arguments)
        targets = {role: {'pid': 200 + index} for index, role in enumerate(S.ROLES)}
        S.validate_tool('bridge', ['ip', 'link', 'set', 'p4', 'netns', '204'], targets)
        self.failure('FIXED_MOVE_OWNED_TARGET', S.validate_tool, 'bridge',
                     ['ip', 'link', 'set', 'p4', 'netns', '1'], targets)

    def test_offload_fixed_interface_headers_preserve_native_features(self):
        self.assertEqual(S.sha((HERE / 'cec-net-topology.py').read_bytes()), S.PINS['cec-net-topology.py'])
        S.MODULES['cec-net-topology.py'] = T
        body = 'rx-checksumming: on\n\tgeneric-receive-offload: off [fixed]\n'
        for role in ('v000', 'client', 'bridge'):
            names = [f'b{i}' for i in range(5)] if role == 'bridge' else ['eth0']
            def reply(observed_role, *arguments):
                S.validate_tool(observed_role, list(arguments))
                return (f'Features for {arguments[2]}:\n' + body).encode('ascii')
            with self.subTest(role=role), patch.object(S, 'tool', side_effect=reply) as query, \
                 patch.object(T, 'parse_offloads', wraps=T.parse_offloads) as parser:
                result = S.offloads(role)
                self.assertEqual([row.args for row in query.call_args_list],
                                 [(role, 'ethtool', '-k', name) for name in names])
                self.assertEqual(set(result), set(names))
                self.assertEqual([row.args for row in parser.call_args_list],
                                 [('Features for eth0:\n' + body,)] * len(names))
                for observed in result.values():
                    self.assertEqual(observed, {'rx-checksumming': {'enabled': True, 'fixed': False},
                                                'generic-receive-offload': {'enabled': False, 'fixed': True}})

    def test_offload_wrong_interface_header_rejected_before_parser(self):
        S.MODULES['cec-net-topology.py'] = T
        for role, header in (('bridge', 'Features for eth0:\n'), ('v000', 'Features for b0:\n'),
                             ('bridge', 'Features for b1:\n'), ('bridge', 'Features for b0:\r\n'),
                             ('client', 'Features for eth0-extra:\n')):
            with self.subTest(role=role, header=header), \
                 patch.object(S, 'tool', return_value=(header + 'rx-checksumming: on\n').encode()) as query, \
                 patch.object(T, 'parse_offloads', wraps=T.parse_offloads) as parser:
                self.failure('OFFLOAD_INTERFACE_HEADER', S.offloads, role)
                query.assert_called_once_with(role, 'ethtool', '-k', 'b0' if role == 'bridge' else 'eth0')
                parser.assert_not_called()

    def test_offload_feature_body_validation_remains_strict(self):
        S.MODULES['cec-net-topology.py'] = T
        for body, code in (('rx-checksumming: on\nrx-checksumming: off\n', 'OFFLOAD_DUPLICATE'),
                           ('rx-checksumming: unknown\n', 'OFFLOAD_SHAPE'), ('', 'OFFLOAD_EMPTY')):
            with self.subTest(code=code), patch.object(S, 'tool', return_value=('Features for b0:\n' + body).encode()):
                with self.assertRaisesRegex(T.Failure, '^' + code + '$'):
                    S.offloads('bridge')

    def test_duplicate_json_and_opened_file_bounds(self):
        self.failure('DUPLICATE_JSON_FIELD', S.parsed, b'{"a":1,"a":2}')
        path = self.directory / 'public.json'; path.write_bytes(b'{"public":true}'); path.chmod(0o600)
        self.assertEqual(S.read(path, 32), b'{"public":true}')
        self.failure('FILE_BOUND', S.read, path, 4)
        link = self.directory / 'link.json'; link.symlink_to(path)
        self.failure('CANONICAL_FILE', S.read, link)
        pipe = self.directory / 'fifo'; os.mkfifo(pipe, 0o600)
        self.failure('FILE_BOUND', S.read, pipe)

    def test_current_checkpoint_envelopes_are_coherent_and_finite(self):
        self.assertEqual(S.FILE_LIMIT, 64 * 1024**2)
        self.assertEqual(S.MAX_HISTORY, 1024 * 1024**2)
        self.assertEqual(S.MAX_BLOCK_JSON, 48 * 1024**2)
        header = b'HTTP/1.1 200 OK\r\ncontent-length: ' + str(S.MAX_JSON).encode()
        self.assertEqual(S.response_header(header, S.MAX_JSON), S.MAX_JSON)
        self.failure('HTTP_LENGTH', S.response_header,
                     b'HTTP/1.1 200 OK\r\ncontent-length: ' + str(S.MAX_JSON + 1).encode(), S.MAX_JSON)
        checkpoint = CF.checkpoint(2,b'x' * S.MAX_BLOCK_JSON,b'y' * S.MAX_COMMIT_JSON)
        parts = S.checkpoint_parts(checkpoint, 2)
        self.assertEqual(sum(len(raw) for _, raw, _ in parts), S.MAX_BLOCK_JSON + S.MAX_COMMIT_JSON)
        for changed in (checkpoint._replace(block=checkpoint.block+b'x'), checkpoint._replace(commit=checkpoint.commit+b'y')):
            self.failure('CHECKPOINT_BYTES', S.checkpoint_parts, changed, 2)

    def test_current_checkpoint_request_dispatch_selects_64_mib_reader(self):
        S.PLAN['routes'] = self.fx[-1]
        address = S.PLAN['routes']['roster'][0]['api']
        with patch.object(S, '_client_authority'), patch.object(S, '_request_http', return_value={}) as reader:
            S.request(address, {'operation': 'get_checkpoint', 'height': 2}, time.monotonic() + 10)
        self.assertEqual(reader.call_args.args[3], 64 * 1024**2)
        self.assertEqual(reader.call_args.args[4], False)

    def test_http_framing_rejects_chunking_duplicate_and_oversize(self):
        self.assertEqual(S.response_header(b'HTTP/1.1 200 OK\r\ncontent-length: 10', 20), 10)
        for raw in (b'HTTP/1.1 302 Found\r\ncontent-length: 1',
                    b'HTTP/1.1 200 OK\r\ncontent-length: 1\r\nContent-Length: 2',
                    b'HTTP/1.1 200 OK\r\ncontent-length: 100',
                    b'HTTP/1.1 200 OK\r\ncontent-length: 1\r\ntransfer-encoding: chunked'):
            with self.assertRaises(S.Failure):
                S.response_header(raw, 20)

    def fake_child(self, pid=1234567):
        return types.SimpleNamespace(pid=pid, returncode=None, stdin=None, stdout=None)

    def test_handle_retained_before_first_identity_failure(self):
        child = self.fake_child()
        with patch.object(S, 'remaining', return_value=1), patch.object(S.os, 'listdir', return_value=['one']), \
             patch.object(S.subprocess, 'Popen', return_value=child) as create, \
             patch.object(S.os, 'pidfd_open', side_effect=OSError('public fixture')):
            with self.assertRaises(OSError):
                S.retain('public-child', ['/public/not-executed'])
        self.assertEqual(create.call_count, 1)
        self.assertIs(S.OWNED[0]['child'], child)
        self.assertIsNone(S.OWNED[0]['record']['start_ticks'])
        self.assertFalse(S.OWNED[0]['record']['reaped'])

    def test_signal_during_creation_does_not_escape_retention(self):
        child = self.fake_child()
        def creation(*_args, **_kwargs):
            S.stopped_signal(signal.SIGTERM, None)
            return child
        with patch.object(S, 'now_ns', return_value=0), patch.object(S.os, 'listdir', return_value=['one']), \
             patch.object(S.subprocess, 'Popen', side_effect=creation), patch.object(S.os, 'pidfd_open', return_value=41), \
             patch.object(S, 'process', return_value={'parent_pid': os.getpid(), 'start_ticks': 7, 'state': 'S'}), \
             patch.object(S, 'save'):
            self.failure('OPERATOR_STOPPED', S.retain, 'public-child', ['/public/not-executed'])
        self.assertIs(S.OWNED[0]['child'], child)
        self.assertEqual(S.OWNED[0]['record']['start_ticks'], 7)

    def test_unknown_start_cleanup_uses_unreaped_direct_handle_only(self):
        child = self.fake_child()
        item = {'child': child, 'pidfd': None, 'record': {'start_ticks': None, 'reaped': False, 'signals': []}}
        with patch.object(S, 'exit_observed', return_value=False), patch.object(S, 'owned_identity') as identity, \
             patch.object(S.os, 'kill') as kill:
            S.send_signal(item, signal.SIGKILL)
        identity.assert_not_called()
        kill.assert_called_once_with(child.pid, signal.SIGKILL)
        child.returncode = 0
        with patch.object(S, 'exit_observed', return_value=False), patch.object(S.os, 'kill') as kill:
            self.failure('UNKNOWN_IDENTITY_ALREADY_REAPED', S.send_signal, item, signal.SIGKILL)
            kill.assert_not_called()

    def test_changed_known_identity_refuses_before_signal(self):
        child = self.fake_child()
        item = {'child': child, 'pidfd': 41, 'record': {'start_ticks': 7, 'reaped': False, 'signals': []}}
        with patch.object(S, 'exit_observed', return_value=False), \
             patch.object(S, 'process', return_value={'parent_pid': os.getpid(), 'start_ticks': 8, 'state': 'S'}), \
             patch.object(S.signal, 'pidfd_send_signal') as send:
            self.failure('OWNED_CHILD_CHANGED', S.send_signal, item, signal.SIGTERM)
            send.assert_not_called()

    def test_foreign_disk_record_is_not_adopted_or_signaled(self):
        run = types.SimpleNamespace(processes=lambda: [{'pid': 1}])
        with patch.object(S, 'send_signal') as send:
            self.failure('FOREIGN_OR_CHANGED_PROCESS_RECORD', S.daemon_stop, run, [], False)
            send.assert_not_called()

    def daemon_fixture(self):
        rows = []
        for kind in ('node', 'engine'):
            for index, role in enumerate(S.VALIDATORS):
                record = {'operator': role, 'kind': kind, 'pid': 100 + len(rows), 'terminal': None}
                rows.append({'native_record': record, 'record': {'label': role + '-' + kind, 'reaped': False},
                             'child': self.fake_child(record['pid'])})
        run = types.SimpleNamespace(processes=lambda: [row['native_record'] for row in rows],
                                    save_processes=Mock(), guard_stopped=Mock())
        return rows, run

    def test_stop_order_keeps_relays_up_through_all_native_exits(self):
        rows, run = self.daemon_fixture()
        relay = {'record': {'label': 'forwarder-client', 'reaped': False}}
        S.OWNED = [relay, *rows]
        events = []
        def signal_child(item, number):
            events.append(('signal', item['record']['label'], number))
        def terminal(item, _until):
            events.append(('reap', item['record']['label']))
            item['record'].update(reaped=True, exit_code=0)
            return 0
        with patch.object(S, 'remaining', return_value=10), patch.object(S, 'exit_observed', return_value=False), \
             patch.object(S, 'send_signal', side_effect=signal_child), patch.object(S, 'reap', side_effect=terminal):
            S.daemon_stop(run, rows, True)
        self.assertTrue(all(event[1].endswith('-engine') for event in events[:8]))
        self.assertTrue(all(event[1].endswith('-node') for event in events[8:]))
        self.assertEqual(run.guard_stopped.call_count, 4)
        self.assertFalse(relay['record']['reaped'])
        self.assertEqual(len([event for event in events if event[0] == 'signal']), 8)

    def test_nonzero_native_exit_is_retained_as_failure(self):
        rows, run = self.daemon_fixture()
        S.OWNED = list(rows)
        def terminal(item, _until):
            code = 1 if item is rows[-1] else 0
            item['record'].update(reaped=True, exit_code=code)
            return code
        with patch.object(S, 'remaining', return_value=10), patch.object(S, 'send_signal'), \
             patch.object(S, 'reap', side_effect=terminal):
            self.failure('NATIVE_ORDINARY_SHUTDOWN_FAILED', S.daemon_stop, run, rows, False)
        self.assertEqual(rows[-1]['native_record']['exit_code'], 1)
        self.assertTrue(all(row['record']['reaped'] for row in rows))

    def test_own_namespace_probe_targets_original_abci_only(self):
        S.PLAN['routes'] = self.fx[-1]
        channel = Mock(); channel.receive.side_effect = [{'op': 'go'}, {'op': 'stop'}]
        connection = Mock(); connection.__enter__ = Mock(return_value=connection); connection.__exit__ = Mock(return_value=False)
        with patch.object(S, 'dropped_probe_role') as role, patch.object(S, 'remaining', return_value=1), \
             patch.object(S, 'Line', return_value=channel), patch.object(S, 'namespaces', return_value={'net': 42, 'user': 43}), \
             patch.object(S.socket, 'create_connection', return_value=connection) as connect, patch.object(S.os, 'close') as close:
            S.probe_main('v002', 91, 92, 'aa' * 32)
        role.assert_called_once_with('v002', 91, 92, 'aa' * 32)
        self.assertEqual({call.args[0] for call in close.call_args_list}, {91, 92})
        self.assertEqual(connect.call_args.args[0], ('127.0.0.1', 24014))
        self.assertEqual(channel.send.call_args_list[-1].args[0]['endpoint'], self.fx[1]['validators'][2]['abci_address'])

    def probe_fixture(self):
        namespace = {'net': 4026533907, 'user': 4026533277}
        descriptors = {kind: {'device': 4, 'inode': inode} for kind, inode in namespace.items()}
        parent = {'pid': 300, 'start_ticks': 100, 'parent_pid': 299, 'state': 'S'}
        owner = {'pid': 301, 'start_ticks': 101, 'parent_pid': 300, 'state': 'S'}
        S.PLAN.update(plan_sha256='ab' * 32, input_sha256='cd' * 32)
        authority = {'schema': 'cec-namespace-probe-authority-v1', 'role': 'v000',
                     'plan_sha256': S.PLAN['plan_sha256'], 'input_sha256': S.PLAN['input_sha256'],
                     'parent': {'pid': 300, 'start_ticks': 100}, 'owner': {'pid': 301, 'start_ticks': 101},
                     'namespace': namespace, 'descriptors': descriptors}
        return authority, parent, owner

    @contextlib.contextmanager
    def leaf_proof(self, authority=None, parent=None, owner=None, caps=None, descriptor_override=None):
        original, default_parent, default_owner = self.probe_fixture()
        authority = original if authority is None else authority
        parent = default_parent if parent is None else parent
        owner = default_owner if owner is None else owner
        raw = S.encoded(authority)
        roles = {'probe-authority-v000.json': raw,
                 'namespace-v000.json': S.encoded({'role': 'v000', 'owner': original['owner'], 'namespace': original['namespace']}),
                 'namespace-client.json': S.encoded({'role': 'client', 'owner': original['parent'],
                                                    'namespace': {'net': 4026533284, 'user': original['namespace']['user']}})}
        status = {name: '0000000000000000' for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')}
        status['NoNewPrivs'] = '1'
        status.update(caps or {})
        public_status = ('\n'.join(k + ':\t' + v for k, v in status.items()) + '\n').encode()
        executive = types.SimpleNamespace(namespace_identity=Mock(), small=lambda path, maximum:
            public_status if path == '/proc/self/status' else ('0::' + S.PLAN['resources']['cgroup']).encode())
        S.MODULES['cec-net-exec.py'] = executive
        def info(fd):
            kind = 'net' if fd in (11, 21) else 'user'
            row = (descriptor_override or {}).get(fd, original['descriptors'][kind])
            return types.SimpleNamespace(st_dev=row['device'], st_ino=row['inode'])
        with patch.object(S, 'read', side_effect=lambda path, *_a: roles[path.name]), \
             patch.object(S, 'isolated', return_value=original['namespace']), \
             patch.object(S.os, 'getppid', return_value=300), \
             patch.object(S, 'process', side_effect=lambda pid: parent if pid == 300 else owner), \
             patch.object(S.os, 'open', side_effect=lambda path, _flags: 21 if path.endswith('/net') else 22), \
             patch.object(S.os, 'fstat', side_effect=info), patch.object(S.os, 'close') as close:
            yield S.sha(raw), close, executive

    def test_dropped_probe_descriptor_identity_passes_without_holder_ns_dereference(self):
        with self.leaf_proof() as (pin, close, executive), \
             patch.object(S, 'own_role', side_effect=S.Failure('ROLE_OWNER_CHANGED')) as legacy, \
             patch.object(S, 'namespaces', side_effect=AssertionError('no cross-process namespace reads')):
            record = S.dropped_probe_role('v000', 11, 12, pin)
        self.assertEqual(record['owner'], {'pid': 301, 'start_ticks': 101})
        legacy.assert_not_called()
        self.assertEqual({call.args[0] for call in close.call_args_list}, {21, 22})
        self.assertEqual(executive.namespace_identity.call_count, 4)

    def test_original_strict_role_still_refuses_observed_wrong_namespace_values(self):
        authority, _, owner = self.probe_fixture()
        record = {'role': 'v000', 'owner': authority['owner'], 'namespace': authority['namespace']}
        with patch.object(S, 'read', return_value=S.encoded(record)), \
             patch.object(S, 'isolated', return_value=authority['namespace']), patch.object(S, 'process', return_value=owner), \
             patch.object(S, 'namespaces', return_value={'net': 35347878, 'user': 35347878}):
            self.failure('ROLE_OWNER_CHANGED', S.own_role, 'v000')

    def test_probe_wrong_role_context_or_authority_hash_refused(self):
        authority, _, _ = self.probe_fixture()
        for field, value in (('role', 'v001'), ('plan_sha256', 'ef' * 32), ('input_sha256', 'ef' * 32), ('schema', 'other')):
            changed = copy.deepcopy(authority); changed[field] = value
            with self.subTest(field=field), self.leaf_proof(authority=changed) as (pin, _, _):
                self.failure('PROBE_AUTHORITY_CONTEXT', S.dropped_probe_role, 'v000', 11, 12, pin)
        with self.leaf_proof() as (pin, _, _):
            self.failure('PROBE_AUTHORITY_PIN', S.dropped_probe_role, 'v000', 11, 12, '00' * 32)
            self.failure('PROBE_AUTHORITY_ARGUMENT', S.dropped_probe_role, 'client', 11, 12, pin)

    def test_public_probe_holder_rejects_nonvalidator_before_authority_work(self):
        for kind in ('smoke', 'concurrent', 'publication'):
            names = (set() if kind == 'smoke' else S.RuntimeContract.CONCURRENT_SOURCES
                     if kind == 'concurrent' else S.RuntimeContract.PUBLICATION_SOURCES)
            contract = S.RuntimeContract(kind, extra_sources={name: 'ab' * 32 for name in names})
            for role in ('client', 'bridge', 'unknown'):
                with self.subTest(kind=kind, role=role), patch.object(S, 'CONTRACT', contract), \
                     patch.object(S, '_namespace_holder') as downstream, patch.object(S, 'read') as read:
                    try:
                        self.failure('PROBE_RETAINED_HOLDER_REQUIRED', S.probe_holder, role, None, 11, 12)
                    finally:
                        downstream.assert_not_called()
                        read.assert_not_called()

    def test_public_dropped_probe_rejects_nonvalidator_before_authority_work(self):
        for kind in ('smoke', 'concurrent', 'publication'):
            names = (set() if kind == 'smoke' else S.RuntimeContract.CONCURRENT_SOURCES
                     if kind == 'concurrent' else S.RuntimeContract.PUBLICATION_SOURCES)
            contract = S.RuntimeContract(kind, extra_sources={name: 'ab' * 32 for name in names})
            for role in ('client', 'bridge', 'unknown'):
                with self.subTest(kind=kind, role=role), patch.object(S, 'CONTRACT', contract), \
                     patch.object(S, '_dropped_namespace_role') as downstream, patch.object(S, 'read') as read:
                    try:
                        self.failure('PROBE_AUTHORITY_ARGUMENT', S.dropped_probe_role, role, 11, 12, 'ab' * 32)
                    finally:
                        downstream.assert_not_called()
                        read.assert_not_called()

    def test_probe_changed_parent_holder_start_and_dead_holder_refused(self):
        _, parent, owner = self.probe_fixture()
        cases = ({'parent': {**parent, 'start_ticks': 999}}, {'parent': {**parent, 'state': 'Z'}},
                 {'owner': {**owner, 'start_ticks': 999}}, {'owner': {**owner, 'parent_pid': 999}},
                 {'owner': {**owner, 'state': 'Z'}})
        for case in cases:
            with self.subTest(case=case), self.leaf_proof(**case) as (pin, _, _):
                self.failure('PROBE_PARENT_OR_HOLDER_CHANGED', S.dropped_probe_role, 'v000', 11, 12, pin)

    def test_probe_nonzero_capabilities_or_missing_no_new_privileges_refused(self):
        for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb', 'NoNewPrivs'):
            with self.subTest(key=key), self.leaf_proof(caps={key: '0' if key == 'NoNewPrivs' else '0000000000000001'}) as (pin, _, _):
                self.failure('PROBE_DROPPED_CAPABILITIES_REQUIRED', S.dropped_probe_role, 'v000', 11, 12, pin)

    def test_probe_wrong_namespace_descriptor_or_ordinary_fd_refused(self):
        for fd in (11, 12, 21, 22):
            with self.subTest(fd=fd), self.leaf_proof(descriptor_override={fd: {'device': 4, 'inode': 123}}) as (pin, _, _):
                self.failure('PROBE_DESCRIPTOR_SELF_MISMATCH', S.dropped_probe_role, 'v000', 11, 12, pin)
        with self.leaf_proof() as (pin, _, executive):
            executive.namespace_identity.side_effect = OSError(errno.ENOTTY, 'public fixed non-nsfs fixture')
            with self.assertRaises(OSError) as caught:
                S.dropped_probe_role('v000', 11, 12, pin)
            self.assertEqual(caught.exception.errno, errno.ENOTTY)
            self.failure('PROBE_AUTHORITY_ARGUMENT', S.dropped_probe_role, 'v000', 11, 11, pin)

    def test_probe_closes_witnesses_on_authority_failure_before_ready_or_socket(self):
        with patch.object(S, 'dropped_probe_role', side_effect=S.Failure('PROBE_PARENT_OR_HOLDER_CHANGED')), \
             patch.object(S.os, 'close') as close, patch.object(S, 'Line') as channel, \
             patch.object(S.socket, 'create_connection') as connect:
            self.failure('PROBE_PARENT_OR_HOLDER_CHANGED', S.probe_main, 'v000', 11, 12, 'ab' * 32)
        self.assertEqual({call.args[0] for call in close.call_args_list}, {11, 12})
        channel.assert_not_called(); connect.assert_not_called()

    @contextlib.contextmanager
    def retained_holder(self, ready=True, owner_user_inode=None):
        authority, _, owner = self.probe_fixture()
        item = {'record': {'label': 'holder-v000'}, 'pidfd': 9}
        S.OWNED = [item]
        record = {'role': 'v000', 'owner': authority['owner'], 'namespace': authority['namespace']}
        executive = types.SimpleNamespace(namespace_identity=Mock())
        S.MODULES['cec-net-exec.py'] = executive
        def info(fd):
            inode = authority['namespace']['net'] if fd == 11 else authority['namespace']['user']
            if fd == 13 and owner_user_inode is not None:
                inode = owner_user_inode
            return types.SimpleNamespace(st_dev=4, st_ino=inode)
        def path_stat(path):
            return types.SimpleNamespace(st_dev=4, st_ino=authority['namespace'][path.name])
        with patch.object(S, 'own_role'), patch.object(S, 'owned_identity', return_value=owner) as identity, \
             patch.object(S.select, 'select', return_value=([] if ready else [9], [], [])), \
             patch.object(S, 'read', return_value=S.encoded(record)), patch.object(S, 'namespaces', return_value=authority['namespace']), \
             patch.object(S.Path, 'stat', path_stat), patch.object(S.os, 'fstat', side_effect=info), \
             patch.object(S.fcntl, 'ioctl', return_value=13), patch.object(S.os, 'close') as close:
            yield item, identity, close

    def test_coordinator_requires_exact_retained_live_holder_and_user_namespace(self):
        with self.retained_holder() as (item, identity, close):
            value = S.probe_holder('v000', item, 11, 12)
            self.assertEqual(value['owner'], {'pid': 301, 'start_ticks': 101})
            self.assertEqual(identity.call_count, 2)
            close.assert_called_once_with(13)
            self.failure('PROBE_RETAINED_HOLDER_REQUIRED', S.probe_holder, 'v000', dict(item), 11, 12)
            self.failure('PROBE_RETAINED_HOLDER_REQUIRED', S.probe_holder, 'v001', item, 11, 12)
        with self.retained_holder(ready=False) as (item, _, _):
            self.failure('PROBE_HOLDER_EXITED', S.probe_holder, 'v000', item, 11, 12)
        with self.retained_holder(owner_user_inode=123) as (item, _, close):
            self.failure('PROBE_NETWORK_USER_NAMESPACE', S.probe_holder, 'v000', item, 11, 12)
            close.assert_called_once_with(13)

    def test_probe_parent_closes_duplicate_witnesses_when_spawn_fails(self):
        authority, parent, _ = self.probe_fixture()
        S.PLAN['input'] = self.fx[0]
        context = {k: authority[k] for k in ('owner', 'namespace', 'descriptors')}
        with patch.object(S, 'probe_holder', return_value=context), patch.object(S, 'process', return_value=parent), \
             patch.object(S, 'new_file'), patch.object(S.os, 'dup', side_effect=[31, 32]), \
             patch.object(S.os, 'close') as close, patch.object(S, 'start_exec', side_effect=S.Failure('CONTROL_EOF')) as start:
            self.failure('CONTROL_EOF', S.start_probe, 'v000', {}, 11, 12)
        self.assertEqual({call.args[0] for call in close.call_args_list}, {31, 32})
        self.assertEqual(start.call_args.kwargs['witness_fds'], (31, 32))
        self.assertEqual(start.call_args.args[3][-4:-1], ['v000', '31', '32'])

    def test_probe_witness_exec_allowlist_refuses_extra_or_unbound_descriptors(self):
        rows = [('v000-node', ('a',), (31, 32)),
                ('abci-probe-v000', ['v000', '31', '32', 'ab' * 32], (31, 32, 33)),
                ('abci-probe-v000', ['v001', '31', '32', 'ab' * 32], (31, 32)),
                ('abci-probe-v000', ['v000', '31', '31', 'ab' * 32], (31, 31))]
        with patch.object(S, 'retain') as retain:
            for label, argv, fds in rows:
                with self.subTest(label=label, fds=fds):
                    self.failure('PROBE_WITNESS_EXEC_ALLOWLIST', S.start_exec,
                                 label, 11, 12, argv, 'ab' * 32, True, fds)
        retain.assert_not_called()

    def test_probe_changed_self_namespace_or_service_refused(self):
        with self.leaf_proof() as (pin, _, _), patch.object(S, 'isolated', return_value={'net': 1, 'user': 2}):
            self.failure('PROBE_SELF_CONTEXT', S.dropped_probe_role, 'v000', 11, 12, pin)
        with self.leaf_proof() as (pin, _, executive):
            executive.small = lambda *_a: b'0::/foreign-cgroup'
            self.failure('PROBE_PARENT_OR_HOLDER_CGROUP', S.dropped_probe_role, 'v000', 11, 12, pin)

    def test_original_deadline_and_auxiliary_cleanup_window_are_separate(self):
        with patch.object(S, 'now_ns', return_value=1001 * 10**9):
            self.failure('CONTROLLER_DEADLINE', S.remaining, 100)
            S.AUXILIARY = True
            self.assertEqual(S.remaining(100), 44)
            S.STOP = True
            self.failure('OPERATOR_STOPPED', S.remaining, 1)
            S.CLEANING, S.CLEANUP_UNTIL_NS = True, 1002 * 10**9
            self.assertEqual(S.remaining(100), 1)

    def test_both_readiness_loops_propagate_fatal_gates_and_save_observations(self):
        S.PLAN['input'] = self.fx[0]
        run, nodes = self.h0_fixture()
        codes = ('OPERATOR_STOPPED', 'CONTROLLER_DEADLINE', 'CHILD_LOG_BOUND',
                 'TOTAL_CHILD_LOG_BOUND', 'HTTP_HEADER_DUPLICATE', 'HEALTH_CONTEXT')
        for function, transport in ((S.fresh_node_heads, 'request_info'), (S.signed_h2, 'request')):
            for code in codes:
                with self.subTest(function=function.__name__, code=code), \
                     patch.object(S, 'remaining', return_value=10), patch.object(S, 'daemons_live'), \
                     patch.object(S, 'owned_identity', return_value={'pid': 101, 'start_ticks': 202}), \
                     patch.object(S, 'immutable_json', return_value=self.fx[2]), \
                     patch.object(S, transport, side_effect=S.Failure(code)) as request, patch.object(S, 'save') as save:
                    self.failure(code, function, run, nodes)
                    request.assert_called_once()
                    save.assert_called_once()
                    observation = save.call_args.args[1]
                    self.assertEqual(observation['failure'], code)
                    self.assertEqual(observation['polls'][0]['failure'], code)
                    self.assertFalse(observation['polls'][0]['retryable'])

    def test_connection_refused_errno_retries_then_retains_valid_h0(self):
        S.PLAN['input'] = self.fx[0]
        run, nodes = self.h0_fixture()
        value = {'height': 0, 'state_hash_hex': 'aa' * 32}
        calls = 0
        def query(*_args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise ConnectionRefusedError(errno.ECONNREFUSED, 'public refused-connection fixture')
            return copy.deepcopy(value)
        with patch.object(S, 'remaining', return_value=10), \
             patch.object(S, 'owned_identity', return_value={'pid': 101, 'start_ticks': 202}), \
             patch.object(S, 'immutable_json', return_value=self.fx[2]), \
             patch.object(S, 'request_info', side_effect=query), patch.object(S.time, 'sleep'), patch.object(S, 'save') as save:
            S.fresh_node_heads(run, nodes)
        self.assertEqual(calls, 5)
        observation = save.call_args.args[1]
        self.assertIsNone(observation['failure'])
        self.assertEqual(set(observation['final']), set(S.VALIDATORS))
        self.assertEqual(observation['polls'][0]['failure'], 'INFO_CONNECTION_REFUSED')
        self.assertTrue(observation['polls'][0]['retryable'])
        self.assertEqual(observation['completed_info_responses'], 4)
        self.assertEqual(observation['observation'], 'ABCI_INFO_V0_38')

    def test_request_projects_connect_ex_refusal_and_closes_owned_socket(self):
        S.PLAN['routes'] = self.fx[-1]
        stream = Mock()
        stream.connect_ex.return_value = errno.ECONNREFUSED
        with patch.object(S, 'own_role'), patch.object(S.socket, 'socket', return_value=stream):
            self.failure('API_CONNECTION_REFUSED', S.request, self.fx[-1]['roster'][0]['api'],
                         {'operation': 'get_health'}, S.time.monotonic() + 2)
        stream.connect_ex.assert_called_once_with(('127.0.0.1', 24003))
        stream.close.assert_called_once()
        stream = Mock()
        stream.connect_ex.return_value = 0
        stream.send.side_effect = len
        stream.recv.side_effect = [b'HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n{', b'']
        with patch.object(S, 'own_role'), patch.object(S.socket, 'socket', return_value=stream), \
             patch.object(S, 'remaining', return_value=1), patch.object(S, 'check_logs'), \
             patch.object(S.select, 'select', side_effect=lambda readers, writers, _errors, _timeout: (readers, writers, [])):
            self.failure('HTTP_TRUNCATED_RESPONSE', S.request, self.fx[-1]['roster'][0]['api'],
                         {'operation': 'get_health'}, S.time.monotonic() + 2)
        stream.close.assert_called_once()

    def test_transient_api_classification_never_includes_arbitrary_rejection(self):
        for code in ('API_CONNECTION_REFUSED', 'API_PREMATURE_EOF', 'API_DEADLINE', 'API_BUSY', 'API_UNAVAILABLE', 'API_NOT_READY'):
            self.assertEqual(S.transient_api(S.Failure(code)), code)
        for code in ('API_REJECTED', 'API_ENVELOPE', 'HTTP_LENGTH', 'HTTP_TRUNCATED_RESPONSE', 'OWNED_CHILD_CHANGED', 'JSON_ENCODING'):
            self.assertIsNone(S.transient_api(S.Failure(code)))
        self.assertIsNone(S.transient_api(OSError(errno.EMFILE, 'public resource fixture')))
        self.assertEqual(S.transient_api(ConnectionResetError(errno.ECONNRESET, 'public transport fixture')), 'API_CONNECTION_RESET')

    def test_observation_write_failure_preserves_primary_and_records_secondary(self):
        S.PLAN['input'] = self.fx[0]
        run = types.SimpleNamespace(path=self.directory, manifest=self.fx[1])
        with patch.object(S, 'remaining', return_value=10), patch.object(S, 'daemons_live'), \
             patch.object(S, 'request', side_effect=S.Failure('OPERATOR_STOPPED')), \
             patch.object(S, 'save', side_effect=OSError('public write fixture')):
            self.failure('OPERATOR_STOPPED', S.signed_h2, run, [])
            self.assertEqual(S.READINESS_EVIDENCE_FAILURES, ['READINESS_EVIDENCE_PERSIST_FAILED'])
            self.failure('READINESS_EVIDENCE_PERSIST_FAILED', S.persist_readiness, 'readiness-private.json', {}, None)


    def h0_fixture(self):
        run = types.SimpleNamespace(path=self.directory, manifest=self.fx[1], check_process=Mock(return_value=True))
        nodes = [{'record': {'label': role + '-node', 'pid': 100 + index, 'start_ticks': 200 + index},
                  'native_record': {'operator': role, 'kind': 'node'}} for index, role in enumerate(S.VALIDATORS)]
        return run, nodes

    @contextlib.contextmanager
    def info_transport(self, stream):
        S.PLAN['routes'] = self.fx[-1]
        with patch.object(S, 'own_role'), patch.object(S, 'remaining', return_value=1), \
             patch.object(S, 'check_logs'), patch.object(S.socket, 'socket', return_value=stream), \
             patch.object(S.select, 'select', side_effect=lambda r, w, _x, _t: (r, w, [])):
            yield self.fx[-1]['roster'][0]['abci']

    def test_info_exact_public_schema_default_zero_height_and_app_version(self):
        self.assertEqual(S.INFO_REQUEST, b'\x02\x1a\x00')
        self.assertEqual(len(PUBLIC_INFO_FRAME), 62)
        self.assertEqual(S.info_response(PUBLIC_INFO_FRAME), {'height': 0, 'state_hash_hex': 'aa' * 32})
        self.assertEqual(S.info_response(public_info_frame(PUBLIC_INFO_FRAME[3:] + b'\x18\x00\x20\x00')),
                         {'height': 0, 'state_hash_hex': 'aa' * 32})

    def test_info_schema_duplicate_wrong_variant_and_typed_fields_are_fatal(self):
        inner = PUBLIC_INFO_FRAME[3:]
        cases = [
            ('INFO_UNSUPPORTED_FIELD', b'\x02\x1a\x00'),
            ('INFO_UNSUPPORTED_FIELD', public_info_frame(inner + b'\x30\x00')),
            ('INFO_DUPLICATE_FIELD', public_info_frame(inner + b'\x2a\x20' + b'\xaa' * 32)),
            ('INFO_FIELD_TYPE', public_info_frame(inner[:25] + b'\x28\x00')),
            ('INFO_APPLICATION_IDENTITY', public_info_frame(inner.replace(b'cec-v0', b'bad-v0'))),
            ('INFO_APPLICATION_IDENTITY', public_info_frame(inner.replace(b'0.1.0', b'9.9.9'))),
            ('INFO_APPLICATION_IDENTITY', public_info_frame(inner + b'\x18\x01')),
            ('INFO_COMMITTED_IDENTITY', public_info_frame(inner[:25])),
            ('INFO_COMMITTED_IDENTITY', public_info_frame(inner[:25] + b'\x2a\x1f' + b'\xaa' * 31)),
            ('INFO_COMMITTED_IDENTITY', public_info_frame(inner + b'\x20' + public_varint(2**64 - 1))),
            ('INFO_FIELD_BOUND', public_info_frame(b'\x0a\x80\x80\x04')),
            ('INFO_VARINT_NONMINIMAL', public_info_frame(b'\x8a\x00' + inner[1:])),
        ]
        for code, frame in cases:
            with self.subTest(code=code, bytes=len(frame)):
                self.failure(code, S.info_response, frame)

    def test_info_varint_overflow_nonminimal_and_truncated_are_not_retried(self):
        for raw, code in ((b'\x80\x00', 'INFO_VARINT_NONMINIMAL'), (b'\x80', 'INFO_VARINT_EOF'),
                          (b'\xff' * 9 + b'\x02', 'INFO_VARINT_OVERFLOW'),
                          (b'\x80' * 10, 'INFO_VARINT_OVERFLOW')):
            self.failure(code, S.info_varint, raw, 0)
            self.assertIsNone(S.transient_info(S.Failure(code)))
        self.assertEqual(S.info_varint(b'\xff' * 9 + b'\x01', 0), (2**64 - 1, 10))

    def test_info_frame_cap_truncation_and_trailing_data(self):
        for raw, code in ((b'\x00', 'INFO_FRAME_BOUND'),
                          (public_varint(65537) + b'\x22\x00', 'INFO_FRAME_BOUND'),
                          (PUBLIC_INFO_FRAME[:-1], 'INFO_FRAME_LENGTH'),
                          (PUBLIC_INFO_FRAME + b'\x00', 'INFO_FRAME_LENGTH'),
                          (b'\x00' * 65547, 'INFO_FRAME_BOUND')):
            self.failure(code, S.info_response, raw)

    def test_info_partial_writes_and_response_fragments_keep_exact_request(self):
        stream = Mock()
        stream.connect_ex.return_value = errno.EINPROGRESS
        stream.getsockopt.return_value = 0
        stream.send.side_effect = [1, BlockingIOError(), 2]
        stream.recv.side_effect = [PUBLIC_INFO_FRAME[:1], PUBLIC_INFO_FRAME[1:2], PUBLIC_INFO_FRAME[2:]]
        with self.info_transport(stream) as address:
            self.assertEqual(S.request_info(address, time.monotonic() + 2),
                             {'height': 0, 'state_hash_hex': 'aa' * 32})
        self.assertEqual([call.args[0] for call in stream.send.call_args_list],
                         [b'\x02\x1a\x00', b'\x1a\x00', b'\x1a\x00'])
        stream.setblocking.assert_called_once_with(False)
        stream.close.assert_called_once()

    def test_info_immediate_connect_return_after_original_deadline_refuses(self):
        clock = [0.0]
        stream = Mock()
        def late(_address):
            clock[0] = 2.0
            return 0
        stream.connect_ex.side_effect = late
        with self.info_transport(stream) as address, patch.object(S.time, 'monotonic', side_effect=lambda: clock[0]):
            self.failure('INFO_REQUEST_DEADLINE', S.request_info, address, 2.0)
        stream.send.assert_not_called()
        stream.close.assert_called_once()

    def test_info_partial_frame_eof_or_expiry_is_fatal_but_empty_exchange_can_retry(self):
        for suffix in (b'', ConnectionResetError(errno.ECONNRESET, 'public byte fixture')):
            stream = Mock(); stream.connect_ex.return_value = 0; stream.send.side_effect = len
            stream.recv.side_effect = [b'\x3d', suffix]
            with self.info_transport(stream) as address:
                self.failure('INFO_FRAME_EOF', S.request_info, address, time.monotonic() + 2)
            stream.close.assert_called_once()
        clock = [0.0]
        stream = Mock(); stream.connect_ex.return_value = 0; stream.send.side_effect = len
        def late(_maximum):
            clock[0] = 2.0
            return b'\x3d'
        stream.recv.side_effect = late
        with self.info_transport(stream) as address, patch.object(S.time, 'monotonic', side_effect=lambda: clock[0]):
            self.failure('INFO_PARTIAL_RESPONSE_DEADLINE', S.request_info, address, 2.0)
        for code in ('INFO_FRAME_EOF', 'INFO_PARTIAL_RESPONSE_DEADLINE', 'INITIAL_H0_DEADLINE',
                     'OPERATOR_STOPPED', 'CONTROLLER_DEADLINE', 'CHILD_LOG_BOUND'):
            self.assertIsNone(S.transient_info(S.Failure(code)))
        for code in ('INFO_CONNECTION_REFUSED', 'INFO_PREMATURE_EOF', 'INFO_REQUEST_DEADLINE'):
            self.assertEqual(S.transient_info(S.Failure(code)), code)

    def test_info_fixed_destination_and_connect_refusal_before_any_payload(self):
        S.PLAN['routes'] = self.fx[-1]
        with patch.object(S, 'own_role'), patch.object(S.socket, 'socket') as constructor:
            self.failure('INFO_FIXED_DESTINATION', S.request_info, '127.0.0.1:1', time.monotonic() + 2)
            constructor.assert_not_called()
        stream = Mock(); stream.connect_ex.return_value = errno.ECONNREFUSED
        with self.info_transport(stream) as address:
            self.failure('INFO_CONNECTION_REFUSED', S.request_info, address, time.monotonic() + 2)
        stream.send.assert_not_called(); stream.close.assert_called_once()

    def test_h0_wrong_height_hash_or_type_preserves_failure_before_engine(self):
        run, nodes = self.h0_fixture()
        for bad in ({'height': 1, 'state_hash_hex': 'aa' * 32},
                    {'height': 0, 'state_hash_hex': 'bb' * 32},
                    {'height': False, 'state_hash_hex': 'aa' * 32}):
            with patch.object(S, 'remaining', return_value=30), \
                 patch.object(S, 'owned_identity', return_value={'pid': 100, 'start_ticks': 200}), \
                 patch.object(S, 'immutable_json', return_value=self.fx[2]), \
                 patch.object(S, 'request_info', return_value=bad), patch.object(S, 'request') as http, \
                 patch.object(S, 'save') as save:
                self.failure('NODE_STORE_NOT_PRISTINE_GENESIS', S.fresh_node_heads, run, nodes)
                http.assert_not_called()
            record = save.call_args.args[1]
            self.assertEqual(record['failure'], 'NODE_STORE_NOT_PRISTINE_GENESIS')
            self.assertEqual(record['final'], {})
            self.assertEqual(record['completed_info_responses'], 1)

    def test_h0_same_retained_node_before_after_and_complete_node_census(self):
        run, nodes = self.h0_fixture()
        calls = [0]
        def observe(item, _live):
            calls[0] += 1
            return {'pid': item['record']['pid'],
                    'start_ticks': 999 if calls[0] == 6 else item['record']['start_ticks']}
        with patch.object(S, 'remaining', return_value=30), patch.object(S, 'owned_identity', side_effect=observe), \
             patch.object(S, 'immutable_json', return_value=self.fx[2]), \
             patch.object(S, 'request_info', return_value={'height': 0, 'state_hash_hex': 'aa' * 32}), \
             patch.object(S, 'save') as save:
            self.failure('H0_NODE_IDENTITY_CHANGED', S.fresh_node_heads, run, nodes)
            self.assertEqual(save.call_args.args[1]['failure'], 'H0_NODE_IDENTITY_CHANGED')
            self.failure('H0_EXACT_NODE_CENSUS', S.fresh_node_heads, run, nodes[:-1])

    def test_h0_original_phase_deadline_never_becomes_a_renewed_retry(self):
        run, nodes = self.h0_fixture()
        clock = [0.0]
        def late(_address, until):
            self.assertEqual(until, 2.0)
            clock[0] = 30.0
            raise S.Failure('INFO_REQUEST_DEADLINE')
        with patch.object(S.time, 'monotonic', side_effect=lambda: clock[0]), \
             patch.object(S, 'remaining', return_value=30), \
             patch.object(S, 'owned_identity', return_value={'pid': 100, 'start_ticks': 200}), \
             patch.object(S, 'immutable_json', return_value=self.fx[2]), \
             patch.object(S, 'request_info', side_effect=late) as info, patch.object(S, 'save') as save:
            self.failure('INITIAL_H0_DEADLINE', S.fresh_node_heads, run, nodes)
            info.assert_called_once()
        self.assertEqual(save.call_args.args[1]['failure'], 'INITIAL_H0_DEADLINE')
        self.assertEqual(save.call_args.args[1]['polls'][0]['failure'], 'INFO_REQUEST_DEADLINE')

    def test_ready_h2_requires_typed_real_zero_reservations_and_backlog(self):
        self.assertTrue(S.pristine_h2_health(self.health(), self.fx[1], self.fx[0]['profile_identity']))
        for key in ('reserve_count', 'backlog'):
            for bad in (1, True, False, None, -1, '0'):
                value = self.health(); value[key] = bad
                self.failure('POST_ENGINE_PRISTINE_COUNTS', S.pristine_h2_health,
                             value, self.fx[1], self.fx[0]['profile_identity'])
        value = self.health(); value['ready'] = False; value.pop('backlog')
        self.assertFalse(S.pristine_h2_health(value, self.fx[1], self.fx[0]['profile_identity']))

    def test_signed_h2_checks_actual_counts_before_any_checkpoint_or_replay(self):
        S.PLAN['input'] = self.fx[0]
        run, nodes = self.h0_fixture()
        value = self.health(); value['reserve_count'] = 1
        with patch.object(S, 'remaining', return_value=120), patch.object(S, 'daemons_live'), \
             patch.object(S, 'request', return_value=value) as query, patch.object(S, 'command') as command, \
             patch.object(S, 'save') as save:
            self.failure('POST_ENGINE_PRISTINE_COUNTS', S.signed_h2, run, nodes)
            self.assertEqual(query.call_args.args[1], {'operation': 'get_health'})
            query.assert_called_once(); command.assert_not_called()
        self.assertEqual(save.call_args.args[1]['failure'], 'POST_ENGINE_PRISTINE_COUNTS')

    def test_coordinator_all_four_loaded_info_responses_precede_first_engine(self):
        run, nodes = self.h0_fixture()
        S.PLAN.update(input=self.fx[0], input_sha256='44' * 32, routes=self.fx[-1])
        S.MODULES['cec-lab'] = types.SimpleNamespace(Run=Mock(return_value=run), RunContext=Mock())
        S.MODULES['cec-net-forwarder.py'] = types.SimpleNamespace(checked_resources=Mock(return_value={}))
        roles = (*S.VALIDATORS, 'bridge')
        holders, descriptors = {role: {} for role in roles}, {role: 40 + index for index, role in enumerate(S.VALIDATORS)}
        baseline = {role: {'namespace': {'net': 10 + index, 'user': 20}} for index, role in enumerate(roles)}
        events, channel = [], Mock(); channel.receive.return_value = {'op': 'go'}
        def start(_run, operator, kind, _net, _user, retained):
            role = operator['operator_id']; events.append((kind, role))
            if kind == 'engine':
                self.assertEqual([v for k, v in events if k == 'info'], list(S.VALIDATORS))
                raise S.Failure('PUBLIC_COMPONENT_STOP_BEFORE_ENGINE_EXEC')
            retained.append(nodes[S.VALIDATORS.index(role)])
        def probe(role, *_args):
            line = Mock(); row = next(row for row in self.fx[-1]['roster'] if row['operator_id'] == role)
            line.receive.side_effect = [
                {'status': 'PROBE_READY', 'role': role, 'namespace': baseline[role]['namespace']},
                {'status': 'ABCI_LISTENING', 'role': role, 'namespace': baseline[role]['namespace'],
                 'endpoint': row['abci'], 'attempts': 1}]
            return {'line': line}
        def info(address, _until):
            events.append(('info', next(row['operator_id'] for row in self.fx[1]['validators'] if row['abci_address'] == address)))
            return {'height': 0, 'state_hash_hex': 'aa' * 32}
        with contextlib.ExitStack() as stack:
            patches = {
                'isolated': Mock(return_value={'net': 1, 'user': 2}),
                'read': Mock(return_value=b'{"outer":{"pid":1,"start_ticks":2}}'),
                'process': Mock(return_value={'pid': 1, 'start_ticks': 2}), 'Line': Mock(return_value=channel),
                'lease': Mock(return_value=contextlib.nullcontext()), 'fresh_run': Mock(),
                'RetainedRunOperations': Mock(),
                'topology_start': Mock(return_value=(holders, descriptors, 50)),
                'all_offloads': Mock(return_value={}), 'all_snapshots': Mock(return_value=baseline),
                'forwarders_start': Mock(return_value={}), 'start_daemon': Mock(side_effect=start),
                'start_probe': Mock(side_effect=probe), 'probe_holder': Mock(return_value={}),
                'reap': Mock(return_value=0), 'remaining': Mock(return_value=30),
                'owned_identity': Mock(return_value={'pid': 100, 'start_ticks': 200}),
                'immutable_json': Mock(return_value=self.fx[2]), 'request_info': Mock(side_effect=info),
                'request': Mock(), 'daemon_stop': Mock(), 'begin_cleanup': Mock(),
                'close_all': Mock(return_value=[]), 'save': Mock(),
            }
            for name, replacement in patches.items():
                stack.enter_context(patch.object(S, name, replacement))
            stack.enter_context(patch.object(S.os, 'getppid', return_value=1))
            stack.enter_context(patch.object(S.os, 'close'))
            stack.enter_context(patch.object(S.ctypes, 'CDLL', return_value=types.SimpleNamespace(prctl=Mock(return_value=0))))
            self.assertEqual(S.coordinator(), 1)  # Deliberate fixture stop; no native process was created.
            patches['request'].assert_not_called()
        self.assertEqual(events, [('node', role) for role in S.VALIDATORS]
                         + [('info', role) for role in S.VALIDATORS] + [('engine', 'v000')])

    def test_checkpoint_actual_loopback_current_frame_errors_and_old_refusal(self):
        request={'operation':'get_checkpoint','height':2}
        checkpoint=CF.checkpoint(2,b' \n{"native":1}',b'{"native":2} ')
        cases=[(CF.frame(request,[checkpoint]),CF.cp.MEDIA_TYPE,None),
               (CF.frame(request,code='BUSY'),CF.cp.MEDIA_TYPE,'API_BUSY'),
               (b'{"ok":true,"data":{}}','application/json','API_CHECKPOINT_MALFORMED'),
               (b'{"ok":true,"data":{}}',CF.cp.MEDIA_TYPE,'API_CHECKPOINT_MALFORMED')]
        S.MODULES['cec-lab']=types.SimpleNamespace(checkpoints=CF.cp)
        for raw,media,error in cases:
            observed=[];errors=[]
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(2)
                address='127.0.0.1:'+str(listener.getsockname()[1])
                def serve():
                    try:
                        with listener.accept()[0] as conn:
                            conn.settimeout(2);incoming=bytearray()
                            while b'\r\n\r\n' not in incoming:
                                incoming.extend(conn.recv(4096))
                                self.assertLessEqual(len(incoming),8192)
                            head,body=incoming.split(b'\r\n\r\n',1)
                            count=int(next(line.split(b':',1)[1] for line in head.split(b'\r\n') if line.lower().startswith(b'content-length:')))
                            while len(body)<count:body+=conn.recv(count-len(body))
                            observed.append(json.loads(body))
                            response=(f'HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n\r\n').encode()+raw
                            conn.sendall(response)
                    except BaseException as failure:errors.append(type(failure).__name__)
                worker=threading.Thread(target=serve);worker.start()
                try:
                    with patch.object(S,'remaining',return_value=2),patch.object(S,'check_logs'):
                        if error:
                            self.failure(error,S._request_http,address,request,time.monotonic()+2,CF.cp.MAX_BODY,False)
                        else:
                            self.assertEqual(S._request_http(address,request,time.monotonic()+2,CF.cp.MAX_BODY,False),checkpoint)
                finally:
                    worker.join(3);self.assertFalse(worker.is_alive())
                self.assertEqual(observed,[request]);self.assertEqual(errors,[])

    def test_info_actual_public_loopback_bytes_with_bounded_owned_socket_cleanup(self):
        # Actual TCP and framing only. This server is a fixed public byte fixture,
        # not CecApplication, and carries no key, history, payment or native credit.
        observed, errors, accepted = [], [], []
        def serve():
            try:
                until = time.monotonic() + 2
                with listener.accept()[0] as connection:
                    accepted.append(connection)
                    raw = bytearray()
                    while len(raw) < 3:
                        left = until - time.monotonic()
                        if left <= 0:
                            raise TimeoutError('PUBLIC_FIXTURE_DEADLINE')
                        connection.settimeout(left)
                        part = connection.recv(3 - len(raw))
                        if not part:
                            raise RuntimeError('PUBLIC_FIXTURE_EOF')
                        raw.extend(part)
                    observed.append(bytes(raw))
                    if raw != b'\x02\x1a\x00':
                        raise RuntimeError('PUBLIC_FIXTURE_REQUEST')
                    for fragment in (PUBLIC_INFO_FRAME[:2], PUBLIC_INFO_FRAME[2:]):
                        left = until - time.monotonic()
                        if left <= 0:
                            raise TimeoutError('PUBLIC_FIXTURE_DEADLINE')
                        connection.settimeout(left)
                        connection.sendall(fragment)
            except BaseException as error:
                errors.append(type(error).__name__)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(2)
            address = '127.0.0.1:' + str(listener.getsockname()[1])
            S.PLAN['routes'] = copy.deepcopy(self.fx[-1])
            S.PLAN['routes']['roster'][0]['abci'] = address
            worker = threading.Thread(target=serve, name='cec-public-info-byte-fixture')
            worker.start()
            try:
                with patch.object(S, 'own_role'), patch.object(S, 'remaining', return_value=2), patch.object(S, 'check_logs'):
                    self.assertEqual(S.request_info(address, time.monotonic() + 2),
                                     {'height': 0, 'state_hash_hex': 'aa' * 32})
            finally:
                listener.close()
                worker.join(3)
                self.assertFalse(worker.is_alive(), 'Bounded fixture thread did not finish')
        self.assertEqual(errors, [])
        self.assertEqual(observed, [b'\x02\x1a\x00'])
        self.assertEqual(listener.fileno(), -1)
        self.assertEqual([connection.fileno() for connection in accepted], [-1])


if __name__ == '__main__':
    unittest.main(verbosity=2)
