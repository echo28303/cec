"""Public structural configuration fixtures; no native execution or key reads."""
import copy
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
os.environ['CEC_LAB_REPOSITORY'] = str(ROOT)
loader = importlib.machinery.SourceFileLoader('cec_lab_anchor_config_test', str(ROOT / 'scripts/cec-lab'))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)
RUN_ID, GENESIS, CONFIG = '01' * 16, '02' * 32, '03' * 32
LOCAL = {'verification_workers': 1, 'node_proof_threads': 1, 'collector_workers': 1,
         'max_pending': 4, 'max_per_peer': 2, 'request_timeout_ms': 1000}


class AnchorConfig(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.scratch = tempfile.TemporaryDirectory(prefix='anchor-config-public-test-', dir=ROOT / '.local')
        self.addCleanup(self.scratch.cleanup)
        self.base = Path(self.scratch.name)
        self.fixture_count = 0

    def fixture(self, count=4):
        self.fixture_count += 1
        path = self.base / str(self.fixture_count)
        path.mkdir(mode=0o700)
        (path / 'validators').mkdir(mode=0o700)
        lab.write_new(path / 'RUN-SENTINEL.json', lab.encoded({'schema': 'cec-public-config-test-v1',
            'runtime_secrets': False, 'scope': 'public structural fixture; no native validation claim'}))
        lab.write_new(path / 'operation.lock', b'')
        roster = [{'operator_id': f'v{index:03}', 'engine_node_id': f'{index + 1:040x}',
                   'engine_rpc': f'127.0.0.1:{20000 + index}'} for index in range(count)]
        for native in roster:
            directory = path / 'validators' / native['operator_id']
            directory.mkdir(mode=0o700)
            (directory / 'native-guard').mkdir(mode=0o700)
            (directory / 'comet-home/config').mkdir(parents=True, mode=0o700)
        run = lab.Run.__new__(lab.Run)
        run.path = path
        run.manifest = {'run_id': RUN_ID, 'engine_genesis_sha256': GENESIS, 'config_hash_hex': CONFIG,
                        'validators': [], 'immutable_files_sha256': {}, 'guarded_engine': lab.guarded_engine_provenance()}
        for native in roster:
            name = native['operator_id']
            entry = dict(native, node_config=f'validators/{name}/node.json',
                         native_guard_directory=f'validators/{name}/native-guard', engine_home=f'validators/{name}/comet-home')
            run.manifest['validators'].append(entry)
            validator = dict(native, api_listen_address='127.0.0.1:22000', abci_listen_address='127.0.0.1:22001')
            self.put(run, entry['node_config'], lab.fresh_node_config(path, RUN_ID, validator, roster,
                LOCAL, GENESIS, CONFIG, []))
            self.put(run, f'validators/{name}/native-provisioning.json', {'schema': 'cec-lab-native-provisioning-v0',
                'run_id': RUN_ID, 'operator_id': name, 'genesis_sha256': GENESIS,
                'public_identity': {'schema': 'cec-native-guard-provision-v0', 'node_id': native['engine_node_id']}})
            self.put(run, f'validators/{name}/comet-home/config/config.toml',
                f'[rpc]\nladdr = "tcp://{native["engine_rpc"]}"\n'.encode())
        self.put(run, 'generated-public.json', {'validators': [{'operator_id': row['operator_id']} for row in roster]})
        return run, roster

    def put(self, run, relative, value):
        path = run.path / relative
        raw = value if isinstance(value, bytes) else lab.encoded(value)
        path.write_bytes(raw)
        path.chmod(0o600)
        run.manifest['immutable_files_sha256'][relative] = lab.digest(path)

    def expect(self, code, function, *args):
        with self.assertRaisesRegex(lab.LabError, '^' + code + '$'):
            function(*args)

    def test_fresh_n1_n4_n16_exact_sources_and_existing_guard_path(self):
        for count in [1, 4, 16]:
            with self.subTest(count=count):
                run, roster = self.fixture(count)
                run.validate_anchor_sync()
                for native in roster:
                    sync = lab.anchor_sync_config(run.path, RUN_ID, native['operator_id'], roster)
                    self.assertEqual(set(sync), {'run_id', 'guard_directory', 'sources'})
                    self.assertEqual(sync['run_id'], RUN_ID)
                    self.assertEqual(sync['guard_directory'], str(run.path / 'validators' / native['operator_id'] / 'native-guard'))
                    self.assertTrue(Path(sync['guard_directory']).is_dir())
                    self.assertEqual(sync['sources'], [{'node_id': row['engine_node_id'], 'rpc': row['engine_rpc']}
                        for row in roster if row['operator_id'] != native['operator_id']])
                    self.assertEqual(len(sync['sources']), count - 1)
                    config = lab.read_json(run.path / 'validators' / native['operator_id'] / 'node.json')
                    self.assertEqual(config['schema'], 'cec-node-config-v1')
                    self.assertEqual(config['anchor_sync'], sync)

    def test_duplicate_operator_native_id_and_rpc_are_refused(self):
        _, original = self.fixture()
        for field in ['operator_id', 'engine_node_id', 'engine_rpc']:
            with self.subTest(field=field):
                roster = copy.deepcopy(original)
                roster[1][field] = roster[0][field]
                self.expect('ANCHOR_SOURCE_DUPLICATE', lab.native_source_roster, roster)

    def test_roster_bounds_and_literal_canonical_loopback_socketaddr(self):
        _, original = self.fixture(1)
        for roster in [[], tuple(original), original * 17]:
            self.expect('ANCHOR_SOURCE_ROSTER_BOUND', lab.native_source_roster, roster)
        for address in ['127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:080', 'localhost:80',
                        '192.0.2.1:80', 'https://127.0.0.1:80', '0.0.0.0:80', '[::]:80',
                        '[::1%lo]:80', '::1:80', '[0:0:0:0:0:0:0:1]:80', None, 80]:
            with self.subTest(address=address):
                row = dict(original[0], engine_rpc=address)
                self.expect('ANCHOR_SOURCE_RPC', lab.native_source_roster, [row])
        self.assertEqual(lab.native_source_roster([dict(original[0], engine_rpc='[::1]:80')])[0]['engine_rpc'], '[::1]:80')

    def test_native_ids_and_operator_paths_are_strict(self):
        _, original = self.fixture(1)
        for identity in ['1' * 39, '1' * 41, 'A' * 40, 'g' * 40, None, 1]:
            self.expect('ANCHOR_SOURCE_IDENTITY', lab.native_source_roster, [dict(original[0], engine_node_id=identity)])
        for operator in ['', '.', '..', '../foreign', 'a/b', '_leading', 'x' * 65]:
            self.expect('ANCHOR_SOURCE_IDENTITY', lab.native_source_roster, [dict(original[0], operator_id=operator)])

    def test_run_identity_and_own_operator_are_required(self):
        run, roster = self.fixture(1)
        for identity in ['0' * 31, 'A' * 32, 'g' * 32, None, 1]:
            self.expect('ANCHOR_RUN_IDENTITY', lab.anchor_sync_config, run.path, identity, 'v000', roster)
        self.expect('ANCHOR_RUN_IDENTITY', lab.anchor_sync_config, run.path.relative_to(ROOT), RUN_ID, 'v000', roster)
        self.expect('ANCHOR_OPERATOR_MISSING', lab.anchor_sync_config, run.path, RUN_ID, 'v999', roster)

    def test_guard_directory_missing_unsafe_and_symlink_are_refused(self):
        run, roster = self.fixture(1)
        guard = run.path / 'validators/v000/native-guard'
        guard.chmod(0o755)
        self.expect('OWNER_ONLY_PATH_REQUIRED', lab.anchor_sync_config, run.path, RUN_ID, 'v000', roster)
        guard.chmod(0o700); guard.rmdir()
        with self.assertRaises(FileNotFoundError):
            lab.anchor_sync_config(run.path, RUN_ID, 'v000', roster)
        foreign = run.path / 'unused-directory'; foreign.mkdir(mode=0o700)
        guard.symlink_to(foreign, target_is_directory=True)
        self.expect('OWNER_ONLY_PATH_REQUIRED', lab.anchor_sync_config, run.path, RUN_ID, 'v000', roster)

    def test_fresh_builder_cannot_substitute_an_unrelated_native_identity(self):
        run, roster = self.fixture(1)
        validator = dict(roster[0], engine_node_id='f' * 40,
                         abci_listen_address='127.0.0.1:22000', api_listen_address='127.0.0.1:22001')
        self.expect('ANCHOR_FRESH_IDENTITY_MISMATCH', lab.fresh_node_config,
                    run.path, RUN_ID, validator, roster, LOCAL, GENESIS, CONFIG, [])

    def test_node_config_mutations_cannot_change_fixed_peer_map(self):
        changes = {
            'absent': lambda value: value.pop('anchor_sync'),
            'run': lambda value: value['anchor_sync'].update(run_id='ff' * 16),
            'relative_guard': lambda value: value['anchor_sync'].update(guard_directory='validators/v000/native-guard'),
            'foreign_guard': lambda value: value['anchor_sync'].update(guard_directory='/tmp/unused-public-test'),
            'extra_field': lambda value: value['anchor_sync'].update(extra='public-disallowed'),
            'empty': lambda value: value['anchor_sync'].update(sources=[]),
            'duplicate': lambda value: value['anchor_sync']['sources'].append(dict(value['anchor_sync']['sources'][0])),
            'self': lambda value: value['anchor_sync']['sources'][0].update(node_id=value['engine_node_id']),
            'wrong_rpc': lambda value: value['anchor_sync']['sources'][0].update(rpc='127.0.0.1:65000'),
            'wrong_id': lambda value: value['anchor_sync']['sources'][0].update(node_id='f' * 40),
            'source_field': lambda value: value['anchor_sync']['sources'][0].update(extra=1),
            'order': lambda value: value['anchor_sync']['sources'].reverse(),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                run, _ = self.fixture()
                relative = 'validators/v000/node.json'
                config = lab.read_json(run.path / relative); change(config); self.put(run, relative, config)
                self.expect('ANCHOR_NODE_SOURCE_MAP', run.validate_anchor_sync)

    def test_node_config_version_identity_context_and_path_are_bound(self):
        for field, replacement in [('schema', 'cec-node-config-v0'), ('engine_node_id', 'f' * 40),
                ('engine_rpc', '127.0.0.1:65000'), ('engine_genesis', '/tmp/unused.json'),
                ('engine_genesis_sha256_hex', 'f' * 64), ('config_hash_hex', 'f' * 64)]:
            with self.subTest(field=field):
                run, _ = self.fixture(1); relative = 'validators/v000/node.json'
                config = lab.read_json(run.path / relative); config[field] = replacement; self.put(run, relative, config)
                self.expect('ANCHOR_NODE_CONFIG_VERSION' if field == 'schema' else 'ANCHOR_NODE_CONFIG_CONTEXT', run.validate_anchor_sync)
        run, _ = self.fixture(1)
        run.manifest['validators'][0]['native_guard_directory'] = 'validators/v999/native-guard'
        self.expect('ANCHOR_OPERATOR_PATH', run.validate_anchor_sync)

    def test_provisioned_id_generated_roster_and_native_rpc_match(self):
        for name in ['provisioned_id', 'provisioned_run', 'generated_roster', 'native_rpc', 'malformed_toml']:
            with self.subTest(name=name):
                run, _ = self.fixture(1)
                if name.startswith('provisioned'):
                    path = 'validators/v000/native-provisioning.json'; value = lab.read_json(run.path / path)
                    if name == 'provisioned_id': value['public_identity']['node_id'] = 'f' * 40
                    else: value['run_id'] = 'f' * 32
                    self.put(run, path, value); code = 'ANCHOR_PROVISIONED_IDENTITY'
                elif name == 'generated_roster':
                    self.put(run, 'generated-public.json', {'validators': []}); code = 'ANCHOR_GENERATED_ROSTER_MISMATCH'
                else:
                    self.put(run, 'validators/v000/comet-home/config/config.toml',
                        b'[rpc]\nladdr="tcp://127.0.0.1:65535"\n' if name == 'native_rpc' else b'[rpc\ninvalid')
                    code = 'ANCHOR_ENGINE_RPC_CONFIG'
                self.expect(code, run.validate_anchor_sync)

    def test_missing_or_changed_pinned_config_is_refused(self):
        for change in ['missing_pin', 'changed_bytes']:
            run, _ = self.fixture(1); relative = 'validators/v000/node.json'
            if change == 'missing_pin': del run.manifest['immutable_files_sha256'][relative]
            else:
                with (run.path / relative).open('ab') as stream: stream.write(b' ')
            self.expect('ANCHOR_IMMUTABLE_INPUT_CHANGED', run.validate_anchor_sync)

    def test_start_and_direct_spawn_refuse_before_process_or_signing_changes(self):
        run, _ = self.fixture()
        relative = 'validators/v000/node.json'; config = lab.read_json(run.path / relative)
        config['anchor_sync']['sources'] = []; self.put(run, relative, config)
        before = {str(p.relative_to(run.path)): p.read_bytes() for p in run.path.rglob('*') if p.is_file()}
        with patch.object(run, 'spawn', side_effect=AssertionError('no child before fixed-map check')) as child, \
             patch.object(run, 'native_preflight', side_effect=AssertionError('no signing state reads')) as native, \
             patch.object(run, 'processes', side_effect=AssertionError('no process observation mutation')) as processes:
            self.expect('ANCHOR_NODE_SOURCE_MAP', run.start)
            child.assert_not_called(); native.assert_not_called(); processes.assert_not_called()
        with patch.object(lab.subprocess, 'Popen', side_effect=AssertionError('no direct child')) as child:
            self.expect('ANCHOR_NODE_SOURCE_MAP', run.spawn, run.manifest['validators'][0], 'node', [])
            child.assert_not_called()
        self.assertEqual(before, {str(p.relative_to(run.path)): p.read_bytes() for p in run.path.rglob('*') if p.is_file()})

    def test_constructed_maps_do_not_share_mutable_source_lists(self):
        run, roster = self.fixture()
        first = lab.anchor_sync_config(run.path, RUN_ID, 'v000', roster)
        second = lab.anchor_sync_config(run.path, RUN_ID, 'v001', roster)
        expected = copy.deepcopy(second)
        first['sources'][0]['rpc'] = '127.0.0.1:65535'
        self.assertEqual(second, expected)
        self.assertEqual(roster[1]['engine_rpc'], '127.0.0.1:20001')

    def test_reviewed_candidate_requires_explicit_sync_control_capability(self):
        candidate = self.base / 'public-candidate.json'
        value = {'schema': 'cec-native-engine-guard-candidate-v0', 'status': 'COMPONENT_TESTS_PASS',
            'binary': str(self.base / 'must-not-open'), 'binary_sha256': lab.GUARD_BINARY_SHA256,
            'upstream_commit': lab.GUARD_UPSTREAM_COMMIT, 'original_engine_lock_sha256': lab.GUARD_ORIGINAL_LOCK_SHA256,
            'native_storage_observation': dict(lab.GUARD_NATIVE_STORAGE_OBSERVATION)}
        candidate.write_bytes(lab.encoded(value))
        # This test isolates only the metadata boundary after a synthetic pin;
        # actual candidate lock/binary readback remains separately recorded.
        with patch.object(lab, 'digest', return_value=lab.GUARD_CANDIDATE_SHA256):
            self.expect('ENGINE_GUARD_CANDIDATE_CONTEXT', lab.reviewed_guard_candidate, candidate)
            value['native_sync_control'] = dict(lab.GUARD_NATIVE_SYNC_CONTROL, status_epoch_barrier=False)
            candidate.write_bytes(lab.encoded(value))
            self.expect('ENGINE_GUARD_CANDIDATE_CONTEXT', lab.reviewed_guard_candidate, candidate)

    def test_reviewed_candidate_requires_exact_storage_observation_capability(self):
        candidate = self.base / 'public-storage-candidate.json'
        original = {'schema':'cec-native-engine-guard-candidate-v0', 'status':'COMPONENT_TESTS_PASS',
            'binary':str(self.base / 'must-not-open'), 'binary_sha256':lab.GUARD_BINARY_SHA256,
            'upstream_commit':lab.GUARD_UPSTREAM_COMMIT, 'original_engine_lock_sha256':lab.GUARD_ORIGINAL_LOCK_SHA256,
            'native_sync_control':dict(lab.GUARD_NATIVE_SYNC_CONTROL),
            'native_storage_observation':dict(lab.GUARD_NATIVE_STORAGE_OBSERVATION)}
        changes = {
            'absent':lambda value: value.pop('native_storage_observation'),
            'null':lambda value: value.update(native_storage_observation=None),
            'list':lambda value: value.update(native_storage_observation=[]),
            'request':lambda value: value['native_storage_observation'].update(request_schema='unreviewed-request'),
            'response':lambda value: value['native_storage_observation'].update(response_schema='unreviewed-response'),
            'snapshot':lambda value: value['native_storage_observation'].update(snapshot_schema='unreviewed-snapshot'),
            'socket':lambda value: value['native_storage_observation'].update(socket_name='unreviewed.sock'),
            'false':lambda value: value['native_storage_observation'].update(read_only=False),
            'integer':lambda value: value['native_storage_observation'].update(read_only=1),
            'string':lambda value: value['native_storage_observation'].update(read_only='true'),
            'extra':lambda value: value['native_storage_observation'].update(extra='public-disallowed'),
            'missing_field':lambda value: value['native_storage_observation'].pop('read_only'),
        }
        # Pin is synthetic only to isolate every exact capability field. None of
        # these fixtures can reach a binary or a native request.
        with patch.object(lab, 'digest', return_value=lab.GUARD_CANDIDATE_SHA256):
            for name, change in changes.items():
                with self.subTest(name=name):
                    value = copy.deepcopy(original); change(value)
                    candidate.write_bytes(lab.encoded(value))
                    self.expect('ENGINE_GUARD_CANDIDATE_CONTEXT', lab.reviewed_guard_candidate, candidate)

    def test_valid_storage_capability_reaches_unchanged_binary_pin_check(self):
        candidate = self.base / 'public-valid-storage-candidate.json'
        candidate.write_bytes(lab.encoded({'schema':'cec-native-engine-guard-candidate-v0',
            'status':'COMPONENT_TESTS_PASS', 'binary':str(self.base / 'absent-binary'),
            'binary_sha256':lab.GUARD_BINARY_SHA256, 'upstream_commit':lab.GUARD_UPSTREAM_COMMIT,
            'original_engine_lock_sha256':lab.GUARD_ORIGINAL_LOCK_SHA256,
            'native_sync_control':dict(lab.GUARD_NATIVE_SYNC_CONTROL),
            'native_storage_observation':dict(lab.GUARD_NATIVE_STORAGE_OBSERVATION)}))
        with patch.object(lab, 'digest', return_value=lab.GUARD_CANDIDATE_SHA256):
            self.expect('ENGINE_GUARD_BINARY_PIN_MISMATCH', lab.reviewed_guard_candidate, candidate)


if __name__ == '__main__':
    unittest.main()
