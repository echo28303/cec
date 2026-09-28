"""Actual manifest construction -> Run -> W08 context handoff, using public files.

No native image, wallet, signing key or network is created. Only the unrelated
image qualification boundary is mocked; manifest and context checks are real.
"""
import ast
import copy
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    loader.exec_module(value)
    return value


L = module('w08_manifest_lab', ROOT / 'scripts/cec-lab')
K = module('w08_manifest_coordinator', ROOT / 'scripts/ironwood-concurrent-namespace.py')
F = module('w08_manifest_runtime_fixture', ROOT / 'crates/cec-lab/tests/w08_namespace_contract.py')
S = F.S


def producer_statements():
    # Execute the real initializer's manifest construction and identity-field
    # assignments. Do not independently recreate the producer's schema in tests.
    tree = ast.parse(Path(L.__file__).read_text())
    initialize = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'initialize')
    statements = []
    for node in ast.walk(initialize):
        if not isinstance(node, ast.Assign):
            continue
        target = node.targets[0]
        if isinstance(target, ast.Name) and target.id == 'manifest':
            statements.append(node)
        elif (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
              and target.value.id == 'manifest' and isinstance(target.slice, ast.Constant)
              and target.slice.value == 'network_id_hex'):
            statements.append(node)
    return compile(ast.Module(body=sorted(statements, key=lambda n: n.lineno), type_ignores=[]),
                   L.__file__, 'exec')


class ManifestHandoff(unittest.TestCase):
    def setUp(self):
        self.umask = os.umask(0o077)
        self.addCleanup(os.umask, self.umask)
        self.tmp = tempfile.TemporaryDirectory(prefix='w08-public-identity-', dir=ROOT / '.local')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.generated = {'schema': 'cec-lab-generated-v0', 'network_id_hex': 'ab' * 32,
                          'config_hash_hex': 'cd' * 32, 'profile_id_hex': 'ef' * 32, 'mode': 'cec'}
        self.sentinel = {'schema': 'cec-lab-run-v0', 'canonical_path': str(self.path), 'run_id': '12' * 16}
        self.put('RUN-SENTINEL.json', self.sentinel)
        self.put('generated-public.json', self.generated)
        self.nodes = []
        for i in range(4):
            name = f'v{i:03}'
            relative = f'validators/{name}/node.json'
            self.put(relative, {'public_fixture': True})
            self.nodes.append({'operator_id': name, 'node_config': relative})
        (self.path / 'bin').mkdir(mode=0o700)
        (self.path / 'bin/node').write_bytes(b'public fixture; never executable')
        self.binaries = {'node': {'file': 'bin/node', 'sha256': L.digest(self.path / 'bin/node')}}

    def put(self, name, value):
        path = self.path / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(L.encoded(value))
        path.chmod(0o600)

    def produce(self):
        scope = dict(L.__dict__)
        immutable = ['RUN-SENTINEL.json', 'generated-public.json', *[n['node_config'] for n in self.nodes]]
        scope.update(run=self.path, run_id=self.sentinel['run_id'], genesis_hash='34' * 32,
                     generated=self.generated, plan={'mode': self.generated['mode'], 'local': {}},
                     binaries=self.binaries, nodes=self.nodes, public_files=immutable, immutable=immutable,
                     git=SimpleNamespace(stdout='public-component-fixture'), dirty=SimpleNamespace(stdout=''),
                     commands=[], provenance={'sha256': '56' * 32})
        exec(producer_statements(), scope)
        return scope['manifest']

    def load(self, manifest):
        self.put('manifest.json', manifest)
        (self.path / 'manifest.sha256').write_text(L.digest(self.path / 'manifest.json') + '\n')
        return L.Run(self.path)

    def contexts(self, run):
        class Held:
            def assert_held(self, actual):
                if actual is not run:
                    raise AssertionError('foreign run')
        plan = {'input': {'run': str(run.path), 'run_id': run.manifest['run_id'],
                         'manifest_sha256': run.manifest_hash, 'mode': run.manifest['mode'],
                         'binary_sha256': {'node': self.binaries['node']['sha256']}},
                'routes': {'roster': [{'operator_id': n['operator_id'], 'cec_peer_id': 'public-peer'}
                                     for n in self.nodes]}}
        with patch.object(K, 'S', S), patch.object(K, 'B', F.B), \
             patch.object(F.B, 'validate_w08_node_build'), patch.object(S, 'PLAN', plan), \
             patch.object(S, 'CONTRACT', SimpleNamespace(kind='concurrent')), \
             patch.object(S, 'HeldRunLease', Held), patch.object(S, 'mod', return_value=L):
            contexts = K.W08RuntimeContexts(run, Held(), 'real_wallet',
                {'schema': 'cec-concurrent-load-plan-v4'}, {'binary': self.binaries['node']}, {}, {})
            projection = contexts.projection()
            self.assertEqual(len(projection['contexts']), 4)
            for binding in contexts.bindings.values():
                self.assertEqual(json.loads(binding.path.read_bytes())['network_id_hex'], self.generated['network_id_hex'])
            # Re-pinning altered public context bytes must not defeat the join.
            binding = contexts.bindings['v001']
            altered = json.loads(binding.path.read_bytes())
            altered['network_id_hex'] = '00' * 32
            self.put(str(binding.path.relative_to(self.path)), altered)
            binding.pin = L.digest(binding.path)
            with self.assertRaisesRegex(S.Failure, 'W08_RUNTIME_IDENTITY'):
                binding.check()

    def test_actual_initializer_manifest_reaches_all_w08_runtime_roles(self):
        self.contexts(self.load(self.produce()))

    def test_bft_identity_handoff_preserves_null_gate(self):
        self.generated['mode'] = 'bft-control'
        self.put('generated-public.json', self.generated)
        self.contexts(self.load(self.produce()))
        self.assertFalse((self.path / 'w08-node-gate').exists())

    def test_old_omission_is_readable_but_refused_before_w08_context_creation(self):
        manifest = self.produce()
        del manifest['network_id_hex']
        run = self.load(manifest)
        with self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_REQUIRED'):
            self.contexts(run)
        self.assertFalse((self.path / 'w08-runtime').exists())

    def test_manifest_identity_mismatch_or_malformed_is_refused_on_load(self):
        manifest = self.produce()
        for network in ('00' * 32, 'AB' * 32, 'ab' * 31, '', None, 123):
            with self.subTest(network=network), self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_MISMATCH'):
                self.load(dict(manifest, network_id_hex=network))

    def test_generated_identity_missing_or_malformed_is_refused_by_producer(self):
        for network in (None, 'AB' * 32, 'a' * 63, 0):
            generated = dict(self.generated)
            if network is None:
                del generated['network_id_hex']
            else:
                generated['network_id_hex'] = network
            self.put('generated-public.json', generated)
            with self.subTest(network=network), self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_ENCODING'):
                self.produce()

    def test_generated_pin_and_context_joins_cannot_be_bypassed(self):
        manifest = self.produce()
        unpinned = copy.deepcopy(manifest)
        del unpinned['immutable_files_sha256']['generated-public.json']
        with self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_ARTIFACT_CHANGED'):
            L.generated_network_identity(self.path, unpinned)
        self.put('generated-public.json', dict(self.generated, network_id_hex='00' * 32))
        with self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_ARTIFACT_CHANGED'):
            L.generated_network_identity(self.path, manifest)
        for key in ('mode', 'config_hash_hex', 'profile_id_hex'):
            self.put('generated-public.json', dict(self.generated, **{key: 'different'}))
            with self.subTest(key=key), self.assertRaisesRegex(L.LabError, 'NETWORK_IDENTITY_CONTEXT_MISMATCH'):
                self.produce()


if __name__ == '__main__':
    unittest.main()
