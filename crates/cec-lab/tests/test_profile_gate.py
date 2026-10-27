"""Active-profile launch boundary, with public synthetic metadata only.

The compiled identity subprocess is mocked; no generator, prover, native engine,
wallet or signing identity is executed/created by this component suite. Synthetic
VERIFIED_LOCAL strings exercise the parser and are not artifact qualification.
"""
import ast
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

REPOSITORY = Path(__file__).resolve().parents[3]
os.environ["CEC_LAB_REPOSITORY"] = str(REPOSITORY)
loader = importlib.machinery.SourceFileLoader("cec_lab_profile_gate_test", str(REPOSITORY / "scripts/cec-lab"))
spec = importlib.util.spec_from_loader(loader.name, loader)
lab = importlib.util.module_from_spec(spec)
loader.exec_module(lab)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def snapshot(directory):
    return {str(path.relative_to(directory)): sha(path.read_bytes())
            for path in directory.rglob("*") if path.is_file()}


class ProfileGate(unittest.TestCase):
    def setUp(self):
        os.umask(0o077)
        self.root = REPOSITORY / ".local" / ("lab-profile-gate-test-" + uuid.uuid4().hex)
        self.root.mkdir(mode=0o700)
        (self.root / "artifacts").mkdir(mode=0o700)
        (self.root / ".local").mkdir(mode=0o700)
        self.root_patch = patch.object(lab, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.put(self.root / "RUN-SENTINEL.json", {"scope": "public synthetic profile parser/launcher component",
            "no_native_or_signing": True, "never_launch_as_node": True})
        self.make_profile(self.root / "artifacts", self.root / "Cargo.lock")
        self.generator = self.root / "synthetic-generator-not-executable"
        self.generator.write_bytes(b"public synthetic compiled-identity stand-in; never executed")
        self.identity = {"schema": "cec-lab-profile-identity-v1", "profile_name": lab.ACTIVE_PROFILE_NAME,
            "profile_id_hex": "55" * 32,
            "artifact_sha256": lab.profile_artifact_hashes(self.root / "artifacts", self.root / "Cargo.lock"),
            "driver_sha256": lab.digest(Path(lab.__file__))}
        self.output = lab.encoded(self.identity)

    def put(self, path, value):
        path.write_bytes(lab.encoded(value))

    def make_profile(self, directory, cargo, name="CEC-NAM", status=None):
        directory.mkdir(mode=0o700, exist_ok=True)
        (directory / "nam-parameters.bin").write_bytes(b"public synthetic NAM parameters:" + name.encode())
        (directory / "nam-verifier.bin").write_bytes(b"public synthetic NAM verifier:" + name.encode())
        cargo.write_bytes(b"public synthetic Cargo lock")

    def result(self, value=None, **changes):
        return SimpleNamespace(**{"returncode": 0, "stdout": self.output if value is None else lab.encoded(value),
                                  "stderr": b"", **changes})

    def query(self):
        return lab.reference_profile_identity(self.generator, lab.digest(self.generator))

    def make_run(self, path=None):
        path = self.root / ".local/run" if path is None else path
        path.mkdir(mode=0o700)
        (path / "profile").mkdir(mode=0o700)
        (path / "bin").mkdir(mode=0o700)
        for name in lab.PROFILE_FILES:
            source = self.root / "Cargo.lock" if name == "Cargo.lock" else self.root / "artifacts" / name
            (path / "profile" / name).write_bytes(source.read_bytes())
        (path / "bin/cec-lab").write_bytes(self.generator.read_bytes())
        (path / "bin/cec-lab-driver.py").write_bytes(Path(lab.__file__).read_bytes())
        self.put(path / "generated-public.json", {"schema":"cec-lab-generated-v0","mode":"cec",
            "network_id_hex":"88"*32,"profile_id_hex":self.identity["profile_id_hex"],"config_hash_hex":"66"*32,
            "genesis_artifact_hex":"11"*32,"resource_policy_id_hex":"22"*32,"descriptor_id_hex":"33"*32,
            "pndr_local_authorization":True})
        self.put(path / "network-descriptor.json", {"schema_version":"cec-network-nam-v1",
            "profile_id":self.identity["profile_id_hex"],"genesis_artifact":"11"*32})
        (path / "nam-genesis.bin").write_bytes(b"public synthetic NAM genesis")
        self.put(path / "app-state.json", {"schema_version":"cec-engine-app-state-nam-v1",
            "network_descriptor_hex":(path/"network-descriptor.json").read_bytes().hex(),
            "nam_genesis_hex":(path/"nam-genesis.bin").read_bytes().hex()})
        self.put(path / "profile/initialization-trust.json", {"schema":"cec-nam-initialization-trust-v1",
            "genesis_artifact":"11"*32,"proof":self.identity["profile_id_hex"],"policy":"22"*32,"descriptor":"33"*32})
        self.put(path / "normalized-plan.json", {"pndr_local_authorization":True})
        self.put(path / "pndr-local-authorization.json", {"scope":"synthetic parser component only"})
        sentinel = {"schema": "cec-lab-run-v0", "canonical_path": str(path), "run_id": "77" * 16}
        self.put(path / "RUN-SENTINEL.json", sentinel)
        (path / "operation.lock").write_bytes(b"")
        for name in ["cpu-envelope.json", "resource-policy.json"]:
            self.put(path / name, {"scope": "public synthetic profile-gate metadata"})
        manifest = {"schema": "cec-lab-manifest-v0", "run_id": sentinel["run_id"],
            "mode": "cec", "network_id_hex": "88" * 32, "native_signing_guard_version": 1,
            "sentinel_sha256": lab.digest(path / "RUN-SENTINEL.json"),
            "profile_id_hex": self.identity["profile_id_hex"], "config_hash_hex": "66" * 32,
            "pndr_local_authorization":"pndr-local-authorization.json",
            "driver_sha256": self.identity["driver_sha256"], "validators": [{"operator_id": "v000"}],
            "immutable_files_sha256": {str(item.relative_to(path)): lab.digest(item)
                                       for item in path.rglob("*") if item.is_file()},
            "binaries": {"generator": {"file": "bin/cec-lab", "sha256": lab.digest(path / "bin/cec-lab")},
                         "driver": {"file": "bin/cec-lab-driver.py", "sha256": self.identity["driver_sha256"]}}}
        self.put(path / "manifest.json", manifest)
        (path / "manifest.sha256").write_text(lab.digest(path / "manifest.json") + "\n")
        self.put(path / "processes.json", {"run_id": sentinel["run_id"],
            "manifest_sha256": lab.digest(path / "manifest.json"), "processes": []})
        # Profile parser component fixture: deliberately no native guard keys.
        run = lab.Run.__new__(lab.Run)
        run.path, run.manifest = path, manifest
        run.manifest_hash = lab.digest(path / "manifest.json")
        run._context, run._runtime_binaries, run.runtime_selection = None, {}, None
        return run

    def controller_fixture(self, name="integration-run-01"):
        source = self.root/'scripts/cec-lab'
        source.parent.mkdir(mode=0o700)
        source.write_bytes(Path(lab.__file__).read_bytes())
        path = self.root/'.local/CEC-NAM/S08'/name/'native'
        path.parent.mkdir(parents=True,mode=0o700)
        run = self.make_run(path)
        driver = run.path/'bin/cec-lab-driver.py'
        driver.write_bytes(b'public synthetic original frozen driver; never executed')
        old_driver = lab.digest(driver)
        run.manifest['driver_sha256'] = old_driver
        run.manifest['binaries']['driver']['sha256'] = old_driver
        run.manifest['immutable_files_sha256']['bin/cec-lab-driver.py'] = old_driver
        self.put(run.path/'manifest.json',run.manifest)
        run.manifest_hash = lab.digest(run.path/'manifest.json')
        (run.path/'manifest.sha256').write_text(run.manifest_hash+'\n')
        self.put(run.path.parent/'runtime.json',{'scope':'public synthetic controller binding only'})
        loader = importlib.machinery.SourceFileLoader('controller_fixture_artifacts',str(REPOSITORY/'scripts/cec_artifacts.py'))
        spec = importlib.util.spec_from_loader(loader.name,loader)
        artifacts = importlib.util.module_from_spec(spec); loader.exec_module(artifacts)
        store = artifacts.Store(self.root/'controller-store')
        provenance = {'native_manifest_sha256':run.manifest_hash,'run_id':run.manifest['run_id'],
            'original_generator_sha256':run.manifest['binaries']['generator']['sha256'],
            'original_driver_sha256':old_driver,'original_runtime_sha256':lab.digest(run.path.parent/'runtime.json')}
        build_id = store.publish_build({'controller':source},provenance)
        _,build = store.select(build_id)
        run._nam_supply_controller = (build_id,build)
        identity = copy.deepcopy(self.identity); identity['driver_sha256'] = old_driver
        for name,value in [('NAM_SUPPLY_SOURCE_ROOT',self.root),
                           ('NAM_SUPPLY_ARTIFACT_STORE',store.root),('__file__',str(source))]:
            current = patch.object(lab,name,value); current.start()
            self.addCleanup(current.stop)
        return run,build,identity,source,store.object(build['roles']['controller']['sha256'])

    def test_initializer_handoff_reuses_actual_prekey_identity_without_query(self):
        run = self.make_run()
        tree = ast.parse(Path(lab.__file__).read_bytes())
        initializer = next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='initialize')
        handoff = next(node for node in ast.walk(initializer) if isinstance(node,ast.Assign)
                       and any(isinstance(target,ast.Attribute) and target.attr=='_compiled_profile_identity'
                               for target in node.targets))
        generator = Path(run.binary('generator'))
        before = snapshot(run.path)
        # Execute the maintained initializer's actual handoff assignment, rather
        # than reconstructing its cache tuple in a parallel test implementation.
        exec(compile(ast.fix_missing_locations(ast.Module(body=[handoff],type_ignores=[])),lab.__file__,'exec'),
             {'verified_run':run,'frozen_generator':generator,'frozen_metadata':generator.stat(),
              'profile_command':{'binary_sha256':lab.digest(generator)},'reference':self.identity})
        with patch.object(lab.subprocess,'run',side_effect=AssertionError('pre-key identity must be reused')):
            run.require_active_profile()
        self.assertEqual(snapshot(run.path),before)

    def test_supply_controller_exact_fresh02_scope_preserves_original_driver(self):
        run,_build,identity,_source,_artifact = self.controller_fixture('integration-run-02')
        with patch.object(lab.subprocess,'run',return_value=self.result(identity)) as query:
            run.require_active_profile(); run.require_active_profile()
            query.assert_called_once()
        self.assertEqual(run.binary_sha256('driver'),identity['driver_sha256'])
        run.path = run.path.parent.parent/'integration-run-03/native'
        with self.assertRaisesRegex(lab.LabError,'CONTROLLER_SCOPE'):
            run._check_nam_supply_controller()

    def test_supply_controller_double_binding_preserves_original_profile_and_queries_once(self):
        run,build,identity,source,artifact = self.controller_fixture()
        before = snapshot(run.path)
        with patch.object(lab.subprocess,'run',return_value=self.result(identity)) as query:
            run.require_active_profile(); run.require_active_profile()
            query.assert_called_once()
        self.assertEqual(run.binary_sha256('driver'),identity['driver_sha256'])
        self.assertNotEqual(lab.digest(source),identity['driver_sha256'])
        self.assertEqual(lab.digest(source),lab.digest(artifact))
        self.assertEqual(snapshot(run.path),before)
        run._nam_supply_controller = None; run._compiled_profile_identity = None
        with patch.object(lab.subprocess,'run',return_value=self.result(identity)):
            with self.assertRaisesRegex(lab.LabError,'REFERENCE_PROFILE_IDENTITY_MISMATCH'):
                run.require_active_profile()

    def test_supply_controller_refuses_malformed_foreign_and_changed_binding(self):
        run,build,identity,source,artifact = self.controller_fixture()
        original = copy.deepcopy(build)
        for field in ['native_manifest_sha256','run_id','original_generator_sha256','original_driver_sha256','original_runtime_sha256']:
            changed = copy.deepcopy(original); changed['provenance'][field] = '00'*32
            key = sha((json.dumps(changed,sort_keys=True,separators=(',',':'))+'\n').encode())
            run._nam_supply_controller = (key,changed)
            with self.subTest(field=field), self.assertRaisesRegex(lab.LabError,'ORIGINAL_CONTEXT'):
                run._check_nam_supply_controller()
        run._nam_supply_controller = ('00'*32,original)
        with self.assertRaisesRegex(lab.LabError,'CONTROLLER_BUILD'): run._check_nam_supply_controller()
        run._nam_supply_controller = (sha((json.dumps(original,sort_keys=True,separators=(',',':'))+'\n').encode()),original)
        exact = run.path; run.path = self.root/'.local/foreign-native'
        with self.assertRaisesRegex(lab.LabError,'CONTROLLER_SCOPE'): run._check_nam_supply_controller()
        run.path = exact
        for name in ['_context','runtime_selection','_s28_node_selection']:
            with patch.object(run,name,{'unrelated':'selection'},create=True):
                with self.subTest(selection=name), self.assertRaisesRegex(lab.LabError,'CONTROLLER_SCOPE'):
                    run._check_nam_supply_controller()
        with patch.object(lab.subprocess,'run',return_value=self.result(identity)) as query:
            run.require_active_profile()
            source.write_bytes(source.read_bytes()+b'\n# changed controller')
            with self.assertRaisesRegex(lab.LabError,'CONTROLLER_BYTES'): run.require_active_profile()
            source.write_bytes(artifact.read_bytes())
            artifact.chmod(0o700); artifact.write_bytes(b'changed immutable object'); artifact.chmod(0o500)
            with self.assertRaisesRegex(lab.LabError,'CONTROLLER_BYTES'): run.require_active_profile()
            query.assert_called_once()

    def test_supply_controller_keeps_original_driver_and_profile_refusals(self):
        run,_build,identity,_source,_artifact = self.controller_fixture()
        driver = Path(run.binary('driver')); original = driver.read_bytes()
        driver.write_bytes(original+b'changed')
        with self.assertRaisesRegex(lab.LabError,'ORIGINAL_DRIVER_PIN'): run.require_active_profile()
        driver.write_bytes(original)
        verifier = run.path/'profile/nam-verifier.bin'
        verifier.write_bytes(verifier.read_bytes()+b'changed')
        with self.assertRaisesRegex(lab.LabError,'RUN_ACTIVE_PROFILE_ARTIFACT_MISMATCH'):
            run.require_active_profile()

    def s23_selection_fixture(self):
        scope = self.root / '.local/CEC-PNDR/S23/attempt-01/rescue-01'
        (scope / 'control').mkdir(parents=True, mode=0o700)
        run = lab.Run.__new__(lab.Run)
        run.path, run.manifest_hash = scope / 'n', 'ab' * 32
        run.path.mkdir(mode=0o700)
        run.manifest = {'binaries': {name: {'file': 'bin/' + name, 'sha256': f'{i:02x}' * 32}
                                    for i, name in enumerate(('engine', 'engine_guard', 'helper',
                                                             'node', 'generator', 'driver'), 1)}}
        run._runtime_binaries, run.runtime_selection = {}, None
        store_root = self.root / 'public-synthetic-store'
        objects = store_root / 'objects/sha256'
        objects.mkdir(parents=True, mode=0o700)
        roles, pins = {}, {}
        for name in ('node', 'generator', 'driver'):
            raw = Path(lab.__file__).read_bytes() if name == 'driver' else ('synthetic-' + name).encode()
            digest = sha(raw)
            executable = objects / digest
            executable.write_bytes(raw)
            executable.chmod(0o500)
            roles[name], pins[name] = {'sha256': digest, 'bytes': len(raw)}, {'path': str(executable), 'sha256': digest}
        for name in ('engine', 'engine_guard', 'helper'):
            roles[name] = {'sha256': run.manifest['binaries'][name]['sha256'], 'bytes': 1}
        source = self.root / 'public-source'
        source.write_bytes(b'public synthetic source provenance')
        build = {'roles': roles, 'provenance': {'roles': {
            name: {'features': ['pndr-local-network-candidate'],
                   'source_expected': {'C/public-source': sha(source.read_bytes())}}
            for name in ('node', 'generator')}}}
        def verify(digest, size):
            path = objects / digest
            lab.require(path.stat().st_size == size and lab.digest(path) == digest, 'SYNTHETIC_OBJECT_CHANGED')
            return path
        store = SimpleNamespace(root=store_root, select=lambda _: ('cd' * 32, build), verify=verify)
        value = {'schema': 'cec-pndr-s23-executable-selection-v1', 'run': str(run.path),
            'original_manifest_sha256': run.manifest_hash, 'runtime_build_id': 'cd' * 32,
            'artifact_store': str(store_root), 'owner_prompt_sha256': 'ef' * 32,
            'reviewed_selection_sha256': '98' * 32, 'roles': pins}
        review = scope / 'control/runtime-selection-review.json'
        self.put(review, {'status': 'PASS', 'runtime_build_id': value['runtime_build_id'],
            'owner_prompt_sha256': value['owner_prompt_sha256'],
            'selected_roles': {role: row['sha256'] for role, row in pins.items()}})
        value['reviewed_selection_sha256'] = lab.digest(review)
        path = scope / 'control/selection.json'
        self.put(path, value)
        return run, path, value, build, store

    def test_s23_explicit_selection_preserves_original_manifest_and_checks_effective_bytes(self):
        run, path, value, _build, store = self.s23_selection_fixture()
        original = copy.deepcopy(run.manifest)
        with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
            run._select_s23_executables(path, lab.digest(path))
        self.assertEqual(run.manifest, original)
        self.assertEqual(run.manifest_hash, 'ab' * 32)
        self.assertEqual(run.binary('node'), value['roles']['node']['path'])
        self.assertEqual(run.binary_sha256('node'), value['roles']['node']['sha256'])
        self.assertEqual(run.binary('engine_guard'), str(run.path / 'bin/engine_guard'))
        Path(run.binary('node')).chmod(0o600)
        Path(value['roles']['node']['path']).write_bytes(b'changed synthetic object')
        with self.assertRaisesRegex(lab.LabError, 'S23_RUNTIME_BINARY_CHANGED'):
            run.binary('node')

    def test_s23_selection_binds_named_review_and_preserves_legacy_file(self):
        run, path, value, _build, store = self.s23_selection_fixture()
        legacy = path.parent / 'runtime-selection-review.json'
        original = legacy.read_bytes()
        review = json.loads(original)
        review['review_revision'] = 2
        named = path.parent / 'runtime-selection-review-02.json'
        self.put(named, review)
        value['reviewed_selection_file'] = named.name
        value['reviewed_selection_sha256'] = lab.digest(named)
        self.put(path, value)
        with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
            run._select_s23_executables(path, lab.digest(path))
        self.assertEqual(run.binary_sha256('node'), value['roles']['node']['sha256'])
        self.assertEqual(legacy.read_bytes(), original)

    def test_s23_selection_rejects_noncanonical_or_outside_review_names(self):
        run, path, value, _build, store = self.s23_selection_fixture()
        for name in ('../runtime-selection-review-02.json',
                     str(self.root / 'runtime-selection-review-02.json'),
                     'other/runtime-selection-review-02.json',
                     'runtime-selection-review-2.json', 'runtime-selection-review-00.json',
                     'runtime-selection-review-002.json', 'runtime-selection-review-02.json/extra',
                     None, 2):
            with self.subTest(name=name):
                candidate = {**value, 'reviewed_selection_file': name}
                self.put(path, candidate)
                with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
                    with self.assertRaisesRegex(lab.LabError, 'S23_RUNTIME_REVIEW_FILE'):
                        run._select_s23_executables(path, lab.digest(path))
                self.assertEqual(run._runtime_binaries, {})
        outside = self.root / 'outside-review.json'
        outside.write_bytes((path.parent / 'runtime-selection-review.json').read_bytes())
        named = path.parent / 'runtime-selection-review-02.json'
        named.symlink_to(outside)
        candidate = {**value, 'reviewed_selection_file': named.name}
        self.put(path, candidate)
        with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
            with self.assertRaisesRegex(lab.LabError, 'OWNER_ONLY_PATH_REQUIRED'):
                run._select_s23_executables(path, lab.digest(path))
        self.assertEqual(run._runtime_binaries, {})

    def test_s23_selection_named_review_still_requires_exact_review_digest(self):
        run, path, value, _build, store = self.s23_selection_fixture()
        named = path.parent / 'runtime-selection-review-02.json'
        named.write_bytes((path.parent / 'runtime-selection-review.json').read_bytes())
        value.update(reviewed_selection_file=named.name, reviewed_selection_sha256='00' * 32)
        self.put(path, value)
        with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
            with self.assertRaisesRegex(lab.LabError, 'S23_RUNTIME_REVIEW_PIN'):
                run._select_s23_executables(path, lab.digest(path))
        self.assertEqual(run._runtime_binaries, {})

    def test_s23_selection_rejects_wrong_run_role_preserved_engine_and_source(self):
        run, path, value, build, store = self.s23_selection_fixture()
        cases = [lambda v, b: v.update(original_manifest_sha256='00' * 32),
                 lambda v, b: v['roles'].update(helper=v['roles']['node']),
                 lambda v, b: b['roles']['engine'].update(sha256='00' * 32),
                 lambda v, b: b['provenance']['roles']['node'].update(features=[]),
                 lambda v, b: b['provenance']['roles']['node'].update(source_expected={'C/public-source': '00' * 32}),
                 lambda v, b: v['roles']['node'].update(path=str(self.root / 'unselected-alias'))]
        for change in cases:
            candidate, candidate_build = copy.deepcopy(value), copy.deepcopy(build)
            change(candidate, candidate_build)
            self.put(path, candidate)
            selected_store = SimpleNamespace(root=store.root,
                select=lambda _, b=candidate_build: ('cd' * 32, b), verify=store.verify)
            with self.subTest(change=change), patch.object(lab, 's23_runtime_artifact_store', return_value=selected_store):
                with self.assertRaises(lab.LabError):
                    run._select_s23_executables(path, lab.digest(path))
            self.assertEqual(run._runtime_binaries, {})

    def test_s23_selection_does_not_bypass_original_immutable_checks(self):
        run = self.make_run()
        original = run.path / 'bin/cec-lab'
        original.write_bytes(b'changed original frozen generator')
        with self.assertRaisesRegex(lab.LabError, 'IMMUTABLE_ARTIFACT_CHANGED'):
            lab.Run(run.path, runtime_selection=self.root / 'unselected', runtime_selection_sha256='00' * 32)

    def test_s23_authority_pause_blocks_launch_without_blocking_selected_byte_readback(self):
        run, path, value, _build, store = self.s23_selection_fixture()
        with patch.object(lab, 's23_runtime_artifact_store', return_value=store):
            run._select_s23_executables(path, lab.digest(path))
        authority = {'execution_authorized': False,
            'selected_root': 'C/.local/CEC-PNDR/S23/attempt-01/rescue-01',
            'public_admission': False, 'public_tor': False, 'real_funds': False,
            'retained_continuations': {'evidence_driven_same_state': True},
            'next': {'slice': 'S24', 'execution_authorized': False},
            'completion_amendment': {'owner_prompt_sha256': value['owner_prompt_sha256']}}
        with patch.object(lab, 'read_json', return_value=authority):
            with self.assertRaisesRegex(lab.LabError, 'S23_RUNTIME_AUTHORITY'):
                run.require_s23_runtime_authority()
            authority['execution_authorized'] = True
            run.require_s23_runtime_authority()
        self.assertEqual(run.binary('node'), value['roles']['node']['path'])

    def test_exact_identity_query_has_no_mutation_and_executes_the_hashed_fd(self):
        before = snapshot(self.root)
        def respond(argv, **options):
            self.assertEqual(argv, [str(self.generator), "__profile_identity"])
            self.assertEqual(options["timeout"], 30)
            descriptor = options["pass_fds"][0]
            self.assertEqual(options["executable"], f"/proc/self/fd/{descriptor}")
            self.assertEqual(os.fstat(descriptor).st_ino, self.generator.stat().st_ino)
            self.assertEqual(options["env"]["RAYON_NUM_THREADS"], "1")
            return self.result()
        with patch.object(lab.subprocess, "run", side_effect=respond) as command:
            value, record, raw = self.query()
        self.assertEqual(value, self.identity)
        self.assertEqual(record["binary_sha256"], lab.digest(self.generator))
        self.assertEqual(record["log_sha256"], sha(raw))
        self.assertEqual(raw, self.output)
        command.assert_called_once()
        self.assertEqual(snapshot(self.root), before)

    def test_read_only_plan_query_binds_generator_and_refuses_foreign_plan_before_mutation(self):
        source = self.root / "foreign-plan.json"
        raw = lab.encoded({"schema": "retired-or-foreign-plan", "local": {}})
        source.write_bytes(raw)
        before = snapshot(self.root)
        with patch.object(lab.subprocess, "run", return_value=self.result(returncode=1)) as query:
            with self.assertRaisesRegex(lab.LabError, "LOCAL_PLAN_VALIDATION_FAILED"):
                lab.validated_local_plan(self.generator, lab.digest(self.generator), source, raw)
        query.assert_called_once()
        self.assertEqual(snapshot(self.root), before)
        with patch.object(lab.subprocess, "run") as query:
            with self.assertRaisesRegex(lab.LabError, "RUN_BINARY_CHANGED"):
                lab.validated_local_plan(self.generator, "00" * 32, source, raw)
        query.assert_not_called()
        self.assertEqual(snapshot(self.root), before)

    def test_plan_source_change_is_rejected_before_run_creation(self):
        source = self.root / "plan.json"
        raw = lab.encoded({"schema": "cec-lab-plan-v0"})
        source.write_bytes(raw)
        def respond(*_args, **_kwargs):
            source.write_bytes(raw + b" ")
            return self.result({"status": "VALIDATED_LOCAL_PLAN", "plan": {"local": {}}})
        with patch.object(lab.subprocess, "run", side_effect=respond):
            with self.assertRaisesRegex(lab.LabError, "LOCAL_PLAN_INPUT_CHANGED"):
                lab.validated_local_plan(self.generator, lab.digest(self.generator), source, raw)

    def test_changed_dependency_lock_refuses_compiled_identity_before_mutation(self):
        (self.root / "Cargo.lock").write_bytes(b"changed dependency lock")
        before=snapshot(self.root)
        with patch.object(lab.subprocess,"run",return_value=self.result()) as query:
            with self.assertRaisesRegex(lab.LabError,"REFERENCE_PROFILE_IDENTITY_MISMATCH"):
                self.query()
        query.assert_called_once()
        self.assertEqual(snapshot(self.root),before)

    def test_wrong_frozen_generator_hash_refuses_before_query(self):
        with patch.object(lab.subprocess, "run") as command:
            with self.assertRaisesRegex(lab.LabError, "^RUN_BINARY_CHANGED$"):
                lab.reference_profile_identity(self.generator, "00" * 32)
        command.assert_not_called()

    def test_query_schema_artifact_driver_and_old_profile_mismatches_refuse(self):
        cases = []
        for field, value in [("schema", "old"), ("profile_name", "CEC-ORCHARD-FIXED-V2"),
                             ("profile_id_hex", "AA" * 32), ("driver_sha256", "00" * 32)]:
            changed = copy.deepcopy(self.identity); changed[field] = value; cases.append(changed)
        changed = copy.deepcopy(self.identity); changed["artifact_sha256"]["Cargo.lock"] = "00" * 32; cases.append(changed)
        changed = copy.deepcopy(self.identity); changed["extra"] = True; cases.append(changed)
        changed = copy.deepcopy(self.identity); del changed["profile_name"]; cases.append(changed)
        for value in cases:
            with self.subTest(value=value), patch.object(lab.subprocess, "run", return_value=self.result(value)):
                with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_IDENTITY_MISMATCH$"):
                    self.query()

    def test_query_failure_stderr_empty_and_oversized_output_are_refused(self):
        for changes in [{"returncode": 1}, {"stderr": b"unexpected diagnostic"},
                        {"stdout": b""}, {"stdout": b"x" * 4097}]:
            with self.subTest(changes=list(changes)), patch.object(lab.subprocess, "run", return_value=self.result(**changes)):
                with self.assertRaisesRegex(lab.LabError, "^PROFILE_IDENTITY_QUERY_FAILED$"):
                    self.query()

    def test_query_duplicate_fields_and_malformed_json_are_refused(self):
        for raw in [b'{"schema":"a","schema":"b"}', b'{"schema":']:
            with self.subTest(raw=raw), patch.object(lab.subprocess, "run", return_value=self.result(stdout=raw)):
                with self.assertRaises((lab.LabError, ValueError)):
                    self.query()

    def test_query_timeout_is_single_shot(self):
        with patch.object(lab.subprocess, "run", side_effect=subprocess.TimeoutExpired("public-query", 30)) as command:
            with self.assertRaises(subprocess.TimeoutExpired):
                self.query()
        command.assert_called_once()

    def test_generator_replacement_during_query_is_rejected(self):
        def respond(*_args, **_kwargs):
            self.generator.rename(self.root / "retained-generator")
            self.generator.write_bytes(b"replacement")
            return self.result()
        with patch.object(lab.subprocess, "run", side_effect=respond):
            with self.assertRaisesRegex(lab.LabError, "^PROFILE_IDENTITY_BINARY_CHANGED$"):
                self.query()

    def test_root_artifact_change_during_query_is_rejected(self):
        def respond(*_args, **_kwargs):
            path = self.root / "Cargo.lock"
            path.write_bytes(path.read_bytes()+b"changed")
            return self.result()
        with patch.object(lab.subprocess, "run", side_effect=respond):
            with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_ARTIFACT_CHANGED$"):
                self.query()

    def test_missing_empty_oversized_symlink_and_fifo_profile_files_refuse(self):
        path = self.root / "selected-public-profile"
        with self.assertRaises(FileNotFoundError): lab.profile_file(path)
        path.write_bytes(b"")
        with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_FILE_BOUND$"): lab.profile_file(path)
        path.write_bytes(b"12345")
        with patch.object(lab, "MAX_PROFILE_FILE", 4):
            with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_FILE_BOUND$"): lab.profile_file(path)
        link = self.root / "public-profile-symlink"; link.symlink_to(path)
        with self.assertRaises(OSError): lab.profile_file(link)
        fifo = self.root / "public-profile-fifo"; os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_FILE_BOUND$"): lab.profile_file(fifo)

    def test_active_run_profile_gate_is_readonly(self):
        run = self.make_run(); before = snapshot(run.path)
        with patch.object(lab.subprocess, "run", return_value=self.result()):
            run.require_active_profile()
        self.assertEqual(snapshot(run.path), before)

    def test_repeated_signing_checks_derive_once_and_recheck_current_bindings(self):
        run=self.make_run()
        run.manifest["guarded_engine"]=lab.guarded_engine_provenance()
        before=snapshot(run.path)
        with patch.object(run,"validate_anchor_sync") as anchors, \
             patch.object(run,"require_native_peer_proxy_listeners") as listeners, \
             patch.object(lab.subprocess,"run",return_value=self.result()) as query:
            run.require_reference_signing()
            run.require_reference_signing()
            query.assert_called_once()
            self.assertEqual(anchors.call_count,2)
            self.assertEqual(listeners.call_count,2)
            # A changed immutable output/configuration still refuses on the
            # warm path; the retained identity is no authority to alter context.
            path=run.path/"app-state.json"
            original=path.read_bytes()
            changed=json.loads(original);changed["nam_genesis_hex"]="00"
            self.put(path,changed)
            with self.assertRaisesRegex(lab.LabError,"RUN_CURRENT_NAM_IDENTITY_MISMATCH"):
                run.require_reference_signing()
            path.write_bytes(original)
            query.assert_called_once()
        self.assertEqual(snapshot(run.path),before)

    def test_cached_profile_refuses_replaced_generator_and_changed_expected_identity(self):
        run=self.make_run()
        with patch.object(lab.subprocess,"run",return_value=self.result()) as query:
            run.require_active_profile()
            generator=Path(run.binary("generator"))
            original=generator.read_bytes()
            metadata=generator.stat()
            # Byte pinning still applies even if an in-place edit preserves
            # the original size and timestamp.
            generator.write_bytes(bytes([original[0]^1])+original[1:])
            os.utime(generator,ns=(metadata.st_atime_ns,metadata.st_mtime_ns))
            with self.assertRaisesRegex(lab.LabError,"RUN_BINARY_CHANGED"):
                run.require_active_profile()
            generator.write_bytes(original)
            os.utime(generator,ns=(metadata.st_atime_ns,metadata.st_mtime_ns))
            run.require_active_profile()
            replacement=generator.with_name("same-bytes-new-inode")
            replacement.write_bytes(generator.read_bytes())
            replacement.replace(generator)
            with self.assertRaisesRegex(lab.LabError,"RUN_PROFILE_GENERATOR_CHANGED"):
                run.require_active_profile()
            query.assert_called_once()
        # Expected executable identity cannot be replaced by caller metadata.
        run.manifest["binaries"]["generator"]["sha256"]="00"*32
        with patch.object(lab.subprocess,"run") as query:
            with self.assertRaisesRegex(lab.LabError,"RUN_PROFILE_GENERATOR_CHANGED"):
                run.require_active_profile()
        query.assert_not_called()

    def test_old_coherent_run_refuses_all_signing_paths_before_children_or_process_reads(self):
        run = self.make_run()
        self.make_profile(run.path / "profile", run.path / "profile/Cargo.lock", "CEC-ORCHARD-FIXED-V2")
        (run.path / "profile/Cargo.lock").write_bytes(b"retired dependency lock")
        run.manifest["guarded_engine"] = lab.guarded_engine_provenance()
        for name in lab.PROFILE_FILES:
            run.manifest["immutable_files_sha256"]["profile/" + name] = lab.digest(run.path / "profile" / name)
        before = snapshot(run.path)
        with patch.object(run, "validate_anchor_sync"), patch.object(run, "require_native_peer_proxy_listeners"), \
             patch.object(run, "processes", side_effect=AssertionError("must refuse before process inspection")), \
             patch.object(lab.subprocess, "run") as query, patch.object(lab.subprocess, "Popen") as child:
            for action in [run.start, lambda: run.spawn({}, "node", []), lambda: run.spawn({}, "engine", []),
                           lambda: run.launch_arguments({}, "node"), lambda: run.launch_arguments({}, "engine")]:
                with self.assertRaisesRegex(lab.LabError, "^RUN_ACTIVE_PROFILE_ARTIFACT_MISMATCH$"):
                    action()
        query.assert_not_called(); child.assert_not_called()
        self.assertEqual(snapshot(run.path), before)

    def test_manifest_generated_descriptor_and_wrapper_profile_labels_must_match(self):
        run = self.make_run()
        cases = [("generated-public.json", "profile_id_hex"), ("network-descriptor.json", "profile_id"),
                 ("app-state.json", "nam_genesis_hex")]
        with patch.object(lab.subprocess, "run", return_value=self.result()):
            for name, field in cases:
                path = run.path / name; before = path.read_bytes(); value = json.loads(before)
                value[field] = "00" * 32; self.put(path, value)
                with self.subTest(field=field), self.assertRaisesRegex(lab.LabError, "^RUN_CURRENT_NAM_IDENTITY_MISMATCH$"):
                    run.require_active_profile()
                path.write_bytes(before)
            for field in ["profile_id_hex", "config_hash_hex", "driver_sha256"]:
                before = run.manifest[field]; run.manifest[field] = "00" * 32
                with self.subTest(field=field), self.assertRaisesRegex(lab.LabError, "^RUN_ACTIVE_PROFILE_IDENTITY_MISMATCH$"):
                    run.require_active_profile()
                run.manifest[field] = before

    def test_changed_run_profile_artifact_cannot_launch(self):
        run = self.make_run()
        for name in lab.PROFILE_FILES:
            path = run.path / "profile" / name; original = path.read_bytes()
            path.write_bytes(original + b"changed")
            with self.subTest(name=name), patch.object(lab.subprocess, "run") as query:
                with self.assertRaisesRegex(lab.LabError, "^RUN_ACTIVE_PROFILE_ARTIFACT_MISMATCH$"):
                    run.require_active_profile()
            query.assert_not_called(); path.write_bytes(original)

    def maintained_init_fixture(self):
        # ROOT is deliberately isolated. Give the initializer an actual fixture
        # source at its maintained path rather than disabling its frozen guard.
        scripts = self.root / "scripts"
        scripts.mkdir(mode=0o700)
        driver = scripts / "cec-lab"
        driver.write_bytes((REPOSITORY / "scripts/cec-lab").read_bytes())
        for name in ["cec_artifacts.py", "cec_resource_policy.py"]:
            (scripts / name).write_bytes((REPOSITORY / "scripts" / name).read_bytes())
        # The real guard validator reads the exact retained public engine lock
        # and existing reviewed candidate/binary; no trust function is mocked.
        (self.root / "artifacts/abci-engine-lock.json").write_bytes(
            (REPOSITORY / "artifacts/abci-engine-lock.json").read_bytes())
        store = self.root / ".local/public-empty-artifact-store"
        for directory in (store, store / "objects", store / "objects/sha256",
                          store / "builds", store / "refs", store / "journals"):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        return driver, store

    def test_fresh_init_refuses_old_profile_before_entropy_or_directory_creation(self):
        wrong=copy.deepcopy(self.identity);wrong["profile_name"]="CEC-ORCHARD-FIXED-V2"
        driver, store = self.maintained_init_fixture()
        destination = self.root / ".local/must-not-create"
        args = SimpleNamespace(engine_guard_candidate=None, generator=self.generator, artifact_store=store,
            input=self.root / "must-not-read-input", run_dir=destination)
        before = snapshot(self.root)
        with patch.object(lab, "__file__", str(driver)), patch.object(sys, "dont_write_bytecode", True), \
             patch.object(lab.uuid, "uuid4", side_effect=AssertionError("no run entropy")), \
             patch.object(lab, "new_directory", side_effect=AssertionError("no run creation")), \
             patch.object(lab.subprocess, "run",return_value=self.result(wrong)) as query, patch.object(lab.subprocess, "Popen") as child:
            with self.assertRaisesRegex(lab.LabError, "^REFERENCE_PROFILE_IDENTITY_MISMATCH$"):
                lab.initialize(args)
        query.assert_called_once(); child.assert_not_called()
        self.assertFalse(destination.exists()); self.assertEqual(snapshot(self.root), before)

    def test_fresh_init_foreign_plan_refuses_before_destination_or_resource_mutation(self):
        driver, store = self.maintained_init_fixture()
        source = self.root / "foreign-plan.json"
        self.put(source, {"schema": "retired-or-foreign-plan", "local": {}})
        destination = self.root / ".local/must-not-create"
        args = SimpleNamespace(engine_guard_candidate=None, generator=self.generator, artifact_store=store,
            input=source, run_dir=destination)
        before = snapshot(self.root)
        with patch.object(lab, "__file__", str(driver)), patch.object(sys, "dont_write_bytecode", True), \
             patch.object(lab.uuid, "uuid4", side_effect=AssertionError("no run entropy")), \
             patch.object(lab, "apply_cpu_envelope", side_effect=AssertionError("no affinity mutation")), \
             patch.object(lab, "new_directory", side_effect=AssertionError("no run creation")), \
             patch.object(lab.subprocess, "run", side_effect=[self.result(), self.result(returncode=1)]) as query:
            with self.assertRaisesRegex(lab.LabError, "LOCAL_PLAN_VALIDATION_FAILED"):
                lab.initialize(args)
        self.assertEqual(query.call_count, 2)
        self.assertFalse(destination.exists())
        self.assertEqual(snapshot(self.root), before)

    def test_fresh_init_refuses_unusable_selected_generator_before_entropy(self):
        driver, store = self.maintained_init_fixture()
        destination = self.root / ".local/must-not-create"
        args = SimpleNamespace(engine_guard_candidate=None, generator=self.generator, artifact_store=store,
            input=self.root / "must-not-read-input", run_dir=destination)
        before = snapshot(self.root)
        with patch.object(lab, "__file__", str(driver)), patch.object(sys, "dont_write_bytecode", True), \
             patch.object(lab.uuid, "uuid4", side_effect=AssertionError("no run entropy")), \
             patch.object(lab, "new_directory", side_effect=AssertionError("no run creation")), \
             patch.object(lab, "command", side_effect=AssertionError("no native provisioning")) as provision, \
             patch.object(lab.subprocess, "run", return_value=self.result(returncode=1)) as query:
            with self.assertRaisesRegex(lab.LabError, "^PROFILE_IDENTITY_QUERY_FAILED$"):
                lab.initialize(args)
        query.assert_called_once(); provision.assert_not_called()
        self.assertFalse(destination.exists()); self.assertEqual(snapshot(self.root), before)

    def test_initializer_frozen_driver_guard_precedes_candidate_and_profile_queries(self):
        driver, store = self.maintained_init_fixture()
        args = SimpleNamespace(engine_guard_candidate=None, generator=self.generator, artifact_store=store,
            input=self.root / "must-not-read-input", run_dir=self.root / ".local/must-not-create")
        before = snapshot(self.root)
        with patch.object(lab, "__file__", str(driver.with_name("frozen-cec-lab"))), \
             patch.object(lab, "reference_guard_candidate") as guard, \
             patch.object(lab.subprocess, "run") as query, patch.object(lab.subprocess, "Popen") as child:
            with self.assertRaisesRegex(lab.LabError, "^FROZEN_DRIVER_CANNOT_INITIALIZE$"):
                lab.initialize(args)
        guard.assert_not_called(); query.assert_not_called(); child.assert_not_called()
        self.assertEqual(snapshot(self.root), before)

    def test_initializer_unreviewed_guard_refuses_before_profile_or_artifact_store(self):
        driver, store = self.maintained_init_fixture()
        candidate = self.root / "unreviewed-public-candidate.json"
        candidate.write_bytes(lab.DEFAULT_GUARD_CANDIDATE.read_bytes() + b"\n")
        args = SimpleNamespace(engine_guard_candidate=candidate, generator=self.generator, artifact_store=store,
            input=self.root / "must-not-read-input", run_dir=self.root / ".local/must-not-create")
        before = snapshot(self.root)
        with patch.object(lab, "__file__", str(driver)), \
             patch.object(lab.importlib.util, "spec_from_file_location", side_effect=AssertionError("no store import")), \
             patch.object(lab.subprocess, "run") as query, patch.object(lab.subprocess, "Popen") as child:
            with self.assertRaisesRegex(lab.LabError, "^UNREVIEWED_ENGINE_GUARD_CANDIDATE$"):
                lab.initialize(args)
        query.assert_not_called(); child.assert_not_called()
        self.assertEqual(snapshot(self.root), before)

    def test_retired_scenario_command_refuses_before_run_or_child_dispatch(self):
        with patch.object(sys,"argv",["cec-lab","scenario"]), \
             patch.object(lab,"Run",side_effect=AssertionError("no run reads")), \
             patch.object(lab.subprocess,"run") as dispatch, \
             patch.object(sys,"stderr",new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as refused:
                lab.main()
        self.assertEqual(refused.exception.code,2)
        dispatch.assert_not_called()

    def test_retired_unguarded_run_refuses_before_mutation_or_executable_query(self):
        run = self.make_run()
        self.make_profile(run.path / "profile", run.path / "profile/Cargo.lock", "CEC-ORCHARD-FIXED-V2")
        (run.path / "profile/Cargo.lock").write_bytes(b"retired dependency lock")
        for name in lab.PROFILE_FILES:
            run.manifest["immutable_files_sha256"]["profile/" + name] = lab.digest(run.path / "profile" / name)
        self.put(run.path / "manifest.json", run.manifest)
        digest = lab.digest(run.path / "manifest.json")
        (run.path / "manifest.sha256").write_text(digest + "\n")
        self.put(run.path / "processes.json", {"run_id": run.manifest["run_id"], "manifest_sha256": digest, "processes": []})
        before = snapshot(run.path / "profile")
        with patch.object(lab, "reference_profile_identity", side_effect=AssertionError("historical inspection has no active gate")), \
             patch.object(lab.subprocess, "run") as query, patch.object(lab.subprocess, "Popen") as child:
            with self.assertRaisesRegex(lab.LabError, "RUN_ACTIVE_PROFILE_ARTIFACT_MISMATCH"):
                lab.Run(run.path)
        query.assert_not_called(); child.assert_not_called()
        self.assertEqual(snapshot(run.path / "profile"), before)


if __name__ == "__main__":
    unittest.main()
