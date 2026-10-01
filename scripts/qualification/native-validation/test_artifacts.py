"""Disposable integration checks for content-addressed qualification images."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location('native_artifact_' + name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B, P, S, X = (load(name) for name in ('build', 'publish', 'smokes', 'export'))


class QualificationArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.environment = patch.dict(os.environ, {'CEC_ARTIFACT_STORE': str(self.root / 'store')})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.source = self.root / 'cargo-image'
        self.source.write_bytes(b'\x7fELFdisposable public test image')
        self.source.chmod(0o700)
        self.pin = hashlib.sha256(self.source.read_bytes()).hexdigest()

    def share(self, leaf):
        path = self.root / leaf
        return B.share_image(self.source, path, self.pin)

    def test_shared_images_keep_exact_roles_and_compiler_output_independence(self):
        first = self.share('first')
        second = self.share('second')
        self.assertEqual(first['sha256'], second['sha256'])
        self.assertTrue(os.path.samestat(Path(first['path']).stat(), Path(second['path']).stat()))
        self.assertFalse(os.path.samestat(self.source.stat(), Path(first['path']).stat()))
        self.source.write_bytes(b'\x7fELFnew compiler output')
        for row in (first, second):
            B.verify_shared_image(row)
            P.hash_retained_image(row)
            self.assertEqual(S.file_sha(Path(row['path']), image_sha256=row['sha256']), self.pin)
            self.assertEqual(X.hash_file(Path(row['path']), image_sha256=row['sha256']),
                             (self.pin, row['bytes']))

    def test_unregistered_alias_and_shared_metadata_stay_rejected(self):
        image = self.root / 'foreign-image'
        image.write_bytes(self.source.read_bytes())
        image.chmod(0o500)
        os.link(image, self.root / 'foreign-alias')
        with self.assertRaises(Exception):
            P.hash_retained_image({'path': str(image), 'sha256': self.pin, 'bytes': image.stat().st_size})
        row = self.share('registered')
        with self.assertRaisesRegex(S.Refused, 'PINNED_FILE_IDENTITY'):
            S.file_sha(Path(row['path']))
        with self.assertRaisesRegex(X.Refused, 'INPUT_FILE_IDENTITY'):
            X.hash_file(Path(row['path']))
        with self.assertRaisesRegex(X.Refused, 'INPUT_FILE_IDENTITY'):
            X.read_bytes(Path(row['path']))

    def test_legacy_single_link_reader_and_wrong_role_pin(self):
        legacy = self.root / 'legacy'
        legacy.write_bytes(self.source.read_bytes())
        legacy.chmod(0o500)
        P.hash_retained_image({'path': str(legacy), 'sha256': self.pin, 'bytes': legacy.stat().st_size})
        row = self.share('shared')
        with self.assertRaises(Exception):
            B.verify_shared_image({**row, 'sha256': '0' * 64})
        with self.assertRaises(Exception):
            S.file_sha(Path(row['path']), image_sha256='0' * 64)

    def test_shared_image_path_size_mode_and_corruption_refuse(self):
        row = self.share('shared')
        alias = self.root / 'symlink'; alias.symlink_to(row['path'])
        with self.assertRaisesRegex(P.Refused, 'W08_IMAGE_PATH'):
            P.hash_retained_image({**row, 'path': str(alias)})
        with self.assertRaisesRegex(P.Refused, 'W08_IMAGE_METADATA'):
            P.hash_retained_image({**row, 'bytes': row['bytes'] + 1})
        # Fault injection only in this disposable store; no retained payloads.
        image = Path(row['path']); image.chmod(0o700)
        with self.assertRaisesRegex(P.Refused, 'W08_IMAGE_METADATA'):
            P.hash_retained_image(row)
        image.write_bytes(b'\x7fELFcorrupt fixture'); image.chmod(0o500)
        with self.assertRaises(Exception):
            B.verify_shared_image(row)

    def test_scanner_freezes_through_same_store(self):
        folder = self.root / 'scanner'; folder.mkdir(mode=0o700)
        first = X.copy_retained_image(self.source, folder / 'first')
        second = X.copy_retained_image(self.source, folder / 'second')
        self.assertEqual(first['sha256'], self.pin)
        self.assertTrue(os.path.samestat(Path(first['path']).stat(), Path(second['path']).stat()))
        self.assertEqual(Path(first['path']).stat().st_mode & 0o777, 0o500)

    def test_changed_helper_refuses_before_any_module_code_executes(self):
        checkout = self.root / 'helper-checkout'; (checkout / 'scripts').mkdir(parents=True)
        helper = checkout / 'scripts/cec_artifacts.py'
        marker = self.root / 'untrusted-helper-executed'
        helper.write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').write_text("EXECUTED")\n')
        helper.chmod(0o755)
        for module, root_name in ((B, 'R'), (P, 'R'), (S, 'R'), (X, 'ROOT')):
            with self.subTest(module=module.__name__), patch.object(module, root_name, checkout):
                with self.assertRaisesRegex(Exception, 'ARTIFACT_HELPER_SOURCE_HASH'):
                    module.artifact_store(create=False)
                self.assertFalse(marker.exists())
                self.assertFalse((self.root / 'store').exists())

    def test_missing_symlinked_and_writable_helper_have_no_fallback(self):
        checkout = self.root / 'helper-checkout'; (checkout / 'scripts').mkdir(parents=True)
        helper = checkout / 'scripts/cec_artifacts.py'
        raw = (HERE.parents[1] / 'cec_artifacts.py').read_bytes()
        for module, root_name in ((B, 'R'), (P, 'R'), (S, 'R'), (X, 'ROOT')):
            with self.subTest(module=module.__name__), patch.object(module, root_name, checkout):
                with self.assertRaises(FileNotFoundError):
                    module.artifact_store(create=False)
                helper.symlink_to(HERE.parents[1] / 'cec_artifacts.py')
                with self.assertRaisesRegex(Exception, 'ARTIFACT_HELPER_SOURCE_PATH'):
                    module.artifact_store(create=False)
                helper.unlink()
                helper.write_bytes(raw); helper.chmod(0o777)
                with self.assertRaisesRegex(Exception, 'ARTIFACT_HELPER_SOURCE_METADATA'):
                    module.artifact_store(create=False)
                helper.unlink()
                self.assertFalse((self.root / 'store').exists())

    def test_two_source_bound_bundles_share_images_and_freeze_helper(self):
        origins = {role: {'image': {'path': str(self.source), 'sha256': self.pin,
                                   'bytes': self.source.stat().st_size}} for role in B.LEAVES}
        production = self.root / 'production'; production.write_bytes(b'\x7fELFproduction-node')
        production.chmod(0o700)
        origins['production_node'] = {'image': B.ref(production)}
        archive = self.root / 'source.tar'; archive.write_bytes(b'disposable archive')
        checkout = self.root / 'checkout'; checkout.mkdir()
        for name in B.PROFILE:
            path = checkout / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'disposable profile metadata')
        route = {'schema': 'cec-w07-w08-successor-route-v1',
                 'source_archive': B.ref(archive), 'operational_archive': B.ref(archive),
                 'source_commit': '1' * 40, 'source_tree': '2' * 40, 'source_count': 1,
                 'source_sha256': {}, 'operational_source_sha256': {}, 'source_identity': {},
                 'source_map_sha256': '3' * 64, 'overlay_paths': [], 'external_manifest': {},
                 'external_images': {}}
        stages = {name: {'public': {}, 'closure': {}, 'fresh': {}} for name in B.STAGES}
        qualification = {'stage_records': {}}
        # Freeze paths and image origin selection use production code. Protocol
        # descriptor contents are outside this storage-focused fixture.
        store = B.artifact_store()
        with patch.object(B, 'R', checkout), patch.object(B, 'artifact_store', return_value=store), \
                patch.object(B, 'documents', return_value={}):
            bundles = [B.write_bundle(route, case, self.root / (case + '-images'),
                        self.root / (case + '-candidate'), origins, qualification, '4' * 64,
                        self.root / 'qualification.json', stages, {}, {}) for case in ('W07', 'W08')]
        for role in B.LEAVES:
            first, second = (bundle['images'][role] for bundle in bundles)
            shared = os.path.samestat(Path(first['path']).stat(), Path(second['path']).stat())
            self.assertEqual(shared, role != 'node')
        self.assertEqual(Path(bundles[0]['images']['artifact_helper']['path']).name, 'cec_artifacts.py')
        self.assertNotEqual(bundles[0]['images']['node']['sha256'], bundles[1]['images']['node']['sha256'])




class OperationalSharedExecutableTests(unittest.TestCase):
    """Real disposable stores exercise the actual operational executable gates."""
    def setUp(self):
        QualificationArtifactTests.setUp(self)
        self.store = B.artifact_store()
        self.operational = {}
        checkout = HERE.parents[2]
        for leaf in ('a4_successor_recovery_native', 'a4_successor_privacy_native', 'a5_conflict_native'):
            spec = importlib.util.spec_from_file_location('store_operational_' + leaf,
                checkout / 'crates/cec-lab/tests' / (leaf + '.py'))
            module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            self.operational[leaf] = module
        self.local = self.root / '.local'; self.local.mkdir(mode=0o700)
        self.alias = self.local / 'qualified-image'
        self.store.import_file(self.source, expected=self.pin)
        self.store.materialize(self.pin, self.alias)
        self.row = {'path': str(self.alias), 'sha256': self.pin, 'bytes': self.alias.stat().st_size}

    def test_three_operational_image_gates_accept_exact_store_aliases(self):
        import types
        authority = types.SimpleNamespace(ROOT=self.root, canonical=lambda path, _: path,
            sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest())
        for leaf, module in self.operational.items():
            with self.subTest(controller=leaf):
                source = module.HELPER if hasattr(module, 'HELPER') else 'public-fixture.rs'
                row = {**self.row, 'source': source}
                if leaf == 'a5_conflict_native':
                    self.assertEqual(module.image(row, self.root, {source: 'a'*64}, source), self.alias)
                elif leaf == 'a4_successor_privacy_native':
                    row.update(selectors=list(module.SELECTORS), scanner_descriptor={})
                    descriptor = {'schema': 'cec-native-validation-wallet-scanner-freeze-v1',
                        'status': 'QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN',
                        'image': self.row, 'test_evidence': {'result':'PASS','exit_code':0,
                        'timed_out_or_interrupted':False}}
                    with patch.object(module, 'authority_record', return_value=descriptor):
                        self.assertEqual(module.image(row, self.alias, {source:'a'*64}, authority), self.alias)
                else:
                    self.assertEqual(module.image(row, self.alias, {source:'a'*64}, authority), self.alias)

    def test_recovery_continuity_and_privacy_exec_use_real_store_verification(self):
        import types
        recovery=self.operational['a4_successor_recovery_native']
        checkout=HERE.parents[2]
        session=object.__new__(recovery.NativeRecoverySession)
        session.authority={'source_sha256':{relative:hashlib.sha256((checkout/relative).read_bytes()).hexdigest()
            for relative in (recovery.SELF,recovery.HELPER)}}
        session.S=types.SimpleNamespace(REPO=checkout,SOURCE_LIMIT=1024**2,
            read=lambda path, *_:path.read_bytes(),sha=lambda raw:hashlib.sha256(raw).hexdigest())
        session.helper=dict(self.row);session.check_sources()
        privacy=self.operational['a4_successor_privacy_native']
        source=self.root/privacy.SELF;source.parent.mkdir(parents=True);source.write_bytes((checkout/privacy.SELF).read_bytes());source.chmod(0o600)
        run=self.local/'runs'/'public';run.mkdir(parents=True,mode=0o700)
        image=run/privacy.ROLE;self.store.materialize(self.pin,image)
        role={**self.row,'path':str(image),'source':privacy.HELPER,'selectors':list(privacy.SELECTORS)}
        job=self.root/'privacy-job.json';job.write_bytes(b'{}');job.chmod(0o600)
        wrapper={'schema':'cec-a4-privacy-helper-exec-v1','action':'prepare','role':role,'job':privacy.ref(job),
            'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest()}
        executed=[]
        def exec_fd(fd,argv,env):
            self.assertIs(type(fd),int)
            self.assertTrue(os.path.samestat(os.fstat(fd),self.store.verify(self.pin).stat()))
            self.assertEqual(env['CEC_ARTIFACT_STORE'],str(self.store.root));executed.append(fd)
        with patch.object(privacy,'ROOT',self.root), \
                patch.object(privacy,'helper_job_shape',return_value={'action':'prepare'}),patch.object(privacy.os,'execve',side_effect=exec_fd)as execute:
            privacy.helper_exec(wrapper)
            self.assertEqual(execute.call_count,1)
            with self.assertRaises(OSError):os.fstat(executed[0])
            image.chmod(0o700)
            with self.assertRaises(privacy.Failure):privacy.helper_exec(wrapper)
            image.chmod(0o500)
            self.assertEqual(execute.call_count,1)
        def replace_image(_):
            image.unlink();image.write_bytes(self.source.read_bytes());image.chmod(0o500)
            return {'action':'prepare'}
        before=set(os.listdir('/proc/self/fd'))
        with patch.object(privacy,'ROOT',self.root),patch.object(privacy,'helper_job_shape',side_effect=replace_image), \
                patch.object(privacy.os,'execve')as execute:
            with self.assertRaisesRegex(privacy.Failure,'PRIVACY_HELPER_RUNTIME_CHANGED'):privacy.helper_exec(wrapper)
            execute.assert_not_called()
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)
        # Legacy single-link paths also execute the verified descriptor, not a reopened name.
        executed.clear()
        with patch.object(privacy,'ROOT',self.root),patch.object(privacy,'helper_job_shape',return_value={'action':'prepare'}), \
                patch.object(privacy.os,'execve',side_effect=lambda fd,*_:executed.append(fd)):
            privacy.helper_exec(wrapper)
        with self.assertRaises(OSError):os.fstat(executed[0])
        before=set(os.listdir('/proc/self/fd'))
        with patch.object(privacy,'ROOT',self.root),patch.object(privacy,'helper_job_shape',return_value={'action':'stopped_scan'}), \
                patch.object(privacy.os,'execve')as execute:
            with self.assertRaisesRegex(privacy.Failure,'PRIVACY_HELPER_ACTION_JOIN'):privacy.helper_exec(wrapper)
            execute.assert_not_called()
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_rogue_same_byte_hardlinks_and_source_capture_refuse(self):
        rogue = self.local / 'rogue'; rogue.write_bytes(self.source.read_bytes()); rogue.chmod(0o500)
        os.link(rogue, self.local / 'rogue-alias')
        for module in self.operational.values():
            with self.subTest(controller=module.__name__), self.assertRaises(Exception):
                module.shared_image(rogue, self.pin, self.row['bytes'])
        module = self.operational['a5_conflict_native']
        with self.assertRaisesRegex(module.Failure, 'W09_DRIVER_SOURCE_SINGLE_LINK'):
            module.image({**self.row,'source':module.SOURCE}, self.root, {module.SOURCE:self.pin}, module.SOURCE)
        for reader in (module.sha, lambda p:self.operational['a4_successor_privacy_native'].read(p,private=False)):
            with self.assertRaises(Exception): reader(self.alias)

    def test_alias_symlink_hash_length_mode_and_live_mutation_refuse(self):
        link = self.local/'symlink'; link.symlink_to(self.alias)
        for module in self.operational.values():
            for path, pin, size in ((link,self.pin,self.row['bytes']),
                    (self.alias,'0'*64,self.row['bytes']), (self.alias,self.pin,self.row['bytes']+1)):
                with self.subTest(controller=module.__name__,path=path,pin=pin,size=size), self.assertRaises(Exception):
                    module.shared_image(path,pin,size)
        self.alias.chmod(0o700)
        for module in self.operational.values():
            with self.assertRaises(Exception): module.shared_image(self.alias,self.pin,self.row['bytes'])
        self.alias.chmod(0o500)
        module=self.operational['a4_successor_recovery_native']; original_read=os.read
        def mutate(fd, maximum):
            raw=original_read(fd,maximum)
            if os.path.samestat(os.fstat(fd),self.alias.stat()):
                self.alias.chmod(0o700); self.alias.write_bytes(b'x'*self.row['bytes']); self.alias.chmod(0o500)
            return raw
        with patch.object(module.os,'read',side_effect=mutate), self.assertRaisesRegex(module.Failure,'SHARED_IMAGE_CHANGED'):
            module.shared_image(self.alias,self.pin,self.row['bytes'])

    def test_preparer_nine_role_bundle_and_post_materialize_stability(self):
        import copy
        spec=importlib.util.spec_from_file_location('actual_store_preparer',HERE.parents[2]/'scripts/cec-namespace-benchmark-prepare.py')
        prep=importlib.util.module_from_spec(spec);spec.loader.exec_module(prep)
        names={'node':'cec-node','wallet':'cec-wallet','generator':'cec-lab','engine':'cometbft',
            'helper':'cec-engine-observer','engine_guard':'cec-engine-guard','driver':'cec-lab-driver.py',
            'scenario':'cec-scenarios.py','artifact_helper':'cec_artifacts.py'}
        helper=HERE.parents[1]/'cec_artifacts.py'; scenario=HERE.parents[1]/'cec-scenarios.py'
        roles={role:self.source for role in names}; roles.update(artifact_helper=helper,scenario=scenario)
        build_id=self.store.publish_build(roles,{'test':'public synthetic roles; not qualified native'})
        _,selected=self.store.select(build_id)
        run=self.local/'run'; (run/'bin').mkdir(parents=True,mode=0o700)
        for role,name in names.items():self.store.materialize(selected['roles'][role]['sha256'],run/'bin'/name)
        manifest={'binaries':{role:{'file':'bin/'+name,'sha256':selected['roles'][role]['sha256']} for role,name in names.items()}}
        build={'source_files':{'scripts/cec_artifacts.py':prep.ARTIFACT_HELPER_SHA256,
            'scripts/cec-scenarios.py':hashlib.sha256(scenario.read_bytes()).hexdigest()}}
        binding={'schema':'cec-run-artifact-build-v1','store':str(self.store.root),'build_id':build_id,'roles':selected['roles']}
        with patch.object(prep,'CANONICAL_ARTIFACT_STORE',self.store.root):
            reads=prep.Reads();self.addCleanup(reads.close);reads.bind_artifacts(prep.ARTIFACT_HELPER_SHA256)
            reads.run_images(run,manifest,build,binding);reads.recheck()
            for change in ('missing','extra','wrong_helper','wrong_store','wrong_role'):
                m,b=copy.deepcopy(manifest),copy.deepcopy(binding)
                if change=='missing':del m['binaries']['artifact_helper']
                elif change=='extra':m['binaries']['extra']=dict(m['binaries']['node'])
                elif change=='wrong_helper':m['binaries']['artifact_helper']['sha256']='0'*64
                elif change=='wrong_store':b['store']=str(self.root/'other')
                else:b['roles']['node']['sha256']='0'*64
                with self.subTest(change=change),self.assertRaises(Exception):reads.run_images(run,m,build,b)
            # Owned materialization finishes before acquiring a retained identity.
            compiler=self.root/'supplemental-cargo';compiler.write_bytes(b'\x7fELFdistinct supplemental fixture');compiler.chmod(0o700)
            pin=self.store.import_file(compiler);origin=self.store.verify(pin)
            reads.image(origin,pin,hold=False)
            supplemental=self.local/'after-link';self.store.materialize(pin,supplemental)
            reads.image(supplemental,pin,compiler.stat().st_size);reads.recheck()
            with self.assertRaisesRegex(prep.Refused,'FILE_IDENTITY_BOUND'):
                reads.read(supplemental,1024**2,pin)


if __name__ == '__main__':
    unittest.main()
