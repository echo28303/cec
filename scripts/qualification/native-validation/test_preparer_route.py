#!/usr/bin/env python3
"""New publisher route joins, with the existing public structural fixture.

These tests use fake native images/runtime validators and execute no network.
The real preparer plan, file, source, command-receipt and output guards execute.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import types
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("preparer_public_fixture", ROOT / "crates/cec-lab/tests/namespace_benchmark_prepare.py")
F = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(F)
P = F.P


RECOVERY_SPEC = importlib.util.spec_from_file_location(
    "preparer_recovery_authority", ROOT / "crates/cec-lab/tests/a4_successor_recovery_native.py"
)
R = importlib.util.module_from_spec(RECOVERY_SPEC)
RECOVERY_SPEC.loader.exec_module(R)

def extend_plan(p, w08=False):
    p['schema'] = P.VALIDATION_W08_PLAN_SCHEMA if w08 else P.VALIDATION_PLAN_SCHEMA
    p['freeze_output'] = str(P.SUPPORT / 'evidence/new-descriptors')
    p['references']['freeze_producer'] = {'path': str(P.ROOT / P.VALIDATION_PUBLISHER), 'sha256': 'f'*64}
    for key in P.VALIDATION_REFS | ({'w08_node_build'} if w08 else set()):
        p['references'][key] = {'path': str(P.SUPPORT / 'evidence' / (key+'.json')), 'sha256': 'a'*64}
    return p


def n02_plan():
    p = F.plan()
    p.update(schema=P.POSITIVE_PLAN_SCHEMA, execution=P.POSITIVE_EXECUTION,
             freeze_output=str(P.SUPPORT / 'evidence/n02-descriptors'),
             n02={'schema': P.POSITIVE_CONFIG_SCHEMA,
                  'output_name': 'native-n02-positive-reviewed',
                  'limits': {'max_frame': 65536, 'max_inflight': 4,
                      'max_per_peer': 4, 'request_timeout_ms': 1000,
                      'overall_deadline_ms': 120000, 'drain_timeout_ms': 1000,
                      'hold_ms': 5000},
                  'resources': {'cpus': list(range(12)),
                      'memory_max_bytes': 32 * 1024**3,
                      'memory_swap_max_bytes': 0}})
    for key in (P.POSITIVE_REFS | P.VALIDATION_REFS) - set(p['references']):
        p['references'][key] = {'path': str(P.SUPPORT / 'evidence' / (key + '.json')),
                                'sha256': 'a' * 64}
    p['references']['freeze_producer'] = {
        'path': str(P.ROOT / P.VALIDATION_PUBLISHER), 'sha256': 'f' * 64}
    return p


class CurrentPublisherPreparation(unittest.TestCase):
    @staticmethod
    def image_layout_inputs(root, execution='concurrent'):
        names = {'node': 'cec-node', 'wallet': 'cec-wallet', 'generator': 'cec-lab',
                 'engine': 'engine', 'helper': 'helper', 'engine_guard': 'engine_guard',
                 'driver': 'cec-lab-driver.py'}
        network = {'binaries': {role: {'path': str(root/'bin'/leaf), 'sha256': 'a'*64}
                                for role, leaf in names.items()}}
        leaf = 'end_to_end' if execution in ('sequential', P.POSITIVE_EXECUTION) else 'concurrent_load'
        driver = {'binaries': {role: {'path': str(root/'bin'/name), 'sha256': 'b'*64, 'bytes': 4}
                              for role, name in [('driver', leaf), ('test_harness', leaf+'_tests')]}}
        build = {'source_archive': str(root/'source.tar'), 'source_archive_sha256': 'c'*64}
        return {'execution': execution}, build, driver, network

    def test_image_layout_accepts_direct_and_nested_qualified_artifacts(self):
        for root in (P.ROOT/'.local/public-build',
                     P.ROOT/'.local/a4-a5-successor-20260930/freeze-artifacts-candidate-05/w07',
                     P.ROOT/'.local/a4-a5-successor-20260930/freeze-artifacts-candidate-05/w08'):
            for execution in ('concurrent', 'sequential', P.POSITIVE_EXECUTION):
                with self.subTest(root=root, execution=execution):
                    self.assertEqual(P.image_layout(*self.image_layout_inputs(root, execution)), root)

    def test_image_layout_refuses_external_runtime_and_reserved_roots(self):
        for root, code in ((P.ROOT.parent/'external-build', 'PATH_SCOPE'),
                           (P.ROOT/'.local', 'PATH_SCOPE'),
                           (P.ROOT/'.local/runs', 'BUILD_DIRECTORY'),
                           (P.ROOT/'.local/runs/public-run/artifact/w07', 'BUILD_DIRECTORY'),
                           (P.ROOT/'.local/public-artifacts/bin', 'BUILD_DIRECTORY'),
                           (P.ROOT/'.local/public-artifacts/runs', 'BUILD_DIRECTORY')):
            with self.subTest(root=root), self.assertRaisesRegex(P.Refused, '^'+code+'$'):
                P.image_layout(*self.image_layout_inputs(root))

    def test_nested_image_layout_keeps_exact_role_and_archive_bindings(self):
        root = P.ROOT/'.local/public-artifacts/candidate/w07'
        for index, key, value, code in (
                (3, 'node', str(root/'bin/cec-wallet'), 'NETWORK_IMAGE_PATH'),
                (2, 'driver', str(root/'bin/end_to_end'), 'DRIVER_IMAGE_PATH'),
                (1, 'source_archive', str(root/'other-source.tar'), 'SOURCE_ARCHIVE_PATH')):
            inputs = self.image_layout_inputs(root)
            if index == 1:
                inputs[index][key] = value
            else:
                inputs[index]['binaries'][key]['path'] = value
            with self.subTest(code=code), self.assertRaisesRegex(P.Refused, '^'+code+'$'):
                P.image_layout(*inputs)

    def test_recovery_w06_and_measured_plan_scopes_are_closed(self):
        recovery = extend_plan(F.plan())
        recovery.update(schema=P.RECOVERY_PLAN_SCHEMA, mode='cec', execution='concurrent',
                        kind='real_wallet')
        recovery['references']['workload'] = {
            'path': str(Path(recovery['run'])/'evidence/a4-recovery-inputs/workload.json'),
            'sha256': '1'*64}
        recovery['references']['recovery_declaration'] = {
            'path': str(Path(recovery['run'])/'evidence/a4-recovery-inputs/recovery-declaration.json'),
            'sha256': '2'*64}
        recovery['references']['recovery_authority'] = {
            'path': str(P.SUPPORT/'evidence/recovery-authority.json'), 'sha256':'3'*64}
        P.plan_shape(recovery)
        self.assertEqual(set(recovery['references']), P.RECOVERY_REFS|P.VALIDATION_REFS)
        self.assertEqual(P.runtime_max_seconds(recovery),600)
        for change in ({'mode':'bft-control'}, {'kind':'consensus_only'},
                       {'execution':'sequential'}):
            with self.subTest(recovery_change=change), self.assertRaises(P.Refused):
                P.plan_shape({**recovery, **change})

        w06 = extend_plan(F.plan())
        w06.update(schema=P.W06_PLAN_SCHEMA, mode='bft-control',
                   execution='concurrent', kind='consensus_only')
        w06['references']['w06_authority'] = {
            'path': str(P.SUPPORT/'evidence/w06-authority.json'), 'sha256':'4'*64}
        P.plan_shape(w06)
        self.assertEqual(set(w06['references']), P.W06_REFS|P.VALIDATION_REFS)
        self.assertEqual(P.runtime_max_seconds(w06),600)
        self.assertEqual(P.w06_purpose(w06),'readiness')
        with self.assertRaisesRegex(P.Refused, 'W06_READINESS_SCOPE'):
            P.plan_shape({**w06, 'kind': 'real_wallet'})

        cases = {
            'W09': ('consensus_only', 'concurrent', {'w09_authority'}),
            'W06': ('consensus_only', 'concurrent', {'w06_authority'}),
            'W08': ('real_wallet', 'concurrent', {'w08_node_build'}),
            'W02': ('real_wallet', 'sequential', set()),
        }
        for case, (kind, execution, extras) in cases.items():
            with self.subTest(case=case):
                plan = extend_plan(F.plan())
                plan.update(schema=P.A5_MEASURED_PLAN_SCHEMA, case=case,
                            kind=kind, execution=execution, mode='cec')
                for extra in extras:
                    plan['references'][extra] = {
                        'path': str(P.SUPPORT/'evidence'/(extra+'.json')), 'sha256':'5'*64}
                P.plan_shape(plan)
                self.assertEqual(set(plan['references']), P.REFS|P.VALIDATION_REFS|extras)
                self.assertEqual(P.runtime_max_seconds(plan),900 if case=='W09' else 1250)
                if case == 'W06':
                    self.assertEqual(P.w06_purpose(plan),'measured')
        invalid = copy.deepcopy(plan); invalid.update(case='W02', kind='consensus_only')
        with self.assertRaises(P.Refused):
            P.plan_shape(invalid)

    def test_measured_benchmark_retains_authenticated_preparation_identity(self):
        plan = extend_plan(F.plan())
        plan.update(schema=P.A5_MEASURED_PLAN_SCHEMA, case='W06', mode='cec',
                    execution='concurrent', kind='consensus_only')
        plan['references']['w06_authority'] = {
            'path': str(P.SUPPORT/'evidence/w06-authority.json'), 'sha256':'5'*64}
        P.plan_shape(plan)
        preparation = (P.SUPPORT/'evidence/a5-measured-successor-plan-20260930'
                       /'order-01/preparation-plan.json')
        self.assertEqual(P.measured_benchmark_binding(plan, preparation, '6'*64), {
            'workload_id':'W06', 'source_commit':plan['source_commit'],
            'purpose':'A5_MEASURED_POPULATION', 'performance_population':True,
            'measured_preparation_plan':{'path':str(preparation),'sha256':'6'*64}})
        readiness = copy.deepcopy(plan); readiness['schema'] = P.W06_PLAN_SCHEMA
        readiness.pop('case')
        with self.assertRaisesRegex(P.Refused, 'A5_MEASURED_BENCHMARK_SCOPE'):
            P.measured_benchmark_binding(readiness, preparation, '6'*64)

    def test_preparer_joins_distinct_recovery_readiness_and_campaign_adoptions(self):
        cases = (
            (P.RECOVERY_PLAN_SCHEMA, P.RECOVERY_STATE, 'recovery_scope',
             P.RECOVERY_SCOPE, {'recovery_declaration': P.encoded({
                 'schema': P.RECOVERY_SCOPE['declaration_schema']})}),
            (P.W06_PLAN_SCHEMA, P.W06_READINESS_STATE, 'readiness_scope',
             P.W06_READINESS_SCOPE, {'workload': P.encoded({
                 'schema': P.W06_READINESS_SCOPE['workload_schema'],
                 'purpose': P.W06_READINESS_SCOPE['purpose']})}),
            (P.A5_MEASURED_PLAN_SCHEMA, P.A5_MEASURED_STATE, 'campaign_scope',
             P.A5_MEASURED_SCOPE, {'workload': P.encoded({
                 'schema': 'cec-a5-w09-measured-workload-v1',
                 'purpose': 'A5_MEASURED_POPULATION'})}),
        )
        for schema, state, scope_key, scope, extra_refs in cases:
            with self.subTest(schema=schema):
                p = extend_plan(F.plan())
                p.update(schema=schema, mode='cec', execution='concurrent', kind='real_wallet')
                if schema == P.A5_MEASURED_PLAN_SCHEMA:
                    p['case'] = 'W09'
                route = {'source_commit': p['source_commit'],
                         'guard_candidate': p['references']['guard_candidate']}
                adoption = {'schema':'cec-current-source-artifact-adoption-v1',
                    'source_commit':p['source_commit'], 'route':p['references']['freeze_route'],
                    'state':state, scope_key:dict(scope), 'native':'NOT_RUN',
                    'requirements_promoted':[]}
                for name in ('build_freeze','driver_freeze','network_freeze'):
                    p['references'][name]['path'] = str(
                        Path(p['freeze_output'])/'w07'/(name+'.json'))
                refs = {'freeze_route':P.encoded(route),
                        'freeze_adoption':P.encoded(adoption), **extra_refs}
                build = {'source_files': {
                    P.VALIDATION_PUBLISHER:p['references']['freeze_producer']['sha256']}}
                network = {'guard_candidate_sha256':p['references']['guard_candidate']['sha256']}
                P.validation_publication(p, build, {}, network, refs)
                wrong_key = 'campaign_scope' if scope_key != 'campaign_scope' else 'recovery_scope'
                wrong = dict(adoption); wrong[wrong_key] = wrong.pop(scope_key)
                with self.assertRaisesRegex(P.Refused, 'VALIDATION_READINESS_ADOPTION_SCOPE'):
                    P.validation_publication(p, build, {}, network,
                        {**refs, 'freeze_adoption':P.encoded(wrong)})

    def test_recovery_reader_accepts_exact_qualified_helper_and_refuses_mode_or_hash(self):
        helper_bytes = 479_889_096
        self.assertLess(P.READ_INPUT_TOTAL_MAX, helper_bytes)
        self.assertLess(P.POSITIVE_READ_INPUT_TOTAL_MAX, helper_bytes)
        self.assertLess(helper_bytes, 512 * 1024**2)
        self.assertLess(helper_bytes + P.READ_INPUT_TOTAL_MAX,
                        P.RECOVERY_READ_INPUT_TOTAL_MAX)
        recovery = extend_plan(F.plan())
        recovery.update(schema=P.RECOVERY_PLAN_SCHEMA, mode="cec",
                        execution="concurrent", kind="real_wallet")
        recovery["references"]["workload"] = {
            "path": str(Path(recovery["run"]) / "evidence/a4-recovery-inputs/workload.json"),
            "sha256": "1" * 64,
        }
        recovery["references"]["recovery_declaration"] = {
            "path": str(Path(recovery["run"]) / "evidence/a4-recovery-inputs/recovery-declaration.json"),
            "sha256": "2" * 64,
        }
        recovery["references"]["recovery_authority"] = {
            "path": str(P.SUPPORT / "evidence/recovery-authority.json"),
            "sha256": "3" * 64,
        }
        P.plan_shape(recovery)
        with tempfile.TemporaryDirectory(prefix="cec-qualified-recovery-bound-") as temporary:
            root = Path(temporary) / "repo"
            image = root / ".local/qualified/a4_successor_wallet_recovery"
            image.parent.mkdir(parents=True)
            with image.open("wb") as stream:
                stream.write(b"\x7fELF")
                stream.truncate(helper_bytes)
            image.chmod(0o500)

            def file_sha(path):
                with Path(path).open("rb") as stream:
                    return hashlib.file_digest(stream, "sha256").hexdigest()

            wanted = file_sha(image)
            record = {"path": str(image), "sha256": wanted, "bytes": helper_bytes,
                      "source": R.HELPER}
            authority = types.SimpleNamespace(
                ROOT=root, canonical=lambda path, _base: Path(path), sha=file_sha
            )
            self.assertEqual(R.image(record, image, {R.HELPER: "a" * 64}, authority), image)
            reads = P.Reads()
            reads.allow_recovery_inputs()
            try:
                raw = reads.read(image, 512 * 1024**2, wanted)
                self.assertEqual(len(raw), helper_bytes)
                del raw
                self.assertEqual(reads.total, helper_bytes)
                reads.recheck()
            finally:
                reads.close()

            image.chmod(0o600)
            with self.assertRaisesRegex(R.Failure, "RECOVERY_QUALIFIED_HELPER_CHANGED"):
                R.image(record, image, {R.HELPER: "a" * 64}, authority)
            image.chmod(0o500)
            wrong = {**record, "sha256": "0" * 64}
            with self.assertRaisesRegex(R.Failure, "RECOVERY_QUALIFIED_HELPER_CHANGED"):
                R.image(wrong, image, {R.HELPER: "a" * 64}, authority)

    def test_recovery_placement_copies_only_qualified_helper_and_binds_declaration(self):
        with tempfile.TemporaryDirectory(prefix='cec-recovery-preparer-') as tmp:
            root, support = Path(tmp)/'repo', Path(tmp)/'public-support'
            with patch.object(P, 'ROOT', root), patch.object(P, 'SUPPORT', support), \
                    patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                p, job, runtime, contract, tools, calls = F.StructuralComposition().fixture(
                    root, 'concurrent', 'real_wallet')
                extend_plan(p); p.update(schema=P.RECOVERY_PLAN_SCHEMA, mode='cec')

                def write(path, value, mode=0o600):
                    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    raw = value if type(value) is bytes else P.encoded(value)
                    path.write_bytes(raw); path.chmod(mode)
                    return {'path':str(path), 'sha256':P.sha(raw)}

                publisher = root/P.VALIDATION_PUBLISHER
                publisher.parent.mkdir(parents=True, exist_ok=True)
                publisher.write_bytes(b'# fake recovery publisher fixture\n')
                p['references']['freeze_producer']['sha256'] = P.sha(publisher.read_bytes())
                guard = write(p['references']['guard_candidate']['path'], {})
                p['references']['guard_candidate'] = guard
                directory = Path(p['freeze_output'])/'w07'; directory.mkdir(parents=True)
                controller_path = root/P.RECOVERY_CONTROLLER
                controller_ref = write(controller_path, b'# fake recovery controller fixture\n')
                for name in ('build_freeze','driver_freeze','network_freeze'):
                    value = P.parsed(Path(p['references'][name]['path']).read_bytes())
                    mapping = value['source_files' if name == 'build_freeze' else 'source_sha256']
                    mapping[P.VALIDATION_PUBLISHER] = p['references']['freeze_producer']['sha256']
                    mapping[P.RECOVERY_CONTROLLER] = controller_ref['sha256']
                    if name == 'network_freeze': value['guard_candidate_sha256'] = guard['sha256']
                    p['references'][name] = write(directory/(name+'.json'), value)
                route = {'source_commit':p['source_commit'], 'guard_candidate':guard}
                p['references']['freeze_route'] = write(p['references']['freeze_route']['path'], route)
                adoption = {'schema':'cec-current-source-artifact-adoption-v1',
                    'source_commit':p['source_commit'], 'route':p['references']['freeze_route'],
                    'state':P.RECOVERY_STATE, 'recovery_scope':P.RECOVERY_SCOPE,
                    'native':'NOT_RUN', 'requirements_promoted':[]}
                p['references']['freeze_adoption'] = write(
                    p['references']['freeze_adoption']['path'], adoption)

                run = Path(p['run']); manifest_path = run/'manifest.json'
                manifest = P.parsed(manifest_path.read_bytes()); manifest['code_commit'] = p['source_commit']
                configs = []
                for name in ('s00','r00'):
                    ref = write(run/'wallet-configs'/(name+'.json'), {'schema':'cec-wallet-cli-v1'})
                    manifest['immutable_files_sha256']['wallet-configs/'+name+'.json'] = ref['sha256']
                    configs.append(ref)
                p['manifest_sha256'] = write(manifest_path, manifest)['sha256']
                write(run/'processes.json', {'run_id':p['run_id'],
                    'manifest_sha256':p['manifest_sha256'], 'processes':[]})
                workload = {'schema':'cec-concurrent-workload-v1',
                    'schedule':{'arrival_interval_ms':5000,'drain_seconds':120},
                    'actions':[{'sample':'warmup','sender':'s00','recipient':'r00',
                        'amount':40,'depends_on':None},
                        {'sample':'measured','sender':'s01','recipient':'r01',
                        'amount':40,'depends_on':None}]}
                p['references']['workload'] = write(
                    run/'evidence/a4-recovery-inputs/workload.json', workload)
                request = write(run/'evidence/a4-recovery-inputs/payment-request.json',
                                {'address':'public-fixture-address','amount':40})
                helper_source = root/'.local/qualified/a4_successor_wallet_recovery'
                compiler=helper_source.with_name('public-recovery-compiler')
                write(compiler,b'\x7fELFRECOVERY',0o700)
                store=F.A.Store(root=root/'.local/artifact-store',create=False)
                pin=store.import_file(compiler)
                store.materialize(pin,helper_source)
                helper_ref={'path':str(helper_source),'sha256':pin}
                authority = {'source_commit':p['source_commit'],
                    'roles':{P.RECOVERY_HELPER_ROLE:{**helper_ref, 'bytes':len(b'\x7fELFRECOVERY'),
                        'source':'crates/cec-lab/examples/a4_successor_wallet_recovery.rs'}}}
                p['references']['recovery_authority'] = write(
                    support/'evidence/recovery-authority.json', authority)
                declaration = {'schema':'cec-a4-successor-recovery-native-v1',
                    'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'],
                    'authority':p['references']['recovery_authority'],
                    'wallet_binary_sha256':manifest['binaries']['wallet']['sha256'],
                    'sender_config':configs[0], 'recipient_config':configs[1],
                    'payment_request':request,
                    'schedule':{'whole_seconds':600,'sender_seconds':120,'receive_seconds':90,
                        'sender_hold_seconds':300,'disconnect_seconds':10,'backup_seconds':90,
                        'max_history_height':4096}}
                p['references']['recovery_declaration'] = write(
                    run/'evidence/a4-recovery-inputs/recovery-declaration.json', declaration)
                for name in ('initializer','freeze_command'):
                    receipt = P.parsed(Path(p['references'][name]['path']).read_bytes())
                    receipt['command'] = (P.freeze_argv(p) if name == 'freeze_command' else
                        P.initializer_argv(p, P.parsed(Path(
                            p['references']['network_freeze']['path']).read_bytes())))
                    p['references'][name] = write(p['references'][name]['path'], receipt)

                checked = []
                recovery = types.SimpleNamespace(
                    shape=lambda value:value,
                    validate_authority=lambda value, plan, freezes, B, run_view=None:
                        (checked.append(run_view is not None)
                         or {P.RECOVERY_HELPER_ROLE: helper_source}))
                runtime.successor_module = lambda source, mapping: recovery
                runtime.B.load_freezes = lambda *_args:(
                    'fake-driver', {'source_sha256':P.parsed(Path(
                        p['references']['build_freeze']['path']).read_bytes())['source_files'],
                        'driver_freeze_sha256':p['references']['driver_freeze']['sha256'],
                        'network_freeze_sha256':p['references']['network_freeze']['sha256']})
                runtime.RECOVERY_SCHEMA = 'cec-ironwood-a4-recovery-namespace-benchmark-v1'
                job.write_bytes(P.encoded(p))
                with patch.object(P,'zero_swap'), patch.object(P,'load_runtime',
                        return_value=(runtime,contract)), patch.object(P,'TOOLS',tools):
                    result = P.execute(job,P.sha(job.read_bytes()))
                self.assertEqual(result['status'],'PREPARED_NATIVE_NOT_RUN')
                copied = run/'bin'/P.RECOVERY_HELPER_ROLE
                self.assertEqual(copied.read_bytes(), helper_source.read_bytes())
                self.assertEqual(copied.stat().st_mode&0o777,0o500)
                self.assertEqual(checked,[False,True])
                self.assertEqual(set(P.parsed(manifest_path.read_bytes())['binaries']),
                    {'node','wallet','generator','engine','helper','engine_guard','driver','scenario','artifact_helper'})
                bench = P.parsed((Path(p['destination'])/'benchmark.json').read_bytes())
                self.assertEqual(bench['a4_recovery'],declaration)

    def test_w09_both_modes_require_exact_readiness_authority_and_workload(self):
        for mode in ('cec', 'bft-control'):
            p = extend_plan(F.plan())
            p.update(schema=P.W09_PLAN_SCHEMA, kind='real_wallet', mode=mode)
            p['references']['w09_authority'] = {
                'path': str(P.SUPPORT/'evidence/w09-authority.json'), 'sha256':'9'*64}
            P.plan_shape(p)
            self.assertEqual(set(p['references']), P.W09_REFS | P.VALIDATION_REFS)
            for change in ({'schema': P.VALIDATION_PLAN_SCHEMA}, {'kind':'consensus_only'},
                           {'execution':'sequential'}, {'mode':'foreign'}):
                with self.subTest(mode=mode, change=change), self.assertRaises(P.Refused):
                    P.plan_shape({**p, **change})
            missing = copy.deepcopy(p); del missing['references']['w09_authority']
            with self.assertRaises(P.Refused): P.plan_shape(missing)
            build={'source_files': {P.VALIDATION_PUBLISHER:p['references']['freeze_producer']['sha256']}}
            network={'guard_candidate_sha256':p['references']['guard_candidate']['sha256']}
            route={'source_commit':p['source_commit'], 'guard_candidate':p['references']['guard_candidate']}
            adoption={'schema':'cec-current-source-artifact-adoption-v1',
                'source_commit':p['source_commit'], 'route':p['references']['freeze_route'],
                'state':P.W09_READINESS_STATE, 'readiness_scope':dict(P.W09_READINESS_SCOPE),
                'native':'NOT_RUN', 'requirements_promoted':[]}
            for name in ('build_freeze','driver_freeze','network_freeze'):
                p['references'][name]['path']=str(Path(p['freeze_output'])/'w07'/(name+'.json'))
            refs={'freeze_route':P.encoded(route), 'freeze_adoption':P.encoded(adoption),
                  'workload':P.encoded({'schema':P.W09_READINESS_SCOPE['workload_schema'],
                      'purpose':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'})}
            P.validation_publication(p,build,{},network,refs)
            for change in ({'state':P.READINESS_STATE},
                {'readiness_scope':{**P.W09_READINESS_SCOPE,'maximum_initializations':5}},
                {'readiness_scope':{**P.W09_READINESS_SCOPE,'performance_population':True}}):
                with self.assertRaises(P.Refused):
                    P.validation_publication(p,build,{},network,
                        {**refs,'freeze_adoption':P.encoded({**adoption,**change})})
            with self.assertRaisesRegex(P.Refused,'W09_READINESS_WORKLOAD_SELECTION'):
                P.validation_publication(p,build,{},network,
                    {**refs,'workload':P.encoded({'schema':'cec-concurrent-workload-v1'})})

    def test_n02_readiness_uses_tracked_publisher_and_exact_two_image_scope(self):
        p = n02_plan()
        P.plan_shape(p)
        short = copy.deepcopy(p)
        short['n02']['limits']['overall_deadline_ms'] = 91999
        with self.assertRaisesRegex(P.Refused, 'POSITIVE_LIMITS'):
            P.plan_shape(short)
        argv = P.freeze_argv(p)
        self.assertEqual(argv[-2:], ['--output', p['freeze_output']])
        self.assertEqual(set(p['references']), P.POSITIVE_REFS | P.VALIDATION_REFS)
        self.assertEqual(P.N02_READINESS_SCOPE['maximum_initializations'], 6)
        self.assertFalse(P.N02_READINESS_SCOPE['performance_population'])
        self.assertEqual([row['role'] for row in P.N02_READINESS_SCOPE['test_images']],
            [P.POSITIVE_HELPER_ROLE, P.POSITIVE_PROOF_ROLE])
        build = {'source_files': {
            P.VALIDATION_PUBLISHER: p['references']['freeze_producer']['sha256']}}
        network = {'guard_candidate_sha256': p['references']['guard_candidate']['sha256']}
        route = {'source_commit': p['source_commit'],
                 'guard_candidate': p['references']['guard_candidate']}
        adoption = {'schema': 'cec-current-source-artifact-adoption-v1',
            'source_commit': p['source_commit'], 'route': p['references']['freeze_route'],
            'state': P.N02_READINESS_STATE,
            'readiness_scope': dict(P.N02_READINESS_SCOPE),
            'native': 'NOT_RUN', 'requirements_promoted': []}
        for name in ('build_freeze', 'driver_freeze', 'network_freeze'):
            p['references'][name]['path'] = str(
                Path(p['freeze_output']) / 'w07' / (name + '.json'))
        refs = {'freeze_route': P.encoded(route),
                'freeze_adoption': P.encoded(adoption),
                'workload': P.encoded({'schema': 'cec-sequential-load-plan-v3'})}
        P.validation_publication(p, build, {}, network, refs)
        for change in ({'maximum_initializations': 2}, {'maximum_initializations': 4}, {'maximum_initializations': 7}, {'maximum_initializations': 6.0}, {'maximum_initializations': '6'}, {'maximum_initializations': True}, {'modes': ['cec', 'bft-control']},
                       {'test_images': P.N02_READINESS_SCOPE['test_images'][:1]}):
            altered = {**adoption,
                'readiness_scope': {**adoption['readiness_scope'], **change}}
            with self.subTest(change=change), self.assertRaisesRegex(
                    P.Refused, 'VALIDATION_READINESS_ADOPTION_SCOPE'):
                P.validation_publication(p, build, {}, network,
                    {**refs, 'freeze_adoption': P.encoded(altered)})

    def test_n02_preparer_repeats_exact_three_action_public_gate(self):
        workload = {'schema': 'cec-closed-loop-workload-v0', 'actions': [
            {'sample': 'warmup', 'sender': 's00', 'recipient': 'r00',
             'amount': 2, 'depends_on': None},
            {'sample': 'measured', 'sender': 's01', 'recipient': 'r01',
             'amount': 40, 'depends_on': None},
            {'sample': 'measured', 'sender': 'r01', 'recipient': 'r02',
             'amount': 20, 'depends_on': 1}]}
        self.assertEqual(P.validate_n02_preinitialization_workload(workload), {
            'planned_actions': 3, 'warmup_actions': 1, 'measured_actions': 2,
            'dependencies': [None, None, 1]})
        for change in (
                lambda value: value['actions'].append(copy.deepcopy(value['actions'][1])),
                lambda value: value['actions'][2].update(depends_on=None),
                lambda value: value['actions'][2].update(sender='foreign')):
            altered = copy.deepcopy(workload); change(altered)
            with self.subTest(altered=altered), self.assertRaisesRegex(
                    P.Refused, 'N02_PREINITIALIZATION_EXACT_PAYMENT_RESPEND'):
                P.validate_n02_preinitialization_workload(altered)

    def test_n02_fixture_is_generated_before_authority_is_encoded(self):
        with tempfile.TemporaryDirectory(prefix='cec-n02-proof-preparer-') as tmp:
            run = Path(tmp) / 'run'
            (run / 'evidence').mkdir(parents=True, mode=0o700)
            p = {'run': str(run)}
            generator = run / 'bin/a4_malformed_proof'
            generator.parent.mkdir(mode=0o700)
            generator.write_bytes(b'\x7fELFpublic fixture')
            authority = {'schema': P.POSITIVE_AUTHORITY_SCHEMA,
                'source_commit': 'a' * 40, 'build': {}, 'source_archive': {},
                'network': {}, 'driver': {}, 'source_sha256': {}, 'helper_image': {},
                'proof_generator_image': {'role': P.POSITIVE_PROOF_ROLE,
                    'path': str(generator), 'sha256': P.sha(generator.read_bytes()),
                    'sidecar': {}}}
            generated = {'network_id_hex': '1' * 64, 'config_hash_hex': '2' * 64,
                'profile_id_hex': '3' * 64, 'genesis_root_hex': '4' * 64}
            manifest = {'config_hash_hex': '2' * 64, 'profile_id_hex': '3' * 64}

            def execute(argv, **_kwargs):
                payment = Path(argv[argv.index('--output') + 1])
                report = Path(argv[argv.index('--report') + 1])
                payment.write_bytes(bytes(9257)); payment.chmod(0o600)
                value = {'schema': 'cec-a4-malformed-proof-v1', 'status': 'PASS',
                    'classification': 'INVALID_PROOF', 'payment_bytes': 9257,
                    'payment_sha256': P.sha(payment.read_bytes()),
                    'network_id_hex': '1' * 64, 'config_hash_hex': '2' * 64,
                    'profile_id_hex': '3' * 64, 'accepted_root_hex': '4' * 64,
                    'fee_atomic': 1, 'private_material_persisted': False}
                report.write_bytes(P.encoded(value)); report.chmod(0o600)
                return P.subprocess.CompletedProcess(argv, 0,
                    stdout=b'A4_MALFORMED_PROOF_PASS\n', stderr=b'')

            reads = P.Reads()
            try:
                with patch.object(P.subprocess, 'run', side_effect=execute):
                    result = P.positive_invalid_proof(
                        p, authority, generated, {'fixed_fee_atomic': '1'}, manifest, reads)
                self.assertEqual(result['invalid_proof']['accepted_root_hex'], '4' * 64)
                self.assertEqual(result['invalid_proof']['fee_atomic'], 1)
                reads.recheck()
            finally:
                reads.close()

    def test_readiness_plan_has_distinct_scope_and_closed_publication_authority(self):
        for mode in ('bft-control', 'cec'):
            p = extend_plan(F.plan())
            p.update(schema=P.READINESS_PLAN_SCHEMA, kind='consensus_only', mode=mode)
            P.plan_shape(p)
            for change in ({'schema': P.VALIDATION_PLAN_SCHEMA}, {'kind': 'real_wallet'},
                           {'execution': 'sequential'}, {'mode': 'foreign'}):
                with self.subTest(mode=mode, change=change), self.assertRaises(P.Refused):
                    P.plan_shape({**p, **change})
            build = {'source_files': {P.VALIDATION_PUBLISHER: p['references']['freeze_producer']['sha256']}}
            network = {'guard_candidate_sha256': p['references']['guard_candidate']['sha256']}
            route = {'source_commit':p['source_commit'], 'guard_candidate':p['references']['guard_candidate']}
            adoption = {'schema':'cec-current-source-artifact-adoption-v1', 'source_commit':p['source_commit'],
                'route':p['references']['freeze_route'], 'state': P.READINESS_STATE,
                'readiness_scope': dict(P.READINESS_SCOPE), 'native':'NOT_RUN', 'requirements_promoted':[]}
            for name in ('build_freeze', 'driver_freeze', 'network_freeze'):
                p['references'][name]['path'] = str(Path(p['freeze_output'])/'w07'/(name+'.json'))
            refs = {'freeze_route': P.encoded(route), 'freeze_adoption': P.encoded(adoption),
                    'workload': P.encoded({'schema': P.READINESS_SCOPE['workload_schema']})}
            P.validation_publication(p, build, {}, network, refs)
            for change in ({'state':'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES'},
                           {'readiness_scope':{**P.READINESS_SCOPE, 'performance_population': True}}):
                with self.subTest(change=change), self.assertRaises(P.Refused):
                    P.validation_publication(p, build, {}, network,
                        {**refs, 'freeze_adoption': P.encoded({**adoption, **change})})
            with self.assertRaisesRegex(P.Refused, 'READINESS_WORKLOAD_SELECTION'):
                P.validation_publication(p, build, {}, network,
                    {**refs, 'workload': P.encoded({'schema':'cec-sustained-admission-workload-v1'})})

    def test_w09_actual_placement_uses_fixed_source_authority_before_publication(self):
        for defect in (None, 'authority'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory(prefix='cec-w09-preparer-') as tmp:
                root,support=Path(tmp)/'repo',Path(tmp)/'public-support'
                with patch.object(P,'ROOT',root),patch.object(P,'SUPPORT',support),patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                    p,job,runtime,contract,tools,calls=F.StructuralComposition().fixture(root,'concurrent','real_wallet')
                    extend_plan(p);p.update(schema=P.W09_PLAN_SCHEMA)
                    def write(path,value):
                        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
                        path.write_bytes(P.encoded(value));path.chmod(0o600)
                        return {'path':str(path),'sha256':P.sha(path.read_bytes())}
                    publisher=root/P.VALIDATION_PUBLISHER;publisher.parent.mkdir(parents=True,exist_ok=True)
                    publisher.write_bytes(b'# explicitly fake publisher component fixture\n')
                    p['references']['freeze_producer']['sha256']=P.sha(publisher.read_bytes())
                    p['references']['guard_candidate']=write(p['references']['guard_candidate']['path'],{})
                    for name in ('build_freeze','driver_freeze','network_freeze'):
                        value=P.parsed(Path(p['references'][name]['path']).read_bytes())
                        value['source_files' if name=='build_freeze' else 'source_sha256'][P.VALIDATION_PUBLISHER]=p['references']['freeze_producer']['sha256']
                        if name=='network_freeze':value['guard_candidate_sha256']=p['references']['guard_candidate']['sha256']
                        p['references'][name]=write(Path(p['freeze_output'])/'w07'/(name+'.json'),value)
                    route={'source_commit':p['source_commit'],'guard_candidate':p['references']['guard_candidate']}
                    p['references']['freeze_route']=write(p['references']['freeze_route']['path'],route)
                    adoption={'schema':'cec-current-source-artifact-adoption-v1',
                        'source_commit':p['source_commit'],'route':p['references']['freeze_route'],
                        'state':P.W09_READINESS_STATE,'readiness_scope':P.W09_READINESS_SCOPE,
                        'native':'NOT_RUN','requirements_promoted':[]}
                    p['references']['freeze_adoption']=write(p['references']['freeze_adoption']['path'],adoption)
                    p['references']['w09_authority']=write(support/'evidence/w09-authority.json',
                        {'source_commit':'0'*40 if defect else p['source_commit']})
                    p['references']['workload']=write(p['references']['workload']['path'],
                        {'schema':P.W09_READINESS_SCOPE['workload_schema'],
                         'purpose':'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'})
                    manifest_path=Path(p['run'])/'manifest.json';manifest=P.parsed(manifest_path.read_bytes())
                    manifest['code_commit']=p['source_commit'];p['manifest_sha256']=write(manifest_path,manifest)['sha256']
                    write(Path(p['run'])/'processes.json',{'run_id':p['run_id'],'manifest_sha256':p['manifest_sha256'],'processes':[]})
                    for name in ('initializer','freeze_command'):
                        receipt=P.parsed(Path(p['references'][name]['path']).read_bytes())
                        receipt['command']=P.freeze_argv(p) if name=='freeze_command' else P.initializer_argv(p,P.parsed(Path(p['references']['network_freeze']['path']).read_bytes()))
                        p['references'][name]=write(p['references'][name]['path'],receipt)
                    runtime.W09_CONTROLLER='crates/cec-lab/tests/a5_conflict_native.py';runtime.W09_SCHEMA='cec-ironwood-w09-successor-namespace-benchmark-v1'
                    checked=[]
                    fixed=types.SimpleNamespace(validate_workload=lambda _: {'schema':'cec-a5-w09-driver-plan-v1'},
                        workload_purpose=lambda _value:'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
                        authority=lambda value,plan,freezes,B,purpose:
                            checked.append((value,plan,freezes,purpose)))
                    runtime.successor_module=lambda source,mapping:fixed
                    runtime.B.load_freezes=lambda *_args:('fake-driver',{'source_sha256':{}})
                    write(job,p)
                    with patch.object(P,'zero_swap'),patch.object(P,'load_runtime',return_value=(runtime,contract)),patch.object(P,'TOOLS',tools):
                        if defect:
                            with self.assertRaisesRegex(P.Refused,'W09_AUTHORITY_RUN_SOURCE_JOIN'):P.execute(job,P.sha(job.read_bytes()))
                            self.assertFalse(Path(p['destination']).exists())
                        else:
                            result=P.execute(job,P.sha(job.read_bytes()))
                            self.assertEqual(result['status'],'PREPARED_NATIVE_NOT_RUN')
                            bench=P.parsed((Path(p['destination'])/'benchmark.json').read_bytes())
                            self.assertEqual(bench['schema'],runtime.W09_SCHEMA)
                            self.assertEqual(bench['w09_authority'],p['references']['w09_authority'])
                    self.assertEqual(len(checked),1)

    def test_closed_schemas_and_commands(self):
        for w08 in (False, True):
            p = extend_plan(F.plan(), w08)
            P.plan_shape(p)
            argv = P.freeze_argv(p)
            self.assertEqual(argv[-2:], ['--output', p['freeze_output']])
            self.assertEqual(argv[argv.index('--route')+1], p['references']['freeze_route']['path'])
            self.assertEqual(argv[argv.index('--adoption-sha256')+1], 'a'*64)
            network = {'binaries': {k: {'path': '/public/' + k} for k in ('generator', 'node', 'wallet', 'engine', 'helper')}}
            self.assertEqual(P.initializer_argv(p, network)[-1], p['references']['guard_candidate']['path'])
            for key, value in [('freeze_arguments', ['sh']), ('mode', 'bft-control'), ('kind', 'consensus_only'), ('execution', 'sequential')]:
                changed = copy.deepcopy(p); changed[key] = value
                with self.subTest(w08=w08, key=key), self.assertRaises(P.Refused):
                    P.plan_shape(changed)
        old = F.plan()
        self.assertEqual(P.freeze_argv(old), P.wrapper(old['freeze_label'], old['freeze_timeout'], 4, old['freeze_cpus']) +
                         ['python3', '-I', '-B', old['references']['freeze_producer']['path']])

    def test_untracked_publisher_and_authority_alias_refused(self):
        p = extend_plan(F.plan())
        p['references']['freeze_producer']['path'] = str(P.SUPPORT / 'evidence/foreign.py')
        with self.assertRaisesRegex(P.Refused, 'VALIDATION_PUBLISHER_PATH'):
            P.plan_shape(p)
        p = extend_plan(F.plan())
        p['references']['freeze_route'] = p['references']['freeze_adoption']
        with self.assertRaisesRegex(P.Refused, 'REFERENCE_ALIAS'):
            P.plan_shape(p)

    def test_actual_preparer_composition_and_wrong_receipt_refusal(self):
        for defect in (None, 'source', 'route', 'guard', 'network_guard', 'adoption', 'output', 'command'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory(prefix='cec-validation-preparer-') as tmp:
                root, support = Path(tmp)/'repo', Path(tmp)/'public-support'
                with patch.object(P, 'ROOT', root), patch.object(P, 'SUPPORT', support), \
                    patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                    p, job, runtime, contract, tools, _ = F.StructuralComposition().fixture(root, 'concurrent', 'real_wallet')
                    extend_plan(p)
                    publisher = root / P.VALIDATION_PUBLISHER
                    publisher.parent.mkdir(parents=True, exist_ok=True)
                    publisher.write_bytes(b'# public structural publisher fixture only\n')
                    p['references']['freeze_producer']['sha256'] = P.sha(publisher.read_bytes())
                    guard_path = Path(p['references']['guard_candidate']['path'])
                    guard_path.write_bytes(P.encoded({'schema': 'public-guard-fixture'}))
                    p['references']['guard_candidate']['sha256'] = P.sha(guard_path.read_bytes())
                    directory = Path(p['freeze_output'])/'w07'
                    directory.mkdir(parents=True)
                    for name in ('build_freeze', 'driver_freeze', 'network_freeze'):
                        value = P.parsed(Path(p['references'][name]['path']).read_bytes())
                        mapping = value['source_files' if name == 'build_freeze' else 'source_sha256']
                        mapping[P.VALIDATION_PUBLISHER] = p['references']['freeze_producer']['sha256']
                        if name == 'network_freeze':
                            value['guard_candidate_sha256'] = ('0'*64 if defect == 'network_guard'
                                                               else p['references']['guard_candidate']['sha256'])
                        target = directory / (name+'.json')
                        target.write_bytes(P.encoded(value))
                        p['references'][name] = {'path': str(target), 'sha256': P.sha(target.read_bytes())}
                    route = {'source_commit': p['source_commit'], 'guard_candidate': p['references']['guard_candidate']}
                    if defect == 'guard':
                        route['guard_candidate'] = {**route['guard_candidate'], 'sha256': '0'*64}
                    route_path = Path(p['references']['freeze_route']['path'])
                    route_path.write_bytes(P.encoded(route))
                    p['references']['freeze_route']['sha256'] = P.sha(route_path.read_bytes())
                    adoption = {'schema':'cec-current-source-artifact-adoption-v1', 'source_commit':p['source_commit'],
                                'state':'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES', 'native':'NOT_RUN',
                                'requirements_promoted':[], 'route':p['references']['freeze_route']}
                    if defect == 'route':
                        adoption['route'] = {**adoption['route'], 'sha256': '0'*64}
                    if defect == 'adoption':
                        adoption['state'] = 'UNREVIEWED'
                    adoption_path = Path(p['references']['freeze_adoption']['path'])
                    adoption_path.write_bytes(P.encoded(adoption))
                    p['references']['freeze_adoption']['sha256'] = P.sha(adoption_path.read_bytes())
                    receipt_path = Path(p['references']['freeze_command']['path'])
                    receipt = P.parsed(receipt_path.read_bytes())
                    receipt['command'] = P.freeze_argv(p)
                    if defect == 'command':
                        receipt['command'] += ['--unexpected']
                    receipt_path.write_bytes(P.encoded(receipt))
                    p['references']['freeze_command']['sha256'] = P.sha(receipt_path.read_bytes())
                    init_receipt_path = Path(p['references']['initializer']['path'])
                    init_receipt = P.parsed(init_receipt_path.read_bytes())
                    init_network = P.parsed(Path(p['references']['network_freeze']['path']).read_bytes())
                    init_receipt['command'] = P.initializer_argv(p, init_network)
                    init_receipt_path.write_bytes(P.encoded(init_receipt))
                    p['references']['initializer']['sha256'] = P.sha(init_receipt_path.read_bytes())
                    if defect == 'source':
                        publisher.write_bytes(b'# changed after source freeze\n')
                    if defect == 'output':
                        p['freeze_output'] += '-wrong'
                    job.write_bytes(P.encoded(p))
                    with patch.object(P, 'zero_swap'), patch.object(P, 'load_runtime', return_value=(runtime, contract)), patch.object(P, 'TOOLS', tools):
                        if defect:
                            with self.assertRaises(P.Refused):
                                P.execute(job, P.sha(job.read_bytes()))
                            self.assertFalse(Path(p['prepared_output']).exists())
                            self.assertFalse(Path(p['destination']).exists())
                        else:
                            result = P.execute(job, P.sha(job.read_bytes()))
                            self.assertEqual(result['status'], 'PREPARED_NATIVE_NOT_RUN')


if __name__ == '__main__':
    unittest.main()
