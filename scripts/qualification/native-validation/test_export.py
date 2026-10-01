#!/usr/bin/env python3
"""Public, synthetic contract tests for native-validation/export.py."""
import importlib.util
import copy
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('native_validation_export_tests', HERE / 'export.py')
X = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(X)


class ExportRouteContextTests(unittest.TestCase):
    """Public route metadata; real digest/path reader with a recording producer."""
    def invoke(self, version='v2', *, missing_view=False, wrong_pin=False, changed_source=False):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);support=root/'cec-support';evidence=support/'evidence/case'
            evidence.mkdir(parents=True)
            ref=lambda name: {'path':str(evidence/name),'sha256':'a'*64}
            route={'schema':'cec-w07-w08-successor-route-'+version,
                'source_root':str(root/'checkout'),'source_commit':'b'*40,
                'target':str(root/'target'),'artifact_root_w07':str(root/'images/w07'),
                'artifact_root':str(root/'images/w08'),'candidate_root_w07':str(evidence/'w07'),
                'candidate_root':str(evidence/'w08'),'toolchain':{'cargo':str(root/'cargo')},
                'source_review':ref('SOURCE-REVIEW.json'),'external_manifest':ref('EXTERNAL.json'),
                'guard_candidate':ref('GUARD.json')}
            if version=='v2' and not missing_view:route['source_view']=ref('BINDING.json')
            path=evidence/'ROUTE.json';data=X.encoded(route);path.write_bytes(data)
            digest='0'*64 if wrong_pin else X.sha(data);calls=[]
            loaded=copy.deepcopy(route)
            if changed_source:loaded['source_commit']='c'*40
            def need(ok,code):
                if not ok:raise ValueError(code)
            builder=SimpleNamespace(configure=lambda *a,**k:calls.append((a,k)),
                load_route=lambda:loaded,need=need,source_check=lambda r:'source',tool_snapshot=lambda r:'tools')
            with patch.object(X,'import_source',return_value=builder):
                result=X.route_context(path,digest,support)
            return route,result,calls,path,digest,support
    def test_v2_configure_receives_exact_source_view_issuer_and_external_refs(self):
        route,result,calls,path,digest,support=self.invoke();self.assertEqual(len(calls),1)
        args,kwargs=calls[0]
        self.assertEqual(args,(route['source_root'],support,path.parent,route['target'],
            route['artifact_root_w07'],route['artifact_root'],route['candidate_root_w07'],route['candidate_root']))
        self.assertEqual(kwargs,{'route_path':path,'route_sha256':digest,
            'source_review':route['source_review']['path'],'source_review_sha256':route['source_review']['sha256'],
            'external_manifest':route['external_manifest']['path'],'external_manifest_sha256':route['external_manifest']['sha256'],
            'guard_candidate':route['guard_candidate']['path'],'guard_candidate_sha256':route['guard_candidate']['sha256'],
            'cargo':route['toolchain']['cargo'],'source_view_binding':route['source_view']['path'],
            'source_view_binding_sha256':route['source_view']['sha256']})
        self.assertEqual(result[1],route)
    def test_v1_does_not_inject_a_source_view(self):
        _,_,calls,_,_,_=self.invoke('v1')
        self.assertNotIn('source_view_binding',calls[0][1]);self.assertNotIn('source_view_binding_sha256',calls[0][1])
    def test_v2_missing_view_fails_closed(self):
        with self.assertRaises(KeyError):self.invoke(missing_view=True)
    def test_wrong_route_digest_is_rejected(self):
        with self.assertRaisesRegex(X.Refused,'ROUTE_HASH_MISMATCH'):self.invoke(wrong_pin=True)
    def test_producer_route_source_mismatch_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'ROUTE_CONTENT_CHANGED'):self.invoke(changed_source=True)


class ExportContractTests(unittest.TestCase):
    def test_w05_readiness_requires_all_five_actual_wallets_and_excluded_population(self):
        roster = ['s00', 's01', 's02', 'r00', 'r-measured']
        identity = {'schema': 'cec-w05-readiness-identity-v1', 'kind': 'consensus_only',
            'performance_population': False, 'workload_schema': 'cec-w05-readiness-workload-v1',
            'required_wallet_scan_groups': [5]}
        self.assertEqual(X.public_wallet_groups(identity, roster, self.exporter), [('all', roster)])
        for changed in ({'performance_population': True}, {'kind': 'real_wallet'},
                        {'workload_schema': 'cec-sustained-admission-workload-v1'},
                        {'required_wallet_scan_groups': [3, 2]}):
            with self.subTest(changed=changed), self.assertRaisesRegex(X.Refused, 'W05_READINESS_WALLET_IDENTITY'):
                X.public_wallet_groups({**identity, **changed}, roster, self.exporter)
        for changed in (roster[:-1], roster + ['extra'], roster[:-1] + ['s00']):
            with self.subTest(changed=changed), self.assertRaises(X.Refused):
                X.public_wallet_groups(identity, changed, self.exporter)

    def setUp(self):
        self.exporter = X.import_source('native_validation_actual_concurrent_exporter',
            X.ROOT / 'scripts/cec-concurrent-export.py')

    def checked_measured_fixture(self, root, mode, case, kind='real_wallet', changed=None, roster_change=False, public_changed=None):
        """Actual fixed public vectors and publisher review joins, synthetic signed replay bytes."""
        evidence, old = self.checked_w09_fixture(root, mode, True)
        run, candidate, core, output, driver_ref, network_ref, _, scanner, exporter = old
        def put(path, value):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.write_bytes(value if isinstance(value, bytes) else X.encoded(value)); path.chmod(0o600)
            return X.sha(path.read_bytes())
        def ref(path, value):
            return {'path': str(path), 'sha256': put(path, value)}
        planner = X.import_source('test_fixed_campaign', X.ROOT / 'scripts/cec-a5-campaign-plan.py')
        publisher = X.import_source('test_fixed_publisher', X.HERE / 'publish.py')
        build = X.import_source('test_fixed_build', X.HERE / 'build.py')
        workload, initializers, _ = planner.definitions()[case]; initial = initializers[mode]
        schema, workload_schema, execution = X.MEASURED_IDENTITIES[case]
        case_dir = candidate.parent
        if execution == 'sequential':
            replacement = case_dir.with_name('sequential-measured-public'); case_dir.rename(replacement)
            case_dir = replacement; candidate = replacement / candidate.name
        manifest = copy.deepcopy(run.manifest)
        roster = [row['name'] for row in initial['wallets']]
        generated = {'wallet_names': roster[::-1] if roster_change else roster}
        manifest['immutable_files_sha256'] = {
            'generated-public.json': put(run.path / 'generated-public.json', generated),
            'generation-request.json': put(run.path / 'generation-request.json', {'plan': initial}),
            **{f'wallet-configs/{name}.json': put(run.path / f'wallet-configs/{name}.json',
                {'wallet_dir': str(run.path / 'wallets' / name), 'keyring_dir': str(run.path / 'keyrings' / name)}) for name in roster}}
        run.manifest = manifest; run.manifest_hash = put(run.path / 'manifest.json', manifest)
        sources = {name: X.hash_file(X.ROOT / name)[0] for name in (
            'scripts/cec-a5-campaign-plan.py', 'scripts/qualification/native-validation/publish.py',
            'scripts/qualification/native-validation/build.py')}
        route = {'source_commit': manifest['code_commit'], 'source_tree': {'public': True}, 'source_sha256': sources}
        route_ref = ref(evidence / 'route.json', route)
        producer = {'path': str(X.HERE / 'publish.py'), 'sha256': sources['scripts/qualification/native-validation/publish.py']}
        bundles = {name: {'candidate': {}, 'retained_images': {}} for name in ('w07', 'w08')}
        adoption = {'schema': 'cec-current-source-artifact-adoption-v1', 'state': 'APPROVED_BUILD_FOR_A5_MEASURED_SUCCESSOR',
            'native': 'NOT_RUN', 'requirements_promoted': [], 'campaign_scope': planner.SCOPE,
            'source_commit': route['source_commit'], 'source_tree': route['source_tree'], 'route': route_ref,
            'producer': producer, 'qualification': {}, 'actual_freeze': {}, 'bundles': bundles}
        review = {'schema': 'cec-current-source-artifact-review-v1', 'state': 'ACCEPT', 'review_result': 'PASS: component fixture',
            **{key: adoption[key] for key in ('campaign_scope', 'source_commit', 'source_tree', 'route', 'producer',
                                             'qualification', 'actual_freeze', 'bundles')},
            'qualification_stage_count': len(build.STAGES), 'qualification_stages': list(build.STAGES)}
        adoption['independent_artifact_review'] = ref(evidence / 'review.json', review)
        refs = {'freeze_route': route_ref, 'freeze_adoption': ref(evidence / 'adoption.json', adoption),
            'freeze_producer': producer, 'workload': ref(evidence / 'workload.json', workload),
            'initializer_plan': ref(evidence / 'initializer.json', initial),
            'driver_freeze': {'path': str(driver_ref[0]), 'sha256': driver_ref[1]},
            'network_freeze': {'path': str(network_ref[0]), 'sha256': network_ref[1]}}
        preparation = {'schema': 'cec-namespace-a5-measured-preparation-plan-v1', 'case': case,
            'execution': execution, 'run': str(run.path), 'run_id': manifest['run_id'], 'manifest_sha256': run.manifest_hash,
            'mode': mode, 'kind': kind, 'source_commit': route['source_commit'],
            'name': case_dir.name.removeprefix(execution+'-'), 'references': refs}
        prep_ref = ref(evidence / 'a5-measured-successor-plan-20260930/order-01/preparation-plan.json', preparation)
        core_value = X.read_json(core / 'report.json')
        core = Path(prep_ref['path']).parent / 'core-export'
        core_value['output'] = str(core)
        core_hash = put(core / 'report.json', core_value)
        workload_hash = put(root / 'retained-workload.json', workload)
        benchmark_schema = ('cec-ironwood-sequential-namespace-benchmark-v1' if execution == 'sequential' else
            'cec-ironwood-w06-successor-namespace-benchmark-v1' if case == 'W06' else
            'cec-ironwood-w09-successor-namespace-benchmark-v1' if case == 'W09' else
            'cec-ironwood-w07-namespace-benchmark-v1' if case == 'W07' else
            'cec-ironwood-w08-namespace-benchmark-v1' if case == 'W08' else 'cec-ironwood-namespace-benchmark-v1')
        benchmark_hash = put(run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json',
            {'schema': benchmark_schema, 'run_id': manifest['run_id'], 'manifest_sha256': run.manifest_hash,
             'kind': kind, 'name': preparation['name'], 'workload_sha256': workload_hash,
             'workload': str(root / 'retained-workload.json'), 'measured_preparation_plan': prep_ref,
             **({'workload_id': 'W09', 'w09_authority': X.read_json(case_dir / 'result.json', private=True)['w09_authority']}
                if case == 'W09' else {'w06_authority': {'path': str(evidence / 'w06-authority.json'), 'sha256': 'f'*64}}
                if case == 'W06' else {})})
        supervisor = X.read_json(case_dir / 'result.json', private=True); supervisor['workload_sha256'] = workload_hash
        if case == 'W06': supervisor['w06_authority'] = {'path': str(evidence / 'w06-authority.json'), 'sha256': 'f'*64}
        supervisor_hash = put(case_dir / 'result.json', supervisor)
        group_sizes = {'W01': [7, 7], 'W02': [8], 'W03-W04': [8], 'W05': [16, 16, 16, 15],
                       'W06': [16, 16, 16, 15], 'W07': [14], 'W08': [7, 7], 'W09': [8]}[case]
        identity = {'schema': schema, 'workload_id': case, 'workload_schema': workload_schema,
            'purpose': 'A5_MEASURED_POPULATION', 'performance_population': True, 'kind': kind, 'mode': mode,
            'source_commit': route['source_commit'], 'source_sha256': sources, 'source_tree_dirty': False,
            'run_id': manifest['run_id'], 'config_hash_hex': manifest['config_hash_hex'],
            'profile_id_hex': manifest['profile_id_hex'], 'engine_genesis_sha256': manifest['engine_genesis_sha256'],
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'workload_sha256': workload_hash,
            'required_wallet_scan_groups': group_sizes, 'exporter_sha256': X.hash_file(X.ROOT / 'scripts/cec-concurrent-export.py')[0],
            'input_sha256': {'run_manifest': run.manifest_hash, 'driver_freeze': driver_ref[1], 'network_freeze': network_ref[1],
                'generated_public': manifest['immutable_files_sha256']['generated-public.json'],
                'supervisor_result': supervisor_hash, 'closeout': X.hash_file(case_dir / 'closeout.json', private=True)[0],
                f'{case.lower()}_workload' if case in ('W06', 'W09') else 'measured_workload': workload_hash,
                f'{case.lower()}_benchmark' if case in ('W06', 'W09') else 'measured_benchmark': benchmark_hash,
                'measured_preparation_plan': prep_ref['sha256']}}
        if changed: identity.update(changed)
        for path in candidate.iterdir(): path.unlink()
        required = exporter.export_payloads('sequential', drain=True) if execution == 'sequential' else exporter.export_payloads(
            'w06' if case == 'W06' else 'w09' if case == 'W09' else 'concurrent', w07=case == 'W07')
        public = {'schema': 'cec-a5-w09-measured-observations-v1', 'purpose': 'A5_MEASURED_POPULATION',
            'run_id': run.manifest['run_id'], 'mode': mode, 'kind': kind}
        w06_public = {**public, 'schema': 'cec-a5-w06-measured-result-v1', 'state': 'PASS', 'case': 'W06'}
        if public_changed: w06_public.update(public_changed)
        hashes = {name: put(candidate / name, identity if name == 'identity.json' else public if name == 'w09.json'
            else w06_public if name == 'w06.json' else {'public': True}) for name in required}
        table_schema = ('cec-private-sequential-files-v1' if execution == 'sequential' else
            'cec-private-w06-files-v1' if case == 'W06' else 'cec-private-w09-files-v1' if case == 'W09' else 'cec-private-concurrent-files-v1')
        table_hash = put(candidate / 'files-sha256.json', {'schema': table_schema,
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': hashes})
        report = X.read_json(output / 'report.json'); allowlist = {name: digest for name, digest in report['files_sha256'].items()
            if name.startswith('verified-history/')}
        for name in (*hashes, 'files-sha256.json'):
            relative = 'benchmarks/'+case_dir.name+'/'+name
            allowlist[relative] = put(output / relative, (candidate / name).read_bytes())
        report.update(files_sha256=allowlist, source_candidate_manifest_sha256=table_hash,
            source_core_report_sha256=core_hash,
            required_wallet_scan_groups=group_sizes, bytes_scanned=sum((output/name).stat().st_size for name in allowlist))
        put(output / 'report.json', report)
        return evidence, (run, candidate, core, output, driver_ref, network_ref, route, scanner, exporter)

    def test_measured_families_actual_stopped_candidate_initializer_and_groups_both_modes(self):
        for case in X.MEASURED_IDENTITIES:
            for mode in ('cec', 'bft-control'):
                for kind in (('real_wallet',) if case in ('W02', 'W03-W04') else ('real_wallet', 'consensus_only')):
                    with self.subTest(case=case, mode=mode, kind=kind), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                        evidence, args = self.checked_measured_fixture(Path(tmp), mode, case, kind)
                        with patch.object(X, 'SUPPORT_EVIDENCE', evidence): context = X.run_checked_inputs(*args)
                        self.assertEqual([len(names) for _, names in context['measured_wallet_groups']],
                            context['identity']['required_wallet_scan_groups'])

    def test_measured_wrong_purpose_mode_roster_and_source_refused(self):
        for case in ('W01', 'W02', 'W03-W04', 'W05', 'W06'):
            for changed, roster_change in (({'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'}, False),
                ({'mode': 'bft-control'}, False), ({'source_sha256': {}}, False), ({}, True)):
                with self.subTest(case=case, changed=changed, roster_change=roster_change), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                    evidence, args = self.checked_measured_fixture(Path(tmp), 'cec', case, changed=changed, roster_change=roster_change)
                    with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaises(X.Refused): X.run_checked_inputs(*args)

    def test_measured_fixed_initializer_adoption_and_preparation_bytes_cannot_drift(self):
        for name in ('initializer.json', 'adoption.json', 'a5-measured-successor-plan-20260930/order-01/preparation-plan.json'):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_measured_fixture(Path(tmp), 'cec', 'W02')
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence): X.run_checked_inputs(*args)
                changed = evidence / name; changed.write_bytes(X.encoded({'schema': 'WRONG_TYPED_COMPONENT_SOURCE'}))
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused, 'REFERENCE_HASH_MISMATCH'):
                    X.run_checked_inputs(*args)

    def test_measured_core_order_and_actual_wallet_config_are_bound(self):
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
            evidence, args = self.checked_measured_fixture(Path(tmp), 'cec', 'W05')
            wrong_core = args[2].parent.parent / 'order-02/core-export'
            wrong_core.mkdir(parents=True, mode=0o700)
            value = X.read_json(args[2] / 'report.json'); value['output'] = str(wrong_core)
            wrong_core.joinpath('report.json').write_bytes(X.encoded(value))
            with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaises(X.Refused):
                X.run_checked_inputs(args[0], args[1], wrong_core, *args[3:])
            args[0].path.joinpath('wallet-configs/s60.json').write_bytes(X.encoded({'schema': 'WRONG_WALLET_SOURCE'}))
            with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused, 'REFERENCE_HASH_MISMATCH'):
                X.run_checked_inputs(*args)
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
            evidence, args = self.checked_w09_fixture(Path(tmp), 'cec', False)
            changed_parent = args[1].parent.with_name('sequential-w09-public')
            args[1].parent.rename(changed_parent)
            with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused, 'CANDIDATE_EXECUTION_SCOPE'):
                X.run_checked_inputs(args[0], changed_parent / args[1].name, *args[2:])

    def test_w06_measured_public_result_cannot_relabel_readiness_or_wrong_mode(self):
        for changed in ({'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'},
                        {'schema': 'cec-a5-w06-readiness-result-v1'}, {'mode': 'bft-control'}, {'state': 'UNKNOWN'}):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_measured_fixture(Path(tmp), 'cec', 'W06', public_changed=changed)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused, 'W06_PUBLIC_POPULATION_BINDING'):
                    X.run_checked_inputs(*args)

    def test_measured_both_modes_canary_refusal_keeps_every_actual_group_private(self):
        for case in ('W01', 'W02', 'W03-W04', 'W05', 'W06'):
            for mode in ('cec', 'bft-control'):
                with self.subTest(case=case, mode=mode), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                    root = Path(tmp); evidence, args = self.checked_measured_fixture(root, mode, case)
                    with patch.object(X, 'SUPPORT_EVIDENCE', evidence): context = X.run_checked_inputs(*args)
                    run, _, _, output = args[:4]
                    private, plans = root / 'private-scans', root / 'plans'
                    private.mkdir(mode=0o700); plans.mkdir(mode=0o700)
                    canary = b'PUBLIC_MEASURED_COMPONENT_SCANNER_MATCH_CANARY'
                    def refused(argv, cwd, destination, label, timeout, env):
                        plan = X.read_json(Path(env['CEC_WALLET_PRIVACY_SCAN_PLAN']), private=True)
                        log = destination / (label+'.log'); log.write_bytes(canary); log.chmod(0o600)
                        result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'FAIL',
                            'run_id': run.manifest['run_id'], 'export_report_sha256': context['report_sha256'],
                            'matched': True, 'failed_public_file_index': 0, 'wallet_histories_unchanged': True}
                        path = Path(plan['output_file']); path.write_bytes(X.encoded(result)); path.chmod(0o600)
                        record = {'cwd': str(cwd), 'command': argv, 'timeout_seconds': timeout, 'result': 'FAIL',
                            'exit_code': 1, 'timed_out_or_interrupted': False, 'output_limit_exceeded': False,
                            'output_limit_bytes': 64*1024**2, 'log': str(log)}
                        path = destination / (label+'.json'); path.write_bytes(X.encoded(record)); path.chmod(0o600)
                        return record
                    rows = [X.scan_one(SimpleNamespace(export_dir=output), None, {}, run, context,
                        {'image': {'path': '/public-scanner-component-fixture'}}, {}, label, names,
                        output/'verified-history/v000', 1, private, plans, refused)
                        for label, names in context['measured_wallet_groups']]
                    self.assertEqual(len(rows), len(context['identity']['required_wallet_scan_groups']))
                    self.assertTrue(all(row['status'] == 'FAIL' for row in rows))
                    self.assertEqual(len(list(private.glob('wallet-scan-command-*.log'))), len(rows))
                    self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in private.iterdir()))

    def w09_identity(self, mode='cec', measured=False, kind='consensus_only'):
        return {'schema': 'cec-a5-w09-measured-identity-v1' if measured else 'cec-a5-w09-readiness-identity-v1',
            'purpose': 'A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
            'workload_schema': 'cec-a5-w09-measured-workload-v1' if measured else 'cec-a5-w09-readiness-workload-v1',
            'performance_population': measured, 'kind': kind, 'mode': mode,
            'workload_sha256': 'd'*64, 'input_sha256': {'w09_workload': 'd'*64, 'w09_benchmark': 'e'*64},
            'required_wallet_scan_groups': [8]}

    def test_w09_modes_and_purposes_require_exact_original_eight_wallets(self):
        roster = ['s00', 'r00', 'g01', 'g01a', 'g01b', 'g02', 'g02a', 'g02b']
        for mode in ('cec', 'bft-control'):
            for measured in (False, True):
                for kind in ('consensus_only', 'real_wallet'):
                    identity = self.w09_identity(mode, measured, kind)
                    self.assertEqual(X.public_wallet_groups(identity, roster, self.exporter), [('all', roster)])
                    for changed in ({'purpose': 'UNKNOWN'}, {'performance_population': not measured},
                                    {'workload_schema': 'cec-w05-readiness-workload-v1'},
                                    {'mode': 'unknown'}, {'kind': 'mock_crypto'}, {'workload_sha256': 'c'*64},
                                    {'input_sha256': {'w09_workload': 'd'*64}}):
                        with self.subTest(mode=mode, measured=measured, kind=kind, changed=changed), self.assertRaises(X.Refused):
                            X.public_wallet_groups({**identity, **changed}, roster, self.exporter)
                    for changed in (roster[::-1], roster[:-1], roster + ['fork-copy'], roster[:-1] + ['g01']):
                        with self.assertRaisesRegex(X.Refused, 'W09_WALLET_IDENTITY'):
                            X.public_wallet_groups(identity, changed, self.exporter)

    def checked_w09_fixture(self, root, mode, measured, changed=None, recovery=False):
        """Real file/hash/allowlist readers; synthetic replay structure only."""
        evidence = root / 'support/evidence'; evidence.mkdir(parents=True, mode=0o700)
        run_path = root / 'run'; run_path.mkdir(mode=0o700)
        run_id, commit, value = 'a'*32, 'b'*40, 'c'*64
        def put(path, item):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            raw = item if isinstance(item, bytes) else X.encoded(item)
            path.write_bytes(raw); path.chmod(0o600)
            return X.sha(raw)
        manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': run_id, 'mode': mode,
            'code_commit': commit, 'config_hash_hex': value, 'profile_id_hex': value,
            'engine_genesis_sha256': value, 'validators': [{'operator_id': f'v{i:03}'} for i in range(4)]}
        manifest_hash = put(run_path / 'manifest.json', manifest)
        run = SimpleNamespace(path=run_path, manifest=manifest, manifest_hash=manifest_hash)
        driver = evidence / 'driver.json'; network = evidence / 'network.json'
        driver_ref, network_ref = (driver, put(driver, {'public': True})), (network, put(network, {'public': True}))
        case = run_path / 'evidence' / ('concurrent-a4-recovery-01' if recovery else 'concurrent-w09-public')
        case.mkdir(parents=True, mode=0o700)
        candidate = case / 'candidate-summary-test'; candidate.mkdir(mode=0o700)
        core = evidence / 'lab' / run_id / 'core'; core.mkdir(parents=True, mode=0o700)
        output = core.parent / 'combined'; output.mkdir(mode=0o700)
        core_hash = put(core / 'report.json', {'status': 'PASS', 'private_key_scan': 'PASS',
            'run_id': run_id, 'output': str(core)})
        replay = {'status': 'PASS', 'validators': 4, 'height': 1,
            'verified': {'status': 'VERIFIED_SIGNED_FULL_REPLAY', 'height': 1}}
        history = {'verified-history/result.json': put(output / 'verified-history/result.json', replay)}
        for operator in ('v000', 'v001', 'v002', 'v003'):
            for filename in (operator+'-observer.log', operator+'/block-1.json', operator+'/commit-1.json'):
                relative = 'verified-history/'+filename
                history[relative] = put(output / relative, b'PUBLIC_STRUCTURAL_REPLAY_ONLY')
        supervisor = {'status': 'PASS', 'run_id': run_id,
            'stopped': {'status': 'STOPPED', 'history_preserved': True}, 'verified_replay': replay}
        workload_value = {'schema': 'cec-a5-w09-measured-workload-v1' if measured else 'cec-a5-w09-readiness-workload-v1',
            'purpose': 'A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'}
        workload_path = run_path / 'evidence/a4-recovery-inputs/workload.json' if recovery else root / 'workload.json'
        workload_hash = put(workload_path, workload_value)
        supervisor['workload_sha256'] = workload_hash
        supervisor['w09_authority'] = {'path': str(evidence / 'w09-authority.json'), 'sha256': value}
        benchmark_hash = put(run_path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json',
            {'schema': 'cec-ironwood-w09-successor-namespace-benchmark-v1', 'workload_id': 'W09',
                'run_id': run_id, 'manifest_sha256': manifest_hash, 'name': case.name.removeprefix('concurrent-'),
                'kind': 'consensus_only', 'w09_authority': supervisor['w09_authority'],
                'workload': str(workload_path), 'workload_sha256': workload_hash})
        if recovery:
            recovery_args = self.recovery_fixture(root, height=1)
            supervisor.update(recovery_args[2])
            supervisor.update(schema='cec-concurrent-supervisor-v1', driver_exit_code=0,
                manifest_sha256=manifest_hash, mode='cec', kind='real_wallet', cgroup_io_mode='unavailable',
                performance_population=False, measured_actions=0, cleanup_failure_codes=[],
                lifecycle_task_io={'complete': True})
        supervisor_hash = put(case / 'result.json', supervisor)
        closeout = {'status': 'PASS', 'run_id': run_id}
        if recovery:
            closeout.update(schema='cec-concurrent-closeout-v1', supervisor_result_status='PASS',
                cgroup_io_mode='unavailable', lifecycle_accounting_complete=True, result_sha256=supervisor_hash,
                resource_accounting_disposition='RECOVERY_LIFECYCLE_ONLY_NO_RESOURCE_MEASUREMENT',
                recovery_native_result_sha256=X.hash_file(case/'a4-recovery/result.json', maximum=X.MAX_JSON, private=True)[0])
        closeout_hash = put(case / 'closeout.json', closeout)
        route = {'source_commit': commit, 'source_sha256': {'public-source': value}}
        identity = self.w09_identity(mode, measured)
        identity.update(privacy_export_status='NOT_SCANNED_PRIVATE_STAGING', run_id=run_id,
            source_tree_dirty=False, source_commit=commit, source_sha256=route['source_sha256'],
            config_hash_hex=value, profile_id_hex=value, engine_genesis_sha256=value,
            exporter_sha256=X.hash_file(X.ROOT / 'scripts/cec-concurrent-export.py', maximum=X.MAX_JSON)[0])
        identity['input_sha256'].update(run_manifest=manifest_hash, driver_freeze=driver_ref[1], network_freeze=network_ref[1],
            supervisor_result=supervisor_hash, closeout=closeout_hash, w09_workload=workload_hash, w09_benchmark=benchmark_hash)
        identity['workload_sha256'] = workload_hash
        if recovery:
            identity.update(schema='cec-a4-recovery-identity-v1', kind='real_wallet', performance_population=False,
                required_wallet_scan_groups=[4, 1],
                exporter_sha256=X.hash_file(X.ROOT / 'scripts/cec-a4-recovery-inputs.py', maximum=X.MAX_JSON)[0])
            identity['input_sha256'].update(workload=identity['workload_sha256'], **recovery_args[3]['input_sha256'])
        if changed: identity.update(changed)
        public = {'schema': 'cec-a5-w09-measured-observations-v1' if measured else 'cec-a5-w09-public-observations-v1',
            'purpose': 'A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
            'run_id': run_id, 'mode': mode, 'kind': 'consensus_only'}
        payloads = {name: ({'identity.json': identity, 'w09.json': public}.get(name, {'public': True}))
            for name in self.exporter.export_payloads('w09')}
        payloads['experiment-report.md'] = b'PUBLIC_W09_STRUCTURAL_COMPONENT_FIXTURE'
        if recovery:
            public = {'schema': 'cec-a4-recovery-public-result-v1', 'status': 'PASS', 'run_id': run_id,
                'mode': 'cec', 'tx_id_hex': 'a'*64, 'verified_height': 1, 'backup_mode': '0600',
                'performance_population': False, 'resource_measurements': 'NOT_RUN_FOR_THIS_CASE',
                **dict.fromkeys(('actual_pending_unknown', 'sender_reaped_after_publication',
                    'independent_receipt_after_sender_disappearance',
                    'authenticated_checkpoint_inclusion_after_sender_disappearance', 'fresh_encrypted_backup_full_scan',
                    'owned_values_match', 'seed_recovery_guard_preserved'), True)}
            stopped = {'schema': 'cec-a4-recovery-stopped-replay-v1', 'status': 'PASS', 'run_id': run_id,
                'mode': 'cec', 'validators': 4, 'height': 1, 'verified_signed_full_replay': True}
            payloads = {'identity.json': identity, 'recovery.json': public, 'stopped-replay.json': stopped,
                'companion.json': {'public': True}, 'experiment-report.md': b'PUBLIC_RECOVERY_STRUCTURAL_FIXTURE'}
        hashes = {name: put(candidate / name, item) for name, item in payloads.items()}
        table = {'schema': 'cec-private-a4-recovery-files-v1' if recovery else 'cec-private-w09-files-v1',
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': hashes}
        table_hash = put(candidate / 'files-sha256.json', table)
        prefix = 'benchmarks/'+case.name+'/'
        allowlist = dict(history)
        for name in (*hashes, 'files-sha256.json'):
            allowlist[prefix+name] = put(output / (prefix+name), (candidate / name).read_bytes())
        report = {'status': 'PASS', 'private_key_scan': 'PASS', 'wallet_derived_scan': 'NOT_RUN_FOR_THIS_EXPORT',
            'run_id': run_id, 'output': str(output), 'replay_binding': 'EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST',
            'source_candidate_manifest_sha256': table_hash, 'source_core_report_sha256': core_hash,
            'scanner_sha256': X.hash_file(X.ROOT / 'scripts/cec-concurrent-export.py', maximum=X.MAX_JSON)[0],
            'required_wallet_scan_groups': identity['required_wallet_scan_groups'],
            'files_sha256': allowlist, 'bytes_scanned': sum((output/name).stat().st_size for name in allowlist),
            'matcher_count': 1, 'scan_scope': 'files_sha256 payload bytes counted; report separately scanned before placement'}
        put(output / 'report.json', report)
        return evidence, (run, candidate, core, output, driver_ref, network_ref, route, {}, self.exporter)

    def checked_w06_readiness_fixture(self, root, mode, changed=None, roster_change=False):
        """Actual W06 payload names and fixed initializer; mocked native artifacts only."""
        evidence, args = self.checked_w09_fixture(root, mode, False)
        run, old_candidate, core, output, driver_ref, network_ref, _route, scanner, exporter = args
        old_case = old_candidate.parent
        case = old_case.with_name('concurrent-w06-public')
        old_case.rename(case)
        candidate = case / old_candidate.name
        def put(path, item):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            raw = item if isinstance(item, bytes) else X.encoded(item)
            path.write_bytes(raw); path.chmod(0o600)
            return X.sha(raw)
        builder = X.import_source('w06_readiness_fixture_builder',
            X.ROOT / 'scripts/cec-a5-w06-malformed-inputs.py')
        controller = X.import_source('w06_readiness_fixture_controller',
            X.ROOT / 'crates/cec-lab/tests/a5_malformed_native.py')
        controller_tests = X.import_source('w06_readiness_fixture_values',
            X.ROOT / 'crates/cec-lab/tests/a5_malformed_native_tests.py')
        initializer = builder.initializer('readiness', mode)
        names = [row['name'] for row in initializer['wallets']]
        generated_names = names[::-1] if roster_change else names
        immutable = {
            'generation-request.json': put(run.path / 'generation-request.json', {'plan': initializer}),
            'generated-public.json': put(run.path / 'generated-public.json', {'wallet_names': generated_names}),
            **{f'wallet-configs/{name}.json': put(run.path / f'wallet-configs/{name}.json',
                {'wallet_dir': str(run.path / 'wallets' / name),
                 'keyring_dir': str(run.path / 'keyrings' / name)}) for name in names}}
        manifest = copy.deepcopy(run.manifest)
        manifest['immutable_files_sha256'] = immutable
        run.manifest = manifest
        run.manifest_hash = put(run.path / 'manifest.json', manifest)
        source_paths = {**controller.ROLES,
            'input_builder': 'scripts/cec-a5-w06-malformed-inputs.py'}
        sources = {name: X.hash_file(X.ROOT / name)[0] for name in source_paths.values()}
        route = {'source_commit': manifest['code_commit'], 'source_sha256': sources}
        roles = {role: {'path': str(root / ('image-' + role)), 'sha256': 'd' * 64,
            'bytes': 1, 'source': source} for role, source in controller.ROLES.items()}
        authority = {'schema': controller.AUTHORITY, 'state': 'REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN',
            'source_commit': manifest['code_commit'], 'source_sha256': sources,
            'build_freeze': {'path': str(evidence / 'build.json'), 'sha256': '1' * 64},
            'driver_freeze': {'path': str(driver_ref[0]), 'sha256': driver_ref[1]},
            'network_freeze': {'path': str(network_ref[0]), 'sha256': network_ref[1]},
            'roles': roles,
            'qualification': {'path': str(evidence / 'qualification.json'), 'sha256': '2' * 64},
            'independent_review': {'path': str(evidence / 'review.json'), 'sha256': '3' * 64}}
        authority_path = evidence / 'w06-authority.json'
        authority_hash = put(authority_path, authority)
        authority_ref = {'path': str(authority_path), 'sha256': authority_hash}
        workload = builder.workload('readiness')
        workload_path = root / 'retained-w06-readiness.json'
        workload_hash = put(workload_path, workload)
        benchmark = {'schema': 'cec-ironwood-w06-successor-namespace-benchmark-v1',
            'workload_id': 'W06', 'run_id': manifest['run_id'], 'manifest_sha256': run.manifest_hash,
            'name': 'w06-public', 'kind': 'consensus_only', 'w06_authority': authority_ref,
            'workload': str(workload_path), 'workload_sha256': workload_hash}
        benchmark_hash = put(run.path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json', benchmark)
        public = controller_tests.result(mode)
        public.update(run_id=manifest['run_id'], manifest_sha256=run.manifest_hash)
        public['source']['authority_sha256'] = X.sha(controller.encoded(authority))
        replay = X.read_json(output / 'verified-history/result.json')
        public['replay'] = {'status': replay['verified']['status'], 'height': replay['height']}
        controller.validate_result(public, purpose='readiness')
        result_hash = put(case / 'w06-result.json', public)
        raw_hashes = {}
        for name in ('w06_helper_plan', 'w06_helper_report', 'w06_proof_report',
                     'w06_malformed_payment', 'w06_honest_trace'):
            raw_hashes[name] = put(case / 'private-fixtures' / (name + '.bin'), name.encode())
        supervisor = X.read_json(case / 'result.json', private=True)
        supervisor.update(kind='consensus_only', workload_sha256=workload_hash,
            w06_authority=authority_ref, w06_purpose='readiness', driver=public)
        supervisor_hash = put(case / 'result.json', supervisor)
        closeout_hash = X.hash_file(case / 'closeout.json', private=True)[0]
        identity = {'schema': 'cec-a5-w06-readiness-identity-v1',
            'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
            'performance_population': False, 'workload_id': 'W06',
            'workload_schema': 'cec-a5-w06-readiness-workload-v2',
            'workload_sha256': workload_hash, 'kind': 'consensus_only', 'mode': mode,
            'source_commit': manifest['code_commit'], 'source_sha256': sources,
            'source_tree_dirty': False, 'run_id': manifest['run_id'],
            'config_hash_hex': manifest['config_hash_hex'], 'profile_id_hex': manifest['profile_id_hex'],
            'engine_genesis_sha256': manifest['engine_genesis_sha256'],
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING',
            'required_wallet_scan_groups': [5],
            'exporter_sha256': X.hash_file(X.ROOT / 'scripts/cec-concurrent-export.py')[0],
            'input_sha256': {'run_manifest': run.manifest_hash, 'driver_freeze': driver_ref[1],
                'network_freeze': network_ref[1], 'generated_public': immutable['generated-public.json'],
                'supervisor_result': supervisor_hash, 'closeout': closeout_hash,
                'w06_workload': workload_hash, 'w06_benchmark': benchmark_hash,
                'w06_result': result_hash, 'w06_authority': authority_hash, **raw_hashes}}
        if changed:
            identity.update(changed)
        for path in candidate.iterdir():
            path.unlink()
        payloads = {}
        for name in exporter.export_payloads('w06'):
            value = identity if name == 'identity.json' else public if name == 'w06.json' else (
                b'PUBLIC_W06_READINESS_COMPONENT_FIXTURE' if name == 'experiment-report.md' else {'public': True})
            payloads[name] = put(candidate / name, value)
        table_hash = put(candidate / 'files-sha256.json', {'schema': 'cec-private-w06-files-v1',
            'privacy_export_status': 'NOT_SCANNED_PRIVATE_STAGING', 'files_sha256': payloads})
        report = X.read_json(output / 'report.json')
        allowlist = {name: digest for name, digest in report['files_sha256'].items()
            if name.startswith('verified-history/')}
        prefix = 'benchmarks/' + case.name + '/'
        for name in (*payloads, 'files-sha256.json'):
            allowlist[prefix + name] = put(output / (prefix + name), (candidate / name).read_bytes())
        report.update(files_sha256=allowlist, source_candidate_manifest_sha256=table_hash,
            source_core_report_sha256=X.hash_file(core / 'report.json')[0],
            required_wallet_scan_groups=[5],
            bytes_scanned=sum((output / name).stat().st_size for name in allowlist))
        put(output / 'report.json', report)
        return evidence, (run, candidate, core, output, driver_ref, network_ref, route, scanner, exporter)

    def test_w09_both_mode_readiness_and_measured_full_stopped_export_bindings(self):
        for mode in ('cec', 'bft-control'):
            for measured in (False, True):
                with self.subTest(mode=mode, measured=measured), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                    evidence, args = self.checked_w09_fixture(Path(tmp), mode, measured)
                    with patch.object(X, 'SUPPORT_EVIDENCE', evidence):
                        context = X.run_checked_inputs(*args)
                    self.assertEqual(context['height'], 1)
                    self.assertEqual(context['identity']['performance_population'], measured)
        for changed, code in (({'purpose': 'A5_MEASURED_POPULATION'}, 'W09_IDENTITY_CONTRACT'),
                              ({'config_hash_hex': 'f'*64}, 'CANDIDATE_RUN_BINDING'),
                              ({'source_sha256': {}}, 'W09_SOURCE_MAP_BINDING'),
                              ({'source_tree_dirty': True}, 'CANDIDATE_RUN_BINDING')):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_w09_fixture(Path(tmp), 'cec', False, changed)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused, code):
                    X.run_checked_inputs(*args)

    def test_w06_readiness_both_modes_exact_payload_initializer_and_source_joins(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_w06_readiness_fixture(Path(tmp), mode)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence):
                    context = X.run_checked_inputs(*args)
                self.assertEqual(context['identity']['workload_schema'],
                                 'cec-a5-w06-readiness-workload-v2')
                self.assertEqual(context['identity']['performance_population'], False)
                self.assertEqual(context['measured_wallet_groups'],
                    [('all', ['r00', 'r-measured', 's00', 's01', 's02'])])
                self.assertEqual(set(context['candidate_files']), self.exporter.export_payloads('w06'))
        for changed, roster_change, code in (
                ({'purpose': 'A5_MEASURED_POPULATION'}, False, 'W06_READINESS_IDENTITY_CONTRACT'),
                ({'source_sha256': {}}, False, 'W06_READINESS_SOURCE_MAP_BINDING'),
                ({}, True, 'W06_READINESS_INITIALIZER_BINDING')):
            with self.subTest(changed=changed, roster_change=roster_change), \
                    tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_w06_readiness_fixture(
                    Path(tmp), 'cec', changed=changed, roster_change=roster_change)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence), \
                        self.assertRaisesRegex(X.Refused, code):
                    X.run_checked_inputs(*args)

    def test_w06_readiness_both_modes_five_wallet_canary_is_retained_privately(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                root = Path(tmp)
                evidence, args = self.checked_w06_readiness_fixture(root, mode)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence):
                    context = X.run_checked_inputs(*args)
                run, _, _, output = args[:4]
                plans, private = root / 'plans', root / 'private-results'
                plans.mkdir(mode=0o700); private.mkdir(mode=0o700)
                canary = b'PUBLIC_W06_READINESS_SCANNER_MATCH_CANARY'
                def matched_scanner(argv, cwd, destination, label, timeout, env):
                    plan = X.read_json(Path(env['CEC_WALLET_PRIVACY_SCAN_PLAN']), private=True)
                    expected_names = ['r00', 'r-measured', 's00', 's01', 's02']
                    self.assertEqual(plan['schema'], 'cec-wallet-privacy-scan-plan-v1')
                    self.assertEqual(plan['wallets'], [
                        {'wallet_directory': str(run.path / 'wallets' / name),
                         'keyring_directory': str(run.path / 'keyrings' / name)}
                        for name in expected_names])
                    log = destination / (label + '.log'); log.write_bytes(canary); log.chmod(0o600)
                    result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'FAIL',
                        'run_id': run.manifest['run_id'], 'export_report_sha256': context['report_sha256'],
                        'scanned_files': len(context['export_allowlist']),
                        'scanned_bytes': sum(context['export_file_sizes'].values()),
                        'failed_public_file_index': 0, 'matched': True,
                        'history_kind': 'native_signed_history', 'verified_height': 1,
                        'wallet_histories_unchanged': True,
                        'coverage_counts': {'wallet_zip32_seed': 5, 'native_spending_key': 5,
                            'native_full_viewing_key': 5, 'native_incoming_viewing_key': 10},
                        'unique_matchers': 1}
                    result_path = Path(plan['output_file'])
                    result_path.write_bytes(X.encoded(result)); result_path.chmod(0o600)
                    record = {'cwd': str(cwd), 'command': argv, 'timeout_seconds': timeout,
                        'timed_out_or_interrupted': False, 'output_limit_exceeded': False,
                        'output_limit_bytes': 64 * 1024**2, 'result': 'FAIL', 'exit_code': 1,
                        'log': str(log)}
                    record_path = destination / (label + '.json')
                    record_path.write_bytes(X.encoded(record)); record_path.chmod(0o600)
                    return record
                label, wallets = context['measured_wallet_groups'][0]
                row = X.scan_one(SimpleNamespace(export_dir=output), None, {}, run, context,
                    {'image': {'path': '/public-scanner-component-fixture'}}, {}, label, wallets,
                    output / 'verified-history/v000', 1, private, plans, matched_scanner)
                self.assertEqual(row['status'], 'FAIL')
                self.assertTrue(row['scanner_result']['matched'])
                self.assertEqual((private / 'wallet-scan-command-all.log').read_bytes(), canary)
                self.assertEqual((private / 'wallet-scan-command-all.log').stat().st_mode & 0o777, 0o600)

    def test_w09_scanner_match_refusal_for_both_modes_retains_private_evidence(self):
        for mode in ('cec', 'bft-control'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                root = Path(tmp); evidence, args = self.checked_w09_fixture(root, mode, False)
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence):
                    context = X.run_checked_inputs(*args)
                run, _, _, output = args[:4]
                plans, private = root / 'plans', root / 'private-results'
                plans.mkdir(mode=0o700); private.mkdir(mode=0o700)
                canary = b'PUBLIC_DECLARED_SCANNER_MATCH_COMPONENT_CANARY'
                def matched_scanner(argv, cwd, destination, label, timeout, env):
                    plan = X.read_json(Path(env['CEC_WALLET_PRIVACY_SCAN_PLAN']), private=True)
                    log = destination / (label+'.log'); log.write_bytes(canary); log.chmod(0o600)
                    result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'FAIL',
                        'run_id': run.manifest['run_id'], 'export_report_sha256': context['report_sha256'],
                        'scanned_files': len(context['export_allowlist']), 'scanned_bytes': sum(context['export_file_sizes'].values()),
                        'failed_public_file_index': 0, 'matched': True, 'history_kind': 'native_signed_history',
                        'verified_height': 1, 'wallet_histories_unchanged': True,
                        'coverage_counts': {'wallet_zip32_seed': 8, 'native_spending_key': 8,
                            'native_full_viewing_key': 8, 'native_incoming_viewing_key': 16}, 'unique_matchers': 1}
                    result_path = Path(plan['output_file']); result_path.write_bytes(X.encoded(result)); result_path.chmod(0o600)
                    record = {'cwd': str(cwd), 'command': argv, 'timeout_seconds': timeout,
                        'timed_out_or_interrupted': False, 'output_limit_exceeded': False, 'output_limit_bytes': 64*1024**2,
                        'result': 'FAIL', 'exit_code': 1, 'log': str(log)}
                    path = destination / (label+'.json'); path.write_bytes(X.encoded(record)); path.chmod(0o600)
                    return record
                roster = ['s00', 'r00', 'g01', 'g01a', 'g01b', 'g02', 'g02a', 'g02b']
                row = X.scan_one(SimpleNamespace(export_dir=output), None, {}, run, context,
                    {'image': {'path': '/public-scanner-component-fixture'}}, {}, 'all', roster,
                    output/'verified-history/v000', 1, private, plans, matched_scanner)
                self.assertEqual(row['status'], 'FAIL')
                self.assertTrue(row['scanner_result']['matched'])
                self.assertEqual((private/'wallet-scan-command-all.log').read_bytes(), canary)
                self.assertNotIn(canary, X.encoded(row))

    def recovery_fixture(self, root, height=2):
        run = root / 'run'; case = run / 'evidence/concurrent-a4-recovery-01'
        parent = case / 'a4-recovery/backup-rescan'
        for path in (parent/'restored-wallet', parent/'restored-keyring'):
            path.mkdir(parents=True, mode=0o700)
        stage = {'schema': 'cec-a4-successor-wallet-backup-rescan-v1', 'outcome': 'PASS',
            'tx_id_hex': 'a'*64, 'verified_height': height, 'backup_mode': '0600', 'backup_plaintext_exported': False,
            **dict.fromkeys(('fresh_wallet_directory', 'full_history_from_trusted_genesis',
                'checkpointed_payment_independently_owned', 'owned_values_match', 'seed_recovery_guard_preserved'), True)}
        native = {'schema': 'cec-a4-successor-recovery-native-result-v1', 'status': 'PASS',
            'tx_id_hex': 'a'*64, 'stages': {'fresh_encrypted_secret_backup_rescan': stage}}
        def observation(at, state):
            return {'observed_ns': at, 'child': {'exit_code': 0, 'reaped': True, 'identity_absent': True},
                'receipt_fetched_from_validator': True, 'native_proof_and_receipt_verified': True,
                'result': {'tx_id_hex': 'a'*64, 'state': state, 'receipt_independently_verified': True,
                    'checkpoint_height_verified': height}}
        native['stages'].update(publication_before_disconnect=observation(10, 'FINAL_NOT_YET_SPENDABLE'),
            sender_after_publication_closed={'observed_ns': 20, 'child': {'exit_code': 0, 'reaped': True, 'identity_absent': True}},
            receipt_after_sender_disappearance=observation(30, 'FINAL_NOT_YET_SPENDABLE'),
            checkpoint_inclusion_after_sender_disappearance=observation(40, 'CHECKPOINTED'))
        raw = X.encoded(native); path = case / 'a4-recovery/result.json'
        path.write_bytes(raw); path.chmod(0o600)
        identity = {'schema': 'cec-a4-recovery-identity-v1', 'kind': 'real_wallet', 'mode': 'cec',
            'performance_population': False, 'required_wallet_scan_groups': [4, 1],
            'input_sha256': {'recovery_native_result': X.sha(raw)}}
        return run, case, {'a4_recovery': native}, identity, height

    def test_recovery_full_stopped_candidate_has_separate_builder_and_scanner_hashes(self):
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
            evidence, args = self.checked_w09_fixture(Path(tmp), 'cec', False, recovery=True)
            with patch.object(X, 'SUPPORT_EVIDENCE', evidence):
                context = X.run_checked_inputs(*args)
            self.assertEqual(context['identity']['schema'], 'cec-a4-recovery-identity-v1')
            self.assertEqual(context['identity']['required_wallet_scan_groups'], [4, 1])
            self.assertEqual(len(context['recovery_wallet_sources']), 1)
            self.assertNotEqual(context['identity']['exporter_sha256'], context['report']['scanner_sha256'])
            original = context['recovery_wallet_sources'][0]
            self.assertTrue(original['wallet_directory'].endswith('/a4-recovery/backup-rescan/restored-wallet'))

    def test_retained_w09_workload_and_recovery_native_files_cannot_drift_before_scan(self):
        for recovery in (False, True):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
                evidence, args = self.checked_w09_fixture(Path(tmp), 'cec', False, recovery=recovery)
                run, candidate = args[:2]
                changed = (candidate.parent / 'a4-recovery/result.json' if recovery else Path(tmp) / 'workload.json')
                changed.write_bytes(X.encoded({'public_changed': True}))
                with patch.object(X, 'SUPPORT_EVIDENCE', evidence), self.assertRaisesRegex(X.Refused,
                    'RECOVERY_CLOSEOUT_NATIVE_DIGEST' if recovery else 'W09_RETAINED_WORKLOAD_BINDING'):
                    X.run_checked_inputs(*args)

    def test_recovery_scanner_requires_original_four_and_separate_bound_restored_surface(self):
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
            args = self.recovery_fixture(Path(tmp)); identity = args[3]
            self.assertEqual(X.public_wallet_groups(identity, ['s00', 'r00', 's01', 'r01'], self.exporter),
                             [('original', ['s00', 'r00', 's01', 'r01']), ('restored', ['restored'])])
            context = X.recovery_scan_inputs(*args)
            self.assertEqual(context['recovery_wallet_sources'], [{'wallet_directory': str(args[1]/'a4-recovery/backup-rescan/restored-wallet'),
                'keyring_directory': str(args[1]/'a4-recovery/backup-rescan/restored-keyring')}])
            for change in ({'required_wallet_scan_groups': [5]}, {'performance_population': True}, {'mode': 'bft-control'}):
                with self.assertRaisesRegex(X.Refused, 'RECOVERY_WALLET_IDENTITY'):
                    X.public_wallet_groups({**identity, **change}, ['s00', 'r00', 's01', 'r01'], self.exporter)
            parent = args[1]/'a4-recovery/backup-rescan'
            (parent/'restored-keyring').chmod(0o755)
            with self.assertRaisesRegex(X.Refused, 'PRIVATE_DIRECTORY_IDENTITY'): X.recovery_scan_inputs(*args)
            (parent/'restored-keyring').chmod(0o700)
            (parent/'restored-keyring').rmdir(); (parent/'restored-keyring').symlink_to(parent/'restored-wallet', target_is_directory=True)
            with self.assertRaisesRegex(X.Refused, 'SYMLINK_OR_NONCANONICAL_PATH'): X.recovery_scan_inputs(*args)

    def test_recovery_native_result_hash_and_signed_height_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local') as tmp:
            args = self.recovery_fixture(Path(tmp))
            with self.assertRaisesRegex(X.Refused, 'RECOVERY_NATIVE_SCANNER_BINDING'):
                X.recovery_scan_inputs(*args[:-1], 1)
            changed = copy.deepcopy(args[3]); changed['input_sha256']['recovery_native_result'] = 'b'*64
            with self.assertRaisesRegex(X.Refused, 'RECOVERY_NATIVE_SCANNER_BINDING'):
                X.recovery_scan_inputs(args[0], args[1], args[2], changed, 2)
            with self.assertRaisesRegex(X.Refused, 'RECOVERY_CASE_SCOPE'):
                X.recovery_scan_inputs(args[0], args[1].parent/'concurrent-a4-recovery-05', args[2], args[3], 2)

    def test_recovery_scanner_requires_exact_authenticated_inclusion_after_closed_sender(self):
        changes = [lambda n:n['stages'].pop('checkpoint_inclusion_after_sender_disappearance'),
            lambda n:n['stages']['checkpoint_inclusion_after_sender_disappearance']['result'].update(state='FINAL_NOT_YET_SPENDABLE'),
            lambda n:n['stages']['checkpoint_inclusion_after_sender_disappearance']['result'].update(tx_id_hex='b'*64),
            lambda n:n['stages']['checkpoint_inclusion_after_sender_disappearance']['result'].update(receipt_independently_verified=False),
            lambda n:n['stages']['checkpoint_inclusion_after_sender_disappearance']['result'].update(checkpoint_height_verified=3),
            lambda n:n['stages']['checkpoint_inclusion_after_sender_disappearance'].update(observed_ns=25),
            lambda n:n['stages']['sender_after_publication_closed']['child'].update(identity_absent=False)]
        for index,change in enumerate(changes):
            with self.subTest(index=index),tempfile.TemporaryDirectory(dir=X.ROOT/'.local') as tmp:
                args=self.recovery_fixture(Path(tmp));native=args[2]['a4_recovery'];change(native)
                raw=X.encoded(native);(args[1]/'a4-recovery/result.json').write_bytes(raw)
                args[3]['input_sha256']['recovery_native_result']=X.sha(raw)
                with self.assertRaisesRegex(X.Refused,'RECOVERY_CHECKPOINT_INCLUSION_SCANNER_BINDING'):
                    X.recovery_scan_inputs(*args)

    def test_w07_uses_complete_single_declared_wallet_group(self):
        roster = [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(7)]
        identity = {'schema': 'cec-w07-experiment-identity-v1',
                    'required_wallet_scan_groups': [14]}
        self.assertEqual(X.public_wallet_groups(identity, roster, self.exporter), [('all', roster)])

    def test_w08_splits_sender_and_recipient_groups_from_public_roster(self):
        roster = [name for i in range(7) for name in (f's{i:02}', f'r{i:02}')]
        identity = {'schema': 'cec-w08-experiment-identity-v1',
                    'required_wallet_scan_groups': [7, 7]}
        groups = X.public_wallet_groups(identity, roster, self.exporter)
        self.assertEqual([label for label, _ in groups], ['senders', 'recipients'])
        self.assertEqual([len(names) for _, names in groups], [7, 7])
        self.assertEqual(set(groups[0][1]), {f's{i:02}' for i in range(7)})
        self.assertEqual(set(groups[1][1]), {f'r{i:02}' for i in range(7)})

    def test_wallet_group_contract_rejects_missing_duplicate_or_misdeclared_wallets(self):
        identity = {'schema': 'cec-w08-experiment-identity-v1',
                    'required_wallet_scan_groups': [7, 7]}
        duplicate = [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(6)] + ['r05']
        with self.assertRaises(X.Refused):
            X.public_wallet_groups(identity, duplicate, self.exporter)
        with self.assertRaises(X.Refused):
            X.public_wallet_groups({**identity, 'required_wallet_scan_groups': [6, 8]},
                                   [f's{i:02}' for i in range(7)] + [f'r{i:02}' for i in range(7)],
                                   self.exporter)

    def test_cargo_record_requires_exact_scanner_entry_to_remain_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'target'
            image = target / 'release' / 'deps' / 'cec_wallet-0123456789abcdef'
            image.parent.mkdir(parents=True)
            image.write_bytes(b'fake-test-image')
            image.chmod(0o700)
            cargo_row = {'reason': 'compiler-artifact', 'target': {
                'name': 'cec_wallet', 'kind': ['lib'], 'src_path': str(X.ROOT / 'crates/cec-wallet/src/lib.rs')},
                'profile': {'test': True, 'opt_level': '3'}, 'features': [],
                'manifest_path': str(X.ROOT / 'crates/cec-wallet/Cargo.toml'),
                'executable': str(image), 'fresh': True}
            log = ('Running unittests src/lib.rs (' + str(image) + ')\n'
                'test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan ... ignored, explicit plan required\n'
                'test public::case ... ok\n'
                'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
                + json.dumps(cargo_row) + '\n').encode()
            parsed, counts = X.parse_test_evidence(log, {'source_sha256': {}}, target)
            self.assertIs(parsed['fresh'], True)
            self.assertEqual(counts, (1, 0, 1, 0, 0))
            self.assertEqual(parsed['image_sha256'], X.sha(b'fake-test-image'))
            unsafe_log = log.replace(b'... ignored, explicit plan required', b'... ok')
            with self.assertRaises(X.Refused):
                X.parse_test_evidence(unsafe_log, {'source_sha256': {}}, target)

    def test_cargo_record_rejects_same_basename_from_a_different_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'target'
            selected = target / 'release' / 'deps' / 'cec_wallet-samehash'
            selected.parent.mkdir(parents=True)
            selected.write_bytes(b'fake-test-image')
            selected.chmod(0o700)
            other = root / 'other-target' / 'release' / 'deps' / selected.name
            other.parent.mkdir(parents=True)
            other.write_bytes(b'other-test-image')
            other.chmod(0o700)
            cargo_row = {'reason': 'compiler-artifact', 'target': {
                'name': 'cec_wallet', 'kind': ['lib'], 'src_path': str(X.ROOT / 'crates/cec-wallet/src/lib.rs')},
                'profile': {'test': True, 'opt_level': '3'}, 'features': [],
                'manifest_path': str(X.ROOT / 'crates/cec-wallet/Cargo.toml'),
                'executable': str(selected), 'fresh': False}
            log = ('Running unittests src/lib.rs (' + str(other) + ')\n'
                'test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan ... ignored\n'
                'test public::case ... ok\n'
                'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
                + json.dumps(cargo_row) + '\n').encode()
            with self.assertRaisesRegex(X.Refused, 'SCANNER_EXECUTED_IMAGE_JOIN'):
                X.parse_test_evidence(log, {'source_sha256': {}}, target)

    def test_bounded_scanner_runner_catches_cancellation_and_reaps_child(self):
        dev = X.ROOT / 'scripts/cec-dev.py'
        expected = X.sha(dev.read_bytes())
        bounded, runner = X.pinned_bounded_command({'source_sha256': {'scripts/cec-dev.py': expected}})
        self.assertEqual(runner['record_schema'], 'cec-dev-bounded-command-record-v1')
        with tempfile.TemporaryDirectory(dir=X.ROOT / '.local', prefix='export-cancel-') as tmp:
            output = Path(tmp)
            pid_path = output / 'child.pid'
            code = ("import pathlib,subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); "
                "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); time.sleep(30)")
            timer = threading.Thread(target=lambda: (time.sleep(0.35), os.kill(os.getpid(), signal.SIGTERM)))
            timer.start()
            row = X.run_bounded(bounded, [sys.executable, '-c', code, str(pid_path)],
                X.ROOT, output, 'cancel', 10, os.environ.copy())
            timer.join(timeout=5)
            self.assertFalse(timer.is_alive())
            self.assertEqual(row['result'], 'FAIL')
            self.assertTrue(row['timed_out_or_interrupted'])
            receipt = json.loads((output / 'cancel.json').read_text())
            self.assertEqual(receipt, row)
            child = int(pid_path.read_text())
            for _ in range(100):
                if not Path(f'/proc/{child}').exists():
                    break
                time.sleep(0.01)
            else:
                self.fail('owned child remains after cancellation')

    def test_scanner_result_requires_signed_replay_and_unchanged_histories(self):
        result = {'schema': 'cec-wallet-privacy-scan-result-v1', 'status': 'PASS',
            'run_id': 'a' * 32, 'export_report_sha256': 'b' * 64, 'scanned_files': 9,
            'scanned_bytes': 1234, 'failed_public_file_index': None, 'matched': False,
            'history_kind': 'native_signed_history', 'verified_height': 8,
            'wallet_histories_unchanged': True,
            'coverage_counts': {'wallet_zip32_seed': 2, 'native_spending_key': 2,
                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4},
            'unique_matchers': 4}
        self.assertTrue(X.scan_result_valid(result, run_id='a' * 32,
            report_sha256='b' * 64, height=8, scanned_files=9, scanned_bytes=1234,
            wallet_count=2))
        for field, value in [('history_kind', 'trusted_genesis_only'),
                             ('wallet_histories_unchanged', False),
                             ('verified_height', 7), ('matched', True),
                             ('unique_matchers', 0), ('coverage_counts', None),
                             ('coverage_counts', {'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 0, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 1, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 4}),
                             ('coverage_counts', {'wallet_zip32_seed': 2, 'native_spending_key': 2,
                                'native_full_viewing_key': 2, 'native_incoming_viewing_key': 3})]:
            with self.subTest(field=field):
                self.assertFalse(X.scan_result_valid({**result, field: value}, run_id='a' * 32,
                    report_sha256='b' * 64, height=8, scanned_files=9, scanned_bytes=1234,
                    wallet_count=2))

    def test_allowlist_paths_reject_traversal_and_absolute_names(self):
        self.assertEqual(str(X.checked_relative('verified-history/result.json')),
                         'verified-history/result.json')
        for path in ('../secret', '/absolute', 'verified-history/../wallet.age', 'a//b'):
            with self.subTest(path=path), self.assertRaises(X.Refused):
                X.checked_relative(path)

    def test_stopped_run_manifest_must_match_the_reviewed_source_commit(self):
        source_commit = 'a' * 40
        run_id = 'b' * 32

        def read_manifest(code_commit_marker):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': run_id,
                    'mode': 'cec'}
                if code_commit_marker is not None:
                    manifest['code_commit'] = code_commit_marker
                raw = X.encoded(manifest)
                manifest_path = root / 'manifest.json'
                manifest_path.write_bytes(raw)
                manifest_path.chmod(0o600)
                run = SimpleNamespace(path=root, manifest_hash=X.sha(raw),
                    manifest={'run_id': run_id})
                return X.read_bound_run_manifest(run, {'source_commit': source_commit})

        manifest, raw = read_manifest(source_commit)
        self.assertEqual(manifest['code_commit'], source_commit)
        self.assertEqual(X.sha(raw), X.sha(X.encoded(manifest)))
        for code_commit_marker in ('c' * 40, None):
            with self.subTest(code_commit=code_commit_marker):
                with self.assertRaisesRegex(X.Refused, '^RUN_MANIFEST_IDENTITY$'):
                    read_manifest(code_commit_marker)


if __name__ == '__main__':
    unittest.main()
