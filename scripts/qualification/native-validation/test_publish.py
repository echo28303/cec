"""Focused public-input and provenance-boundary tests for publish.py."""
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('native_validation_publish', HERE / 'publish.py')
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)
BUILD_SPEC = importlib.util.spec_from_file_location('native_validation_contract_build', HERE / 'build.py')
BUILD = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(BUILD)


def adoption_fixture():
    route = {'source_commit': '1' * 40, 'source_tree': '2' * 40}
    route_ref = {'path': '/support/evidence/ROUTE.json', 'sha256': '3' * 64}
    producer_ref = {'path': str(HERE / 'build.py'), 'sha256': '4' * 64, 'bytes': 100}
    record = {'schema': 'cec-current-source-artifact-adoption-v1',
        'state': 'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES', 'native': 'NOT_RUN',
        'requirements_promoted': [], 'source_commit': route['source_commit'],
        'source_tree': route['source_tree'], 'route': route_ref, 'producer': producer_ref,
        'qualification': {'path': '/support/evidence/QUALIFICATION.json', 'sha256': '5' * 64},
        'independent_artifact_review': {'path': '/support/evidence/REVIEW.md', 'sha256': '6' * 64},
        'actual_freeze': {'path': '/support/evidence/freeze.json', 'sha256': '7' * 64},
        'bundles': {name: {'candidate': {'path': f'/support/evidence/{name}/CANDIDATE-MANIFEST.json',
            'sha256': '8' * 64}, 'retained_images': {}} for name in ('w07', 'w08')}}
    return route, route_ref, producer_ref, record


class PublisherBoundaryTests(unittest.TestCase):
    def test_successor_readiness_scope_cannot_reuse_legacy_smoke_authority(self):
        route, route_ref, producer_ref, record = adoption_fixture()
        record['readiness_scope'] = dict(P.READINESS_SCOPE)
        with self.assertRaisesRegex(P.Refused, 'ADOPTION_READINESS_SCOPE'):
            P.validate_adoption_scope(record, route, route_ref, producer_ref)
        record['state'] = P.READINESS_STATE
        P.validate_adoption_scope(record, route, route_ref, producer_ref)
        for change in ({'performance_population': True}, {'maximum_initializations': 5},
                       {'workload_id': 'W09'}, {'kind': 'real_wallet'}, {'modes': ['cec']}):
            changed = {**record, 'readiness_scope': {**record['readiness_scope'], **change}}
            with self.subTest(change=change), self.assertRaisesRegex(P.Refused, 'ADOPTION_READINESS_SCOPE'):
                P.validate_adoption_scope(changed, route, route_ref, producer_ref)

    def test_w09_readiness_does_not_authorize_performance_or_other_test_cases(self):
        route, route_ref, producer_ref, record = adoption_fixture()
        record.update(state=P.W09_READINESS_STATE, readiness_scope=dict(P.W09_READINESS_SCOPE))
        P.validate_adoption_scope(record, route, route_ref, producer_ref)
        for change in ({'kind':'consensus_only'}, {'maximum_initializations':5},
                       {'modes':['cec']}, {'performance_population':True}, {'workload_id':'W06'}):
            changed={**record, 'readiness_scope':{**record['readiness_scope'],**change}}
            with self.subTest(change=change), self.assertRaisesRegex(P.Refused,'ADOPTION_READINESS_SCOPE'):
                P.validate_adoption_scope(changed,route,route_ref,producer_ref)
        with self.assertRaisesRegex(P.Refused,'ADOPTION_READINESS_SCOPE'):
            P.validate_adoption_scope({**record,'state':P.READINESS_STATE},route,route_ref,producer_ref)

    def test_n02_readiness_is_exact_and_cannot_broaden_w05_or_smoke_authority(self):
        route, route_ref, producer_ref, record = adoption_fixture()
        record.update(state=P.N02_READINESS_STATE,
                      readiness_scope=dict(P.N02_READINESS_SCOPE))
        P.validate_adoption_scope(record, route, route_ref, producer_ref)
        for change in ({'performance_population': True}, {'maximum_initializations': 2},
                       {'maximum_initializations': 4}, {'maximum_initializations': 7},
                       {'maximum_initializations': 6.0}, {'maximum_initializations': '6'}, {'maximum_initializations': True},
                       {'modes': ['cec', 'bft-control']}, {'kind': 'consensus_only'},
                       {'test_images': P.N02_READINESS_SCOPE['test_images'][:1]}):
            changed = {**record,
                'readiness_scope': {**record['readiness_scope'], **change}}
            with self.subTest(change=change), self.assertRaisesRegex(
                    P.Refused, 'ADOPTION_READINESS_SCOPE'):
                P.validate_adoption_scope(changed, route, route_ref, producer_ref)
        changed = {**record, 'state': P.READINESS_STATE}
        with self.assertRaisesRegex(P.Refused, 'ADOPTION_READINESS_SCOPE'):
            P.validate_adoption_scope(changed, route, route_ref, producer_ref)

    def test_recovery_w06_and_future_measured_scopes_are_distinct(self):
        for state, key, scope in (
                (P.RECOVERY_STATE, 'recovery_scope', P.RECOVERY_SCOPE),
                (P.W06_READINESS_STATE, 'readiness_scope', P.W06_READINESS_SCOPE),
                (P.A5_MEASURED_STATE, 'campaign_scope', P.A5_MEASURED_SCOPE)):
            with self.subTest(state=state):
                route, route_ref, producer_ref, record = adoption_fixture()
                record.update(state=state, **{key: dict(scope)})
                P.validate_adoption_scope(record, route, route_ref, producer_ref)
                wrong_key = 'campaign_scope' if key != 'campaign_scope' else 'recovery_scope'
                changed = dict(record); changed[wrong_key] = changed.pop(key)
                with self.assertRaisesRegex(P.Refused, 'ADOPTION_READINESS_SCOPE'):
                    P.validate_adoption_scope(changed, route, route_ref, producer_ref)
                changed = {**record, key: {**record[key],
                    'maximum_initializations': record[key]['maximum_initializations'] + 1}}
                with self.assertRaisesRegex(P.Refused, 'ADOPTION_READINESS_SCOPE'):
                    P.validate_adoption_scope(changed, route, route_ref, producer_ref)

    def test_pinned_public_reader_checks_hash_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'public.json'
            path.write_bytes(b'{"public":true}\n')
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(P.read_bytes(path, digest), b'{"public":true}\n')
            with self.assertRaisesRegex(P.Refused, 'PINNED_FILE_HASH'):
                P.read_bytes(path, '0' * 64)
            link = Path(tmp) / 'link.json'
            link.symlink_to(path)
            with self.assertRaisesRegex(P.Refused, 'PINNED_PATH_CANONICAL'):
                P.read_bytes(link, digest)

    def test_reference_cannot_redirect_to_foreign_file(self):
        with patch_read_bytes_forbidden():
            with self.assertRaisesRegex(P.Refused, 'EXACT_REFERENCE_PATH'):
                P.load_ref({'path': '/tmp/foreign.json', 'sha256': 'a' * 64},
                           Path('/tmp/expected.json'))

    def test_adoption_must_bind_both_candidates_to_exact_route_and_build(self):
        route, route_ref, producer_ref, record = adoption_fixture()
        P.validate_adoption_scope(record, route, route_ref, producer_ref)
        record['source_tree'] = '0' * 40
        with self.assertRaisesRegex(P.Refused, 'ADOPTION_SOURCE_ROUTE'):
            P.validate_adoption_scope(record, route, route_ref, producer_ref)

    def test_adoption_cannot_claim_native_or_promote_acceptance(self):
        route, route_ref, producer_ref, record = adoption_fixture()
        record['native'] = 'PASS'
        with self.assertRaisesRegex(P.Refused, 'ADOPTION_SCOPE'):
            P.validate_adoption_scope(record, route, route_ref, producer_ref)
        record['native'] = 'NOT_RUN'
        record['requirements_promoted'] = ['A4']
        with self.assertRaisesRegex(P.Refused, 'ADOPTION_SCOPE'):
            P.validate_adoption_scope(record, route, route_ref, producer_ref)

    def test_descriptor_set_requires_w08_instrumented_node_role(self):
        standard = {'runtime-build-freeze.candidate.json': {},
            'network-build-freeze.candidate.json': {},
            'concurrent-driver-freeze.candidate.json': {},
            'sequential-driver-freeze.candidate.json': {}}
        P.validate_descriptor_names('W07', standard)
        with self.assertRaisesRegex(P.Refused, 'EXACT_DESCRIPTOR_ROLES'):
            P.validate_descriptor_names('W08', standard)
        standard['w08-node-build.candidate.json'] = {}
        P.validate_descriptor_names('W08', standard)

    def test_wrapper_log_requires_two_bounded_zero_swap_observations(self):
        row = {'schema': 'cec-zero-swap-command-v1', 'stage': 'before',
            'unit': 'cec-ram-nv-freeze-1234abcd.service', 'memory_max_bytes': 16 * 1024**3,
            'cpus': [0, 1, 2, 3], 'swap': P.ZERO}
        after = {'schema': 'cec-zero-swap-command-v1', 'stage': 'after',
            'exit_code': 0, 'swap': P.ZERO}
        encoded = lambda value: P.encoded(value)
        log = encoded(row) + encoded(after)
        self.assertEqual(len(P.parse_wrapper_log(log, '0-3', 16, 'nv-freeze')), 2)
        with self.assertRaisesRegex(P.Refused, 'RAM_WRAPPER_BOUNDS'):
            P.parse_wrapper_log(encoded({**row, 'cpus': [20, 21, 22, 23]}) + encoded(after),
                                '0-3', 16, 'nv-freeze')
        with self.assertRaisesRegex(P.Refused, 'RAM_WRAPPER_OBSERVATION_COUNT'):
            P.parse_wrapper_log(encoded(row), '0-3', 16, 'nv-freeze')
        with self.assertRaisesRegex(P.Refused, 'RAM_WRAPPER_BOUNDS'):
            P.parse_wrapper_log(encoded({**row, 'unit': 'cec-ram-other-1234abcd.service'})
                                + encoded(after), '0-3', 16, 'nv-freeze')

    def test_w08_contract_digest_follows_route_pinned_source(self):
        paths = {'crates/cec-node/src/w08_gate.rs', 'crates/cec-node/src/lib.rs'}
        P.B = SimpleNamespace(REQUIRED_W08_PATHS=paths, encoded=BUILD.encoded)
        source_map = {path: 'a' * 64 for path in paths}
        digest = P.expected_w08_contract_sha256(source_map)
        self.assertEqual(digest, hashlib.sha256(BUILD.encoded({path: source_map[path]
            for path in sorted(paths)})).hexdigest())
        changed = dict(source_map)
        changed['crates/cec-node/src/w08_gate.rs'] = 'b' * 64
        self.assertNotEqual(digest, P.expected_w08_contract_sha256(changed))
        with self.assertRaisesRegex(P.Refused, 'W08_CONTRACT_SOURCE_MAP'):
            P.expected_w08_contract_sha256({})

    def test_w08_contract_digest_uses_exact_producer_encoding(self):
        source_map = {path: hashlib.sha256((BUILD.R / path).read_bytes()).hexdigest()
                      for path in sorted(BUILD.REQUIRED_W08_PATHS)}
        producer_digest = hashlib.sha256(BUILD.encoded(source_map)).hexdigest()
        compact_digest = hashlib.sha256(P.encoded(source_map)).hexdigest()
        self.assertNotEqual(producer_digest, compact_digest)
        with patch.object(P, 'B', BUILD):
            self.assertEqual(P.expected_w08_contract_sha256(source_map), producer_digest)

    def test_candidate_source_map_digest_uses_exact_producer_encoding(self):
        source_map = {path: hashlib.sha256((BUILD.R / path).read_bytes()).hexdigest()
                      for path in ('Cargo.lock', 'scripts/qualification/native-validation/build.py')}
        producer_digest = hashlib.sha256(BUILD.encoded(source_map)).hexdigest()
        self.assertNotEqual(producer_digest, hashlib.sha256(P.encoded(source_map)).hexdigest())
        with patch.object(P, 'B', BUILD):
            self.assertEqual(P.producer_map_sha256(source_map), producer_digest)
            changed = {**source_map, 'Cargo.lock': '0' * 64}
            self.assertNotEqual(P.producer_map_sha256(changed), producer_digest)

    def test_runtime_image_source_must_match_selected_variant_origin(self):
        P.B = SimpleNamespace(LEAVES={'generator': 'cec-lab', 'node': 'cec-node',
            'wallet': 'cec-wallet'})
        images, bundle_sources, binary_files = {}, {}, {}
        for role in P.B.LEAVES:
            retained = {'path': f'/candidate/{role}', 'sha256': str(len(role)) * 64,
                'bytes': 123}
            origin = {'path': f'/cargo/{role}/selected', 'sha256': retained['sha256'],
                'bytes': retained['bytes']}
            images[role] = retained
            bundle_sources[role] = {'image': origin}
            binary_files[P.B.LEAVES[role]] = {'source': origin['path'],
                'retained': retained['path'], 'sha256': retained['sha256'], 'bytes': 123}
        P.validate_runtime_binary_origins({'binary_files': binary_files}, images, bundle_sources)
        binary_files['cec-node']['source'] = '/cargo/other-node/selected'
        with self.assertRaisesRegex(P.Refused, 'RUNTIME_IMAGE_ORIGIN_JOIN'):
            P.validate_runtime_binary_origins({'binary_files': binary_files}, images, bundle_sources)
        del binary_files['cec-node']
        with self.assertRaisesRegex(P.Refused, 'RUNTIME_IMAGE_ROLE_SET'):
            P.validate_runtime_binary_origins({'binary_files': binary_files}, images, bundle_sources)

    def test_native_input_claims_are_recomputed_from_adopted_roles_and_guard(self):
        images = {role: {'sha256': value * 64} for role, value in
            (('engine', 'a'), ('helper', 'b'), ('engine_guard', 'c'))}
        route = {'guard_candidate': {'sha256': 'd' * 64},
            'operational_source_sha256': {'artifacts/abci-engine-lock.json': 'e' * 64}}
        actual = P.expected_native_input_sha256(route, images)
        self.assertEqual(actual['.local/bin/cometbft-v0.38.26-cec-p0-deps'], 'a' * 64)
        self.assertEqual(actual['../cec-support/evidence/p6-native-storage/candidate-01/candidate-lock.json'],
                         'd' * 64)
        route['guard_candidate']['sha256'] = 'f' * 64
        self.assertNotEqual(actual, P.expected_native_input_sha256(route, images))

    def test_origin_duplicate_provenance_claims_match_canonical_refs(self):
        archive = {'path': '/support/evidence/source.tar', 'sha256': 'a' * 64, 'bytes': 10}
        disposition = {'path': '/support/evidence/SOURCE-DISPOSITION.json',
            'sha256': 'b' * 64}
        route = {'external_manifest': {'path': '/support/evidence/external.json',
                'sha256': 'c' * 64},
            'external_images': {'engine': {'path': '/images/engine.sif', 'sha256': 'd' * 64}}}
        history = {'compiled_archive': archive}
        origin = {'compiled_archive': archive,
            'operational_document_disposition': disposition,
            'external_images_only': {'manifest': route['external_manifest'],
                'images': route['external_images'], 'new_external_build': False}}
        P.validate_origin_duplicate_claims(origin, history, disposition, route)
        mutations = (
            {'compiled_archive': {**archive, 'sha256': 'e' * 64}},
            {'operational_document_disposition': {'path': disposition['path'],
                'sha256': 'f' * 64}},
            {'external_images_only': {**origin['external_images_only'],
                'new_external_build': True}},
            {'external_images_only': {**origin['external_images_only'],
                'images': {'engine': {'path': '/images/other.sif', 'sha256': '0' * 64}}}},
        )
        for change in mutations:
            with self.subTest(change=change), self.assertRaisesRegex(
                    P.Refused, 'ORIGIN_DUPLICATE_PROVENANCE_JOIN'):
                P.validate_origin_duplicate_claims({**origin, **change}, history,
                    disposition, route)

    def test_independent_review_requires_exact_qualification_and_image_joins(self):
        route, route_ref, producer_ref, adoption = adoption_fixture()
        P.B = SimpleNamespace(STAGES=tuple(f'stage-{index}' for index in range(19)))
        review = {'schema': 'cec-current-source-artifact-review-v1', 'state': 'ACCEPT',
            'review_result': 'PASS: independently joined candidate artifacts',
            'source_commit': route['source_commit'], 'source_tree': route['source_tree'],
            'route': route_ref, 'producer': producer_ref,
            'qualification': adoption['qualification'], 'actual_freeze': adoption['actual_freeze'],
            'qualification_stage_count': 19, 'qualification_stages': list(P.B.STAGES),
            'bundles': {name: {'candidate': row['candidate'], 'retained_images': row['retained_images']}
                        for name, row in adoption['bundles'].items()}}
        P.validate_independent_review(review, adoption, route, route_ref, producer_ref)
        changed = {**review, 'qualification_stage_count': 18}
        with self.assertRaisesRegex(P.Refused, 'INDEPENDENT_ARTIFACT_REVIEW_JOIN'):
            P.validate_independent_review(changed, adoption, route, route_ref, producer_ref)
        changed = {**review, 'bundles': {'w07': review['bundles']['w07'], 'w08': {}}}
        with self.assertRaisesRegex(P.Refused, 'INDEPENDENT_ARTIFACT_REVIEW_JOIN'):
            P.validate_independent_review(changed, adoption, route, route_ref, producer_ref)

    def test_main_refuses_unpinned_adoption_before_reading_evidence(self):
        args = ['--checkout', str(P.DEFAULT_CHECKOUT), '--support', str(P.SUPPORT),
            '--route', '/support/evidence/ROUTE.json', '--route-sha256', 'a' * 64,
            '--adoption', '/support/evidence/ADOPTION.json', '--adoption-sha256', 'b' * 64,
            '--output', '/support/evidence/candidate/descriptors']
        with patch.object(P, 'configure', return_value={}), \
             patch.object(P, 'checked_zero_swap'), \
             patch.object(P, 'read_json', side_effect=AssertionError('unexpected evidence read')), \
             patch.object(P, 'ADOPTION_SHA256', None):
            with self.assertRaisesRegex(P.Refused, 'REVIEWED_ADOPTION_NOT_PINNED'):
                P.main(args)


class patch_read_bytes_forbidden:
    """Small context manager that proves path rejection happens before I/O."""
    def __enter__(self):
        from unittest.mock import patch
        self.patch = patch.object(P, 'read_json', side_effect=AssertionError('unexpected read'))
        self.patch.start()
        return self

    def __exit__(self, *_args):
        self.patch.stop()


if __name__ == '__main__':
    unittest.main()
