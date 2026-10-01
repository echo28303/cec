#!/usr/bin/env python3
"""Publish only the independently reviewed, exact current-source W07/W08 freeze.

Successor to publish_w08_descriptors_v4.py and publish_ordinary_descriptors.py.
The fresh producer records the exact clean committed source. There is no
historical-map rewrite. This command never initializes or executes an image.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import types

ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'

HERE = Path(__file__).resolve().parent
DEFAULT_CHECKOUT = HERE.parents[2]
P = DEFAULT_CHECKOUT.parent
R = DEFAULT_CHECKOUT
SUPPORT = P / 'cec-support'
BASE = None
ROUTE_PATH = None
ROUTE_SHA256 = None
ADOPTION = None
ADOPTION_SHA256 = None
B = None
ZERO = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
        'events': {'high': 0, 'max': 0, 'fail': 0}}
READINESS_STATE = 'APPROVED_BUILD_FOR_W05_SUCCESSOR_READINESS'
READINESS_SCOPE = {'workload_id': 'W05', 'workload_schema': 'cec-w05-readiness-workload-v1',
    'modes': ['bft-control', 'cec'], 'kind': 'consensus_only',
    'maximum_initializations': 4, 'performance_population': False}
W09_READINESS_STATE = 'APPROVED_BUILD_FOR_W09_SUCCESSOR_READINESS'
W09_READINESS_SCOPE = {'workload_id':'W09', 'workload_schema':'cec-a5-w09-readiness-workload-v1',
    'modes':['bft-control','cec'], 'kind':'real_wallet',
    'maximum_initializations':4, 'performance_population':False}
W06_READINESS_STATE = 'APPROVED_BUILD_FOR_W06_SUCCESSOR_READINESS'
W06_READINESS_SCOPE = {'workload_id': 'W06',
    'workload_schema': 'cec-a5-w06-readiness-workload-v2',
    'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
    'modes': ['bft-control', 'cec'], 'kind': 'consensus_only',
    'maximum_initializations': 4, 'performance_population': False}
PRIVACY_STATE = 'APPROVED_BUILD_FOR_A4_PRIVACY_MEMO_NATIVE'
PRIVACY_SCOPE = {'workload_id':'A4_PRIVACY_MEMO','declaration_schema':'cec-a4-privacy-memo-native-v1','modes':['cec'],'kind':'real_wallet','maximum_initializations':1,'actual_payments':1,'case':'a4-privacy-memo-01','performance_population':False,'test_images':[{'role':'privacy_wallet_lib_test','source':'crates/cec-wallet/src/private_output_tests.rs'}]}
RECOVERY_STATE = 'APPROVED_BUILD_FOR_A4_SUCCESSOR_RECOVERY'
RECOVERY_SCOPE = {'workload_id': 'NET_TESTS_RECOVERY',
    'declaration_schema': 'cec-a4-successor-recovery-native-v1',
    'modes': ['cec'], 'kind': 'real_wallet', 'maximum_initializations': 4,
    'performance_population': False,
    'test_images': [{'role': 'a4_successor_wallet_recovery',
        'source': 'crates/cec-lab/examples/a4_successor_wallet_recovery.rs'}]}
A5_MEASURED_STATE = 'APPROVED_BUILD_FOR_A5_MEASURED_SUCCESSOR'
A5_MEASURED_SCOPE = {
    'workloads': ['W01', 'W02', 'W03-W04', 'W05', 'W06', 'W07', 'W08', 'W09'],
    'modes': ['bft-control', 'cec'],
    'kinds': ['real_wallet', 'consensus_only'],
    'real_wallet_only': ['W02', 'W03-W04'],
    'maximum_initializations': 56, 'microbench_runs': 4,
    'performance_population': True, 'execution_requires_new_goal': True}
N02_READINESS_STATE = 'APPROVED_BUILD_FOR_N02_SUCCESSOR_READINESS'
N02_READINESS_SCOPE = {'workload_id': 'N02',
    'workload_schema': 'cec-ironwood-n02-positive-namespace-benchmark-v1',
    'modes': ['cec'], 'kind': 'real_wallet', 'maximum_initializations': 6,
    'performance_population': False,
    'test_images': [
        {'role': 'n02_test_only_malformed_pressure',
         'source': 'crates/cec-node/examples/n02_malformed_pressure.rs',
         'sidecar_schema': 'cec-n02-helper-runtime-image-v1'},
        {'role': 'n02_test_only_invalid_proof_generator',
         'source': 'crates/cec-crypto/examples/a4_malformed_proof.rs',
         'sidecar_schema': 'cec-a4-malformed-proof-runtime-image-v1'}]}

class Refused(Exception):
    pass

def need(ok: bool, code: str) -> None:
    if not ok:
        raise Refused(code)

def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def stable(st: os.stat_result) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read_bytes(path: Path, expected: str | None = None, maximum: int = 4 * 1024 * 1024) -> bytes:
    # Public source/evidence may be owner-group writable, as in canonical Reads.read.
    # Exact digest and held-file identity checks remain mandatory at each pinned call.
    need(path.is_absolute() and path.resolve(strict=True) == path, 'PINNED_PATH_CANONICAL')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.getuid())
             and not before.st_mode & 0o002 and before.st_nlink == 1
             and 0 < before.st_size <= maximum, 'PINNED_FILE_IDENTITY')
        chunks = []
        remaining = maximum + 1
        while remaining:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b''.join(chunks)
        need(len(raw) == before.st_size and stable(before) == stable(os.fstat(fd)), 'PINNED_FILE_CHANGED')
        need(expected is None or sha(raw) == expected, 'PINNED_FILE_HASH')
        return raw
    finally:
        os.close(fd)

def read_json(path: Path, expected: str, maximum: int = 4 * 1024 * 1024) -> dict:
    value = json.loads(read_bytes(path, expected, maximum))
    need(type(value) is dict, 'PINNED_JSON_OBJECT')
    return value

def artifact_store(*, create=True):
    """Execute only the source-pinned helper bytes held by this reader."""
    path = R / 'scripts/cec_artifacts.py'
    need(path.is_absolute() and path.resolve(strict=True) == path, 'ARTIFACT_HELPER_SOURCE_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & 0o022 and 0 < before.st_size <= 1024**2,
             'ARTIFACT_HELPER_SOURCE_METADATA')
        raw = stream.read(1024**2 + 1)
        version = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        need(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
             == version(path.stat(follow_symlinks=False)), 'ARTIFACT_HELPER_SOURCE_CHANGED')
    need(sha(raw) == ARTIFACT_HELPER_SHA256, 'ARTIFACT_HELPER_SOURCE_HASH')
    module = types.ModuleType('cec_native_artifacts')
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.Store(create=create)


def hash_retained_image(row: dict) -> None:
    """Stream one retained public executable and bind its contents to the adoption row."""
    need(type(row) is dict and set(row) == {'path', 'sha256', 'bytes'}, 'IMAGE_ROW_FIELDS')
    image = Path(row['path'])
    need(image.is_absolute() and image.resolve(strict=True) == image, 'W08_IMAGE_PATH')
    fd = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.getuid())
             and stat.S_IMODE(before.st_mode) == 0o500
             and before.st_size == row['bytes'] and 4 <= before.st_size <= 1024**3,
             'W08_IMAGE_METADATA')
        if before.st_nlink != 1:
            obj = artifact_store(create=False).verify(row['sha256'], size=row['bytes'])
            need(before.st_uid == os.getuid()
                 and os.path.samestat(before, obj.stat(follow_symlinks=False)), 'W08_SHARED_IMAGE_BINDING')
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            part = os.read(fd, min(1024 * 1024, remaining))
            need(part, 'W08_IMAGE_TRUNCATED')
            digest.update(part)
            remaining -= len(part)
        need(stable(before) == stable(os.fstat(fd)) and digest.hexdigest() == row['sha256'],
             'W08_IMAGE_CONTENT_HASH')
    finally:
        os.close(fd)

def source_archive_map(raw: bytes) -> dict:
    """Hash the regular members of one retained public source archive without extracting."""
    need(0 < len(raw) <= 64 * 1024 * 1024, 'SOURCE_ARCHIVE_SIZE')
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for member in archive:
            if member.isdir():
                continue
            name = member.name
            need(member.isfile() and name not in result and name
                 and not name.startswith('/') and Path(name).as_posix() == name
                 and all(part not in ('', '.', '..') for part in name.split('/'))
                 and member.size <= 8 * 1024 * 1024, 'SOURCE_ARCHIVE_MEMBER')
            stream = archive.extractfile(member)
            need(stream is not None, 'SOURCE_ARCHIVE_MEMBER_READ')
            digest = hashlib.sha256()
            remaining = member.size
            while remaining:
                part = stream.read(min(65536, remaining))
                need(part, 'SOURCE_ARCHIVE_MEMBER_TRUNCATED')
                digest.update(part)
                remaining -= len(part)
            need(not stream.read(1), 'SOURCE_ARCHIVE_MEMBER_SIZE')
            result[name] = digest.hexdigest()
    return result

def write_new(path: Path, raw: bytes, mode: int = 0o400) -> dict:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    read_bytes(path, sha(raw), max(len(raw), 1))
    return {'path': str(path), 'sha256': sha(raw), 'bytes': len(raw)}

def encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def parse_wrapper_log(raw: bytes, cpus: str, memory_gib: int, expected_label: str) -> list[dict]:
    rows = []
    for line in raw.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if type(item) is dict and item.get('schema') == 'cec-zero-swap-command-v1':
            rows.append(item)
    parts = cpus.split('-')
    need(len(parts) == 2 and all(part.isdecimal() for part in parts), 'RAM_WRAPPER_CPU_ENCODING')
    expected_cpus = list(range(int(parts[0]), int(parts[1]) + 1))
    need(len(rows) == 2 and [row.get('stage') for row in rows] == ['before', 'after'],
         'RAM_WRAPPER_OBSERVATION_COUNT')
    need(all(row.get('swap') == ZERO for row in rows), 'RAM_WRAPPER_ZERO_SWAP')
    need(rows[0].get('cpus') == expected_cpus
         and rows[0].get('memory_max_bytes') == memory_gib * 1024**3
         and type(rows[0].get('unit')) is str
         and re.fullmatch(r'cec-ram-' + re.escape(expected_label) + r'-[0-9a-f]{8}\.service',
                          rows[0]['unit']) is not None,
         'RAM_WRAPPER_BOUNDS')
    need(rows[1].get('exit_code') == 0, 'RAM_WRAPPER_TERMINAL')
    return rows

def checked_zero_swap() -> None:
    entry = Path('/proc/self/cgroup').read_text().strip()
    need(entry.startswith('0::/') and '\n' not in entry and 'cec-ram-' in entry, 'CEC_RAM_CGROUP')
    group = Path('/sys/fs/cgroup') / entry[4:]
    peak = group / 'memory.swap.peak'
    need((group / 'memory.swap.max').read_text().strip() == '0'
         and (group / 'memory.swap.current').read_text().strip() == '0'
         and (not peak.exists() or peak.read_text().strip() == '0'), 'CEC_ZERO_SWAP')


def load_ref(row, expected_path, maximum=16 * 1024**2):
    need(type(row) is dict and set(row) in ({'path', 'sha256'}, {'path', 'sha256', 'bytes'})
         and row['path'] == str(expected_path), 'EXACT_REFERENCE_PATH')
    value = read_json(expected_path, row['sha256'], maximum)
    if 'bytes' in row:
        need(type(row['bytes']) is int and expected_path.stat().st_size == row['bytes'],
             'REFERENCE_SIZE')
    return value


def expected_adoption_scope(state: str):
    if state == PRIVACY_STATE:
        return 'privacy_scope', PRIVACY_SCOPE
    if state == RECOVERY_STATE:
        return 'recovery_scope', RECOVERY_SCOPE
    if state == A5_MEASURED_STATE:
        return 'campaign_scope', A5_MEASURED_SCOPE
    scopes = {READINESS_STATE: READINESS_SCOPE, W09_READINESS_STATE: W09_READINESS_SCOPE,
              W06_READINESS_STATE: W06_READINESS_SCOPE,
              N02_READINESS_STATE: N02_READINESS_SCOPE}
    return ('readiness_scope', scopes[state]) if state in scopes else (None, None)


def validate_adoption_scope(adoption: dict, route: dict, route_ref: dict,
                            producer_ref: dict) -> None:
    need(type(adoption) is dict
         and adoption.get('schema') == 'cec-current-source-artifact-adoption-v1'
         and adoption.get('state') in ('APPROVED_BUILD_FOR_TWO_FRESH_SMOKES',
                                       READINESS_STATE, N02_READINESS_STATE,
                                       W09_READINESS_STATE, W06_READINESS_STATE,
                                       RECOVERY_STATE, PRIVACY_STATE, A5_MEASURED_STATE)
         and adoption.get('native') == 'NOT_RUN'
         and adoption.get('requirements_promoted') == [], 'ADOPTION_SCOPE')
    scope_key, scope = expected_adoption_scope(adoption['state'])
    scope_keys = {'readiness_scope', 'recovery_scope', 'privacy_scope', 'campaign_scope'}
    need(adoption['state'] != N02_READINESS_STATE or type(adoption.get('readiness_scope', {}).get('maximum_initializations')) is int, 'ADOPTION_READINESS_SCOPE')
    need((adoption.get(scope_key) == scope and not (scope_keys - {scope_key}) & set(adoption)
          if scope_key is not None else not scope_keys & set(adoption)),
         'ADOPTION_READINESS_SCOPE')
    if scope is not None:
        need(type(scope['maximum_initializations']) is int
             and adoption[scope_key]['performance_population']
                 is (adoption['state'] == A5_MEASURED_STATE),
             'ADOPTION_READINESS_SCOPE')
    need(adoption.get('source_commit') == route['source_commit']
         and adoption.get('source_tree') == route['source_tree']
         and adoption.get('route') == route_ref
         and adoption.get('producer') == producer_ref
         and type(adoption.get('qualification')) is dict
         and type(adoption.get('independent_artifact_review')) is dict
         and type(adoption.get('actual_freeze')) is dict,
         'ADOPTION_SOURCE_ROUTE')
    bundles = adoption.get('bundles')
    need(type(bundles) is dict and set(bundles) == {'w07', 'w08'}, 'ADOPTION_BUNDLE_SET')
    for name in ('w07', 'w08'):
        row = bundles[name]
        need(type(row) is dict and set(row) == {'candidate', 'retained_images'}
             and type(row['candidate']) is dict and type(row['retained_images']) is dict,
             'ADOPTION_BUNDLE_FIELDS')


def validate_independent_review(review: dict, adoption: dict, route: dict,
                                route_ref: dict, producer_ref: dict) -> None:
    expected_bundles = {
        name: {'candidate': adoption['bundles'][name]['candidate'],
               'retained_images': adoption['bundles'][name]['retained_images']}
        for name in ('w07', 'w08')}
    need(type(review) is dict
         and review.get('schema') == 'cec-current-source-artifact-review-v1'
         and review.get('state') == 'ACCEPT'
         and type(review.get('review_result')) is str
         and review['review_result'].startswith('PASS:')
         and review.get('source_commit') == route['source_commit']
         and review.get('source_tree') == route['source_tree']
         and review.get('route') == route_ref
         and review.get('producer') == producer_ref
         and review.get('qualification') == adoption.get('qualification')
         and review.get('actual_freeze') == adoption.get('actual_freeze')
         and review.get('qualification_stage_count') == len(B.STAGES) == 19
         and review.get('qualification_stages') == list(B.STAGES)
         and review.get('bundles') == expected_bundles,
         'INDEPENDENT_ARTIFACT_REVIEW_JOIN')
    scope_key, scope = expected_adoption_scope(adoption['state'])
    scope_keys = {'readiness_scope', 'recovery_scope', 'privacy_scope', 'campaign_scope'}
    need((type(review.get(scope_key)) is dict
          and encoded(review[scope_key]) == encoded(scope)
          and not (scope_keys - {scope_key}) & set(review)
          if scope_key is not None else not scope_keys & set(review)),
         'INDEPENDENT_READINESS_REVIEW_JOIN')


def validate_descriptor_names(variant: str, descriptors: dict) -> None:
    expected = {'runtime-build-freeze.candidate.json',
        'network-build-freeze.candidate.json', 'concurrent-driver-freeze.candidate.json',
        'sequential-driver-freeze.candidate.json'}
    if variant == 'W08':
        expected.add('w08-node-build.candidate.json')
    need(type(descriptors) is dict and set(descriptors) == expected, 'EXACT_DESCRIPTOR_ROLES')


def producer_map_sha256(source_map: dict) -> str:
    # Producer-owned digests use its source-pinned serialization contract.
    return sha(B.encoded(source_map))


def expected_w08_contract_sha256(source_map: dict) -> str:
    required = B.REQUIRED_W08_PATHS
    need(type(source_map) is dict and type(required) is set
         and required.issubset(source_map)
         and all(type(source_map[path]) is str
                 and re.fullmatch(r'[0-9a-f]{64}', source_map[path]) is not None
                 for path in required), 'W08_CONTRACT_SOURCE_MAP')
    return producer_map_sha256({path: source_map[path] for path in sorted(required)})


def validate_runtime_binary_origins(runtime: dict, images: dict, bundle_sources: dict) -> None:
    expected_roles = {B.LEAVES[role] for role in ('generator', 'node', 'wallet')}
    need(type(runtime.get('binary_files')) is dict
         and set(runtime['binary_files']) == expected_roles, 'RUNTIME_IMAGE_ROLE_SET')
    for role in ('generator', 'node', 'wallet'):
        row = runtime['binary_files'][B.LEAVES[role]]
        origin = bundle_sources[role]['image']
        retained = images[role]
        need(type(row) is dict and row.get('source') == origin['path']
             and row.get('retained') == retained['path']
             and row.get('sha256') == origin['sha256'] == retained['sha256']
             and row.get('bytes') == origin['bytes'] == retained['bytes'],
             'RUNTIME_IMAGE_ORIGIN_JOIN')


def expected_native_input_sha256(route: dict, images: dict) -> dict:
    required_role_images = {'engine', 'helper', 'engine_guard'}
    need(type(images) is dict and required_role_images.issubset(images)
         and type(route.get('guard_candidate')) is dict
         and type(route.get('operational_source_sha256')) is dict
         and 'artifacts/abci-engine-lock.json' in route['operational_source_sha256'],
         'RUNTIME_NATIVE_INPUT_SOURCE_SET')
    return {
        '.local/bin/cometbft-v0.38.26-cec-p0-deps': images['engine']['sha256'],
        '.local/bin/cec-engine-observer': images['helper']['sha256'],
        '.local/engine-guard-builds/storage-candidate-01/bin/cec-engine-guard':
            images['engine_guard']['sha256'],
        '../cec-support/evidence/p6-native-storage/candidate-01/candidate-lock.json':
            route['guard_candidate']['sha256'],
        'artifacts/abci-engine-lock.json':
            route['operational_source_sha256']['artifacts/abci-engine-lock.json']}


def validate_origin_duplicate_claims(origin_binding: dict, history: dict,
                                     source_disposition_ref: dict, route: dict) -> None:
    need(origin_binding.get('compiled_archive') == history.get('compiled_archive')
         and origin_binding.get('operational_document_disposition') == source_disposition_ref
         and origin_binding.get('external_images_only') == {
             'manifest': route['external_manifest'], 'images': route['external_images'],
             'new_external_build': False}, 'ORIGIN_DUPLICATE_PROVENANCE_JOIN')


def configure(args):
    global P, R, SUPPORT, BASE, ROUTE_PATH, ROUTE_SHA256, ADOPTION, ADOPTION_SHA256
    R = Path(args.checkout).resolve(strict=True)
    need(R == DEFAULT_CHECKOUT and (R / 'Cargo.toml').is_file(), 'CHECKOUT_SCRIPT_IDENTITY')
    P = R.parent
    SUPPORT = Path(args.support).resolve(strict=True)
    need(SUPPORT.is_dir() and SUPPORT.name == 'cec-support', 'SUPPORT_PATH')
    BASE = Path(args.output).absolute()
    need(BASE.is_relative_to(SUPPORT / 'evidence') and BASE.resolve(strict=False) == BASE,
         'OUTPUT_SUPPORT_EVIDENCE_SCOPE')
    ROUTE_PATH = Path(args.route).resolve(strict=True)
    ROUTE_SHA256 = args.route_sha256
    ADOPTION = Path(args.adoption).resolve(strict=True)
    ADOPTION_SHA256 = args.adoption_sha256
    need(re.fullmatch(r'[0-9a-f]{64}', ROUTE_SHA256) is not None
         and re.fullmatch(r'[0-9a-f]{64}', ADOPTION_SHA256) is not None,
         'PINNED_INPUT_DIGEST_REQUIRED')
    need(ADOPTION.is_relative_to(SUPPORT / 'evidence')
         and ADOPTION.resolve(strict=True) == ADOPTION
         and ROUTE_PATH.is_relative_to(SUPPORT / 'evidence')
         and ROUTE_PATH.resolve(strict=True) == ROUTE_PATH,
         'ADOPTION_SUPPORT_EVIDENCE_SCOPE')
    need(ADOPTION.parent == BASE.parent, 'ADOPTION_CANDIDATE_ROOT')
    need(BASE.parent.is_dir() and BASE.parent.resolve(strict=True) == BASE.parent,
         'OUTPUT_PARENT_REQUIRED')
    need(not os.path.lexists(BASE), 'CREATE_ONLY_OUTPUT')
    return read_json(ROUTE_PATH, ROUTE_SHA256)


def load_producer(route_value: dict, producer_raw: bytes):
    """Execute exactly the producer bytes pinned by the independent adoption."""
    global B
    build_path = HERE / 'build.py'
    B = types.ModuleType('cec_native_validation_build')
    B.__file__ = str(build_path)
    sys.modules[B.__name__] = B
    exec(compile(producer_raw, str(build_path), 'exec'), B.__dict__)
    B.configure(str(R), str(SUPPORT), str(Path(route_value['stage_evidence_root']).parent),
        route_value['target'], route_value['artifact_root_w07'], route_value['artifact_root'],
        route_value['candidate_root_w07'], route_value['candidate_root'],
        route_path=str(ROUTE_PATH), route_sha256=ROUTE_SHA256,
        source_review=route_value['source_review']['path'],
        source_review_sha256=route_value['source_review']['sha256'],
        external_manifest=route_value['external_manifest']['path'],
        external_manifest_sha256=route_value['external_manifest']['sha256'],
        guard_candidate=route_value['guard_candidate']['path'],
        guard_candidate_sha256=route_value['guard_candidate']['sha256'],
        cargo=route_value['toolchain']['cargo'],
        **({'source_view_binding':route_value['source_view']['path'],
            'source_view_binding_sha256':route_value['source_view']['sha256']}
           if route_value['schema']=='cec-w07-w08-successor-route-v2' else {}))
    need(B.load_route() == route_value, 'ROUTE_VALUE_JOIN')
    return B


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', required=True)
    parser.add_argument('--support', required=True)
    parser.add_argument('--route', required=True)
    parser.add_argument('--route-sha256', required=True)
    parser.add_argument('--adoption', required=True)
    parser.add_argument('--adoption-sha256', required=True)
    parser.add_argument('--output', '--output-root', dest='output', required=True)
    args = parser.parse_args(argv)
    route_value = configure(args)
    checked_zero_swap()
    need(type(ADOPTION_SHA256) is str and len(ADOPTION_SHA256) == 64,
         'REVIEWED_ADOPTION_NOT_PINNED')
    adoption = read_json(ADOPTION, ADOPTION_SHA256)
    producer_path = HERE / 'build.py'
    producer_row = adoption.get('producer')
    need(type(producer_row) is dict and set(producer_row) == {'path', 'sha256', 'bytes'}
         and producer_row.get('path') == str(producer_path)
         and type(producer_row.get('bytes')) is int
         and re.fullmatch(r'[0-9a-f]{64}', producer_row.get('sha256', '')) is not None,
         'PRODUCER_PATH')
    producer_raw = read_bytes(producer_path, producer_row['sha256'], 1024 * 1024)
    need(len(producer_raw) == producer_row['bytes'], 'PRODUCER_SIZE')
    load_producer(route_value, producer_raw)
    producer_ref = B.ref(producer_path)
    need(producer_ref == producer_row, 'PRODUCER_PIN')
    route = B.load_route()
    source = B.source_check(route)
    route_ref = {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256}
    validate_adoption_scope(adoption, route, route_ref, producer_ref)
    review = adoption['independent_artifact_review']
    need(type(review) is dict and set(review) in ({'path', 'sha256'}, {'path', 'sha256', 'bytes'})
         and Path(review['path']).is_absolute()
         and Path(review['path']).is_relative_to(SUPPORT / 'evidence')
         and Path(review['path']).parent == ADOPTION.parent, 'REVIEW_PATH')
    review_value = read_json(Path(review['path']), review['sha256'])
    if 'bytes' in review:
        need(Path(review['path']).stat().st_size == review['bytes'], 'REVIEW_SIZE')
    validate_independent_review(review_value, adoption, route, route_ref, producer_ref)
    qpath = B.STAGE_EVIDENCE / 'QUALIFICATION.json'
    qualification = load_ref(adoption['qualification'], qpath)
    if route['schema'] == 'cec-w07-w08-successor-route-v2':
        B.validate_qualification(route, qualification, source, B.ref(producer_path))
    else:
        need(qualification['schema'] == 'cec-w07-w08-direct-qualification-v1'
             and qualification['source_commit'] == route['source_commit']
             and qualification['route_sha256'] == B.ROUTE_SHA256
             and set(qualification['stage_records']) == set(B.STAGES), 'FULL_QUALIFICATION_GRAPH')
    need(len(B.STAGES) == 19, 'FULL_QUALIFICATION_GRAPH')
    stages = {name: B.validate_stage_receipt(route, name,
              qualification['stage_records'][name], source, B.ref(producer_path))
              for name in B.STAGES}
    need(len({row['closure']['unit'] for row in stages.values()}) == 19
         and all(row['tools'] == stages['format']['tools'] for row in stages.values()),
         'QUALIFICATION_CROSS_STAGE_JOIN')
    freeze_ref = adoption.get('actual_freeze')
    need(type(freeze_ref) is dict and set(freeze_ref) in (
        {'path', 'sha256'}, {'path', 'sha256', 'bytes'}), 'FREEZE_REFERENCE')
    freeze_path = Path(freeze_ref['path'])
    need(freeze_path.is_absolute() and freeze_path.is_relative_to(SUPPORT / 'evidence')
         and freeze_path.name.endswith('.json'), 'FREEZE_PATH')
    freeze = load_ref(freeze_ref, freeze_path)
    need(B.digest(freeze.get('log_sha256')), 'FREEZE_LOG_DIGEST')
    read_bytes(freeze_path.with_suffix('.log'), freeze['log_sha256'], 32 * 1024**2)
    expected_command = B.operation_argv('freeze', qualification=qpath,
        qualification_sha256=adoption['qualification']['sha256'])
    need(freeze.get('command') == expected_command, 'ACTUAL_FREEZE_COMMAND')
    cpus = route['resources']['cpus']
    memory_gib = route['resources']['memory_gib']
    parse_wrapper_log(read_bytes(freeze_path.with_suffix('.log'), freeze['log_sha256'],
        32 * 1024**2), cpus, memory_gib, 'nv-freeze')
    need(freeze['state'] == 'TERMINAL' and freeze['exit_code'] == 0
         and freeze['timed_out'] is False and freeze['cwd'] == str(R)
         and freeze['timeout_seconds'] == 660
         and freeze['command'] == expected_command,
         'ACTUAL_FREEZE_COMMAND')
    outputs = []
    for variant in ('W07', 'W08'):
        out = BASE / variant.lower()
        need(not out.exists() and not out.is_symlink(), 'CREATE_ONLY_OUTPUT')
        candidate = B.CANDIDATE_W07 if variant == 'W07' else B.CANDIDATE
        manifest_ref = adoption['bundles'][variant.lower()]['candidate']
        manifest = load_ref(manifest_ref, candidate / 'CANDIDATE-MANIFEST.json')
        need(manifest['schema'] == ('cec-w07-w08-build-freeze-candidate-v2'
             if route['schema'] == 'cec-w07-w08-successor-route-v2' else 'cec-w07-w08-build-freeze-candidate-v1')
             and (route['schema'] != 'cec-w07-w08-successor-route-v2' or manifest.get('source_view') == route['source_view'])
             and manifest['state'] == B.STATE and manifest['bundle'] == variant
             and manifest['source_commit'] == route['source_commit']
             and manifest['source_tree'] == route['source_tree']
             and manifest['source_count'] == route['source_count']
             and manifest['route'] == adoption['route']
             and manifest['source_map_sha256'] == producer_map_sha256(route['source_sha256'])
             and manifest['source_identity'] == route['source_identity']
             and manifest['producer'] == B.ref(producer_path)
             and manifest['qualification'] == adoption['qualification']
             and manifest['native'] == manifest['adoption'] == 'NOT_RUN',
             'CANDIDATE_GRAPH')
        images = manifest['retained_images']
        need(images == adoption['bundles'][variant.lower()]['retained_images']
             and set(images) == set(B.LEAVES), 'ADOPTED_IMAGE_JOIN')
        for row in images.values():
            hash_retained_image(row)
        validate_descriptor_names(variant, manifest.get('descriptors'))
        docs = {name: load_ref(ref, candidate / name)
                for name, ref in manifest['descriptors'].items()}
        need(all('native' not in doc and 'adoption' not in doc for doc in docs.values()),
             'UNSUPPORTED_DESCRIPTOR_NATIVE_ASSERTION')
        origin_binding = load_ref(manifest['origin_binding'], candidate / 'ORIGIN-BINDING.json')
        image_sources = {role: value for stage in stages.values()
                         for role, value in stage['selected'].items()}
        image_sources.update({role: {'image': row} for role, row in route['external_images'].items()})
        for role, leaf in [('driver', 'scripts/cec-lab'), ('scenario', 'scripts/cec-scenarios.py'),
                           ('artifact_helper', 'scripts/cec_artifacts.py')]:
            row = B.ref(R / leaf)
            need(row['sha256'] == route['source_sha256'][leaf], 'SCRIPT_ORIGIN_JOIN')
            image_sources[role] = {'image': row}
        bundle_sources = B.bundle_sources(image_sources, variant)
        need(origin_binding['schema'] == ('cec-w07-w08-origin-binding-v2'
             if route['schema'] == 'cec-w07-w08-successor-route-v2' else 'cec-w07-w08-origin-binding-v1')
             and (route['schema'] != 'cec-w07-w08-successor-route-v2' or origin_binding.get('source_view') == route['source_view'])
             and origin_binding['state'] == B.STATE and origin_binding['bundle'] == variant
             and origin_binding['source_commit'] == route['source_commit']
             and origin_binding['source_tree'] == route['source_tree']
             and origin_binding['source_identity'] == route['source_identity']
             and origin_binding['qualification'] == adoption['qualification']
             and origin_binding['stage_records'] == qualification['stage_records']
             and origin_binding['selected_cargo_artifacts'] == image_sources
             and origin_binding['bundle_image_origins'] == bundle_sources
             and origin_binding['closed_units'] == [row['closure'] for row in stages.values()]
             and origin_binding['compiler'] == stages['release']['tools']
             and origin_binding['actual_cargo_fresh_flags'] == {
                 name: row['fresh'] for name, row in stages.items()}
             and origin_binding['node_public'] == stages['node-public']['public']
             and origin_binding['example_public'] == stages['examples-public']['public']
             and origin_binding['python_public'] == {
                 name: stages[name]['public'] for name in (
                     (*B.W07_PUBLIC, 'python-namespace') if variant == 'W07'
                     else ('python-release', 'python-namespace'))}
             and origin_binding['native'] == 'NOT_RUN', 'ACTUAL_IMAGE_ORIGIN_BINDING')
        for role, value in bundle_sources.items():
            need(B.ref(value['image']['path']) == value['image']
                 and all(images[role][key] == value['image'][key] for key in ('sha256', 'bytes')),
                 'RETAINED_IMAGE_ACTUAL_ORIGIN')
        history = load_ref(manifest['source_disposition'], candidate / 'SOURCE-DISPOSITION.json')
        validate_origin_duplicate_claims(origin_binding, history, manifest['source_disposition'], route)
        need(history['source_commit'] == route['source_commit']
             and history['source_tree'] == route['source_tree']
             and history['committed_source_sha256'] == route['source_sha256']
             and history['operational_source_sha256'] == route['operational_source_sha256']
             and history['source_identity'] == route['source_identity']
             and history['changed_paths'] == []
             and history['production_sources_changed_by_overlay'] is False,
             'CLEAN_SOURCE_JOIN')
        for key, map_key in [('compiled_archive', 'source_sha256'),
                             ('operational_archive', 'operational_source_sha256')]:
            ref = history[key]
            raw = read_bytes(Path(ref['path']), ref['sha256'], 64 * 1024**2)
            need(len(raw) == ref['bytes'] and source_archive_map(raw) == route[map_key],
                 'EXACT_SOURCE_ARCHIVE')
        runtime = docs['runtime-build-freeze.candidate.json']
        network = docs['network-build-freeze.candidate.json']
        need(runtime['schema'] == 'cec-ironwood-smoke-build-freeze-v1'
             and network['schema'] == 'cec-concurrent-network-freeze-v2'
             and network['state'] == 'CANDIDATE_LOCAL_BUILD_INDEPENDENT_REVIEW_REQUIRED',
             'RUNTIME_NETWORK_CANDIDATE_STATE')
        profile = {name: route['source_sha256'][name] for name in B.PROFILE}
        need(runtime['source_files'] == network['source_sha256'] == route['operational_source_sha256']
             and runtime['source_commit'] == route['source_commit']
             and runtime['public_files'] == network['profile'] == profile
             and runtime['compiled_source_archive'] == history['compiled_archive']
             and runtime['operational_source_archive'] == history['operational_archive']
             and runtime['source_archive'] == history['compiled_archive']['path']
             and runtime['source_archive_sha256'] == history['compiled_archive']['sha256']
             and runtime['operational_source_disposition'] == manifest['source_disposition']
             and runtime['qualification'] == runtime['cargo_artifacts'] == manifest['origin_binding']
             and runtime['release_record'] == qualification['stage_records']['release']['path']
             and runtime['release_record_sha256'] == qualification['stage_records']['release']['sha256']
             and runtime['freeze_tool_sha256'] == adoption['producer']['sha256'],
             'RUNTIME_NETWORK_SOURCE_JOIN')
        python_stages = ((*B.W07_PUBLIC, 'python-namespace') if variant == 'W07'
                         else ('python-release', 'python-namespace'))
        expected_tests = {'node': stages['node-public']['public'],
            'examples': stages['examples-public']['public'],
            'python': {name: stages[name]['public'] for name in python_stages}}
        need(manifest.get('actual_test_results') == expected_tests,
             'CANDIDATE_ACTUAL_TEST_RESULTS')
        expected_native_inputs = expected_native_input_sha256(route, images)
        need(runtime.get('driver_sha256') == images['driver']['sha256']
             and runtime.get('native_input_sha256') == expected_native_inputs,
             'RUNTIME_NATIVE_INPUT_JOIN')
        roles = {'generator', 'node', 'wallet', 'engine', 'helper', 'engine_guard', 'driver'}
        need(set(network['binaries']) == roles, 'EXACT_NETWORK_ROLES')
        for role in roles:
            need(network['binaries'][role] == {k: images[role][k] for k in ('path', 'sha256')},
                 'NETWORK_IMAGE_JOIN')
        validate_runtime_binary_origins(runtime, images, bundle_sources)
        for kind in ('concurrent', 'sequential'):
            driver = docs[kind + '-driver-freeze.candidate.json']
            need(driver['schema'] == ('cec-concurrent-load-build-review-v2' if kind == 'concurrent'
                                     else 'cec-sequential-load-build-review-v1')
                 and driver['state'] == 'COMPONENT_PASS_NATIVE_NOT_RUN'
                 and driver['source_sha256'] == route['operational_source_sha256']
                 and driver['git_head'] == route['source_commit']
                 and driver['source_review_sha256'] == route['source_review']['sha256']
                 and driver['profile'] == profile
                 and driver['binaries'] == {'driver': images[kind + '_driver'],
                      'test_harness': images[kind + '_tests']}, 'DRIVER_JOIN')
        origin = stages['release']['selected']['production_node'] if variant == 'W07' else stages['node-no-run']['selected']['node']
        need(images['node']['sha256'] == origin['image']['sha256'], 'NODE_ROLE_ORIGIN')
        if variant == 'W08':
            node = docs['w08-node-build.candidate.json']
            need(node['schema'] == 'cec-w08-node-test-build-v1'
                 and node['state'] == 'CANDIDATE_LOCAL_BUILD_INDEPENDENT_REVIEW_REQUIRED'
                 and node['binary'] == images['node']
                 and node['cargo_artifact'] == origin['compiler_artifact']
                 and node['original_image'] == origin['image']
                 and node['source_commit'] == route['source_commit']
                 and node['source_sha256'] == route['operational_source_sha256']
                 and node['profile'] == profile
                 and node['test_entry'] == 'w08_gate::native_entry'
                 and node['runtime_context_schema'] == 'cec-w08-test-runtime-context-v1'
                 and node['gate_context_schema'] == 'cec-w08-node-gate-context-v1'
                 and node['contract_sha256'] == expected_w08_contract_sha256(
                     route['operational_source_sha256']),
                 'INSTRUMENTED_NODE_JOIN')
            node['state'] = 'REVIEWED_LOCAL_BUILD'
        network['state'] = 'REVIEWED_LOCAL_BUILD'
        readiness = {
            READINESS_STATE: ' W05 successor readiness only; native NOT_RUN.',
            W09_READINESS_STATE: ' W09 successor readiness only; native NOT_RUN.',
            W06_READINESS_STATE: ' W06 successor readiness only; native NOT_RUN.',
            N02_READINESS_STATE: ' N02 successor readiness only; native NOT_RUN.',
            RECOVERY_STATE: ' A4 successor recovery only; native NOT_RUN.',
            PRIVACY_STATE: ' One fixed A4 privacy memo case only; native NOT_RUN.',
            A5_MEASURED_STATE: ' future A5 measured campaign only; native NOT_RUN.',
        }.get(adoption['state'], ' two-smoke goal only; native NOT_RUN.')
        runtime['scope'] = variant + ' reviewed current-source build;' + readiness
        outputs.append((out, docs, manifest_ref, images))
    need(B.source_check(route) == source, 'SOURCE_DRIFT')
    BASE.mkdir(mode=0o700)
    for out, docs, manifest_ref, images in outputs:
        out.mkdir(mode=0o700)
        refs = {name.replace('.candidate.json', '.json'):
                write_new(out / name.replace('.candidate.json', '.json'), encoded(value))
                for name, value in docs.items()}
        write_new(out / 'PUBLICATION.json', encoded({
            'schema': 'cec-current-source-descriptor-publication-v1',
            'state': 'REVIEWED_DESCRIPTORS_NATIVE_NOT_RUN', 'candidate': manifest_ref,
            'source_commit': route['source_commit'], 'source_tree': route['source_tree'],
            'route': {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256},
            'qualification': adoption['qualification'],
            'actual_freeze': freeze_ref,
            'adoption': {'path': str(ADOPTION), 'sha256': ADOPTION_SHA256},
            'independent_artifact_review': review, 'descriptors': refs, 'images': images,
            'native': 'NOT_RUN', 'requirements_promoted': []}))
    need(B.source_check(route) == source, 'SOURCE_DRIFT')
    checked_zero_swap()
    print(json.dumps({'state': 'REVIEWED_DESCRIPTORS_NATIVE_NOT_RUN',
                      'outputs': [str(row[0]) for row in outputs]}))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        code = str(error)
        if not (code.isascii() and code.replace('_', '').isalnum() and len(code) <= 96):
            code = 'PUBLICATION_REFUSED'
        print(code, file=sys.stderr)
        raise SystemExit(1)
