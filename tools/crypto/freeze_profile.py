#!/usr/bin/env python3
"""Freeze Ironwood artifacts only after actual recorded native generation/export.

Run inside the RAM-only wrapper. Inputs are public offline artifacts. No private
witness input or network bootstrap bypass is supported. Historical artifacts
remain at the pre-migration Git checkpoint and in retained frozen runs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import os
import stat
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SUPPORT = ROOT.parent / 'cec-support'
EXPECTED = {
    'profile_name': 'CEC-IRONWOOD-V3',
    'profile_schema_version': 'cec-crypto-profile-v1',
    'lock_schema_version': 'cec-crypto-lock-v1',
    'bundle_selector': 'BundleVersion::ironwood_v3',
    'value_pool': 'Ironwood', 'protocol_version': 'V3', 'note_version': 'V3',
    'circuit_version': 'PostNu6_3', 'payment_flags': 7, 'genesis_flags': 6,
    'verification_key_fingerprint_method': 'sha256-cec-ironwood-vk-canonical-v1',
    'wire_revision': 0, 'tree_depth': 32, 'actions_per_payment': 2,
    'proof_length_bytes': 7264, 'header_bytes': 115,
    'payment_bytes': 9257, 'genesis_bytes': 9142,
}

CORE_VECTORS = {'genesis.bin', 'payment.bin', 'respend.bin', 'merge.bin',
                'duplicate-nullifier.bin', 'roundtrip.json'}
VECTOR_NAMES = CORE_VECTORS | {
    'header.bin', 'unsigned-body.bin', 'payment-preimage.bin', 'proof.bin',
    'spend-signatures.bin', 'binding-signature.bin', 'wallet-digest.bin',
    'transaction-id.bin', 'genesis-unsigned-body.bin', 'encoding.json',
}
NATIVE_SOURCES = {
    'crates/cec-crypto/src/lib.rs', 'crates/cec-crypto/src/anchor_hint.rs',
    'crates/cec-crypto/src/tests.rs', 'crates/cec-crypto/src/timings.rs',
    'crates/cec-crypto/Cargo.toml',
}
FACTS_SOURCES = (NATIVE_SOURCES - {'crates/cec-crypto/src/tests.rs'}) | {
    'crates/cec-crypto/examples/profile_facts.rs'}
RUNTIME_INPUTS = NATIVE_SOURCES | FACTS_SOURCES | {
    'Cargo.toml', 'Cargo.lock', '.cargo/config.toml', 'rust-toolchain.toml',
    'artifacts/crypto-profile.json', 'artifacts/crypto-lock.json',
    'artifacts/verification-key.bin',
} | {'artifacts/native-vectors/' + name for name in CORE_VECTORS}
EXPORT_HELPERS = {'tools/crypto/' + name for name in (
    'prepare_vk_exporter.py', 'vk_export_main.rs', 'vk_export_orchard.rs',
    'vk_export_halo2.rs', 'vk_export_domain.rs')}
ARCHIVES = [
    {'name': 'orchard', 'version': '0.15.5',
     'sha256': 'a3cb2b35534bba3c63fbf640dc6cd9dfd1ece2fae886cdab4ab1f1e380dd6ca1'},
    {'name': 'halo2_proofs', 'version': '0.3.5',
     'sha256': 'f5aca1c66059a919227dec97444a11a4350d2f9c820ca48690988f0aa0e81cbf'},
]
PATCHES = {
    'halo2_proofs-0.3.5/src/plonk.rs': 'tools/crypto/vk_export_halo2.rs',
    'halo2_proofs-0.3.5/src/poly/domain.rs': 'tools/crypto/vk_export_domain.rs',
    'orchard-0.15.5/src/circuit.rs': 'tools/crypto/vk_export_orchard.rs',
}
FILE_CAP = 16 * 1024 * 1024
PREPARED_TOTAL_CAP = 64 * 1024 * 1024


def require(ok, code):
    if not ok:
        raise ValueError(code)


def raw(path, cap=FILE_CAP):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        before = os.fstat(handle.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap,
                'QUALIFICATION_INPUT_BOUND')
        data = handle.read(before.st_size + 1)
        after = os.fstat(handle.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                and len(data) == before.st_size, 'QUALIFICATION_INPUT_CHANGED')
        return data


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    return sha_bytes(raw(path))


def binary_sha(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb', buffering=0) as handle:
        before = os.fstat(handle.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_mode & 0o111
                and 0 < before.st_size <= 512 * 1024 * 1024, 'BINARY_INPUT_BOUND')
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            part = handle.read(min(1024 * 1024, remaining))
            require(part, 'BINARY_INPUT_CHANGED')
            digest.update(part)
            remaining -= len(part)
        require(not handle.read(1), 'BINARY_INPUT_CHANGED')
        after = os.fstat(handle.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
                'BINARY_INPUT_CHANGED')
        return digest.hexdigest()


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'DUPLICATE_JSON_MEMBER')
        result[key] = value
    return result


def invalid_number(_value):
    raise ValueError('NONFINITE_JSON_NUMBER')


def decode(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique_pairs,
                      parse_constant=invalid_number)


def exact(value, fields):
    require(type(value) is dict and set(value) == set(fields), 'EXACT_MANIFEST_FIELDS')


def typed(value, expected):
    require(type(value) is type(expected) and value == expected, 'QUALIFICATION_VALUE_TYPE')


def digest_map(value, names):
    exact(value, names)
    require(all(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest)
                for digest in value.values()), 'DIGEST_MAP_ENCODING')


def current_map(value, names):
    digest_map(value, names)
    require(value == {name: sha(ROOT / name) for name in names},
            'QUALIFICATION_SOURCE_CHANGED')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def profile_hash(data):
    tag = b'PROFILE'
    encoded = b'CEC\0' + len(tag).to_bytes(2, 'little') + tag
    encoded += (1).to_bytes(2, 'little') + len(data).to_bytes(8, 'little') + data
    return sha_bytes(encoded)


def evidence(path):
    path = path.resolve(strict=True)
    require(path.is_relative_to((SUPPORT / 'evidence').resolve()), 'EVIDENCE_PATH')
    record_bytes = raw(path)
    record = decode(record_bytes)
    require(record.get('state') == 'TERMINAL' and type(record.get('exit_code')) is int
            and record['exit_code'] == 0 and record.get('timed_out') is False,
            'SUCCESSFUL_TERMINAL_EVIDENCE_REQUIRED')
    require(type(record.get('command')) is list and record['command']
            and all(type(x) is str for x in record['command']), 'COMMAND_EVIDENCE_REQUIRED')
    log_bytes = raw(path.with_suffix('.log'))
    require(sha_bytes(log_bytes) == record['log_sha256'], 'QUALIFICATION_LOG_CHANGED')
    text = log_bytes.decode('utf-8')
    objects = []
    for line in text.splitlines():
        if line.startswith('{'):
            value = decode(line.encode())
            if type(value) is dict:
                objects.append(value)
    swaps = [x for x in objects if x.get('schema') == 'cec-zero-swap-command-v1']
    require(len(swaps) == 2 and [x.get('stage') for x in swaps] == ['before', 'after'],
            'ZERO_SWAP_BRACKETS_REQUIRED')
    for item in swaps:
        obs = item['swap']
        exact(obs, {'max_bytes', 'current_bytes', 'peak_bytes', 'events'})
        typed(obs['max_bytes'], 0)
        typed(obs['current_bytes'], 0)
        if obs['peak_bytes'] is not None:
            typed(obs['peak_bytes'], 0)
        exact(obs['events'], {'high', 'max', 'fail'})
        for count in obs['events'].values():
            typed(count, 0)
    typed(swaps[-1].get('exit_code'), 0)
    return record, text, objects, sha_bytes(record_bytes)


def one_record(checked, schema):
    matches = [x for x in checked[2] if x.get('schema') == schema]
    require(len(matches) == 1, 'ONE_QUALIFICATION_MANIFEST_REQUIRED')
    return matches[0]


def source_and_binary(value, source_names, binary):
    current_map(value['crypto_source_sha256'], source_names)
    typed(value['cargo_lock_sha256'], sha(ROOT / 'Cargo.lock'))
    typed(value['executable_sha256'], binary_sha(binary))


def prepared_manifest(path, result, preparation):
    path = path.resolve(strict=True)
    require(path.name == 'source-manifest.json' and
            path.is_relative_to((ROOT / '.local').resolve()), 'PREPARED_SOURCE_PATH')
    manifest_bytes = raw(path)
    manifest = decode(manifest_bytes)
    exact(manifest, {'schema', 'profile_name', 'archives', 'patches',
                    'runtime_inputs_sha256', 'helper_source_sha256',
                    'prepared_file_sha256', 'cargo_lock_sha256'})
    typed(manifest['schema'], 'cec-ironwood-vk-exporter-source-v1')
    typed(manifest['profile_name'], EXPECTED['profile_name'])
    require(canonical(manifest['archives']) == canonical(ARCHIVES), 'AUTHENTICATED_ARCHIVES')
    current_map(manifest['runtime_inputs_sha256'], RUNTIME_INPUTS)
    current_map(manifest['helper_source_sha256'], EXPORT_HELPERS)
    typed(manifest['cargo_lock_sha256'],
          sha(ROOT / 'artifacts/crypto-tooling-locks/vk-exporter.Cargo.lock'))
    prepared = manifest['prepared_file_sha256']
    require(type(prepared) is dict and 0 < len(prepared) <= 512, 'PREPARED_SOURCE_COUNT')
    digest_map(prepared, prepared)
    for name in prepared:
        require(name and '\\' not in name and not name.startswith('/')
                and all(part not in ('', '.', '..') for part in name.split('/'))
                and name != 'source-manifest.json' and name.split('/')[0] != 'target',
                'PREPARED_SOURCE_NAME')
    found = set()
    total = 0
    for base, dirs, files in os.walk(path.parent, followlinks=False):
        require(not any((Path(base) / name).is_symlink() for name in dirs), 'PREPARED_SOURCE_SYMLINK')
        if Path(base) == path.parent:
            dirs[:] = [name for name in dirs if name != 'target']
        for name in files:
            relative = (Path(base) / name).relative_to(path.parent).as_posix()
            if relative == 'source-manifest.json':
                continue
            require(relative in prepared, 'UNDECLARED_PREPARED_SOURCE')
            data = raw(Path(base) / name, min(FILE_CAP, PREPARED_TOTAL_CAP - total))
            total += len(data)
            require(sha_bytes(data) == prepared[relative], 'PREPARED_SOURCE_CHANGED')
            found.add(relative)
    require(found == set(prepared), 'MISSING_PREPARED_SOURCE')
    required_files = {'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'src/source_bindings.rs'} | set(PATCHES)
    require(required_files <= set(prepared), 'REQUIRED_PREPARED_SOURCE')
    typed(prepared['Cargo.lock'], manifest['cargo_lock_sha256'])
    typed(prepared['src/main.rs'], manifest['helper_source_sha256']['tools/crypto/vk_export_main.rs'])
    for archive in ARCHIVES:
        typed(prepared[f"{archive['name']}-{archive['version']}.crate"], archive['sha256'])
    require(type(manifest['patches']) is list and len(manifest['patches']) == len(PATCHES),
            'EXACT_APPEND_MANIFEST')
    seen = set()
    for patch in manifest['patches']:
        exact(patch, {'target', 'original_sha256', 'helper', 'append_sha256', 'result_sha256'})
        target = patch['target']
        require(type(target) is str and target in PATCHES and target not in seen, 'APPEND_TARGET')
        seen.add(target)
        typed(patch['helper'], PATCHES[target])
        typed(patch['append_sha256'], manifest['helper_source_sha256'][PATCHES[target]])
        typed(patch['result_sha256'], prepared[target])
        require(type(patch['original_sha256']) is str
                and re.fullmatch('[0-9a-f]{64}', patch['original_sha256']), 'APPEND_ORIGINAL')
    exact(preparation, {'schema', 'source_manifest_sha256', 'prepared_files', 'preparer_sha256'})
    typed(preparation['source_manifest_sha256'], sha_bytes(manifest_bytes))
    typed(preparation['prepared_files'], len(prepared))
    typed(preparation['preparer_sha256'], manifest['helper_source_sha256']['tools/crypto/prepare_vk_exporter.py'])
    typed(result['source_manifest_sha256'], sha_bytes(manifest_bytes))
    typed(result['exporter_cargo_lock_sha256'], manifest['cargo_lock_sha256'])
    typed(result['compiled_inputs_verified'], True)
    typed(result['prepared_files'], len(prepared))
    typed(result['runtime_inputs'], len(RUNTIME_INPUTS))
    return manifest, sha_bytes(manifest_bytes)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('facts', 'vectors', 'key', 'exporter-source', 'compatibility-report',
                 'native-record', 'export-record', 'facts-record', 'encoding-record',
                 'native-binary', 'facts-binary', 'exporter-binary', 'exporter-prepare-record'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    facts = decode(raw(args.facts))
    facts_fields = set(EXPECTED) | {'schema', 'native_empty_root_hex', 'executable_sha256',
                                  'cargo_lock_sha256', 'crypto_source_sha256'}
    exact(facts, facts_fields)
    typed(facts['schema'], 'cec-native-profile-facts-v1')
    for name, value in EXPECTED.items():
        typed(facts[name], value)
    require(type(facts['native_empty_root_hex']) is str
            and re.fullmatch('[0-9a-f]{64}', facts['native_empty_root_hex']), 'NATIVE_ROOT_ENCODING')
    source_and_binary(facts, FACTS_SOURCES, args.facts_binary)
    report = args.compatibility_report.resolve(strict=True)
    require(report.parent == (SUPPORT / 'reports').resolve() and re.fullmatch(
            r'P0-ironwood-crypto-[a-zA-Z0-9_-]+\.md', report.name), 'IRONWOOD_REPORT_REQUIRED')
    records = {
        'native_vectors': args.native_record, 'key_export': args.export_record,
        'profile_facts': args.facts_record, 'independent_encoding': args.encoding_record,
    }
    checked = {name: evidence(path) for name, path in records.items()}
    preparation_evidence = evidence(args.exporter_prepare_record)
    native_log = checked['native_vectors'][1]
    require(re.search(r'test result: ok\. 1 passed; 0 failed;', native_log)
            and 'tests::native_genesis_payment_respend_and_negative_matrix' in native_log,
            'EXACT_NATIVE_MATRIX_PASS_REQUIRED')
    observed_facts = one_record(checked['profile_facts'], 'cec-native-profile-facts-v1')
    require(canonical(facts) == canonical(observed_facts), 'ACTUAL_FACTS_OUTPUT_MISMATCH')
    vectors = args.vectors.resolve(strict=True)
    require({entry.name for entry in vectors.iterdir()} == VECTOR_NAMES, 'EXACT_PUBLIC_VECTOR_ALLOWLIST')
    vector_bytes = {name: raw(vectors / name, 1024 * 1024) for name in VECTOR_NAMES}
    vector_hashes = {name: sha_bytes(data) for name, data in sorted(vector_bytes.items())}
    core_hashes = {name: vector_hashes[name] for name in CORE_VECTORS}
    generation = one_record(checked['native_vectors'], 'cec-native-vector-generation-v1')
    exact(generation, {'schema', 'profile_name', 'vector_sha256', 'executable_sha256',
                       'cargo_lock_sha256', 'crypto_source_sha256', 'negative_checks'})
    typed(generation['profile_name'], EXPECTED['profile_name'])
    source_and_binary(generation, NATIVE_SOURCES, args.native_binary)
    digest_map(generation['vector_sha256'], CORE_VECTORS)
    require(generation['vector_sha256'] == core_hashes, 'ACTUAL_GENERATED_VECTORS_CHANGED')
    roundtrip = decode(vector_bytes['roundtrip.json'])
    require(type(generation['negative_checks']) is int and generation['negative_checks'] > 0,
            'NATIVE_NEGATIVE_CENSUS')
    typed(roundtrip['negative_checks'], generation['negative_checks'])
    typed(roundtrip['native_duplicate_proof_and_auth_valid'], True)
    typed(roundtrip['native_v3_note_decryption'], True)
    encoded = one_record(checked['independent_encoding'], 'cec-native-vector-encoding-v1')
    exact(encoded, {'schema', 'status', 'profile_name', 'payment_flags', 'genesis_flags',
                    'checker_sha256', 'vector_sha256'})
    for name, value in {'status': 'PASS', 'profile_name': EXPECTED['profile_name'],
                        'payment_flags': 7, 'genesis_flags': 6}.items():
        typed(encoded[name], value)
    typed(encoded['checker_sha256'], sha(ROOT / 'tools/crypto/verify_public_vectors.py'))
    digest_map(encoded['vector_sha256'], VECTOR_NAMES)
    require(encoded['vector_sha256'] == vector_hashes, 'ACTUAL_CHECKED_VECTOR_SLICES_CHANGED')
    key_bytes = raw(args.key)
    key_sha = sha_bytes(key_bytes)
    result = one_record(checked['key_export'], 'cec-native-vk-export-v1')
    exact(result, {'schema', 'method', 'sha256', 'bytes', 'runtime_vectors_verified',
                   'circuit', 'bundle_selector', 'profile_name', 'value_pool', 'note_version',
                   'public_vector_sha256', 'source_manifest_sha256', 'exporter_cargo_lock_sha256',
                   'executable_sha256', 'compiled_inputs_verified', 'prepared_files', 'runtime_inputs'})
    for name, value in {
            'method': EXPECTED['verification_key_fingerprint_method'], 'sha256': key_sha,
            'bytes': len(key_bytes), 'runtime_vectors_verified': 4,
            'circuit': EXPECTED['circuit_version'], 'bundle_selector': EXPECTED['bundle_selector'],
            'profile_name': EXPECTED['profile_name'], 'value_pool': 'Ironwood', 'note_version': 'V3',
            'executable_sha256': binary_sha(args.exporter_binary)}.items():
        typed(result[name], value)
    digest_map(result['public_vector_sha256'], CORE_VECTORS)
    require(result['public_vector_sha256'] == core_hashes, 'EXPORT_VERIFIED_VECTORS_CHANGED')
    require(key_bytes.startswith(b'CEC-IRONWOOD-V3-VK-v1\0'), 'KEY_PROFILE_ENCODING')
    exporter_manifest, exporter_manifest_sha = prepared_manifest(
        args.exporter_source, result,
        one_record(preparation_evidence, 'cec-ironwood-vk-preparation-v1'))
    # Source/record hashes are retained separately from the four qualification
    # classes. Preparation is not falsely described as a Rust build or proof.
    qualification_binaries = {
        'native_vectors': generation['executable_sha256'],
        'profile_facts': facts['executable_sha256'],
        'key_export': result['executable_sha256'],
    }

    lock_bytes = raw(ROOT / 'Cargo.lock')
    lock = tomllib.loads(lock_bytes.decode('utf-8'))
    meta = json.loads(subprocess.check_output([
        'cargo', 'metadata', '--locked', '--offline', '--format-version', '1',
        '--filter-platform', 'x86_64-unknown-linux-gnu'], cwd=ROOT))
    packages = {x['id']: x for x in meta['packages']}
    nodes = {x['id']: x for x in meta['resolve']['nodes']}
    crypto_names = {'orchard', 'halo2_proofs', 'halo2_gadgets', 'pasta_curves',
                    'reddsa', 'zcash_note_encryption', 'incrementalmerkletree', 'ed25519-dalek'}
    ids = {x['id'] for x in meta['packages'] if x['name'] in {'cec-core', 'cec-crypto'}}
    frontier = list(ids)
    while frontier:
        for edge in nodes[frontier.pop()]['deps']:
            if any(k['kind'] in (None, 'normal', 'build') for k in edge['dep_kinds']) and edge['pkg'] not in ids:
                ids.add(edge['pkg'])
                frontier.append(edge['pkg'])
    versions = {(packages[i]['name'], packages[i]['version']) for i in ids}
    critical = sorted([dict(name=x['name'], version=x['version'], checksum_or_commit=x['checksum'])
                       for x in lock['package'] if x['name'] in crypto_names
                       and (x['name'], x['version']) in versions],
                      key=lambda x: (x['name'], x['version'], x['checksum_or_commit']))
    if len(critical) != len(crypto_names):
        raise ValueError('Review duplicate or missing runtime cryptography')
    features = sorted(f"{packages[n['id']]['name']}@{packages[n['id']]['version']}/{f}"
                      for n in meta['resolve']['nodes'] if n['id'] in ids
                      and packages[n['id']]['name'] in crypto_names for f in n['features'])
    if any('/test-dependencies' in f or '/unstable-' in f or '/legacy_compatibility' in f
           or ('/batch' in f and f.startswith('ed25519-dalek')) for f in features):
        raise ValueError('Unexpected reference crypto feature')
    fingerprint = {'method': EXPECTED['verification_key_fingerprint_method'], 'value_hex': key_sha}
    profile = {k: facts[k] for k in ('profile_name', 'protocol_version', 'circuit_version',
               'value_pool', 'note_version', 'bundle_selector', 'payment_flags', 'genesis_flags',
               'tree_depth', 'actions_per_payment', 'wire_revision', 'native_empty_root_hex', 'proof_length_bytes')}
    profile.update(schema_version=EXPECTED['profile_schema_version'], proof_system='halo2-ipa-pasta',
                   spend_authorization='RedPallas', validator_signature='Ed25519-strict-individual',
                   verification_key_fingerprint=fingerprint, consensus_crypto_dependencies=critical,
                   crypto_features=features)
    profile_bytes = canonical(profile)
    toolchain = subprocess.check_output(['rustc', '--version', '--verbose'], cwd=ROOT, text=True).strip()
    evidence_hashes = {name: item[3] for name, item in checked.items()}
    required = {k: facts[k] for k in ('profile_name', 'protocol_version', 'circuit_version',
                'value_pool', 'note_version', 'bundle_selector', 'payment_flags', 'genesis_flags',
                'proof_length_bytes', 'native_empty_root_hex')}
    required.update(schema_version=EXPECTED['lock_schema_version'], status='VERIFIED_LOCAL',
                    validator_signature='Ed25519-strict-individual', rust_toolchain=toolchain,
                    cargo_lock_sha256=sha(ROOT / 'Cargo.lock'), verification_key_fingerprint=fingerprint,
                    dependencies=[dict(x, source=next(p['source'] for p in lock['package']
                                  if p['name'] == x['name'] and p['version'] == x['version'])) for x in critical],
                    enabled_features=features, compatibility_report_path=str(report.relative_to(ROOT.parent)),
                    compatibility_report_sha256=sha(report), positive_vector_sha256=vector_hashes['payment.bin'],
                    negative_vector_sha256=vector_hashes['duplicate-nullifier.bin'],
                    qualification_evidence_sha256=evidence_hashes)
    # Validate the exact derived schema before replacing any public build artifact.
    from jsonschema import Draft202012Validator
    art = ROOT / 'artifacts'
    schema = json.loads((art / 'schemas/crypto-lock-v1.schema.json').read_text())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(required)
    provenance = {
        'schema_version': 'cec-crypto-provenance-v1', 'profile_id_hex': profile_hash(profile_bytes),
        'cargo_lock_sha256': required['cargo_lock_sha256'], 'rust_toolchain': toolchain,
        'circuit_selector': 'BundleVersion::ironwood_v3().circuit_version() == PostNu6_3',
        'bundle_selector': EXPECTED['bundle_selector'], 'note_version': 'V3',
        'proof_length_bytes': facts['proof_length_bytes'], 'tree_depth': 32, 'wire_adapter_revision': 0,
        'verification_key_fingerprint': fingerprint, 'verification_key_encoding_bytes': len(key_bytes),
        'crypto_packages': critical, 'crypto_features': features, 'public_vector_sha256': vector_hashes,
        'exporter_source_manifest': exporter_manifest,
        'exporter_source_manifest_sha256': exporter_manifest_sha,
        'exporter_preparation_evidence_sha256': preparation_evidence[3],
        'exporter_preparation_evidence_path': str(args.exporter_prepare_record.resolve().relative_to(ROOT.parent)),
        'qualification_executable_sha256': qualification_binaries,
        'exporter_helpers': {p.name: sha(p) for p in sorted((ROOT / 'tools/crypto').glob('vk_export_*.rs'))},
        'runtime_dependencies_unmodified': True, 'consensus_dependency_roots': ['cec-core', 'cec-crypto'],
        'tooling_lock_sha256': {p.name: sha(p) for p in sorted((art / 'crypto-tooling-locks').glob('*'))},
        'reproduction_script_sha256': {p.name: sha(p) for p in sorted((ROOT / 'tools/crypto').glob('*.py'))},
        'qualification_evidence_sha256': evidence_hashes,
        'qualification_evidence_paths': {k: str(v.resolve().relative_to(ROOT.parent)) for k, v in records.items()},
        'compatibility_report_path': required['compatibility_report_path'],
        'compatibility_report_sha256': sha(report),
        'schema_provenance_sha256': sha(art / 'schemas/ironwood-provenance.json'),
        'qualification_scope': 'Actual native generation, four-vector additive export equivalence and encoding; full A0-A5 gates tracked separately.',
    }
    # Public outputs only. An interrupted freeze leaves mismatched artifacts and
    # therefore fail-closed startup. No node runs during offline generation.
    # Persist exactly the snapshotted bytes whose hashes all three stages joined.
    current_map(generation['crypto_source_sha256'], NATIVE_SOURCES)
    current_map(facts['crypto_source_sha256'], FACTS_SOURCES)
    current_map(exporter_manifest['runtime_inputs_sha256'], RUNTIME_INPUTS)
    current_map(exporter_manifest['helper_source_sha256'], EXPORT_HELPERS)
    typed(sha(ROOT / 'tools/crypto/verify_public_vectors.py'), encoded['checker_sha256'])
    for name, path in records.items():
        typed(sha(path), evidence_hashes[name])
        typed(sha(path.resolve().with_suffix('.log')), checked[name][0]['log_sha256'])
    typed(sha(args.exporter_prepare_record), preparation_evidence[3])
    typed(sha(args.exporter_prepare_record.resolve().with_suffix('.log')),
          preparation_evidence[0]['log_sha256'])
    require(raw(ROOT / 'Cargo.lock') == lock_bytes, 'CARGO_LOCK_CHANGED')
    for name in sorted(VECTOR_NAMES):
        (art / 'native-vectors' / name).write_bytes(vector_bytes[name])
    (art / 'verification-key.bin').write_bytes(key_bytes)
    (art / 'native-facts.json').write_text(json.dumps(facts, sort_keys=True, indent=2) + '\n')
    (art / 'crypto-profile.json').write_bytes(profile_bytes)
    (art / 'crypto-provenance.json').write_text(json.dumps(provenance, sort_keys=True, indent=2) + '\n')
    (art / 'crypto-lock.json').write_text(json.dumps(required, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'profile_id_hex': provenance['profile_id_hex'],
                      'cargo_lock_sha256': required['cargo_lock_sha256'], 'fingerprint': fingerprint,
                      'qualification_evidence_sha256': evidence_hashes}))


if __name__ == '__main__':
    main()
