#!/usr/bin/env python3
"""Audit a baseline-to-swap workspace lock and optionally rebind only its SHA.

No verifier/profile/key/vector change, dependency resolution, build, or network
operation is performed. Baseline metadata uses original manifests with inert
Rust target stubs; Cargo metadata never compiles those stubs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd)


def git_file(ref, path):
    return command(['git', 'show', f'{ref}:{path}'])


def package_key(package):
    return (package['name'], package['version'], package.get('source'))


def metadata(cwd):
    return json.loads(command(['cargo', 'metadata', '--locked', '--offline',
        '--format-version', '1', '--filter-platform', 'x86_64-unknown-linux-gnu'], cwd))


def closure(meta):
    packages = {p['id']: p for p in meta['packages']}
    nodes = {n['id']: n for n in meta['resolve']['nodes']}
    ids = {p['id'] for p in meta['packages'] if p['name'] in ('cec-core', 'cec-crypto')}
    assert len(ids) == 2, 'CONSENSUS_ROOTS'
    todo = list(ids)
    while todo:
        for edge in nodes[todo.pop()]['deps']:
            if any(k['kind'] in (None, 'normal', 'build') for k in edge['dep_kinds']):
                if edge['pkg'] not in ids:
                    ids.add(edge['pkg'])
                    todo.append(edge['pkg'])
    graph = {}
    for ident in ids:
        graph[package_key(packages[ident])] = {
            'features': sorted(nodes[ident]['features']),
            'dependencies': sorted((package_key(packages[e['pkg']]) for e in nodes[ident]['deps']
                if e['pkg'] in ids and any(k['kind'] in (None, 'normal', 'build') for k in e['dep_kinds'])), key=repr),
        }
    return graph


def digest_graph(graph):
    records = sorted(([key, value] for key, value in graph.items()), key=repr)
    return sha(json.dumps(records, sort_keys=True, separators=(',', ':')).encode())


def validate_binding(artifact, artifact_bytes, baseline_sha, current_sha,
        baseline_ref, previous_audit):
    """Accept a prior binding only through its retained, exact audit identity."""
    if previous_audit is None:
        assert artifact['cargo_lock_sha256'] in (baseline_sha, current_sha), 'UNKNOWN_BINDING'
        return None
    previous_bytes = previous_audit.read_bytes()
    previous = json.loads(previous_bytes)
    assert previous['schema'] == 'cec-swap-workspace-profile-rebinding-v1', 'PREVIOUS_AUDIT_SCHEMA'
    assert previous['status'] == 'PASS_BOUND', 'PREVIOUS_AUDIT_NOT_BOUND'
    assert previous['crypto_lock_sha256'] == sha(artifact_bytes), 'PREVIOUS_ARTIFACT_CHANGED'
    assert previous['current_lock_sha256'] == artifact['cargo_lock_sha256'], 'PREVIOUS_LOCK_BINDING'
    assert previous['baseline_ref'] == baseline_ref, 'PREVIOUS_BASELINE_REF'
    assert previous['baseline_lock_sha256'] == baseline_sha, 'PREVIOUS_BASELINE_LOCK'
    return dict(path=str(previous_audit.resolve()), sha256=sha(previous_bytes),
        current_lock_sha256=previous['current_lock_sha256'],
        crypto_lock_sha256=previous['crypto_lock_sha256'])


def run(args):
    old_bytes = args.baseline_lock.read_bytes()
    current_bytes = (ROOT / 'Cargo.lock').read_bytes()
    assert sha(current_bytes) == args.expected_lock_sha256, 'CURRENT_LOCK_CHANGED'
    baseline_lock = json.loads(git_file(args.baseline_ref, 'artifacts/crypto-lock.json'))
    assert baseline_lock['cargo_lock_sha256'] == sha(old_bytes), 'BASELINE_LOCK_BINDING'
    lock_path = ROOT / 'artifacts/crypto-lock.json'
    artifact_before = lock_path.read_bytes()
    artifact = json.loads(artifact_before)
    assert {k:v for k,v in artifact.items() if k != 'cargo_lock_sha256'} == {
        k:v for k,v in baseline_lock.items() if k != 'cargo_lock_sha256'}, 'ARTIFACT_FIELDS_CHANGED'
    previous_binding = validate_binding(artifact, artifact_before, sha(old_bytes),
        sha(current_bytes), args.baseline_ref, args.previous_audit)
    assert not (args.audit_dir / 'audit.json').exists(), 'AUDIT_ALREADY_EXISTS'
    if args.previous_audit is not None:
        assert args.previous_audit.resolve() != (args.audit_dir / 'audit.json').resolve(), 'PREVIOUS_AUDIT_OVERWRITE'

    names = command(['git', 'ls-tree', '-r', '--name-only', args.baseline_ref]).decode().splitlines()
    protected = ['artifacts/crypto-profile.json', 'artifacts/verification-key.bin'] + [
        name for name in names if name.startswith('artifacts/native-vectors/')]
    protected_hashes = {}
    for path in protected:
        before = git_file(args.baseline_ref, path)
        now = (ROOT / path).read_bytes()
        assert before == now, 'PROFILE_VK_KAT_CHANGED:' + path
        protected_hashes[path] = sha(now)

    args.audit_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(args.audit_dir, 0o700)
    base_dir = args.audit_dir / 'baseline-metadata'
    base_dir.mkdir(exist_ok=True)
    # Metadata needs manifests and target existence, not compiled source. Use
    # historical public manifests and original Rust target paths only.
    manifests = ['Cargo.toml'] + [p for p in names if p.startswith('crates/')
        and p.count('/') == 2 and p.endswith('/Cargo.toml')]
    for path in manifests:
        target = base_dir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git_file(args.baseline_ref, path))
    for path in names:
        if path.startswith('crates/') and path.endswith('.rs'):
            target = base_dir / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('// Metadata-only target stub; never compile.\n')
    (base_dir / 'Cargo.lock').write_bytes(old_bytes)
    old_meta = metadata(base_dir)
    assert (base_dir / 'Cargo.lock').read_bytes() == old_bytes, 'BASELINE_RESOLUTION_CHANGED'
    manifests_before = {p.relative_to(ROOT).as_posix():sha(p.read_bytes())
        for p in [ROOT / 'Cargo.toml', *(ROOT / 'crates').glob('*/Cargo.toml')]}
    current_meta = metadata(ROOT)
    assert manifests_before == {p.relative_to(ROOT).as_posix():sha(p.read_bytes())
        for p in [ROOT / 'Cargo.toml', *(ROOT / 'crates').glob('*/Cargo.toml')]}, 'MANIFESTS_CHANGED'
    assert (ROOT / 'Cargo.lock').read_bytes() == current_bytes, 'CURRENT_LOCK_CHANGED'
    old_graph, current_graph = closure(old_meta), closure(current_meta)
    assert old_graph == current_graph, 'CONSENSUS_CLOSURE_OR_FEATURES_CHANGED'
    old_packages = {package_key(p):p for p in tomllib.loads(old_bytes.decode())['package']}
    current_packages = {package_key(p):p for p in tomllib.loads(current_bytes.decode())['package']}
    for key in old_graph:
        assert old_packages[key] == current_packages[key], 'CONSENSUS_PACKAGE_CHANGED:' + repr(key)
    # No removed/changed external package is hidden by the narrower roots.
    for key,p in old_packages.items():
        if p.get('source'):
            assert current_packages.get(key) == p, 'EXISTING_EXTERNAL_PACKAGE_CHANGED:' + repr(key)
    crypto_names = {d['name'] for d in artifact['dependencies']}
    actual_features = sorted(f'{name}@{version}/{f}' for (name,version,_),info in current_graph.items()
        if name in crypto_names for f in info['features'])
    assert actual_features == artifact['enabled_features'], 'CRYPTO_FEATURES_CHANGED'
    for expected in artifact['dependencies']:
        key = (expected['name'],expected['version'],expected['source'])
        assert key in current_graph, 'CRYPTO_ROOT_PACKAGE_MISSING'
        assert current_packages[key]['checksum'] == expected['checksum_or_commit'], 'CRYPTO_CHECKSUM_CHANGED'

    result = dict(schema='cec-swap-workspace-profile-rebinding-v1', status='PASS_AUDIT',
        baseline_ref=args.baseline_ref, baseline_lock_sha256=sha(old_bytes),
        current_lock_sha256=sha(current_bytes), baseline_packages=len(old_packages),
        current_packages=len(current_packages), consensus_closure_packages=len(current_graph),
        consensus_graph_and_features_sha256=digest_graph(current_graph),
        existing_external_packages_unchanged=True, consensus_closure_and_features_unchanged=True,
        protected_artifacts_sha256=protected_hashes, crypto_features=actual_features,
        current_manifest_sha256=manifests_before,
        added_packages=sorted([list(k) for k in current_packages.keys()-old_packages.keys()], key=repr),
        modified_existing_local_packages=sorted([list(k) for k,p in old_packages.items()
            if not p.get('source') and current_packages.get(k)!=p], key=repr))
    if previous_binding is not None:
        result['previous_binding_audit'] = previous_binding
    if args.apply:
        assert lock_path.read_bytes() == artifact_before, 'ARTIFACT_CHANGED'
        assert (ROOT / 'Cargo.lock').read_bytes() == current_bytes, 'CURRENT_LOCK_CHANGED'
        artifact['cargo_lock_sha256'] = sha(current_bytes)
        # Preserve the exact reviewed layout; replace only the single old digest.
        old_digest = json.loads(artifact_before)['cargo_lock_sha256']
        assert artifact_before.count(old_digest.encode()) == 1, 'AMBIGUOUS_ARTIFACT_DIGEST'
        replacement = artifact_before.replace(old_digest.encode(), sha(current_bytes).encode())
        assert json.loads(replacement) == artifact, 'NARROW_REBINDING'
        lock_path.write_bytes(replacement)
        result['status'] = 'PASS_BOUND'
    result['crypto_lock_sha256'] = sha(lock_path.read_bytes())
    output = args.audit_dir / 'audit.json'
    output.write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    os.chmod(output, 0o600)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-lock', required=True, type=Path)
    parser.add_argument('--baseline-ref', required=True)
    parser.add_argument('--expected-lock-sha256', required=True)
    parser.add_argument('--audit-dir', required=True, type=Path)
    parser.add_argument('--previous-audit', type=Path, help='Retained PASS_BOUND audit matching the current artifact and original baseline')
    parser.add_argument('--apply', action='store_true', help='Replace only artifact cargo_lock_sha256 after successful audit')
    run(parser.parse_args())
