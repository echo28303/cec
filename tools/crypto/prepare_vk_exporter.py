#!/usr/bin/env python3
"""Prepare a fresh, source-bound additive Ironwood VK exporter offline.

No cache or runtime dependency edits. Building/running is a separate operation.
The generated compile-time bindings reject preparation/build source drift.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile
from source_inputs import RUNTIME_INPUTS, EXPORT_HELPERS, check_crypto_source_census

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'cec-ironwood-vk-exporter-source-v1'
SOURCES = {
    'orchard': ('0.16.0', '4ae7ceb7b5387bd76cf3c0712f57708795c925cecf097036cedb60b5c3706e8f'),
    'halo2_proofs': ('0.4.0', 'f5af2a9457f494f862cd07b81c2e98a19f50b06a2057b7569450d7c26b167d1c'),
}
FILE_CAP = 16 * 1024 * 1024
TOTAL_CAP = 64 * 1024 * 1024
FILE_COUNT_CAP = 512


def raw(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= FILE_CAP:
            raise ValueError('PREPARATION_INPUT_BOUND')
        data = handle.read(before.st_size + 1)
        after = os.fstat(handle.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or len(data) != before.st_size:
            raise ValueError('PREPARATION_INPUT_CHANGED')
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_new(path, data):
    with path.open('xb') as handle:
        handle.write(data)


def census(directory):
    files = []
    for base, dirs, names in os.walk(directory, followlinks=False):
        if any((Path(base) / name).is_symlink() for name in dirs):
            raise ValueError('PREPARATION_SYMLINK')
        for name in names:
            files.append((Path(base) / name).relative_to(directory).as_posix())
            if len(files) > FILE_COUNT_CAP:
                raise ValueError('PREPARATION_FILE_COUNT')
    return sorted(files)


def bindings(function, entries):
    lines = [f'fn {function}() -> std::collections::BTreeMap<String, String> {{',
             '    let mut out = std::collections::BTreeMap::new();']
    for label, path in entries:
        lines.append('    out.insert(' + json.dumps(label) + '.to_owned(), '
                     'hex::encode(Sha256::digest(include_bytes!(' + json.dumps(str(path)) + '))));')
    return '\n'.join(lines + ['    out', '}']) + '\n'


def cargo_manifest(out):
    """The same manifest is used for offline tooling-lock renewal and preparation."""
    manifest = '''[package]
name = "cec-vk-exporter"
version = "0.1.0"
edition = "2024"
[workspace]
[dependencies]
cec-crypto = { path = CEC_CRYPTO_PATH }
orchard = { version = "=0.16.0", default-features = false, features = ["circuit", "std", "multicore", "verifier-fingerprint"] }
sha2 = "=0.10.9"
hex = "=0.4.3"
serde_json = "=1.0.145"
[patch.crates-io]
orchard = { path = "orchard-0.16.0" }
halo2_proofs = { path = "halo2_proofs-0.4.0" }
'''.replace('CEC_CRYPTO_PATH', json.dumps(os.path.relpath(ROOT / 'crates/cec-crypto', out)))
    return manifest.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='.local/ironwood-v3-vk-exporter-02')
    out = (ROOT / parser.parse_args().output).resolve()
    local = (ROOT / '.local').resolve()
    if not out.is_relative_to(local) or out == local or out.exists():
        raise ValueError('FRESH_PROJECT_LOCAL_TARGET_REQUIRED')
    check_crypto_source_census(ROOT)
    os.umask(0o077)
    runtime = {name: digest(raw(ROOT / name)) for name in RUNTIME_INPUTS}
    helpers = {name: digest(raw(ROOT / name)) for name in sorted(EXPORT_HELPERS)}
    lock_bytes = raw(ROOT / 'artifacts/crypto-tooling-locks/vk-exporter.Cargo.lock')
    out.mkdir(parents=True)
    records = []
    for name, (version, expected) in SOURCES.items():
        candidates = sorted((Path.home() / '.cargo/registry/cache').glob(f'*/{name}-{version}.crate'))
        archive_bytes = next((value for path in candidates
                              if digest(value := raw(path)) == expected), None)
        if archive_bytes is None:
            raise ValueError('AUTHENTICATED_CACHED_ARCHIVE_REQUIRED')
        archive = out / f'{name}-{version}.crate'
        write_new(archive, archive_bytes)
        with tarfile.open(archive) as tar:
            tar.extractall(out, filter='data')
        records.append({'name': name, 'version': version, 'sha256': expected})
    patches = []
    for name, source, target in (
            ('halo2_proofs', 'vk_export_halo2.rs', 'src/plonk.rs'),
            ('halo2_proofs', 'vk_export_domain.rs', 'src/poly/domain.rs'),
            ('orchard', 'vk_export_orchard.rs', 'src/circuit.rs')):
        relative = f'{name}-{SOURCES[name][0]}/{target}'
        path = out / relative
        original, append = raw(path), raw(ROOT / 'tools/crypto' / source)
        if digest(append) != helpers['tools/crypto/' + source]:
            raise ValueError('HELPER_CHANGED')
        path.write_bytes(original + b'\n' + append)
        patches.append({'target': relative, 'original_sha256': digest(original),
                        'helper': 'tools/crypto/' + source, 'append_sha256': digest(append),
                        'result_sha256': digest(raw(path))})
    (out / 'src').mkdir()
    main_bytes = raw(ROOT / 'tools/crypto/vk_export_main.rs')
    if digest(main_bytes) != helpers['tools/crypto/vk_export_main.rs']:
        raise ValueError('HELPER_CHANGED')
    write_new(out / 'src/main.rs', main_bytes)
    manifest = cargo_manifest(out)
    write_new(out / 'Cargo.toml', manifest)
    write_new(out / 'Cargo.lock', lock_bytes)
    # This file includes its own fixed text, without substituting a digest into
    # that text. There is no hash/bootstrap cycle.
    source_names = sorted(census(out) + ['src/source_bindings.rs'])
    source = '// Generated compile-time source identity; not a cryptographic bypass.\n'
    source += bindings('compiled_prepared_files', [(name, out / name) for name in source_names])
    source += bindings('compiled_runtime_inputs', [(name, ROOT / name) for name in sorted(runtime)])
    write_new(out / 'src/source_bindings.rs', source.encode())
    prepared = {}
    total = 0
    for name in source_names:
        data = raw(out / name)
        total += len(data)
        if total > TOTAL_CAP:
            raise ValueError('PREPARATION_TOTAL_BOUND')
        prepared[name] = digest(data)
    if runtime != {name: digest(raw(ROOT / name)) for name in RUNTIME_INPUTS} or helpers != {
            name: digest(raw(ROOT / name)) for name in helpers}:
        raise ValueError('PREPARATION_INPUT_CHANGED')
    result = {
        'schema': SCHEMA, 'profile_name': 'CEC-IRONWOOD-V3',
        'archives': records, 'patches': patches,
        'runtime_inputs_sha256': runtime, 'helper_source_sha256': helpers,
        'prepared_file_sha256': prepared, 'cargo_lock_sha256': digest(lock_bytes),
    }
    data = json.dumps(result, sort_keys=True, indent=2).encode() + b'\n'
    write_new(out / 'source-manifest.json', data)
    print(json.dumps({'schema': 'cec-ironwood-vk-preparation-v1',
                      'source_manifest_sha256': digest(data), 'prepared_files': len(prepared),
                      'preparer_sha256': helpers['tools/crypto/prepare_vk_exporter.py']}))
    print(out)


if __name__ == '__main__':
    main()
