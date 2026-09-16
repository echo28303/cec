#!/usr/bin/env python3
"""Combine a stopped run's verified core report and private benchmark candidate.

Only fixed candidate files and the hash-checked core report allowlist are copied.
Actual validator/transport/metrics/wrapping-key patterns are checked in private
staging before a fresh atomic local export. Wallet-derived scans are separate.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT.parent / 'cec-support'
CANDIDATE_FILES = {'benchmark-result.json', 'companion.json', 'identity.json', 'experiment-report.md'}
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024


class Failure(Exception):
    pass


def require(ok, code):
    if not ok:
        raise Failure(code)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def pairs(items):
    value = {}
    for key, member in items:
        require(key not in value, 'DUPLICATE_JSON_FIELD')
        value[key] = member
    return value


def source_file(base, relative, maximum=MAX_FILE):
    require(isinstance(relative, str) and relative and not relative.startswith('/')
            and all(part not in ('', '.', '..') for part in relative.split('/')), 'FILE_PATH_BOUND')
    value = base / relative
    require(value.resolve(strict=True).is_relative_to(base.resolve(strict=True)), 'FILE_PATH_ESCAPE')
    for part in [value, *list(value.parents)[:len(Path(relative).parts) - 1]]:
        metadata = part.lstat()
        require(not stat.S_ISLNK(metadata.st_mode) and metadata.st_uid == os.getuid(), 'FILE_OWNERSHIP')
    metadata = value.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= maximum, 'FILE_SIZE_OR_TYPE')
    return value


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read_json(path):
    require(path.stat().st_size <= 16 * 1024 * 1024, 'JSON_SIZE_BOUND')
    return json.loads(path.read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Failure('NONFINITE_JSON')))


def patterns_for(secrets):
    result = set()
    for secret in secrets:
        require(isinstance(secret, bytes) and 32 <= len(secret) <= 4096, 'SECRET_MATCHER_BOUND')
        result.update([secret, secret.hex().encode(), secret.hex().upper().encode()])
        for encode in [base64.b64encode, base64.urlsafe_b64encode]:
            result.add(encode(secret))
            result.add(encode(secret).rstrip(b'='))
            # A larger object's base64 encoding need not align its groups to
            # this secret's first byte. Match long complete interior triplets
            # for all possible alignments, without assuming surrounding bytes.
            for skip in range(3):
                size = (len(secret) - skip) // 3 * 3
                if size >= 24:
                    result.add(encode(secret[skip:skip + size]))
    require(len(result) <= 4096 and sum(map(len, result)) <= 4 * 1024 * 1024, 'PATTERN_SET_BOUND')
    return result


def scan(path, patterns):
    overlap = max(map(len, patterns), default=1) - 1
    tail = b''
    total = 0
    with path.open('rb') as stream:
        while block := stream.read(65536):
            total += len(block)
            require(total <= MAX_FILE, 'SCAN_FILE_BOUND')
            window = tail + block
            require(not any(pattern in window for pattern in patterns), 'PRIVATE_EXPORT_SCAN_FAILED')
            tail = window[-overlap:] if overlap else b''
    return total


def load_lab(run):
    loader = importlib.machinery.SourceFileLoader('cec_benchmark_export_support', str(ROOT / 'scripts/cec-scenarios.py'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.driver(run)


def actual_patterns(lab, run):
    secrets = []
    for node in run.manifest['validators']:
        directory = run.path / 'validators' / node['operator_id']
        for name in ['priv_validator_key.json', 'node_key.json']:
            path = source_file(directory, 'comet-home/config/' + name, 4096)
            lab.private(path)
            key = read_json(path)
            raw = base64.b64decode(key['priv_key']['value'], validate=True)
            require(len(raw) == 64, 'NATIVE_SECRET_FORMAT')
            secrets.extend([raw, raw[:32]])
        for name in ['identity/cec-signing-key.bin', 'metrics-token', 'transport-key.bin']:
            path = source_file(directory, name, 4096)
            lab.private(path)
            secrets.append(path.read_bytes())
        transport = source_file(directory, 'transport-key.bin', 4096).read_bytes()
        require(transport[:4] == b'\x08\x01\x12\x40' and len(transport) == 68, 'TRANSPORT_SECRET_FORMAT')
        secrets.extend([transport[4:], transport[4:36]])
    for path in (run.path / 'keyrings').glob('*/identity.txt'):
        path = source_file(run.path, str(path.relative_to(run.path)), 4096)
        lab.private(path)
        raw = path.read_bytes()
        secrets.append(raw)
        lines = [line.strip() for line in raw.splitlines() if line.startswith(b'AGE-SECRET-KEY-')]
        require(len(lines) == 1, 'WRAPPING_IDENTITY_FORMAT')
        secrets.extend(lines)
    return patterns_for(secrets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', type=Path, required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--candidate-name', required=True)
    parser.add_argument('--base-report', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for value in [args.name, args.candidate_name]:
        require(re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', value) is not None, 'NAME_BOUND')
    run_path = args.run_dir.absolute()
    require(run_path == run_path.resolve(strict=True) and run_path.is_relative_to((ROOT / '.local').resolve()), 'RUN_PATH')
    lab = load_lab(run_path)
    run = lab.Run(run_path)
    base = args.base_report.absolute()
    require(base == base.resolve(strict=True) and base.is_relative_to((SUPPORT / 'evidence/lab').resolve()), 'BASE_REPORT_PATH')
    with run.lock(False):
        require(not any(run.check_process(record) for record in run.processes()), 'OWNED_PROCESSES_MUST_BE_STOPPED')
        core = read_json(source_file(base, 'report.json'))
        require(core['status'] == 'PASS' and core['private_key_scan'] == 'PASS'
                and core['run_id'] == run.manifest['run_id']
                and base.parent == SUPPORT / 'evidence/lab' / run.manifest['run_id']
                and core['output'] == str(base), 'BASE_REPORT_CONTEXT')
        core_files = core['files_sha256']
        require(isinstance(core_files, dict) and 1 <= len(core_files) <= 4096, 'BASE_ALLOWLIST_BOUND')
        candidate = run.path / 'evidence' / ('closed-loop-' + args.name) / ('candidate-summary-' + args.candidate_name)
        require(candidate.resolve(strict=True) == candidate and candidate.stat().st_mode & 0o077 == 0, 'CANDIDATE_PATH')
        table_path = source_file(candidate, 'files-sha256.json')
        table = read_json(table_path)
        require(set(table) == {'schema', 'privacy_export_status', 'files_sha256'}
                and table['schema'] == 'cec-private-summary-files-v0'
                and table['privacy_export_status'] == 'NOT_SCANNED_PRIVATE_STAGING'
                and set(table['files_sha256']) == CANDIDATE_FILES, 'CANDIDATE_CONTRACT')
        summary = read_json(source_file(candidate, 'benchmark-result.json'))
        companion = read_json(source_file(candidate, 'companion.json'))
        identity = read_json(source_file(candidate, 'identity.json'))
        for value in [summary, companion, identity]:
            require(value['run_id'] == run.manifest['run_id'], 'CANDIDATE_RUN_CONTEXT')
        for field in ['config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256']:
            require(identity[field] == run.manifest[field], 'CANDIDATE_IMMUTABLE_CONTEXT')
        require(identity['input_sha256']['run_manifest'] == run.manifest_hash, 'CANDIDATE_MANIFEST_CONTEXT')
        require(summary['mode'] == run.manifest['mode'] and summary['config_hash_hex'] == run.manifest['config_hash_hex'], 'BENCHMARK_CONTEXT')
        files = {relative: (source_file(base, relative), expected) for relative, expected in core_files.items()}
        require(not any(name.startswith('benchmarks/') for name in files), 'BASE_ALREADY_CONTAINS_BENCHMARK')
        for relative, expected in table['files_sha256'].items():
            files['benchmarks/' + args.name + '/' + relative] = (source_file(candidate, relative), expected)
        files['benchmarks/' + args.name + '/files-sha256.json'] = (table_path, digest(table_path))
        require(len(files) <= 4096, 'COMBINED_ALLOWLIST_BOUND')
        require(sum(path.stat().st_size for path, _ in files.values()) <= MAX_TOTAL, 'TOTAL_EXPORT_BOUND')
        stage = run.path / 'evidence' / ('benchmark-export-staging-' + uuid.uuid4().hex)
        lab.new_directory(stage)
        actual = actual_patterns(lab, run)
        hashes = {}
        total = 0
        destination = None
        try:
            for relative, (path, expected) in sorted(files.items()):
                require(isinstance(expected, str) and re.fullmatch('[0-9a-f]{64}', expected) is not None
                        and digest(path) == expected, 'SOURCE_HASH_MISMATCH')
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copyfile(path, target)
                require(digest(target) == expected, 'COPY_HASH_MISMATCH')
                total += scan(target, actual)
                require(total <= MAX_TOTAL, 'TOTAL_SCAN_BOUND')
                hashes[relative] = expected
            destination = SUPPORT / 'evidence/lab' / run.manifest['run_id'] / (
                time.strftime('%Y%m%dT%H%M%S', time.gmtime()) + '-benchmark-' + uuid.uuid4().hex[:8])
            result = {'status': 'PASS', 'scope': 'combined scanned core and closed-loop evidence; no A4/A5 acceptance claim',
                      'run_id': run.manifest['run_id'], 'private_key_scan': 'PASS', 'files_sha256': hashes,
                      'source_core_report_sha256': digest(base / 'report.json'),
                      'source_candidate_manifest_sha256': digest(table_path),
                      'scanner_sha256': digest(Path(__file__)), 'bytes_scanned': total,
                      'matcher_count': len(actual), 'wallet_derived_scan': 'NOT_RUN_FOR_THIS_EXPORT',
                      'output': str(destination)}
            lab.write_new(stage / 'report.json', encoded(result))
            scan(stage / 'report.json', actual)
            require(not any(run.check_process(record) for record in run.processes()), 'RUN_RESTARTED_DURING_EXPORT')
            destination.parent.mkdir(parents=True, exist_ok=True)
            lab.new_directory(destination)
            os.rename(stage, destination)
            descriptor = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            for relative, expected in hashes.items():
                require(digest(destination / relative) == expected, 'EXPORTED_HASH_MISMATCH')
        except BaseException:
            # The destination is a unique directory created by this invocation.
            # A failed final readback must not leave a public PASS report.
            if destination is not None and destination.exists() and not stage.exists():
                os.rename(destination, stage)
            if stage.exists():
                if (stage / 'report.json').exists():
                    failed = read_json(stage / 'report.json')
                    failed['status'] = 'FAIL'
                    failed['scope'] = 'export readback failed; retained privately'
                    lab.atomic_json(stage / 'report.json', failed)
                lab.atomic_json(stage / 'EXPORT-FAILED.json', {'status': 'FAIL', 'retained_privately': True})
            raise
    print(json.dumps({'status': 'EXPORTED', 'run_id': run.manifest['run_id'], 'files': len(hashes),
                      'private_key_scan': 'PASS', 'wallet_derived_scan': 'NOT_RUN_FOR_THIS_EXPORT', 'output': str(destination)}))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('CEC_BENCHMARK_EXPORT_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
