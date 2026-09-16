#!/usr/bin/env python3
"""Export a stopped finite-arrival candidate with pinned privacy/copy helpers.

The lifecycle below preserves the reviewed bounded source checks, private key
scanning, fresh staging, atomic placement and failure rollback. Only the explicit
finite-load candidate contract/path and report scope differ from the closed-loop
exporter. Wallet-derived scans remain a separate required observation.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = ROOT.parent / 'cec-support'
EXPORT_HELPER_SHA256 = '9ba5d5dcf079876d0bdb851e2f6dccd83b87445029386bafaecf87ff64433d0f'


def checked_helper():
    path = ROOT / 'scripts/cec-benchmark-export.py'
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != EXPORT_HELPER_SHA256:
        raise ValueError('REVIEWED_EXPORT_HELPER_CHANGED')
    spec = importlib.util.spec_from_file_location('cec_finite_load_export_helpers', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = checked_helper()
Failure, require = helper.Failure, helper.require
source_file, digest, read_json = helper.source_file, helper.digest, helper.read_json
encoded, scan, actual_patterns = helper.encoded, helper.scan, helper.actual_patterns
load_lab = helper.load_lab
CANDIDATE_FILES, MAX_TOTAL = helper.CANDIDATE_FILES, helper.MAX_TOTAL


def validate_load_context(summary, companion, identity, manifest, manifest_hash,
                          supervisor, supervisor_hash):
    require(companion.get('schema') == 'cec-finite-load-summary-v1'
            and identity.get('schema') == 'cec-finite-load-identity-v1', 'FINITE_LOAD_SCHEMA_REQUIRED')
    require(identity.get('kind') in ['real_wallet', 'consensus_only']
            and companion.get('kind') == identity['kind'], 'FINITE_LOAD_CLASS_REQUIRED')
    require(supervisor.get('schema') == 'cec-load-supervisor-v1'
            and supervisor.get('run_id') == manifest['run_id']
            and supervisor.get('manifest_sha256') == manifest_hash
            and supervisor.get('mode') == manifest['mode']
            and supervisor.get('kind') == identity['kind'], 'SUPERVISOR_CONTEXT')
    require(supervisor.get('status') in ['PASS', 'FAIL']
            and summary.get('status') == companion.get('status') == supervisor['status'],
            'TERMINAL_OBSERVATION_CONTEXT')
    require(identity.get('privacy_export_status') == companion.get('privacy_export_status')
            == 'NOT_SCANNED_PRIVATE_STAGING', 'PRIVATE_CANDIDATE_REQUIRED')
    for value in [summary, companion, identity]:
        require(value.get('run_id') == manifest['run_id']
                and value.get('mode') == manifest['mode'], 'CANDIDATE_RUN_CONTEXT')
    for field in ['config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256']:
        require(identity.get(field) == companion.get(field) == manifest[field],
                'CANDIDATE_IMMUTABLE_CONTEXT')
    require(identity['input_sha256'].get('run_manifest') == manifest_hash
            and identity['input_sha256'].get('supervisor_result') == supervisor_hash,
            'CANDIDATE_INPUT_CONTEXT')
    require(summary.get('config_hash_hex') == manifest['config_hash_hex'], 'BENCHMARK_CONTEXT')
    require(identity.get('validated_resource_settings') == manifest['resources']
            == supervisor.get('validated_resource_settings'), 'CANDIDATE_RESOURCE_CONTEXT')
    for field, source in [('driver_binary_sha256', 'driver_sha256'),
                          ('supervisor_sha256', 'supervisor_sha256'),
                          ('lifecycle_helper_sha256', 'lifecycle_helper_sha256'),
                          ('workload_sha256', 'workload_sha256'),
                          ('schedule_sha256', 'schedule_sha256')]:
        value = supervisor.get(source)
        require((isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None
                 or source == 'schedule_sha256' and value is None and supervisor['status'] == 'FAIL')
                and identity.get(field) == value, 'CANDIDATE_EXECUTION_CONTEXT')


def validate_replay_bundle(base, core_files, supervisor, manifest):
    replay = supervisor.get('verified_replay')
    if replay is None:
        require(supervisor['status'] == 'FAIL', 'PASS_REPLAY_REQUIRED')
        return 'NO_SUPERVISOR_REPLAY_FAILED_OBSERVATION'
    require(isinstance(replay, dict) and replay.get('status') == 'PASS', 'SUPERVISOR_REPLAY_REQUIRED')
    relative = 'verified-history/result.json'
    require(relative in core_files, 'BASE_REPLAY_REQUIRED')
    path = source_file(base, relative)
    require(digest(path) == core_files[relative], 'BASE_REPLAY_HASH')
    # The frozen supervisor stores the exact Run.verify result; the core report
    # copies that same result. Exact equality binds all verified state fields,
    # the native tip, height, command results and original evidence identity.
    require(read_json(path) == replay, 'BASE_SUPERVISOR_REPLAY_MISMATCH')
    height = replay.get('height')
    validators = manifest['validators']
    verified = replay.get('verified', {})
    require(type(height) is int and 1 <= height <= 4096
            and type(replay.get('validators')) is int and replay['validators'] == len(validators)
            and verified.get('status') == 'VERIFIED_SIGNED_FULL_REPLAY'
            and type(verified.get('height')) is int and verified['height'] == height,
            'REPLAY_SCOPE')
    commands = replay.get('commands')
    require(isinstance(commands, list) and len(commands) == len(validators), 'REPLAY_COMMANDS')
    for node, command in zip(validators, commands):
        operator = node['operator_id']
        log_name = 'verified-history/' + operator + '-observer.log'
        require(type(command.get('exit_code')) is int and command['exit_code'] == 0 and log_name in core_files
                and core_files[log_name] == command.get('log_sha256'), 'REPLAY_OBSERVER_LOG')
        for current in range(1, height + 1):
            for kind in ['block', 'commit']:
                require(f'verified-history/{operator}/{kind}-{current}.json' in core_files,
                        'BASE_REPLAY_COVERAGE')
    return 'EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST'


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
        experiment = run.path / 'evidence' / ('finite-load-' + args.name)
        candidate = experiment / ('candidate-summary-' + args.candidate_name)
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
        supervisor_path = source_file(experiment, 'result.json')
        supervisor = read_json(supervisor_path)
        validate_load_context(summary, companion, identity, run.manifest, run.manifest_hash,
                              supervisor, digest(supervisor_path))
        replay_binding = validate_replay_bundle(base, core_files, supervisor, run.manifest)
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
            result = {'status': 'PASS', 'scope': 'combined scanned core and finite arrival evidence; no A4/A5 acceptance claim',
                      'kind': identity['kind'], 'export_helper_sha256': EXPORT_HELPER_SHA256,
                      'replay_binding': replay_binding,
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
        print('CEC_LOAD_EXPORT_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
