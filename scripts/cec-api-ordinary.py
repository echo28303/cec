#!/usr/bin/env python3
"""Plan-pinned, positive ordinary Ironwood API conjunction; no negative matrix.

Python checks identity, framing, accounting and orchestration only. The separately
built native verifier must accept both the unspent preflight and final signed
history/artifacts. Nothing in this module turns fixture results into finality.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

MAX_JSON = 64 * 1024 * 1024
MAX_HISTORY = 1024 * 1024 * 1024
MAX_BLOCK_JSON = 48 * 1024 * 1024
MAX_COMMIT_JSON = 4 * 1024 * 1024
MAX_CHECKPOINT_JSON = MAX_BLOCK_JSON - 64 * 1024
# This N4 positive diagnostic retains its declared request/time/height scope.
# The NSR campaign has a separate source-bound 4,096-height reader.
MAX_HEIGHT = 512
MAX_REQUESTS = 384
MAX_SECONDS = 600
PLAN_FIELDS = set('schema repository_root source_commit source_tree source_files_sha256 harness support_files_sha256 qualified_artifacts run_dir run_id manifest_sha256 sentinel_sha256 profile_id_hex run_binaries_sha256 public_report public_report_sha256 native_verifier payment baseline output_dir bounds'.split())
RESULT_FIELDS = set('schema status phase plan_sha256 input_sha256 run_id history_height state_hash_hex root_hex tree_size spent_count issued_atomic burned_atomic native_tip_hex tx_ids verified_artifacts payment_tx_id_hex payment_validation'.split())
KINDS = ('payment', 'reservation_certificate', 'publish_vote', 'receipt')
OPERATIONS = frozenset(('get_network', 'submit_payment', 'dry_run', 'get_payment_status',
                        'get_artifact', 'get_checkpoint', 'stream_checkpoints', 'get_health', 'get_metrics'))
OWNER_DELTA = {'AGENTS.md': {
    'compiled_sha256': '6caed04f182abbe9d27ec0424f889a7dc515b85736fb7f929956d5fd093ca678',
    'operational_sha256': 'b98a00ae7966a3bffbff23b85a40d398c3ce69a59160f0a83583200a6a5be8e6'}}


class OrdinaryError(Exception):
    pass


def need(ok, code):
    if not ok:
        raise OrdinaryError(code)


def keys(value, expected, code):
    need(type(value) is dict and set(value) == set(expected), code)


def integer(value, low, high, code):
    need(type(value) is int and low <= value <= high, code)


def validate_payment_backlog(value, *, mode='cec'):
    """Validate one local retained census; unknown totals never become zero."""
    if type(value) is dict and value.get('schema') == 'cec-local-payment-backlog-v2':
        keys(value, ('schema', 'scope', 'state', 'observation', 'pending_total',
                     'final_total', 'retained_total', 'scanned_keys', 'unavailable_reason'),
             'PAYMENT_BACKLOG_FIELDS')
        need(value['scope'] == 'local_retained_cec_payments'
             and value['observation'] == 'durable_aggregate'
             and mode in ('cec', 'bft-control'), 'PAYMENT_BACKLOG_CONTEXT')
        integer(value['scanned_keys'], 0, 0, 'PAYMENT_BACKLOG_SCANNED_KEYS')
        counts = ('pending_total', 'final_total', 'retained_total')
        for name in counts:
            if value[name] is not None:
                integer(value[name], 0, (1 << 64) - 1, 'PAYMENT_BACKLOG_COUNT')
        state, reason = value['state'], value['unavailable_reason']
        if state == 'complete':
            need(mode == 'cec' and reason is None
                 and all(value[name] is not None for name in counts),
                 'PAYMENT_BACKLOG_OBSERVATION')
            need(value['pending_total'] + value['final_total'] <= value['retained_total'],
                 'PAYMENT_BACKLOG_POPULATION')
        elif state == 'unavailable':
            need(all(value[name] is None for name in counts)
                 and reason in ('SIGNING_HALTED', 'STORAGE_FAILURE', 'STORE_INTEGRITY_FAILURE'),
                 'PAYMENT_BACKLOG_UNAVAILABLE')
        elif state == 'not_applicable':
            need(mode == 'bft-control' and all(value[name] is None for name in counts)
                 and reason == 'BFT_CONTROL_NO_CEC_FAST_PATH', 'PAYMENT_BACKLOG_NOT_APPLICABLE')
        else:
            need(False, 'PAYMENT_BACKLOG_STATE')
        return value
    # Historical v1 evidence remains a bounded prefix observation. Do not upgrade
    # its truncated totals to aggregate totals or substitute missing values.
    keys(value, ('schema', 'scope', 'state', 'pending_total', 'final_total',
                 'pending_observed', 'final_observed', 'examined', 'limit',
                 'unavailable_reason'), 'PAYMENT_BACKLOG_FIELDS')
    need(value['schema'] == 'cec-local-payment-backlog-v1'
         and value['scope'] == 'local_retained_cec_payments'
         and mode in ('cec', 'bft-control'), 'PAYMENT_BACKLOG_CONTEXT')
    integer(value['limit'], 64, 64, 'PAYMENT_BACKLOG_LIMIT')
    counts = ('pending_total', 'final_total', 'pending_observed', 'final_observed')
    for name in (*counts, 'examined'):
        if value[name] is not None:
            integer(value[name], 0, 64, 'PAYMENT_BACKLOG_COUNT')
    state, reason = value['state'], value['unavailable_reason']
    if state in ('complete', 'truncated'):
        need(mode == 'cec' and reason is None
             and all(value[name] is not None for name in ('pending_observed', 'final_observed', 'examined')),
             'PAYMENT_BACKLOG_OBSERVATION')
        need(value['pending_observed'] + value['final_observed'] <= value['examined'],
             'PAYMENT_BACKLOG_POPULATION')
        if state == 'complete':
            need(value['pending_total'] == value['pending_observed']
                 and value['final_total'] == value['final_observed'], 'PAYMENT_BACKLOG_EXACT_TOTALS')
        else:
            need(value['pending_total'] is None and value['final_total'] is None
                 and value['examined'] == value['limit'], 'PAYMENT_BACKLOG_TRUNCATED_TOTALS')
    elif state == 'unavailable':
        need(all(value[name] is None for name in (*counts, 'examined'))
             and reason in ('SIGNING_HALTED', 'STORAGE_FAILURE', 'STORE_INTEGRITY_FAILURE'),
             'PAYMENT_BACKLOG_UNAVAILABLE')
    elif state == 'not_applicable':
        need(mode == 'bft-control' and all(value[name] is None for name in counts)
             and value['examined'] == 0 and reason == 'BFT_CONTROL_NO_CEC_FAST_PATH',
             'PAYMENT_BACKLOG_NOT_APPLICABLE')
    else:
        need(False, 'PAYMENT_BACKLOG_STATE')
    return value


def validate_health_backlogs(health):
    # The old field remains the independent volatile collector count. It may
    # overlap retained payments and must never be summed with the new census.
    integer(health['backlog'], 0, (1 << 64) - 1, 'COLLECTOR_BACKLOG_COUNT')
    value = validate_payment_backlog(health['payment_backlog'], mode='cec')
    need((value['unavailable_reason'] == 'SIGNING_HALTED') == (health['signing_halted'] is True),
         'PAYMENT_BACKLOG_HALT_JOIN')


def hexid(value, size=64):
    need(type(value) is str and re.fullmatch('[0-9a-f]{' + str(size) + '}', value) is not None,
         'HEX_ID_ENCODING')
    return value


def relative(value):
    need(type(value) is str and value and not Path(value).is_absolute()
         and str(Path(value)) == value and '..' not in Path(value).parts, 'RELATIVE_PATH')
    return value


def canonical(value):
    need(type(value) is str and Path(value).is_absolute() and str(Path(value)) == value,
         'ABSOLUTE_PATH')
    path = Path(value)
    need(path.resolve(strict=True) == path, 'CANONICAL_PATH')
    return path


def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, 'DUPLICATE_JSON_FIELD')
        out[key] = value
    return out


def decode(raw):
    need(len(raw) <= MAX_JSON, 'JSON_BOUND')
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, 'JSON_NUMBER'))


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, maximum=MAX_JSON, *, private=False):
    path = canonical(str(path))
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, 'REGULAR_FILE_BOUND')
    if private:
        need(before.st_uid == os.getuid() and before.st_mode & 0o077 == 0, 'PRIVATE_FILE')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        need((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), 'FILE_IDENTITY')
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    need(len(data) == before.st_size <= maximum
         and (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
         == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'FILE_CHANGED')
    return data


def digest(path, maximum=1024 * 1024 * 1024, *, private=False):
    # Streaming keeps qualified archives/binaries below the declared RAM budget.
    path = canonical(str(path))
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'HASH_FILE_BOUND')
    if private:
        need(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0, 'PRIVATE_FILE')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        need((info.st_dev, info.st_ino) == (opened.st_dev, opened.st_ino), 'HASH_FILE_IDENTITY')
        result = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    need((info.st_size, info.st_mtime_ns, info.st_ctime_ns)
         == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'HASH_FILE_CHANGED')
    return result


def reference(value):
    keys(value, ('path', 'sha256'), 'REFERENCE_FIELDS')
    hexid(value['sha256'])
    need(digest(value['path']) == value['sha256'], 'REFERENCE_HASH')
    return Path(value['path'])


def map_shape(value, *, absolute=False, minimum=1, maximum=2048):
    need(type(value) is dict and minimum <= len(value) <= maximum, 'HASH_MAP_COUNT')
    for name, checksum in value.items():
        if absolute:
            need(type(name) is str and Path(name).is_absolute(), 'HASH_MAP_ABSOLUTE')
        else:
            relative(name)
        hexid(checksum)


def request_floor(plan):
    # Two complete N4 artifact snapshots, two status rounds, two context/metrics
    # rounds, dry-run snapshots, direct checkpoints and one-item+16-item paging.
    # Reserve32 polling rounds (128 requests) explicitly; no timeout-only loops.
    count = len(plan['baseline']['tx_ids']) + 1
    pages = 1 + (plan['bounds']['max_height'] + 14) // 16
    return 32 * count + 4 * count + 48 + pages + 128


def validate_plan_shape(plan):
    keys(plan, PLAN_FIELDS, 'PLAN_FIELDS')
    need(plan['schema'] == 'cec-api-ordinary-plan-v1', 'PLAN_SCHEMA')
    for name in ('source_commit', 'source_tree'):
        hexid(plan[name], 40)
    for name in ('manifest_sha256', 'sentinel_sha256', 'profile_id_hex', 'public_report_sha256'):
        hexid(plan[name])
    hexid(plan['run_id'], 32)
    map_shape(plan['source_files_sha256'])
    map_shape(plan['support_files_sha256'])
    need({'scripts/cec-api-matrix.py', 'scripts/cec-ram-only.py'} <= set(plan['support_files_sha256']),
         'REQUIRED_SUPPORT_SOURCES')
    map_shape(plan['qualified_artifacts'], absolute=True, minimum=4, maximum=32)
    map_shape(plan['run_binaries_sha256'], maximum=32)
    need({'node', 'generator', 'driver', 'helper', 'engine'} <= set(plan['run_binaries_sha256']),
         'REQUIRED_RUN_BINARIES')
    keys(plan['harness'], ('path', 'sha256'), 'HARNESS_FIELDS')
    hexid(plan['harness']['sha256'])
    keys(plan['native_verifier'], ('path', 'sha256', 'build_manifest'), 'VERIFIER_FIELDS')
    keys(plan['native_verifier']['build_manifest'], ('path', 'sha256'), 'BUILD_REFERENCE_FIELDS')
    hexid(plan['native_verifier']['sha256'])
    keys(plan['payment'], ('path', 'sha256', 'tx_id_hex'), 'PAYMENT_FIELDS')
    hexid(plan['payment']['sha256']); hexid(plan['payment']['tx_id_hex'])
    keys(plan['baseline'], ('history_height', 'tx_ids'), 'BASELINE_FIELDS')
    integer(plan['baseline']['history_height'], 1, MAX_HEIGHT, 'BASELINE_HEIGHT')
    ids = plan['baseline']['tx_ids']
    need(type(ids) is list and len(ids) <= 31 and all(type(v) is str for v in ids)
         and ids == sorted(set(ids)) and plan['payment']['tx_id_hex'] not in ids, 'BASELINE_IDS')
    for ident in ids:
        hexid(ident)
    keys(plan['bounds'], ('max_height', 'max_history_bytes', 'max_requests', 'timeout_seconds'), 'BOUNDS_FIELDS')
    bounds = plan['bounds']
    integer(bounds['max_height'], plan['baseline']['history_height'], MAX_HEIGHT, 'HEIGHT_BOUND')
    integer(bounds['max_history_bytes'], 1, MAX_HISTORY, 'HISTORY_BOUND')
    integer(bounds['max_requests'], 1, MAX_REQUESTS, 'REQUEST_BOUND')
    integer(bounds['timeout_seconds'], 1, MAX_SECONDS, 'TIME_BOUND')
    need(request_floor(plan) <= bounds['max_requests'], 'INSUFFICIENT_REQUEST_BUDGET')
    for name in ('repository_root', 'run_dir', 'public_report', 'output_dir'):
        need(type(plan[name]) is str and Path(plan[name]).is_absolute(), 'PLAN_ABSOLUTE_PATH')


def source_graph(plan):
    """Actual current graph: compiled500 -> exact owner delta -> operational500."""
    root = canonical(plan['repository_root'])
    schemas = {}
    for name, checksum in plan['qualified_artifacts'].items():
        data = read(name, 8 * 1024 * 1024)
        need(sha(data) == checksum, 'QUALIFIED_ARTIFACT_HASH')
        value = decode(data)
        need(type(value) is dict and type(value.get('schema')) is str, 'QUALIFIED_SCHEMA')
        need(value['schema'] not in schemas, 'DUPLICATE_QUALIFIED_SCHEMA')
        schemas[value['schema']] = value
    op = schemas.get('cec-ordinary-operational-source-census-v1')
    need(op is not None and op['base_commit'] == plan['source_commit']
         and op['base_tree'] == plan['source_tree'] and op['file_count'] == 500
         and op['unchanged_compiled_files'] == 499 and op['document_delta'] == OWNER_DELTA
         and op['operational_source_sha256'] == plan['source_files_sha256'], 'OPERATIONAL_CENSUS')
    compiled = decode(read(reference(op['compiled_source_census']), 8 * 1024 * 1024))
    need(compiled['source_commit'] == plan['source_commit'] and compiled['source_tree'] == plan['source_tree']
         and compiled['tracked_file_count'] == 500, 'COMPILED_CENSUS_IDENTITY')
    old = {name: row['sha256'] for name, row in compiled['tracked_files'].items()}
    need(set(old) == set(plan['source_files_sha256']) and len(old) == 500, 'SOURCE_CENSUS_PATHS')
    delta = {name: {'compiled_sha256': old[name], 'operational_sha256': new}
             for name, new in plan['source_files_sha256'].items() if old[name] != new}
    need(delta == OWNER_DELTA, 'EXACT_OWNER_DOCUMENT_DELTA')
    for name in ('compiled_source_archive', 'operational_source_archive', 'source_disposition', 'applicability'):
        reference(op[name])
    build = schemas.get('cec-ironwood-smoke-build-freeze-v1')
    network = schemas.get('cec-concurrent-network-freeze-v2')
    need(build is not None and network is not None and build['source_commit'] == plan['source_commit']
         and build['source_files'] == network['source_sha256'] == plan['source_files_sha256']
         and network['state'] == 'REVIEWED_LOCAL_BUILD', 'OPERATIONAL_BUILD_NETWORK_JOIN')
    need(build['compiled_source_archive'] == op['compiled_source_archive']
         and build['operational_source_archive'] == op['operational_source_archive']
         and build['source_archive'] == op['compiled_source_archive']['path']
         and build['source_archive_sha256'] == op['compiled_source_archive']['sha256'], 'SEPARATE_COMPILED_ARCHIVE_JOIN')
    for binary, entry in network['binaries'].items():
        need(plan['run_binaries_sha256'].get(binary) == entry['sha256'], 'QUALIFIED_RUN_IMAGE')
        reference(entry)
    for binary, key in (('cec-lab', 'generator'), ('cec-node', 'node'), ('cec-wallet', 'wallet')):
        entry = build['binary_files'][binary]
        need(entry['sha256'] == plan['run_binaries_sha256'][key]
             and digest(entry['retained']) == entry['sha256'], 'COMPILED_IMAGE_JOIN')
    need(build['driver_sha256'] == plan['run_binaries_sha256']['driver'], 'COMPILED_DRIVER_JOIN')
    for name, checksum in network['profile'].items():
        need(plan['source_files_sha256'][name] == checksum, 'QUALIFIED_PROFILE_SOURCE_JOIN')
    tree = subprocess.run(['git', '-C', str(root), 'rev-parse', plan['source_commit'] + '^{tree}'],
                          capture_output=True, timeout=10, check=False)
    need(tree.returncode == 0 and tree.stdout.decode().strip() == plan['source_tree'], 'RUNTIME_GIT_TREE')
    listing = subprocess.run(['git', '-C', str(root), 'ls-tree', '-rz', plan['source_commit']],
                             capture_output=True, timeout=10, check=False)
    need(listing.returncode == 0 and len(listing.stdout) <= 1024 * 1024, 'RUNTIME_GIT_CENSUS')
    git_rows = {}
    for row in listing.stdout.split(b'\0'):
        if row:
            info, name = row.split(b'\t', 1)
            mode, kind, obj = info.decode().split()
            need(kind == 'blob', 'RUNTIME_GIT_BLOB')
            git_rows[name.decode()] = (mode, obj)
    need(set(git_rows) == set(old), 'COMPILED_GIT_PATH_CENSUS')
    for name, row in compiled['tracked_files'].items():
        need(git_rows[name] == (row['git_mode'], row['git_object']), 'COMPILED_GIT_OBJECT')
    for name, checksum in plan['source_files_sha256'].items():
        need(digest(root / relative(name), 64 * 1024 * 1024) == checksum, 'RUNTIME_SOURCE_HASH')
    for name, checksum in plan['support_files_sha256'].items():
        need(digest(root / relative(name), 8 * 1024 * 1024) == checksum, 'SUPPORT_SOURCE_HASH')
    return schemas


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


def load_plan(path, checksum):
    hexid(checksum)
    raw = read(path, 2 * 1024 * 1024)
    need(sha(raw) == checksum, 'PLAN_HASH')
    plan = decode(raw)
    validate_plan_shape(plan)
    harness = canonical(plan['harness']['path'])
    need(harness == Path(__file__).resolve() and harness.is_relative_to(Path(plan['repository_root']) / '.local')
         and digest(harness, private=True) == plan['harness']['sha256'], 'EXECUTING_HARNESS_HASH')
    source_graph(plan)
    return plan


def private_directory(path):
    path = canonical(str(path))
    info = path.stat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
         'PRIVATE_DIRECTORY')
    return path


def validate_baseline_status(status, manifest, plan):
    """A captured ready status is required; stopped exports legitimately have null health."""
    keys(status, ('schema', 'run_id', 'config_hash_hex', 'ready', 'nodes'), 'BASELINE_STATUS_FIELDS')
    need(status['schema'] == 'cec-lab-status-v0' and status['run_id'] == plan['run_id']
         and status['config_hash_hex'] == manifest['config_hash_hex'], 'BASELINE_STATUS_CONTEXT')
    need(status['ready'] is True and type(status['nodes']) is list and len(status['nodes']) == 4,
         'BASELINE_CAPTURED_READY_REQUIRED')
    expected_hashes = {'node_binary_sha256': plan['run_binaries_sha256']['node']}
    for key, path in (('cargo_lock_sha256', 'Cargo.lock'), ('crypto_lock_sha256', 'artifacts/crypto-lock.json'),
                      ('crypto_profile_sha256', 'artifacts/crypto-profile.json'),
                      ('native_observer_lock_sha256', 'artifacts/abci-observer-lock.json')):
        need(path in plan['source_files_sha256'], 'BASELINE_PROVENANCE_SOURCE_REQUIRED')
        expected_hashes[key] = plan['source_files_sha256'][path]
    version = None
    for index, row in enumerate(status['nodes']):
        keys(row, ('operator_id', 'processes', 'health'), 'BASELINE_NODE_FIELDS')
        need(row['operator_id'] == manifest['validators'][index]['operator_id']
             and row['processes'] == {'node': True, 'engine': True}, 'BASELINE_NODE_ORDER_AND_READINESS')
        health = row['health']
        need(type(health) is dict, 'BASELINE_CAPTURED_HEALTH_REQUIRED')
        keys(health, ('ready', 'height', 'state_hash_hex', 'config_hash_hex', 'profile_id_hex', 'signing_halted',
                      'reserve_count', 'reserve_budget', 'durable_sequence', 'backlog', 'verification_active',
                      'verification_queued', 'version', 'version_hashes', 'disk', 'minimum_free_disk_bytes',
                      'payment_backlog'),
             'BASELINE_HEALTH_FIELDS')
        validate_health_backlogs(health)
        need(health['ready'] is True and health['signing_halted'] is False
             and health['config_hash_hex'] == manifest['config_hash_hex']
             and health['profile_id_hex'] == plan['profile_id_hex'], 'BASELINE_HEALTH_CONTEXT')
        integer(health['height'], plan['baseline']['history_height'], plan['bounds']['max_height'], 'BASELINE_CAPTURED_HEIGHT')
        hashes = health['version_hashes']
        keys(hashes, set(expected_hashes) | {'version'}, 'BASELINE_VERSION_HASH_FIELDS')
        need(all(hashes[name] == checksum for name, checksum in expected_hashes.items()), 'BASELINE_VERSION_HASH_JOIN')
        need(type(hashes['version']) is str and 0 < len(hashes['version']) <= 64
             and health['version'] == hashes['version'], 'BASELINE_VERSION')
        version = hashes['version'] if version is None else version
        need(hashes['version'] == version, 'BASELINE_VERSION_CONSISTENCY')
    return status


def validate_inputs(plan):
    root = canonical(plan['repository_root'])
    run = private_directory(plan['run_dir'])
    need(run.is_relative_to(canonical(str(root / '.local'))) and run != root / '.local', 'RUN_BOUNDARY')
    manifest_raw = read(run / 'manifest.json', 4 * 1024 * 1024, private=True)
    sentinel_raw = read(run / 'RUN-SENTINEL.json', private=True)
    need(sha(manifest_raw) == plan['manifest_sha256'] and sha(sentinel_raw) == plan['sentinel_sha256'], 'RUN_PINS')
    manifest, sentinel = decode(manifest_raw), decode(sentinel_raw)
    need(manifest['schema'] == 'cec-lab-manifest-v0' and sentinel['schema'] == 'cec-lab-run-v0'
         and manifest['run_id'] == sentinel['run_id'] == plan['run_id']
         and manifest['canonical_path'] == sentinel['canonical_path'] == str(run)
         and manifest['sentinel_sha256'] == plan['sentinel_sha256']
         and manifest['profile_id_hex'] == plan['profile_id_hex'] and manifest['mode'] == 'cec'
         and len(manifest['validators']) == 4, 'RUN_CONTEXT')
    need(read(run / 'manifest.sha256', 128, private=True).decode().strip() == plan['manifest_sha256'], 'MANIFEST_SIDECAR')
    actual = {name: item['sha256'] for name, item in manifest['binaries'].items()}
    need(actual == plan['run_binaries_sha256'], 'RUN_BINARY_MAP')
    for name, item in manifest['binaries'].items():
        need(digest(run / relative(item['file']), private=True) == actual[name], 'RUN_BINARY_HASH')
    for name, checksum in manifest['immutable_files_sha256'].items():
        need(digest(run / relative(name)) == checksum, 'RUN_IMMUTABLE_FILE')
    profile = decode(read(run / 'profile/crypto-profile.json'))
    need(profile['profile_name'] == 'CEC-IRONWOOD-V3' and profile['bundle_selector'] == 'BundleVersion::ironwood_v3'
         and profile['payment_flags'] == 7 and profile['genesis_flags'] == 6 and profile['note_version'] == 'V3', 'ACTIVE_IRONWOOD_PROFILE')
    payment_path = canonical(plan['payment']['path'])
    need(payment_path.is_relative_to(run), 'PAYMENT_BOUNDARY')
    payment = read(payment_path, 9257, private=True)
    need(len(payment) == 9257 and sha(payment) == plan['payment']['sha256'], 'EXACT_PAYMENT_BYTES')
    report = canonical(plan['public_report'])
    need(report.is_relative_to(canonical(str(root.parent / 'cec-support/evidence/lab'))), 'PUBLIC_REPORT_BOUNDARY')
    report_raw = read(report / 'report.json', 8 * 1024 * 1024)
    need(sha(report_raw) == plan['public_report_sha256'], 'PUBLIC_REPORT_HASH')
    summary = decode(report_raw)
    need(summary['status'] == 'PASS' and summary['private_key_scan'] == 'PASS'
         and summary['run_id'] == plan['run_id'], 'PUBLIC_REPORT_CONTEXT')
    for name, checksum in summary['files_sha256'].items():
        need(digest(report / relative(name)) == checksum, 'PUBLIC_REPORT_FILE')
    need('status.json' in summary['files_sha256'], 'BASELINE_STATUS_HASH_REQUIRED')
    validate_baseline_status(decode(read(report / 'status.json')), manifest, plan)
    verifier = canonical(plan['native_verifier']['path'])
    need(verifier.is_relative_to(root / '.local') and os.access(verifier, os.X_OK)
         and digest(verifier, private=True) == plan['native_verifier']['sha256'], 'VERIFIER_IMAGE')
    reference(plan['native_verifier']['build_manifest'])
    output = Path(plan['output_dir'])
    need(output.parent == private_directory(run / 'evidence') and output.name not in ('', '.', '..')
         and not output.exists() and not output.is_symlink(), 'CREATE_ONLY_OUTPUT')
    return manifest, payment


def new_file(path, value):
    with path.open('xb') as stream:
        stream.write(encoded(value) + b'\n')
        stream.flush()
        os.fsync(stream.fileno())


def history_hashes(directory, height, maximum):
    files, total = {}, 0
    for h in range(1, height + 1):
        checkpoint_bytes = 0
        for kind in ('block', 'commit'):
            name = f'{kind}-{h}.json'
            data = read(directory / name, MAX_BLOCK_JSON if kind == 'block' else MAX_COMMIT_JSON)
            checkpoint_bytes += len(data)
            need(checkpoint_bytes <= MAX_CHECKPOINT_JSON, 'CHECKPOINT_COMBINED_BOUND')
            total += len(data)
            need(total <= maximum, 'TOTAL_HISTORY_BOUND')
            files[name] = sha(data)
    return files


def native_result(value, plan, plan_sha, job_sha, phase, height, present):
    keys(value, RESULT_FIELDS, 'NATIVE_RESULT_FIELDS')
    expected = plan['baseline']['tx_ids'] if phase == 'preflight' else sorted(plan['baseline']['tx_ids'] + [plan['payment']['tx_id_hex']])
    need(value['schema'] == 'cec-api-ordinary-native-result-v1' and value['status'] == 'PASS'
         and value['phase'] == phase and value['plan_sha256'] == plan_sha and value['input_sha256'] == job_sha
         and value['run_id'] == plan['run_id'] and value['history_height'] == height
         and value['tx_ids'] == expected and value['verified_artifacts'] == present
         and value['payment_tx_id_hex'] == plan['payment']['tx_id_hex']
         and value['payment_validation'] == ('VALID_UNSPENT' if phase == 'preflight' else 'CHECKPOINTED'), 'NATIVE_RESULT_JOIN')
    for key in ('state_hash_hex', 'root_hex', 'native_tip_hex'):
        hexid(value[key])
    for key in ('tree_size', 'spent_count'):
        integer(value[key], 0, 1 << 64, 'NATIVE_STATE_INTEGER')
    for key in ('issued_atomic', 'burned_atomic'):
        need(type(value[key]) is str and re.fullmatch('0|[1-9][0-9]{0,38}', value[key]) is not None,
             'NATIVE_STATE_DECIMAL')
    return value


def ordinary_class(common):
    # Historical prepare/execute/matrix are never called or altered. Reuse the
    # bounded child and metrics helpers; the maintained HTTP/checkpoint envelopes
    # and current plan/lifecycle logic are defined below.
    class Ordinary:
        child = common.Matrix.child
        owned = common.Matrix.owned
        metrics_shape = common.Matrix.metrics_shape
        canonical_hex = staticmethod(common.Matrix.canonical_hex)
        metric_decimal = staticmethod(common.Matrix.metric_decimal)
        storage_metric = common.Matrix.storage_metric
        diagnostics_shape = common.Matrix.diagnostics_shape

        def __init__(self, plan, plan_path, plan_sha, lab, run, payment):
            self.plan, self.plan_path, self.plan_sha = plan, plan_path, plan_sha
            self.lab, self.run, self.payment = lab, run, payment
            self.directory, self.report = Path(plan['output_dir']), Path(plan['public_report'])
            self.started = time.monotonic_ns()
            self.deadline = time.monotonic() + plan['bounds']['timeout_seconds']
            self.events, self.checks, self.tokens, self.auth, self.operations = [], [], [], [], set()
            self.request_count = 0
            self.started_owned = False
            self.result = {'schema': 'cec-api-ordinary-result-v1', 'status': 'RUNNING',
                'plan_sha256': plan_sha, 'harness_sha256': plan['harness']['sha256'], 'run_id': plan['run_id'],
                'runtime_source_commit': plan['source_commit'], 'runtime_source_tree': plan['source_tree'],
                'events': self.events, 'checks': self.checks, 'native_results': {},
                'limits': ['max_requests/request_count cover explicit matrix operations; frozen lab readiness/export calls are separately bounded.',
                           'Normal positive API observations only; no A4/A5 gate promotion.',
                           'No wallet decryption or new wallet-spendability acceptance.',
                           'Native helper proof/auth/certificate/signed-history acceptance is mandatory.']}
            need(common.tx_id(payment) == plan['payment']['tx_id_hex'], 'PAYMENT_TX_ID')

        def checked(self, name, condition, **public):
            need(condition, name)
            self.checks.append({'name': name, **public})

        def remaining(self, maximum):
            left = self.deadline - time.monotonic()
            need(left > 0, 'RUN_DEADLINE')
            return min(left, maximum)

        def raw_request(self, index, name, body, *, token=None):
            # Preserve the reviewed ordinary HTTP semantics while keeping this
            # maintained envelope separate from historical Matrix capacities.
            need(self.request_count < self.plan['bounds']['max_requests'], 'HTTP_REQUEST_COUNT_BOUND')
            validator = self.owned(index)
            host, port = validator['api_address'].rsplit(':', 1)
            need(host == '127.0.0.1' and 0 < int(port) < 65536, 'LITERAL_LOOPBACK_REQUIRED')
            self.request_count += 1
            start = time.monotonic_ns()
            connection = http.client.HTTPConnection(host, int(port), timeout=self.remaining(common.REQUEST_SECONDS))
            headers = {'Content-Type': 'application/json', 'Connection': 'close'}
            if token is not None:
                headers['Authorization'] = 'Bearer ' + token
            try:
                connection.request('POST', '/v0', body=body, headers=headers)
                response = connection.getresponse()
                need(response.status == 200, 'API_HTTP_STATUS')
                raw = response.read(MAX_JSON + 1)
                need(len(raw) <= MAX_JSON, 'API_RESPONSE_BOUND')
            finally:
                connection.close()
            need(not any(secret in raw for secret in self.tokens), 'METRICS_TOKEN_ECHO')
            value = decode(raw)
            need(type(value) is dict and set(value) == {'ok', 'code', 'data'}
                 and type(value['ok']) is bool, 'API_ENVELOPE_SHAPE')
            if value['ok']:
                need(value['code'] is None and type(value['data']) is dict, 'API_SUCCESS_SHAPE')
            else:
                need(type(value['code']) is str and value['data'] is None, 'API_ERROR_SHAPE')
            self.events.append({'name': name, 'node_index': index, 'request_bytes': len(body),
                'response_bytes': len(raw), 'response_sha256': sha(raw), 'ok': value['ok'],
                'code': value['code'], 'duration_ns': time.monotonic_ns() - start})
            return value

        def checkpoint_shape(self, value, height):
            need(type(value) is dict and set(value) == {'height', 'block_json_b64', 'commit_json_b64', 'replay'}
                 and type(value['height']) is int and value['height'] == height, 'CHECKPOINT_API_SHAPE')
            block = common.canonical_b64(value['block_json_b64'], MAX_BLOCK_JSON)
            commit = common.canonical_b64(value['commit_json_b64'], MAX_COMMIT_JSON)
            need(len(block) + len(commit) <= MAX_CHECKPOINT_JSON, 'CHECKPOINT_COMBINED_BOUND')
            b, c = decode(block), decode(commit)
            need(int(b['result']['block']['header']['height']) == height
                 and int(c['result']['signed_header']['header']['height']) == height, 'NATIVE_CHECKPOINT_HEIGHT')
            replay = value['replay']
            need(type(replay) is dict and set(replay) == {'state_hash_hex', 'root_hex', 'tree_size', 'engine_block_hash_hex'}
                 and type(replay['tree_size']) is int and replay['tree_size'] >= 0, 'REPLAY_METADATA_SHAPE')
            for key in ('state_hash_hex', 'root_hex', 'engine_block_hash_hex'):
                hexid(replay[key])
            return block, commit

        def request(self, index, operation, **parameters):
            need(operation in OPERATIONS, 'POSITIVE_OPERATION_ALLOWLIST')
            need(self.request_count < self.plan['bounds']['max_requests'], 'PLAN_REQUEST_BOUND')
            token = self.auth[index] if operation == 'get_metrics' else None
            value = self.raw_request(index, f'{operation}_{self.request_count}',
                                     encoded({'operation': operation, **parameters}), token=token)
            self.operations.add(operation)
            return value

        def success(self, index, operation, **parameters):
            value = self.request(index, operation, **parameters)
            need(value['ok'], 'ORDINARY_REQUEST_REJECTED')
            return value['data']

        def native(self, phase, directory, height, artifacts):
            job = {'schema': 'cec-api-ordinary-verification-v1', 'phase': phase, 'plan_sha256': self.plan_sha,
                'history_directory': str(directory), 'history_height': height,
                'history_files_sha256': history_hashes(directory, height, self.plan['bounds']['max_history_bytes']),
                'artifacts': artifacts}
            path = self.directory / f'native-{phase}-input.json'
            new_file(path, job)
            checksum = digest(path)
            verifier = self.plan['native_verifier']
            need(digest(verifier['path'], private=True) == verifier['sha256'], 'NATIVE_IMAGE_RECHECK')
            need(digest(self.plan_path) == self.plan_sha, 'NATIVE_PLAN_RECHECK')
            value = self.child('native_' + phase, [verifier['path'], '--plan', str(self.plan_path),
                '--plan-sha256', self.plan_sha, '--input', str(path), '--input-sha256', checksum], maximum=120)
            result = native_result(value, self.plan, self.plan_sha, checksum, phase, height,
                                   sum(row['artifact_hex'] is not None for row in artifacts))
            self.result['native_results'][phase] = result
            new_file(self.directory / f'native-{phase}-result.json', result)
            return result

        def context(self):
            public = decode(read(self.report / 'manifest-public.json'))
            descriptor = read(self.report / 'network-descriptor.json')
            profile = read(self.report / 'profile/crypto-profile.json')
            generated = decode(read(self.report / 'generated-public.json'))
            self.saved_status = decode(read(self.report / 'status.json'))
            self.metric_contexts = [{'run_id': self.plan['run_id'], 'mode': 'cec',
                'network_id_hex': generated['network_id_hex'], 'config_hash_hex': self.run.manifest['config_hash_hex'],
                'profile_id_hex': self.plan['profile_id_hex'], 'transport_peer_id': generated['validators'][i]['libp2p_peer_id'],
                'native_engine_node_id': row['engine_node_id']} for i, row in enumerate(self.run.manifest['validators'])]
            for field in ('run_id', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256', 'mode'):
                need(public[field] == self.run.manifest[field], 'REPORT_RUN_JOIN')
            for index, row in enumerate(self.run.manifest['validators']):
                token = read(self.run.path / 'validators' / relative(row['operator_id']) / 'metrics-token', 64, private=True)
                need(len(token) == 64 and re.fullmatch(b'[0-9a-f]{64}', token) is not None, 'INTERNAL_METRICS_TOKEN')
                self.auth.append(token.decode())
                self.tokens.extend((token, token.hex().encode(), base64.b64encode(token)))
            for index in range(4):
                value = self.success(index, 'get_network')
                keys(value, ('network_descriptor_b64', 'crypto_profile_b64', 'network_id_hex', 'config_hash_hex',
                             'profile_id_hex', 'genesis_hash_hex', 'engine_genesis_sha256_hex', 'mode'), 'NETWORK_FIELDS')
                need(common.canonical_b64(value['network_descriptor_b64'], 1024 * 1024) == descriptor
                     and common.canonical_b64(value['crypto_profile_b64'], 1024 * 1024) == profile
                     and value['network_id_hex'] == generated['network_id_hex']
                     and value['genesis_hash_hex'] == generated['genesis_hash_hex']
                     and value['config_hash_hex'] == self.run.manifest['config_hash_hex']
                     and value['profile_id_hex'] == self.plan['profile_id_hex']
                     and value['engine_genesis_sha256_hex'] == self.run.manifest['engine_genesis_sha256']
                     and value['mode'] == 'cec', 'EXACT_NETWORK_CONTEXT')

        def observations(self):
            health, metrics = [], []
            for index in range(4):
                value = self.success(index, 'get_health')
                keys(value, ('ready', 'height', 'state_hash_hex', 'config_hash_hex', 'profile_id_hex', 'signing_halted',
                             'reserve_count', 'reserve_budget', 'durable_sequence', 'backlog', 'verification_active',
                             'verification_queued', 'version', 'version_hashes', 'disk', 'minimum_free_disk_bytes',
                             'payment_backlog'), 'HEALTH_FIELDS')
                validate_health_backlogs(value)
                need(value['version_hashes'] == self.saved_status['nodes'][index]['health']['version_hashes'], 'HEALTH_VERSION_HASHES')
                need(value['ready'] is True and value['signing_halted'] is False and value['backlog'] == 0
                     and value['config_hash_hex'] == self.run.manifest['config_hash_hex']
                     and value['profile_id_hex'] == self.plan['profile_id_hex']
                     and value['version_hashes']['node_binary_sha256'] == self.plan['run_binaries_sha256']['node']
                     and value['disk']['status'] == 'AVAILABLE'
                     and 0 <= value['reserve_count'] <= value['reserve_budget'], 'ORDINARY_HEALTH')
                integer(value['height'], 1, self.plan['bounds']['max_height'], 'LIVE_HEIGHT_BOUND')
                health.append(value)
                measured = self.success(index, 'get_metrics')
                self.metrics_shape(measured)
                need(measured['storage']['context'] == self.metric_contexts[index], 'METRICS_RUN_CONTEXT')
                metrics.append(measured)
            return health, metrics

        def dry_run(self):
            ident = self.plan['payment']['tx_id_hex']
            before = self.observations()
            for index in range(4):
                status = self.success(index, 'get_payment_status', tx_id_hex=ident)
                need(status == {'tx_id_hex': ident, 'status': 'UNKNOWN', 'receipt_b64': None,
                                'checkpoint_height': None, 'last_error': None}, 'UNSPENT_NOT_ADMITTED')
            dry = self.success(0, 'dry_run', payment_b64=base64.b64encode(self.payment).decode())
            need(dry == {'tx_id_hex': ident, 'status': 'VALID_NOT_RESERVED'}, 'POSITIVE_DRY_RUN')
            for index in range(4):
                status = self.success(index, 'get_payment_status', tx_id_hex=ident)
                need(status == {'tx_id_hex': ident, 'status': 'UNKNOWN', 'receipt_b64': None,
                                'checkpoint_height': None, 'last_error': None}, 'DRY_RUN_NOT_ADMITTED')
            after = self.observations()
            for index in range(4):
                first, last = before[0][index], after[0][index]
                need(all(first[k] == last[k] for k in ('height', 'state_hash_hex', 'durable_sequence',
                         'reserve_count', 'reserve_budget')), 'DRY_RUN_NO_DURABLE_CHANGE_STABLE_HEIGHT')
                first, last = before[1][index], after[1][index]
                need(first['storage']['db_open_epoch_hex'] == last['storage']['db_open_epoch_hex'], 'DRY_RUN_DB_EPOCH_STABLE')
                need(all(first[k] == last[k] for k in ('submitted', 'collector_completed', 'collector_unresolved'))
                     and all(first[k]['samples'] == last[k]['samples'] for k in ('reserve', 'publish', 'collector')),
                     'DRY_RUN_NO_SIGNING_OR_COLLECTOR')
            self.result['dry_run'] = {'status': 'PASS', 'before': before, 'after': after}

        def submit_and_wait(self):
            ident = self.plan['payment']['tx_id_hex']
            payload = base64.b64encode(self.payment).decode()
            result = self.success(0, 'submit_payment', payment_b64=payload)
            need(result == {'tx_id_hex': ident, 'status': 'PENDING_UNKNOWN'}, 'NONFINAL_FIRST_ADMISSION')
            self.result['submission'] = {'tx_id_hex': ident, 'payment_sha256': sha(self.payment), 'admission': result}
            statuses = None
            for attempt in range(32):
                current = [self.success(i, 'get_payment_status', tx_id_hex=ident) for i in range(4)]
                for item in current:
                    keys(item, ('status', 'tx_id_hex', 'checkpoint_height', 'receipt_b64', 'last_error'), 'STATUS_FIELDS')
                    need(item['tx_id_hex'] == ident and item['last_error'] is None, 'PAYMENT_STATUS_CONTEXT')
                if all(item['status'] == 'CHECKPOINTED' for item in current):
                    statuses = current
                    break
                time.sleep(self.remaining(1))
            need(statuses is not None, 'CHECKPOINT_WAIT_EXHAUSTED')
            height = statuses[0]['checkpoint_height']
            integer(height, 1, self.plan['bounds']['max_height'], 'PAYMENT_HEIGHT')
            need(all(item['checkpoint_height'] == height and item['receipt_b64'] is not None for item in statuses),
                 'ALL_VALIDATORS_CHECKPOINTED')
            retry = self.success(0, 'submit_payment', payment_b64=payload)
            need(retry == statuses[0], 'EXACT_BYTE_CHECKPOINTED_RETRY')
            self.result['checkpointed_statuses'] = statuses
            self.checked('EXACT_AUTHORIZED_BYTES_SUBMITTED_AND_RETRIED', True)
            return height

        def artifacts(self):
            rows, hashes = [], {}
            ids = sorted(self.plan['baseline']['tx_ids'] + [self.plan['payment']['tx_id_hex']])
            for index in range(4):
                for ident in ids:
                    for kind in KINDS:
                        envelope = self.request(index, 'get_artifact', tx_id_hex=ident, kind=kind)
                        value = None
                        if envelope['ok']:
                            data = envelope['data']
                            keys(data, ('tx_id_hex', 'kind', 'artifact_b64'), 'ARTIFACT_FIELDS')
                            need(data['tx_id_hex'] == ident and data['kind'] == kind, 'ARTIFACT_CONTEXT')
                            value = common.canonical_b64(data['artifact_b64'], 65536)
                            need(value, 'NONEMPTY_ARTIFACT')
                            if kind == 'payment' and ident == self.plan['payment']['tx_id_hex']:
                                need(value == self.payment, 'EXACT_RETAINED_PAYMENT')
                            if kind == 'receipt' and ident == self.plan['payment']['tx_id_hex']:
                                expected = self.result['checkpointed_statuses'][index]['receipt_b64']
                                need(value == common.canonical_b64(expected, 65536), 'STATUS_RECEIPT_BINDING')
                        else:
                            need(envelope['code'] == 'NOT_FOUND' and kind == 'publish_vote', 'ARTIFACT_MISSING')
                        rows.append({'node_index': index, 'tx_id_hex': ident, 'kind': kind,
                                     'artifact_hex': None if value is None else value.hex()})
                        hashes[f'{index}:{ident}:{kind}'] = None if value is None else sha(value)
            return rows, hashes

        def history(self, included_height):
            tip = self.success(0, 'get_health')['height']
            integer(tip, max(included_height, self.plan['baseline']['history_height']), self.plan['bounds']['max_height'], 'PINNED_TIP')
            folder = self.directory / 'api-history'
            folder.mkdir(mode=0o700)
            next_height, total, metadata = 1, 0, None
            while next_height <= tip:
                # Explicit ordinary one-entry page, then bounded full pages.
                limit = 1 if next_height == 1 else min(16, tip - next_height + 1)
                page = self.success(0, 'stream_checkpoints', from_height=next_height, limit=limit)
                keys(page, ('checkpoints', 'next_height', 'tip_height'), 'PAGE_FIELDS')
                need(type(page['tip_height']) is int and page['tip_height'] >= tip
                     and type(page['checkpoints']) is list and 0 < len(page['checkpoints']) <= limit, 'PAGE_BOUNDS')
                for entry in page['checkpoints']:
                    block, commit = self.checkpoint_shape(entry, next_height)
                    total += len(block) + len(commit)
                    need(total <= self.plan['bounds']['max_history_bytes'], 'DOWNLOADED_HISTORY_BOUND')
                    for label, data in (('block', block), ('commit', commit)):
                        with (folder / f'{label}-{next_height}.json').open('xb') as stream:
                            stream.write(data)
                    metadata = entry['replay']
                    next_height += 1
                need(type(page['next_height']) is int and page['next_height'] == next_height, 'PAGE_CONTIGUITY')
            for index in range(4):
                entry = self.success(index, 'get_checkpoint', height=tip)
                block, _commit = self.checkpoint_shape(entry, tip)
                need(block == read(folder / f'block-{tip}.json', MAX_BLOCK_JSON)
                     and entry['replay'] == metadata, 'DIRECT_CHECKPOINT_PAGE_JOIN')
            return folder, tip, metadata

        def matrix(self):
            self.context()
            self.dry_run()
            included_height = self.submit_and_wait()
            rows, first = self.artifacts()
            folder, height, metadata = self.history(included_height)
            _rows_again, second = self.artifacts()
            need(first == second, 'RETAINED_ARTIFACT_BYTES_STABLE')
            final = self.native('final', folder, height, rows)
            need(metadata == {'state_hash_hex': final['state_hash_hex'], 'root_hex': final['root_hex'],
                              'tree_size': final['tree_size'], 'engine_block_hash_hex': final['native_tip_hex']},
                 'NATIVE_REPLAY_API_METADATA_JOIN')
            self.result['final_observations'] = self.observations()
            need(self.operations == OPERATIONS, 'ALL_NINE_POSITIVE_OPERATIONS')
            self.result['artifact_sha256'] = first
            self.checked('NATIVE_SIGNED_HISTORY_AND_ALL_ARTIFACTS_VERIFIED', True)

        def execute(self):
            with self.run.lock():
                need(all(not self.run.check_process(p) for p in self.run.processes()), 'RUN_MUST_START_STOPPED')
            self.native('preflight', self.report / 'verified-history/v000',
                        self.plan['baseline']['history_height'], [])
            try:
                self.started_owned = True
                need(self.run.start()['ready'], 'FROZEN_RUN_READY')
                with self.run.lock():
                    self.matrix()
            finally:
                pending = sys.exc_info()[1]
                if pending is not None:
                    code = str(pending)
                    self.result['operation_failure'] = (code if isinstance(pending, OrdinaryError)
                        and re.fullmatch('[A-Z0-9_]+', code) else type(pending).__name__)
                signal.setitimer(signal.ITIMER_REAL, 0)
                if self.started_owned:
                    try:
                        stopped = self.run.stop()
                        need(stopped['status'] == 'STOPPED'
                             and all(not self.run.check_process(p) for p in self.run.processes()), 'OWNED_STOPPED')
                        self.result['stopped'] = stopped
                        self.result['sanitized_report'] = self.lab.report(self.run, None)
                    except Exception as cleanup:
                        self.result['cleanup_failure'] = type(cleanup).__name__
                        raise

        def finish(self, failure):
            self.result.update(status='FAIL' if failure else 'PASS', error=failure,
                request_count=self.request_count, operations=sorted(self.operations),
                duration_ns=time.monotonic_ns() - self.started)
            new_file(self.directory / 'result.json', self.result)
            return {'status': self.result['status'], 'error': failure,
                    'requests': self.request_count, 'evidence': str(self.directory / 'result.json')}
    return Ordinary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True, type=Path)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--execute', required=True, action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    experiment = None
    failure = None
    try:
        plan = load_plan(args.plan, args.plan_sha256)
        root = Path(plan['repository_root'])
        manifest, payment = validate_inputs(plan)
        guard = load_module('cec_ordinary_ram_guard', root / 'scripts/cec-ram-only.py')
        guard.zero_swap_snapshot()
        common = load_module('cec_ordinary_reviewed_helpers', root / 'scripts/cec-api-matrix.py')
        lab, run = common.load_driver(root, Path(plan['run_dir']))
        need(run.manifest == manifest and run.manifest_hash == plan['manifest_sha256'], 'FROZEN_DRIVER_JOIN')
        Path(plan['output_dir']).mkdir(mode=0o700)
        new_file(Path(plan['output_dir']) / 'plan-binding.json', {'plan_path': str(args.plan),
                 'plan_sha256': args.plan_sha256, 'harness_sha256': plan['harness']['sha256']})
        experiment = ordinary_class(common)(plan, args.plan, args.plan_sha256, lab, run, payment)
        def deadline(_number, _frame):
            raise OrdinaryError('RUN_DEADLINE_OR_SIGNAL')
        signal.signal(signal.SIGALRM, deadline)
        signal.signal(signal.SIGTERM, deadline)
        signal.setitimer(signal.ITIMER_REAL, plan['bounds']['timeout_seconds'])
        experiment.execute()
    except (Exception, KeyboardInterrupt) as error:
        code = str(error)
        failure = code if isinstance(error, OrdinaryError) and re.fullmatch('[A-Z0-9_]+', code) else type(error).__name__
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    result = experiment.finish(failure) if experiment else {'status': 'FAIL', 'error': failure}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
