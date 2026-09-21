#!/usr/bin/env python3
"""Create one pinned ordinary API plan; no signing, network or native execution.

All PATH SHA256 pairs are explicit caller pins. Metadata checks are not native
validation or review authority. Only the new plan file is written (mode 0600).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

HELPER_FIELDS = set('schema state base_source_commit base_source_tree source_root source_files source_census source_archive binary_files build_command build_log build_record cargo_artifacts toolchain features review_adoption'.split())


def require(ok, code):
    if not ok:
        raise ValueError(code)


def load_harness(pair):
    path, pin = pair
    require(re.fullmatch('[0-9a-f]{64}', pin) is not None, 'HARNESS_PIN_ENCODING')
    file = Path(path)
    require(file.is_absolute() and str(file) == path and file.resolve(strict=True) == file,
            'HARNESS_CANONICAL_PATH')
    # Hash precisely the bytes executed; avoid import bytecode caches/TOCTOU.
    with file.open('rb') as stream:
        raw = stream.read(128 * 1024 + 1)
    require(len(raw) <= 128 * 1024 and hashlib.sha256(raw).hexdigest() == pin, 'HARNESS_PIN')
    module = type(sys)('cec_api_ordinary_plan_builder_harness')
    module.__file__ = path
    exec(compile(raw, path, 'exec'), module.__dict__)
    return module


def pinned(h, pair, *, maximum=8 * 1024 * 1024, private=False):
    path, checksum = pair
    h.hexid(checksum)
    raw = h.read(path, maximum, private=private)
    h.need(h.sha(raw) == checksum, 'CALLER_PIN')
    return raw


def ref(pair):
    return dict(zip(('path', 'sha256'), pair))


def source_identity(h, root, pairs):
    h.need(4 <= len(pairs) <= 32 and len({p[0] for p in pairs}) == len(pairs), 'GRAPH_COUNT')
    artifacts, schemas = {}, {}
    support = h.canonical(str(root.parent / 'cec-support/evidence'))
    for pair in pairs:
        h.need(h.canonical(pair[0]).is_relative_to(support), 'PUBLIC_GRAPH_BOUNDARY')
        value = h.decode(pinned(h, pair))
        schema = value['schema']
        h.need(schema not in schemas, 'DUPLICATE_GRAPH_SCHEMA')
        schemas[schema] = value
        artifacts[pair[0]] = pair[1]
    op = schemas['cec-ordinary-operational-source-census-v1']
    network = schemas['cec-concurrent-network-freeze-v2']
    plan = {'repository_root': str(root), 'source_commit': op['base_commit'],
            'source_tree': op['base_tree'], 'source_files_sha256': op['operational_source_sha256'],
            'support_files_sha256': {}, 'qualified_artifacts': artifacts,
            'run_binaries_sha256': {name: row['sha256'] for name, row in network['binaries'].items()}}
    for name in ('scripts/cec-api-matrix.py', 'scripts/cec-ram-only.py'):
        actual = h.digest(root / name, 8 * 1024 * 1024)
        h.need(actual == plan['source_files_sha256'][name], 'SUPPORT_CENSUS_JOIN')
        plan['support_files_sha256'][name] = actual
    h.source_graph(plan)
    return plan


def baseline(h, common, report, summary, maximum):
    """Derive height and IDs from authenticated public signed-history bytes.

    Framing and identifiers only: native verifier must independently replay.
    """
    name = 'verified-history/result.json'
    result = h.decode(pinned(h, (str(report / name), summary['files_sha256'][name])))
    height = result['height']
    h.integer(height, 1, h.MAX_HEIGHT, 'BASELINE_HEIGHT')
    hashes = h.history_hashes(report / 'verified-history/v000', height, maximum)
    ids = set()
    for name, checksum in hashes.items():
        h.need(summary['files_sha256'].get('verified-history/v000/' + name) == checksum,
               'BASELINE_REPORT_PIN')
        if name.startswith('block-'):
            raw = h.read(report / 'verified-history/v000' / name, 16 * 1024 * 1024)
            h.need(h.sha(raw) == checksum, 'BASELINE_CHANGED')
            block = h.decode(raw)
            txs = block['result']['block']['data'].get('txs')
            h.need(txs is None or type(txs) is list, 'BASELINE_TXS')
            for entry in txs or []:
                receipt, = common.fields(common.canonical_b64(entry, 65536), 1, 65536)
                payment, _, _ = common.fields(receipt, 3, 65536)
                h.need(len(payment) == 9257, 'BASELINE_PAYMENT_LENGTH')
                ident = common.tx_id(payment)
                h.need(ident not in ids and len(ids) < 31, 'BASELINE_UNIQUE_IDS_BOUND')
                ids.add(ident)
    return {'history_height': height, 'tx_ids': sorted(ids)}


def helper_metadata(h, pair, image):
    value = h.decode(pinned(h, pair))
    h.keys(value, HELPER_FIELDS, 'HELPER_FIELDS')
    h.need(value['schema'] == 'cec-api-native-helper-build-v1'
           and value['state'] == 'REVIEWED_LOCAL_BUILD', 'HELPER_REVIEW_REQUIRED')
    h.keys(value['binary_files'], ('artifact_verify_current',), 'HELPER_IMAGE_ROLE')
    h.need(value['binary_files']['artifact_verify_current'] == ref(image), 'HELPER_IMAGE_JOIN')
    for name in ('base_source_commit', 'base_source_tree'):
        h.hexid(value[name], 40)
    for name in ('source_census', 'source_archive', 'build_log', 'build_record',
                 'cargo_artifacts', 'review_adoption'):
        h.reference(value[name])
    record = h.decode(h.read(value['build_record']['path']))
    h.need(record['state'] == 'TERMINAL' and type(record['exit_code']) is int
           and record['exit_code'] == 0 and record['timed_out'] is False
           and record['cwd'] == value['source_root'] and record['command'] == value['build_command']
           and record['log_sha256'] == value['build_log']['sha256'], 'HELPER_TERMINAL_RECORD')
    h.map_shape(value['source_files'])
    source = h.canonical(value['source_root'])
    for name, checksum in value['source_files'].items():
        h.need(h.digest(source / h.relative(name), 64 * 1024 * 1024) == checksum,
               'HELPER_SOURCE_PIN')


def create_plan(h, args):
    root = h.canonical(args.repository_root)
    plan = source_identity(h, root, args.qualified_artifact)
    harness = h.canonical(args.harness[0])
    h.need(harness.is_relative_to(root / '.local') and os.access(harness, os.X_OK), 'FROZEN_HARNESS')
    h.need(h.digest(harness, private=True) == args.harness[1], 'FROZEN_HARNESS_PIN')
    common_path = root / 'scripts/cec-api-matrix.py'
    common = h.load_module('cec_api_plan_common', common_path)
    run = h.private_directory(str(Path(args.manifest[0]).parent))
    h.need(run.is_relative_to(h.canonical(str(root / '.local'))) and run != root / '.local', 'RUN_BOUNDARY')
    h.need(args.manifest[0] == str(run / 'manifest.json')
           and args.sentinel[0] == str(run / 'RUN-SENTINEL.json'), 'RUN_FILES')
    manifest = h.decode(pinned(h, args.manifest, private=True))
    sentinel = h.decode(pinned(h, args.sentinel, private=True))
    h.need(manifest['schema'] == 'cec-lab-manifest-v0' and sentinel['schema'] == 'cec-lab-run-v0'
           and manifest['run_id'] == sentinel['run_id']
           and manifest['canonical_path'] == sentinel['canonical_path'] == str(run)
           and manifest['sentinel_sha256'] == args.sentinel[1]
           and manifest['mode'] == 'cec' and len(manifest['validators']) == 4, 'RUN_CONTEXT')
    h.need(h.read(run / 'manifest.sha256', 128, private=True).decode().strip() == args.manifest[1],
           'MANIFEST_SIDECAR')
    binaries = {name: row['sha256'] for name, row in manifest['binaries'].items()}
    # Keep every actual role, including any optional roles.
    for name, checksum in plan['run_binaries_sha256'].items():
        h.need(binaries.get(name) == checksum, 'RUN_QUALIFIED_BINARY')
    for name, row in manifest['binaries'].items():
        h.need(h.digest(run / h.relative(row['file']), private=True) == binaries[name], 'RUN_BINARY_PIN')
    report = h.canonical(str(Path(args.report[0]).parent))
    h.need(args.report[0] == str(report / 'report.json')
           and report.is_relative_to(h.canonical(str(root.parent / 'cec-support/evidence/lab'))), 'REPORT_BOUNDARY')
    summary = h.decode(pinned(h, args.report))
    h.need(summary['status'] == 'PASS' and summary['private_key_scan'] == 'PASS'
           and summary['run_id'] == manifest['run_id'], 'REPORT_CONTEXT')
    for name, checksum in summary['files_sha256'].items():
        h.need(h.digest(report / h.relative(name)) == checksum, 'PUBLIC_REPORT_PIN')
    public = h.decode(pinned(h, (str(report / 'manifest-public.json'),
                                summary['files_sha256']['manifest-public.json'])))
    for field in ('run_id', 'config_hash_hex', 'profile_id_hex', 'engine_genesis_sha256', 'mode'):
        h.need(public[field] == manifest[field], 'PUBLIC_MANIFEST_JOIN')
    image = h.canonical(args.native_verifier[0])
    h.need(image.is_relative_to(root / '.local') and os.access(image, os.X_OK)
           and h.digest(image, private=True) == args.native_verifier[1], 'HELPER_IMAGE_PIN')
    helper_metadata(h, args.helper_build, args.native_verifier)
    payment_path = h.canonical(args.payment[0])
    h.need(payment_path.is_relative_to(run), 'PAYMENT_BOUNDARY')
    payment = pinned(h, args.payment, maximum=9257, private=True)
    h.need(len(payment) == 9257 and common.tx_id(payment) == args.payment_tx_id, 'PAYMENT_ID_PIN')
    output = Path(args.output_dir)
    h.need(str(output) == args.output_dir and output.parent == h.private_directory(run / 'evidence')
           and not output.exists() and not output.is_symlink(), 'CREATE_ONLY_API_OUTPUT')
    base = baseline(h, common, report, summary, args.max_history_bytes)
    plan.update(schema='cec-api-ordinary-plan-v1', harness=ref(args.harness), run_dir=str(run),
                run_id=manifest['run_id'], manifest_sha256=args.manifest[1], sentinel_sha256=args.sentinel[1],
                profile_id_hex=manifest['profile_id_hex'], run_binaries_sha256=binaries,
                public_report=str(report), public_report_sha256=args.report[1],
                native_verifier={**ref(args.native_verifier), 'build_manifest': ref(args.helper_build)},
                payment={**ref(args.payment), 'tx_id_hex': args.payment_tx_id}, baseline=base,
                output_dir=str(output), bounds={'max_height': args.max_height,
                    'max_history_bytes': args.max_history_bytes, 'max_requests': 0,
                    'timeout_seconds': args.timeout_seconds})
    plan['bounds']['max_requests'] = h.request_floor(plan)
    h.validate_plan_shape(plan)
    status = h.decode(pinned(h, (str(report / 'status.json'), summary['files_sha256']['status.json'])))
    h.validate_baseline_status(status, manifest, plan)
    return plan


def write_plan(h, path, plan):
    target = Path(path)
    h.need(target.is_absolute() and str(target) == path
           and target.parent == h.private_directory(target.parent), 'PLAN_DESTINATION')
    raw = h.encoded(plan) + b'\n'
    h.need(len(raw) <= 2 * 1024 * 1024, 'PLAN_SIZE')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    h.need(h.read(target, private=True) == raw, 'PLAN_READBACK')
    return h.sha(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository-root', required=True)
    for name in ('harness', 'native-verifier', 'helper-build', 'manifest', 'sentinel', 'report', 'payment'):
        parser.add_argument('--' + name, nargs=2, metavar=('PATH', 'SHA256'), required=True)
    parser.add_argument('--qualified-artifact', nargs=2, metavar=('PATH', 'SHA256'), action='append', required=True)
    parser.add_argument('--payment-tx-id', required=True)
    parser.add_argument('--output-dir', required=True, help='Absent direct child of run/evidence; left absent')
    parser.add_argument('--plan-out', required=True, help='New file in an existing owner-only directory')
    parser.add_argument('--max-height', type=int, required=True, help='Explicit final height ceiling, at most 512')
    parser.add_argument('--max-history-bytes', type=int, default=256 * 1024 * 1024)
    parser.add_argument('--timeout-seconds', type=int, default=600)
    args = parser.parse_args()
    h = load_harness(args.harness)
    plan = create_plan(h, args)
    checksum = write_plan(h, args.plan_out, plan)
    print(json.dumps({'schema': 'cec-api-plan-created-v1', 'plan_sha256': checksum,
                      'matrix_request_bound': plan['bounds']['max_requests'],
                      'native_verification': 'NOT_RUN', 'api_execution': 'NOT_RUN'}))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Paths/content/secret-bearing diagnostics are never echoed.
        print('CEC_API_PLAN_CREATE_FAILED', file=sys.stderr)
        raise SystemExit(1)
