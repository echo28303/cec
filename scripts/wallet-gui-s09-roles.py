#!/usr/bin/env python3
"""Select the actual, successful Cargo artifacts for the fresh GUI S09 fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


C = Path(__file__).resolve().parents[1]
LOCAL = 'pndr-local-network-candidate'
ACCOUNT = 'wallet-accounts-candidate'
FAULT = 'local-fault-tests'
GROUPS = {
    'native': {
        'generator': ('cec-lab', False, {LOCAL}),
        'node': ('cec-node', False, {LOCAL}),
        'history': ('cec-retained-history', False, {LOCAL}),
    },
    'wallet': {
        'wallet': ('cec-wallet', False, {LOCAL, ACCOUNT}),
        'verifier': ('pndr-archive-verifier', False, {LOCAL, ACCOUNT}),
        'quote_fixture': ('native_gui_s09_quote_fixture', False, {LOCAL, ACCOUNT}),
    },
    'fixture': {'wallet_test': ('cec_wallet', True, {LOCAL, ACCOUNT, FAULT})},
    'private': {
        'archive': ('s17-archive-owner', False, set()),
        'envelope': ('pndr-nd1-worker', False, set()),
        'seal': ('pndr-nd1-seal-worker', False, set()),
        'contact': ('pndr-contact-history-worker', False, set()),
        'escrow': ('pndr-payment-request-worker', False, set()),
    },
    'provider': {
        'provider': ('s17-coordinator', False, {'s13-coordinator'}),
        'current_discovery': ('s17-coordinator', False, {'s13-coordinator'}),
    },
}
LOCKS = {
    'engine': ('abci-engine-lock.json', 'engine'),
    'helper': ('abci-observer-swaps-s07-lock.json', None),
    'engine_guard': ('abci-engine-guard-swaps-s09-candidate-lock.json', None),
}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cargo_records(path, expected):
    require(path.resolve(strict=True) == path and path.is_file(), 'GUI_S09_CANONICAL_CARGO_LOG')
    with path.open() as stream:
        records = [json.loads(line) for line in stream]
    require([row.get('success') for row in records if row['reason'] == 'build-finished'] == [True],
            f'GUI_S09_ACTUAL_SUCCESSFUL_BUILD: {path.name}')
    output = {}
    for role, (target, test, features) in expected.items():
        candidates = [row for row in records if row['reason'] == 'compiler-artifact' and row['executable']
                      and row['target']['name'] == target and row['profile']['test'] is test]
        require(len(candidates) == 1, f'GUI_S09_EXACT_CARGO_EXECUTABLE: {role}')
        row = candidates[0]
        actual = set(row['features'])
        executable = Path(row['executable'])
        source = Path(row['target']['src_path']).resolve(strict=True)
        require(features <= actual and (test or FAULT not in actual) and row['profile']['opt_level'] == '3'
                and source.is_relative_to(C) and executable.resolve(strict=True) == executable
                and executable.is_file() and os.access(executable, os.X_OK), f'GUI_S09_EXACT_ARTIFACT_SCOPE: {role}')
        output[role] = dict(path=str(executable), sha256_hex=digest(executable), target=row['target'],
            features=sorted(actual), profile=row['profile'], package_id=row['package_id'], fresh=row['fresh'])
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in GROUPS:
        parser.add_argument(f'--{name}', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    compiler, logs = {}, {}
    for name, expected in GROUPS.items():
        path = getattr(args, name).absolute()
        compiler.update(cargo_records(path, expected))
        logs[str(path)] = digest(path)
    roles = {name: row['path'] for name, row in compiler.items() if name != 'quote_fixture'}
    roles.update(driver=str(C / 'scripts/cec-lab'), artifact_helper=str(C / 'scripts/cec_artifacts.py'))
    immutable = {}
    for role, (file, entry) in LOCKS.items():
        lock = C / 'artifacts' / file
        selected = json.loads(lock.read_bytes())
        sha256 = (selected[entry] if entry else selected)['binary_sha256']
        image = C / '.local/artifact-store/objects/sha256' / sha256
        require(image.resolve(strict=True) == image and image.is_file() and digest(image) == sha256
                and stat.S_IMODE(image.stat().st_mode) == 0o500, f'GUI_S09_REVIEWED_ROLE_PIN: {role}')
        roles[role] = str(image)
        immutable[role] = dict(source_lock=file, source_lock_sha256=digest(lock), sha256_hex=sha256)
    roles['_build_metadata'] = dict(schema='cec-wallet-gui-s09-cargo-selection-v1',
        source=str(C), cargo_logs_sha256=logs, compiler_roles=compiler, reviewed_immutable_roles=immutable)
    with args.output.open('x') as stream:
        json.dump(roles, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == '__main__':
    main()
