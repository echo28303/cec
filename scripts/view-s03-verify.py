#!/usr/bin/env python3
"""Bounded public-only S03 standalone-verifier checks after the owners close."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

SOURCE = Path(__file__).resolve().parent.parent
ROOTS = [SOURCE / '.local/view-s03' / attempt for attempt in ('r1', 'r2')]


def run(args):
    root = args.root
    if root not in ROOTS:
        raise RuntimeError('VIEW_EXACT_ROOT')
    manifest = json.loads((root / 'native/manifest.json').read_text())
    runtime = json.loads((root / 'runtime.json').read_text())
    exported = json.loads((root / 'results/view-exports.json').read_text())
    if exported['status'] != 'PASS' or not exported['actual_owner_ipc']:
        raise RuntimeError('VIEW_EXPORT_REQUIRED')
    binary = args.verifier.resolve(strict=True)
    helper = runtime['roles']['helper']['path']
    command = [str(binary), 'verify', '--profile', str(root / 'native/profile'),
               '--native-helper', helper, '--genesis', str(root / 'native/engine-genesis.json'),
               '--genesis-sha256', manifest['engine_genesis_sha256'],
               '--config-hash', manifest['config_hash_hex'], '--blocks', str(root / 'history'),
               '--height', str(exported['height']),
               '--local-authorization', str(root / 'native/pndr-local-authorization.json')]
    # No owner configuration, wallet path, credential, socket or private key is
    # handed to these child processes; the environment is deliberately minimal.
    environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'RAYON_NUM_THREADS': '4'}

    def execute(path, replacement=None, expected=None):
        argv = command + ['--disclosure', str(path)]
        if replacement:
            flag, value = replacement
            argv[argv.index(flag) + 1] = value
        result = subprocess.run(argv, env=environment, capture_output=True, timeout=150)
        if expected is None:
            if result.returncode != 0:
                raise RuntimeError('VIEW_VERIFY_FAILED ' + result.stderr.decode()[:200])
            report = json.loads(result.stdout)
            if report['status'] != 'AUTHENTICATED_RECEIPT' or 'owner' in report or 'rho' in report:
                raise RuntimeError('VIEW_REPORT')
            return report
        if result.returncode == 0 or result.stdout or expected not in result.stderr:
            raise RuntimeError('VIEW_REFUSAL ' + expected.decode())
        return result.stderr.decode().strip()

    reports = []
    for row in exported['records']:
        path = Path(row['file'])
        report = execute(path)
        if (report['asset_id'] != row['asset'] or report['output_index'] != row['index']
                or report['transaction_id'] != exported['transaction']
                or int(report['anchor_height']) != exported['height']):
            raise RuntimeError('VIEW_SELECTED_REPORT')
        reports.append(report)
    first = Path(exported['records'][0]['file'])
    original = first.read_bytes()
    scratch = root / 'verifier-refusals'
    scratch.mkdir(mode=0o700, exist_ok=True)

    def private(name, contents):
        path = scratch / name
        if path.exists():
            if path.read_bytes() != contents:
                raise RuntimeError('VIEW_REFUSAL_COPY_CHANGED')
            return path
        with path.open('xb') as output:
            os.chmod(path, 0o600)
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        return path

    changed = bytearray(original)
    changed[202] ^= 1  # selected atomic amount, valid encoding but wrong commitment
    refusals = {
        'altered_record': execute(private('altered.cecv', changed), expected=b'CommitmentMismatch'),
        'wrong_independent_trust': execute(first, ('--config-hash', '00' * 32), b'TRUST'),
        'insufficient_successor': execute(first, ('--height', reports[0]['inclusion_height']), b'SuccessorRequired'),
        'short_record': execute(private('short.cecv', original[:-1]), expected=b'InvalidEncoding'),
        'trailing_record': execute(private('trailing.cecv', original + b'\0'), expected=b'INPUT_LENGTH'),
    }
    result = {'status': 'PASS', 'public_only_distinct_process': True,
              'verifier_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'reports': reports, 'refusals': refusals}
    output = root / 'results/view-verification.json'
    with output.open('x') as file:
        os.chmod(output, 0o600)
        json.dump(result, file, sort_keys=True, indent=2)
        file.write('\n')
    print('VIEW_S03_INDEPENDENT_VERIFICATION_PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--verifier', type=Path, required=True)
    run(parser.parse_args())
