#!/usr/bin/env python3
"""Read-only S07 compatibility recheck; write fresh private S08 outputs only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('view_s07_validation', SOURCE / 'scripts/view-s07-verify.py')
validation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)
need, read, digest = validation.need, validation.read, validation.digest


def run(args):
    os.umask(0o077)
    root = SOURCE / '.local/view-s07/r1'
    output = SOURCE / '.local/view-s08/recheck-01'
    baseline = read(validation.regular(args.baseline))['s07_reference']
    build = read(validation.regular(args.build_record))
    binary = validation.regular(args.verifier)
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=SOURCE, text=True).strip()
    tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=SOURCE, text=True).strip()
    need(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=SOURCE),
         'VIEW_COMMITTED_CANDIDATE_REQUIRED')
    need(build['source_head'] == head and build['source_tree'] == tree
         and build['verifier_sha256'] == digest(binary), 'VIEW_CURRENT_BUILD_BINDING')
    need(digest(SOURCE / 'Cargo.lock') == build['root_lock_sha256'] == baseline['root_lock_sha256'],
         'VIEW_S07_LOCK_COMPATIBILITY')
    need(read(root / 'result.json')['status'] == 'PASS', 'VIEW_GENUINE_S07_REQUIRED')
    services = validation.closed_services(root)
    expectations, expectation_paths = zip(*(validation.approved(root, label) for label in ('F1', 'F2')))
    exports = [read(root / f'results/view-s07-export-{label}.json') for label in ('F1', 'F2')]
    spent = read(root / 'results/view-s07-spend.json')
    manifest, runtime = read(root / 'native/manifest.json'), read(root / 'runtime.json')
    frozen = read(root / 'artifact-bindings.json')['provenance']['build_metadata']
    historical = [
        (Path(frozen['disclosure_verifier_path']), baseline['historical_verifier_sha256']),
        (Path(runtime['roles']['helper']['path']), baseline['historical_helper_sha256']),
        (Path(runtime['roles']['wallet_test']['path']), frozen['wallet_test_sha256']),
    ]
    for path, expected in historical:
        need(digest(validation.regular(path)) == expected, 'VIEW_HISTORICAL_EXECUTABLE_PIN')
    helper = historical[1][0]
    trust = [root / 'native/profile', helper, root / 'native/engine-genesis.json',
             root / 'native/pndr-local-authorization.json']
    need(manifest['engine_genesis_sha256'] == digest(trust[2]) == baseline['engine_genesis_sha256']
         and manifest['config_hash_hex'] == baseline['configuration'], 'VIEW_ORIGINAL_TRUST')
    profile = read(root / 'results/view-s07-profile.json')
    need(profile['proof_profile'] == baseline['monetary_profile']
         and profile['control_profile'] == baseline['control_profile'], 'VIEW_ORIGINAL_PROFILES')
    first, second = expectations
    need(first['records'] == second['records'] and first['transaction'] == second['transaction']
         == baseline['creation']['transaction_id'] and spent['status'] == 'PASS'
         and spent['transaction'] == baseline['consumer']['transaction_id']
         and int(spent['height']) == 106 and int(spent['transaction_index']) == 0,
         'VIEW_ORIGINAL_CREATION_CONSUMER')
    receipts = exports[0]['records']
    need(len(receipts) == 2, 'VIEW_TWO_RECEIPTS')
    selected = [Path(row['file']) for row in receipts]
    grants = [Path(item['grant_file']) for item in exports]
    keys = [Path(item['audit_key_file']) for item in exports]
    original_verification = read(root / 'results/view-s07-verification.json')
    need(original_verification['status'] == 'PASS', 'VIEW_ORIGINAL_VERIFICATION')
    supplied = original_verification['supplied_inputs']
    for paths_used, prior in (
            (trust, supplied['public_trust']),
            (expectation_paths, supplied['approved_expectations']),
            ([Path(item['blocks']) for item in expectations],
             [entry for group in supplied['histories'] for entry in group])):
        need([entry for path in paths_used for entry in validation.inventory(path)] == prior,
             'VIEW_ORIGINAL_INPUT_INVENTORY')
    for path, prior in zip(selected + grants, supplied['per_process'][:4]):
        need(prior['expected_result'] == 'PASS' and digest(path) == prior['selected_input'][0]['sha256'],
             'VIEW_ORIGINAL_SELECTED_BYTES')
    for path, prior in zip(keys, supplied['per_process'][2:4]):
        need(digest(path) == prior['audit_key'][0]['sha256'], 'VIEW_ORIGINAL_AUDIT_KEY_BYTES')
    for index, (expected, exported) in enumerate(zip(expectations, exports)):
        cut = baseline['cuts'][index]
        need((int(expected['cut']), int(expected['replay_height'])) == (cut['F'], cut['R'])
             and int(expected['creation_height']) == 40
             and all(exported[field] == expected[field] for field in
                     ('cut', 'replay_height', 'expected_manifest', 'mode', 'challenge'))
             and exported['status'] == 'PASS' and exported['actual_owner_ipc']
             and exported['financial_nonmutation']
             and exported['financial_before'] == exported['financial_after'], 'VIEW_ORIGINAL_EXPORT')
    paths = [*trust, *expectation_paths, *selected, *grants, *keys,
             *(path for path, _ in historical), args.baseline, args.build_record, binary,
             root / 'artifact-bindings.json', root / 'runtime.json', root / 'native/manifest.json',
             root / 'result.json', root / 'results/view-s07-verification.json',
             root / 'results/view-s07-profile.json', root / 'results/view-s07-spend.json',
             *(root / f'results/view-s07-export-{label}.json' for label in ('F1', 'F2')),
             *(Path(item['blocks']) for item in expectations)]

    def inventory():
        entries = [entry for path in paths for entry in validation.inventory(path)]
        for entry in entries:
            metadata = Path(entry['path']).stat()
            entry.update(inode=metadata.st_ino, mode=metadata.st_mode, uid=metadata.st_uid,
                         mtime_ns=metadata.st_mtime_ns)
        return entries

    before = inventory()
    validation.private_directory(output)
    validation.private_file(output / 'inputs-before.json', (json.dumps(before, indent=2) + '\n').encode())
    executions = []

    def execute(label, kind, expectation, evidence, key=None, replacements=(), refusal=None):
        command = [str(binary), kind, '--profile', str(trust[0]), '--native-helper', str(helper),
                   '--genesis', str(trust[2]), '--genesis-sha256', baseline['engine_genesis_sha256'],
                   '--config-hash', baseline['configuration'], '--blocks', expectation['blocks'],
                   '--height', str(expectation['replay_height']), '--local-authorization', str(trust[3])]
        if kind == 'verify':
            command += ['--disclosure', str(evidence)]
        else:
            command += ['--grant', str(evidence), '--audit-key-file', str(key),
                        '--expected-manifest', expectation['expected_manifest'],
                        '--mode', expectation['mode'], '--challenge', expectation['challenge']]
        for flag, value in replacements:
            command[command.index(flag) + 1] = str(value)
        result = subprocess.run(command, env=validation.ENVIRONMENT, capture_output=True, timeout=180,
                                cwd=output, stdin=subprocess.DEVNULL)
        validation.private_file(output / f'{label}.stdout', result.stdout)
        validation.private_file(output / f'{label}.stderr', result.stderr)
        executions.append(dict(label=label, argv=command, environment=validation.ENVIRONMENT,
                               returncode=result.returncode, expected=refusal or 'PASS'))
        if refusal:
            need(result.returncode != 0 and not result.stdout
                 and result.stderr.startswith(b'VERIFICATION_FAILED ')
                 and refusal.encode() in result.stderr, 'VIEW_REFUSAL_' + label)
            return refusal
        need(result.returncode == 0 and not result.stderr, 'VIEW_VERIFIER_' + label)
        return json.loads(result.stdout)

    try:
        receipt_reports = []
        for index, (row, path) in enumerate(zip(receipts, selected)):
            report = execute(f'receipt-{index}', 'verify', first, path)
            need(report['status'] == 'AUTHENTICATED_RECEIPT'
                 and validation.row_identity(report) == (first['transaction'], int(row['index']), row['asset'])
                 and int(report['atomic_amount']) == 5 and int(report['inclusion_height']) == 40
                 and int(report['transaction_index']) == 0
                 and int(report['append_position']) == 10 + int(row['index'])
                 and (int(report['cut_height']), int(report['anchor_height'])) == (40, 41),
                 'VIEW_RECEIPT_LOCATOR')
            receipt_reports.append(report)
        reports = []
        for index, expectation in enumerate(expectations):
            report = execute(f'grant-F{index + 1}', 'verify-grant', expectation, grants[index], keys[index])
            validation.check_report(report, expectation, spent, later=index == 1)
            cut = baseline['cuts'][index]
            need(report['cut_state_hash'] == cut['state_hash'] and report['anchor_hash'] == cut['anchor_hash']
                 and report['profile'] == baseline['monetary_profile']
                 and report['configuration'] == baseline['configuration']
                 and report['engine_genesis_sha256'] == baseline['engine_genesis_sha256'], 'VIEW_CUT_CONTEXT')
            need(all(int(row['transaction_index']) == 0
                     and int(row['append_position']) == 10 + int(row['output_index']) for row in report['rows']),
                 'VIEW_GRANT_LOCATORS')
            reports.append(report)
        for field in ('cut_state_hash', 'anchor_hash', 'network', 'configuration', 'profile', 'engine_genesis_sha256'):
            need(all(report[field] == reports[0][field] for report in receipt_reports), 'VIEW_RECEIPT_GRANT_CONTEXT')
        refusals = {
            'wrong_configuration': execute('wrong-configuration', 'verify-grant', first, grants[0], keys[0],
                                          [('--config-hash', 'ff' * 32)], 'TRUST'),
            'F1_with_later_history': execute('later-history', 'verify-grant', first, grants[0], keys[0],
                                           [('--height', second['replay_height']), ('--blocks', second['blocks'])],
                                           'Control(Proof(Binding))'),
        }
        result = dict(status='PASS', scope='S08 current verifier compatibility with retained S07 generation',
                      historical_generation=dict(source=baseline['source_commit'], executables=[
                          dict(path=str(path), sha256=sha) for path, sha in historical]),
                      current_verification=build, services_closed=services, executions=executions,
                      monetary_profile=reports[0]['profile'], control_profile=profile['control_profile'],
                      control_identity_check='Current strict snapshot loader derives and compares the bound control profile',
                      receipt_reports=receipt_reports, grant_reports=reports, refusals=refusals,
                      supplied_input_boundary=True, os_sandbox_claimed=False, new_chain=False)
    finally:
        after = inventory()
        validation.private_file(output / 'inputs-after.json', (json.dumps(after, indent=2) + '\n').encode())
        need(before == after, 'VIEW_RETAINED_INPUT_MUTATION')
    result['selected_inputs_unchanged'] = True
    validation.private_file(output / 'result.json', (json.dumps(result, indent=2) + '\n').encode())
    print('VIEW_S08_RECHECK_PASS receipts=2 grants=2 refusals=2 inputs_unchanged=true')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verifier', type=Path, required=True)
    parser.add_argument('--build-record', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True, help='S08 packet BASELINE.json')
    run(parser.parse_args())
