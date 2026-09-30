#!/usr/bin/env python3
"""Create deterministic public W05 workload and initializer-plan inputs.

This generator writes no run identity, key, genesis, wallet state, command, or
outcome.  CEC Lab remains the only authority that creates fresh run state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
WORKLOAD_SCHEMA = 'cec-sustained-admission-workload-v1'
CAMPAIGN_SCHEMA = 'cec-w05-public-input-campaign-v1'
INITIALIZER_SCHEMA = 'cec-lab-plan-v0'
ORDER = (
    ('real_wallet', 'cec', 1),
    ('real_wallet', 'bft-control', 1),
    ('real_wallet', 'bft-control', 2),
    ('real_wallet', 'cec', 2),
    ('consensus_only', 'bft-control', 1),
    ('consensus_only', 'cec', 1),
    ('consensus_only', 'cec', 2),
    ('consensus_only', 'bft-control', 2),
)
LOCAL = {'checkpoint_interval_ms': 15000, 'collector_workers': 1, 'engine_workers': 1,
    'max_pending': 4, 'max_per_peer': 4, 'node_proof_threads': 1, 'proof_workers': 2,
    'request_timeout_ms': 2000, 'verification_workers': 1}
LIMITS = {'max_checkpoint_bytes': 65536, 'max_checkpoint_transactions': 16,
          'max_frame_bytes': 65536, 'max_transaction_bytes': 10000}


class Refused(Exception):
    pass


def require(value, code):
    if not value:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def workload():
    return {'schema': WORKLOAD_SCHEMA,
        'schedule': {'arrival_interval_ms': 500, 'offered_interval_ms': 30000, 'drain_seconds': 120},
        'layout': 'unique_senders_shared_measured_recipient-v1',
        'actions': [{'sample': 'warmup' if index == 0 else 'measured',
            'sender': f's{index:02}', 'recipient': 'r00' if index == 0 else 'r-measured',
            'amount': 40, 'depends_on': None} for index in range(61)]}


def initializer(mode):
    require(mode in ('cec', 'bft-control'), 'MODE')
    wallets = [{'name': f's{index:02}', 'allocations_atomic': ['100']} for index in range(61)]
    wallets.extend([{'name': 'r00', 'allocations_atomic': []},
                    {'name': 'r-measured', 'allocations_atomic': []}])
    return {'schema': INITIALIZER_SCHEMA, 'mode': mode, 'validator_count': 4,
        'wallets': wallets, 'fixed_fee_atomic': '1', 'consensus_limits': dict(LIMITS),
        'local': dict(LOCAL)}


def readiness_workload():
    """Exercise the v3 shared-recipient/proof path, outside performance samples."""
    value = workload()
    value['schema'] = 'cec-w05-readiness-workload-v1'
    value['actions'] = value['actions'][:3]
    value['schedule']['offered_interval_ms'] = 1000
    return value


def readiness_initializer(mode):
    value = initializer(mode)
    value['wallets'] = value['wallets'][:3] + value['wallets'][-2:]
    return value


def generate_readiness(output):
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_relative_to(ROOT / '.local'),
            'PUBLIC_OUTPUT_REQUIRED')
    output.mkdir(mode=0o755)
    document = readiness_workload()
    raw = encoded(document)
    write_new(output / 'workload.json', raw)
    runs = []
    for ordinal, mode in enumerate(('bft-control', 'cec'), 1):
        directory = output / f'order-{ordinal:02}'
        directory.mkdir(mode=0o755)
        plan = readiness_initializer(mode)
        plan_raw = encoded(plan)
        write_new(directory / 'initializer-plan.json', plan_raw)
        runs.append({'order': ordinal, 'kind': 'consensus_only', 'mode': mode,
            'initializer_plan': {'path': f'order-{ordinal:02}/initializer-plan.json',
                                 'sha256': sha(plan_raw)}})
    index = {'schema': 'cec-w05-readiness-public-inputs-v1', 'state': 'PUBLIC_INPUTS_ONLY',
        'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
        'workload': {'path': 'workload.json', 'sha256': sha(raw)}, 'runs': runs,
        'required_pilots': 2, 'maximum_initializations': 4,
        'retry_rule': 'Two additional fresh identities only after diagnosed defects; retain failures.',
        'native_outer_timeout_seconds': 900, 'preparation_timeout_seconds': 180,
        'export_stage_timeout_seconds': 180,
        'fixed_contract': {'warmup_actions': 1, 'measured_actions': 2,
            'arrival_interval_ms': 500, 'offered_interval_ms': 1000, 'drain_seconds': 120,
            'genuine_proofs': True, 'reference_durability': True}}
    write_new(output / 'campaign.json', encoded(index))
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return index


def validate_workload(value):
    require(type(value) is dict and set(value) == {'schema', 'schedule', 'layout', 'actions'}
            and value['schema'] == WORKLOAD_SCHEMA
            and value['schedule'] == {'arrival_interval_ms': 500, 'offered_interval_ms': 30000,
                                      'drain_seconds': 120}
            and value['layout'] == 'unique_senders_shared_measured_recipient-v1'
            and type(value['actions']) is list and len(value['actions']) == 61, 'WORKLOAD')
    for index, action in enumerate(value['actions']):
        require(type(action) is dict
                and action == {'sample': 'warmup' if index == 0 else 'measured',
                    'sender': f's{index:02}', 'recipient': 'r00' if index == 0 else 'r-measured',
                    'amount': 40, 'depends_on': None}, 'WORKLOAD')
    return value


def validate_initializer(value, mode):
    require(type(value) is dict
            and set(value) == {'schema', 'mode', 'validator_count', 'wallets', 'fixed_fee_atomic',
                               'consensus_limits', 'local'}
            and value['schema'] == INITIALIZER_SCHEMA and value['mode'] == mode
            and value['validator_count'] == 4 and value['fixed_fee_atomic'] == '1'
            and value['consensus_limits'] == LIMITS and value['local'] == LOCAL
            and type(value['wallets']) is list and len(value['wallets']) == 63, 'INITIALIZER')
    expected = [{'name': f's{index:02}', 'allocations_atomic': ['100']} for index in range(61)]
    expected.extend([{'name': 'r00', 'allocations_atomic': []},
                     {'name': 'r-measured', 'allocations_atomic': []}])
    require(value['wallets'] == expected
            and sum(len(wallet['allocations_atomic']) for wallet in value['wallets']) == 61
            and sum(int(amount) for wallet in value['wallets']
                    for amount in wallet['allocations_atomic']) == 6100, 'INITIALIZER')
    return value


def campaign(workload_sha, plans):
    rows = []
    for order, ((kind, mode, repetition), plan) in enumerate(zip(ORDER, plans, strict=True), 1):
        slug = 'real' if kind == 'real_wallet' else 'consensus'
        control = 'cec' if mode == 'cec' else 'bft'
        rows.append({'order': order, 'kind': kind, 'mode': mode, 'repetition': repetition,
            'fresh_run_name_template': f'a5-w05-o{order:02}-{slug}-{control}-{{fresh_suffix}}',
            'initializer_plan': {'path': f'order-{order:02}/initializer-plan.json',
                                 'sha256': sha(encoded(plan))}})
    return {'schema': CAMPAIGN_SCHEMA, 'state': 'PUBLIC_INPUTS_ONLY',
        'workload': {'path': 'workload.json', 'sha256': workload_sha},
        'fixed_contract': {'wallet_count': 63, 'allocation_count': 61, 'issued_atomic': 6100,
            'sender_allocation_atomic': 100, 'fee_atomic': 1, 'warmup_actions': 1,
            'measured_actions': 60, 'arrival_interval_ms': 500, 'offered_interval_ms': 30000,
            'drain_seconds': 120, 'max_pending': 4},
        'runs': rows,
        'runtime_substitutions': {
            'fresh_suffix': 'Required unique operator-selected lowercase alphanumeric suffix before initialization.',
            'run_id': 'Generated only by cec-lab initialize; absent from these public inputs.',
            'keys_genesis_and_state': 'Generated only by cec-lab initialize; absent from these public inputs.'},
        'outcome_preservation': {
            'source': 'authenticated cec-concurrent-load-trace-v3 action and producer_recipient_census',
            'prepared': 'action.prepared is non-null; retain exact observed outcome and transaction identity',
            'unprepared': 'action.prepared is null; retain exact CLIENT_QUEUE_FULL, LOCAL_REJECTED, or NOT_DISPATCHED_BEFORE_DEADLINE disposition',
            'prepared_not_submitted': 'prepared is non-null and observed outcome remains PREPARED_NOT_SUBMITTED',
            'automatic_replacement': False, 'successful_outcome_inference': False}}


def validate_campaign(value, workload_sha, plans):
    require(value == campaign(workload_sha, plans), 'CAMPAIGN')
    require([f"{row['kind']}/{row['mode']}/{row['repetition']}" for row in value['runs']]
            == [f'{kind}/{mode}/{repetition}' for kind, mode, repetition in ORDER], 'CAMPAIGN_ORDER')
    require(all(re.fullmatch(r'a5-w05-o[0-9]{2}-(real|consensus)-(cec|bft)-\{fresh_suffix\}',
                             row['fresh_run_name_template']) for row in value['runs']), 'FRESH_TEMPLATE')
    return value


def write_new(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644)
    try:
        with os.fdopen(descriptor, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)


def generate(output):
    require(output.is_absolute(), 'OUTPUT_ABSOLUTE')
    parent = output.parent.resolve(strict=True)
    require(output.parent == parent and not output.exists(), 'OUTPUT_MUST_BE_NEW')
    private_root = ROOT / '.local'
    require(not output.is_relative_to(private_root), 'PUBLIC_OUTPUT_REQUIRED')
    output.mkdir(mode=0o755)
    document = validate_workload(workload())
    raw_workload = encoded(document)
    write_new(output / 'workload.json', raw_workload)
    plans = []
    for order, (_, mode, _) in enumerate(ORDER, 1):
        plan = validate_initializer(initializer(mode), mode)
        directory = output / f'order-{order:02}'
        directory.mkdir(mode=0o755)
        write_new(directory / 'initializer-plan.json', encoded(plan))
        plans.append(plan)
    index = validate_campaign(campaign(sha(raw_workload), plans), sha(raw_workload), plans)
    write_new(output / 'campaign.json', encoded(index))
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--readiness', action='store_true',
                        help='Two fresh consensus-only pilots; excluded from performance population.')
    args = parser.parse_args()
    os.umask(0o022)
    result = generate_readiness(args.output_dir) if args.readiness else generate(args.output_dir)
    print(json.dumps({'status': 'PUBLIC_INPUTS_CREATED', 'schema': result['schema'],
                      'runs': len(result['runs']), 'output': str(args.output_dir)}))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Refused, OSError, ValueError, TypeError):
        print('CEC_W05_PUBLIC_INPUT_GENERATION_FAILED', file=os.sys.stderr)
        raise SystemExit(1)
