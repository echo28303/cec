#!/usr/bin/env python3
"""Create bounded public W06/W09 readiness inputs, never runtime identities.

These inputs are prospectively declared readiness only. Generation does not
claim native execution, export validation, or membership in a performance set.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path

LOCAL = {'checkpoint_interval_ms': 15000, 'proof_workers': 2,
    'verification_workers': 1, 'node_proof_threads': 1, 'collector_workers': 1,
    'max_pending': 4, 'max_per_peer': 4, 'request_timeout_ms': 2000,
    'engine_workers': 1}
LIMITS = {'max_transaction_bytes': 10000, 'max_frame_bytes': 65536,
    'max_checkpoint_bytes': 65536, 'max_checkpoint_transactions': 16}
W09_WALLETS = ('s00', 'r00', 'g01', 'g01a', 'g01b', 'g02', 'g02a', 'g02b')


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()


def workload(case, measured=False):
    if case == 'W09':
        purpose='A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'
        return {'schema': 'cec-a5-w09-measured-workload-v1' if measured else 'cec-a5-w09-readiness-workload-v1',
            'purpose': purpose,
            'actions': [{'index': 0, 'sample': 'warmup', 'sender': 's00',
                'recipient': 'r00', 'amount': 40, 'conflict_group': None, 'branch': None}]+[
                {'index': 1+2*i+j, 'sample': 'measured', 'sender': group,
                 'recipient': group+branch, 'amount': amount,
                 'conflict_group': group, 'branch': branch}
                for i, group in enumerate(('g01', 'g02'))
                for j, (branch, amount) in enumerate((('a', 40), ('b', 50)))],
            'schedule': {'group_arrival_interval_ms': 30000, 'within_group_release_skew_ms': 0,
                'action_cutoff_seconds': 120, 'drain_seconds': 120},
            'delivery': {'cec': {'a': ['v000', 'v001'], 'b': ['v002', 'v003']},
                'bft-control': 'same scheduled tick, distinct ordinary ingress'},
            'expected_cec_outcome': 'STALLED_UNRESOLVED / PENDING_UNKNOWN, no quorum and no unlock',
            'expected_bft_outcome': 'at most one independently committed branch per group; retain loser',
            'groups_have_disjoint_real_inputs': True}
    if case != 'W06':
        raise ValueError('EXPLICIT_CASE_REQUIRED')
    return {'schema': 'cec-a5-w06-readiness-workload-v1',
        'purpose': 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION',
        'actions': [{'index': i, 'sample': 'warmup' if i == 0 else 'measured',
            'sender': f's{i:02}', 'recipient': f'r{i:02}', 'amount': 40}
            for i in range(3)],
        'schedule': {'arrival_interval_ms': 5000, 'offered_interval_ms': 10000,
            'drain_seconds': 120},
        'malformed': {'attempts': 64, 'offered_interval_ms': 10000,
            'rate_per_second': 6.4, 'max_inflight': 4,
            'categories': {'invalid_envelope': 16, 'over_bound': 16,
                'truncated_interrupted': 16, 'malformed_native_proof': 16},
            'proof_source': 'qualified Daybreak generator: genuine disposable Orchard proof reauthorized for current network and accepted public genesis root, then mutated to native InvalidProof; honest funding disjoint',
            'comparison_rule': 'same logical public API malformed envelope/proof ingress; fixed-transport bounds separately labeled'},
        'max_honest_outstanding': 2,
        'rationale': 'Two distinct-note honest payments overlap four bounded malformed categories; this is execution readiness, not saturation measurement.'}


def initializer(case, mode):
    if mode not in ('cec', 'bft-control'):
        raise ValueError('MODE')
    if case == 'W09':
        wallets = [{'name': name, 'allocations_atomic': ['100'] if name in ('s00', 'g01', 'g02') else []}
            for name in W09_WALLETS]
    elif case == 'W06':
        wallets = [{'name': name, 'allocations_atomic': ['100'] if name.startswith('s') else []}
            for i in range(3) for name in (f's{i:02}', f'r{i:02}')]
    else:
        raise ValueError('EXPLICIT_CASE_REQUIRED')
    return {'schema': 'cec-lab-plan-v0', 'mode': mode, 'validator_count': 4,
        'wallets': wallets, 'fixed_fee_atomic': '1', 'consensus_limits': dict(LIMITS),
        'local': dict(LOCAL)}


def write_new(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        raise


def generate(case, output, measured=False):
    if measured and case != "W09":
        raise ValueError("MEASURED_W09_ONLY")
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent or output.exists():
        raise ValueError('FRESH_CANONICAL_OUTPUT_REQUIRED')
    output.mkdir(mode=0o700)
    rows = []
    names = [('workload.json', workload(case, measured))] + [
        (mode+'-initializer-plan.json', initializer(case, mode)) for mode in ('cec', 'bft-control')]
    for name, value in names:
        raw = encoded(value)
        write_new(output / name, raw)
        rows.append({'path': name, 'sha256': hashlib.sha256(raw).hexdigest()})
    declaration = {'schema': 'cec-a5-w09-measured-public-inputs-v1' if measured else 'cec-a5-successor-readiness-public-inputs-v1', 'case': case,
        'state': 'PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN', 'files': rows,
        'required_independent_pilots': 0 if measured else 2, 'maximum_fresh_initializations': 8 if measured else 4,
        'outer_timeout_seconds': 600 if case == 'W06' else 900,
        'retries': 'No replacement measured slots; preserve failed slots. Diagnostic repair needs separately declared authority.' if measured else 'One fresh identity per mode only after a diagnosed defect. Preserve every failed attempt.',
        'population': 'A5_MEASURED_POPULATION' if measured else 'readiness-only', 'source_scope': 'test-support workload and fixture, no protocol amendment',
        'prerequisites': ['reviewed source/artifact binding', 'full native lifecycle integration',
            'strict signed replay and stopped census', 'mandatory telemetry', 'collector/schema/privacy validation']}
    if measured:
        declaration.update(repetitions_per_mode_kind=2, kinds=['real_wallet','consensus_only'],
            fixed_order=[{'kind':kind,'mode':mode,'repetition':rep} for kind,mode,rep in (
                ('real_wallet','cec',1),('real_wallet','bft-control',1),
                ('real_wallet','bft-control',2),('real_wallet','cec',2),
                ('consensus_only','bft-control',1),('consensus_only','cec',1),
                ('consensus_only','cec',2),('consensus_only','bft-control',2))],
            observed_tail_policy='Nearest rank separately per4-offered run; p95/p99 of 4 observed completions equal maximum; censored outcomes never latency samples or pooled replacements.',
            future_goal_authorization_required=True)
    write_new(output / 'DECLARATION.json', encoded(declaration))
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return declaration


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', choices=['W06', 'W09'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--measured', action='store_true', help='W09 future public measured declaration only; no initialization or execution authority')
    args = parser.parse_args()
    print(json.dumps(generate(args.case, args.output, args.measured), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError):
        raise SystemExit('CEC_A5_SUCCESSOR_INPUTS_FAILED_PRIVATE_DETAILS_SUPPRESSED')
