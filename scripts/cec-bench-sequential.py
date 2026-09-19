"""Strict sequential workload adapter for the owned namespace coordinator.

This module has no import-time I/O or process launch. Frozen callers supply the
existing resource supervisor and trace validator. The unchanged Rust end-to-end
driver performs private monetary, receipt, history and dependency verification.
It is a closed-loop experiment, with no invented arrival or drain measurements.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import re


class Failure(Exception):
    """Fixed public codes only; never interpolate private workload values."""


def require(ok, code):
    if not ok:
        raise Failure(code)


def validate_workload(value):
    require(type(value) is dict and (
            set(value) == {'schema', 'actions'} and value['schema'] == 'cec-closed-loop-workload-v0'
            or set(value) == {'schema', 'actions', 'drain_seconds'} and value['schema'] == 'cec-closed-loop-workload-v1'
            and type(value['drain_seconds']) is int and 1 <= value['drain_seconds'] <= 120)
            and type(value['actions']) is list and 2 <= len(value['actions']) <= 16,
            'SEQUENTIAL_WORKLOAD_SCHEMA')
    measured, warmup = False, 0
    for index, action in enumerate(value['actions']):
        require(type(action) is dict and set(action) ==
                {'sample', 'sender', 'recipient', 'amount', 'depends_on'}, 'SEQUENTIAL_ACTION_FIELDS')
        require(action['sample'] in ('warmup', 'measured')
                and not (measured and action['sample'] == 'warmup'), 'SEQUENTIAL_SAMPLE_ORDER')
        measured |= action['sample'] == 'measured'
        warmup += action['sample'] == 'warmup'
        require(type(action['amount']) is int and 0 < action['amount'] <= 2**63 - 1,
                'SEQUENTIAL_AMOUNT_BOUND')
        for role in ('sender', 'recipient'):
            require(type(action[role]) is str and
                    re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', action[role]),
                    'SEQUENTIAL_WALLET_NAME')
        require(action['sender'] != action['recipient'], 'SEQUENTIAL_SELF_PAYMENT')
        prior = action['depends_on']
        require(prior is None or type(prior) is int and 0 <= prior < index,
                'SEQUENTIAL_DEPENDENCY_ORDER')
        if prior is not None:
            require(action['sender'] == value['actions'][prior]['recipient'],
                    'SEQUENTIAL_DEPENDENCY_WALLET')
    require(measured and warmup > 0, 'SEQUENTIAL_WARMUP_AND_MEASUREMENT_REQUIRED')
    return {'schema': ('cec-wallet-end-to-end-plan-v2' if value['schema'] == 'cec-closed-loop-workload-v1'
                       else 'cec-wallet-end-to-end-plan-v1'), 'planned_actions': len(value['actions']),
            'warmup_actions': warmup, 'measured_actions': len(value['actions']) - warmup}


def prepare(common, lab, run, directory, workload, kind):
    """Write private E2E inputs using only the caller's retained address helper."""
    require(kind == 'real_wallet', 'SEQUENTIAL_REAL_WALLET_REQUIRED')
    counts = validate_workload(workload)
    # Validate every config before creating files or asking any helper to run.
    configs = []
    for action in workload['actions']:
        paths = [run.path / 'wallet-configs' / (action[role] + '.json')
                 for role in ('sender', 'recipient')]
        require(all(str(path.relative_to(run.path)) in run.manifest['immutable_files_sha256']
                    for path in paths), 'SEQUENTIAL_UNPINNED_WALLET_CONFIG')
        configs.append(paths)
    private = directory / 'private'
    lab.new_directory(private)
    actions = []
    for index, (action, (sender, recipient)) in enumerate(zip(workload['actions'], configs)):
        stdout, stderr = private / f'address-{index}.stdout', private / f'address-{index}.stderr'
        code = common.command_record(lab, [run.binary('wallet'), 'address', '--config', str(recipient)],
                                     stdout, stderr, 120)
        require(code == 0, 'SEQUENTIAL_ADDRESS_HELPER_FAILED')
        # Parsing private helper output stays in the existing bounded reader.
        address = common.read_address(stdout)
        require(type(address) is str and 1 <= len(address) <= 1024, 'SEQUENTIAL_ADDRESS_SHAPE')
        request = private / f'request-{index}.json'
        lab.write_new(request, lab.encoded({'address': address, 'amount': action['amount']}))
        actions.append({'sample': action['sample'], 'sender_config': str(sender),
                        'recipient_config': str(recipient), 'request_file': str(request),
                        'deadline_seconds': 120, 'depends_on': action['depends_on']})
    plan = {'schema': counts['schema'], 'run_directory': str(run.path),
            'run_id': run.manifest['run_id'], 'run_manifest_sha256': run.manifest_hash,
            'output_directory': str(directory / 'driver'), 'poll_interval_ms': 1000,
            'max_polls_per_action': 120, 'artifact_timeout_ms': 2000,
            'max_exact_retries': 2, 'actions': actions}
    if counts['schema'] == 'cec-wallet-end-to-end-plan-v2':
        plan['drain_seconds'] = workload['drain_seconds']
    path = private / 'driver-plan.json'
    lab.write_new(path, lab.encoded(plan))
    return path, counts


def validate_driver_build(driver, supervisor):
    require(type(driver) is dict and set(driver) == {'schema', 'recorded_utc', 'state', 'git_head',
        'source_review_sha256', 'source_sha256', 'binaries', 'profile', 'compiler', 'cargo',
        'feature_scope', 'build_resources', 'runtime_resource_review', 'results', 'evidence',
        'owned_processes', 'private_scratch_remaining', 'supersedes_for_native_use',
        'fix_scope', 'original_source_copy_verified', 'required_evidence_sha256'}
        and driver['schema'] == 'cec-sequential-load-build-review-v1'
        and driver['state'] == 'COMPONENT_PASS_NATIVE_NOT_RUN', 'SEQUENTIAL_BUILD_SCHEMA')
    result = driver['results']
    require(result['check'] == result['clippy'] == result['release_link'] == 'PASS'
        and type(result['pure_tests']['passed']) is int and result['pure_tests']['passed'] >= 55
        and type(result['pure_tests']['failed']) is int and result['pure_tests']['failed'] == 0
        and type(result['pure_tests']['ignored']) is int and result['pure_tests']['ignored'] == 0
        and driver['cargo'] == {'locked': True, 'offline': True}
        and driver['owned_processes'] == [] and driver['original_source_copy_verified'] is True,
        'SEQUENTIAL_BUILD_QUALIFICATION')
    supervisor.pinned_evidence(driver['required_evidence_sha256'])


def expected_provenance(driver, network, supervisor):
    paths = {'examples/end_to_end.rs': 'crates/cec-wallet/examples/end_to_end.rs',
        'Cargo.lock': 'Cargo.lock', 'Cargo.toml': 'Cargo.toml',
        'cec-wallet/Cargo.toml': 'crates/cec-wallet/Cargo.toml',
        'crypto-profile.json': 'artifacts/crypto-profile.json', 'crypto-lock.json': 'artifacts/crypto-lock.json'}
    paths.update({name: 'crates/' + name for name in (
        'cec-wallet/src/lib.rs', 'cec-wallet/src/cli.rs', 'cec-wallet/src/timings.rs',
        'cec-wallet/src/secret_store.rs', 'cec-crypto/src/lib.rs', 'cec-crypto/src/timings.rs',
        'cec-ledger/src/lib.rs', 'cec-core/src/certificate.rs', 'cec-abci/src/genesis.rs',
        'cec-abci/src/observer.rs', 'cec-api/src/http.rs')})
    sources = {}
    for label, path in paths.items():
        require(path in driver['source_sha256'] and path in network['source_sha256'],
                'SEQUENTIAL_EMBEDDED_SOURCE_MISSING')
        values = [mapping[path] for mapping in (driver['source_sha256'], network['source_sha256'],
                  driver['profile'], network['profile']) if path in mapping]
        require(all(supervisor.identity(value) == values[0] for value in values),
                'SEQUENTIAL_EMBEDDED_SOURCE_MISMATCH')
        sources[label] = values[0]
    return {'executing_binary_sha256': driver['binaries']['driver']['sha256'],
            'embedded_source_sha256': sources,
            'compiler_and_features': 'recorded_by_external_locked_build_manifest'}


def load_freezes(args, run, supervisor):
    """Bind a reviewed E2E image to the same strict native-network freeze."""
    B = supervisor
    driver_path = B.canonical(args.driver_freeze, B.SUPPORT / 'evidence')
    network_path = B.canonical(args.network_freeze, B.SUPPORT / 'evidence')
    require(B.sha(driver_path) == B.identity(args.driver_freeze_sha256)
            and B.sha(network_path) == B.identity(args.network_freeze_sha256), 'SEQUENTIAL_FREEZE_CHANGED')
    driver, network = B.read_json(driver_path), B.read_json(network_path)
    validate_driver_build(driver, B)
    executable = B.canonical(args.driver, B.ROOT / '.local', True)
    require(set(driver['binaries']) == {'driver', 'test_harness'}
            and driver['binaries']['driver']['path'] == str(executable)
            and B.sha(executable) == B.identity(args.driver_sha256)
                == driver['binaries']['driver']['sha256'], 'SEQUENTIAL_DRIVER_IMAGE')
    require(type(network) is dict and set(network) == {'schema', 'state', 'binaries', 'profile',
            'source_sha256', 'build_evidence_sha256', 'guard_candidate_sha256'}
            and network['schema'] == 'cec-concurrent-network-freeze-v2'
            and network['state'] == 'REVIEWED_LOCAL_BUILD'
            and network['guard_candidate_sha256'] == B.GUARD_CANDIDATE_SHA
            and set(network['binaries']) == {'node', 'wallet', 'generator', 'engine', 'helper',
                                           'engine_guard', 'driver'}, 'SEQUENTIAL_NETWORK_FREEZE')
    require(run.manifest['guarded_engine']['candidate_lock_sha256'] == B.GUARD_CANDIDATE_SHA
            and run.manifest['binaries']['engine_guard']['sha256'] == B.GUARD_BINARY_SHA,
            'SEQUENTIAL_GUARD_CONTEXT')
    B.pinned_evidence(network['build_evidence_sha256'])
    for name, item in network['binaries'].items():
        require(type(item) is dict and set(item) == {'path', 'sha256'}, 'SEQUENTIAL_NETWORK_IMAGE_FIELDS')
        path = B.canonical(Path(item['path']), B.ROOT / '.local', True)
        require(B.sha(path) == B.identity(item['sha256']) == run.manifest['binaries'][name]['sha256']
                == B.sha(Path(run.binary(name))), 'SEQUENTIAL_NETWORK_IMAGE')
    for mapping in (driver['source_sha256'], network['source_sha256']):
        B.source_map_shape(mapping)
        for name, expected in mapping.items():
            require(B.sha(B.canonical(B.ROOT / name, B.ROOT)) == B.identity(expected),
                    'SEQUENTIAL_SOURCE_CHANGED')
    for name, expected in ((B.NETWORK_ACCOUNTING_SOURCE, B.NETWORK_ACCOUNTING_SHA),
                          (B.NETWORK_ROUTING_SOURCE, B.NETWORK_ROUTING_SHA),
                          (B.OWNERSHIP_SOURCE, B.OWNERSHIP_SHA),
                          ('scripts/cec-bench-concurrent.py', B.sha(Path(B.__file__))),
                          ('scripts/cec-bench-sequential.py', B.sha(Path(__file__)))):
        require(network['source_sha256'].get(name) == expected, 'SEQUENTIAL_REQUIRED_SOURCE')
    profile_keys = {'Cargo.lock', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json',
                    'artifacts/verification-key.bin'}
    require(set(network['profile']) == profile_keys, 'SEQUENTIAL_PROFILE_FIELDS')
    for name in profile_keys:
        require(B.sha(run.path / 'profile' / Path(name).name) == B.identity(network['profile'][name])
                == driver['profile'][name], 'SEQUENTIAL_PROFILE_MISMATCH')
    require(B.sha(run.path / 'bin/cec-lab-driver.py') == B.LAB_SHA, 'SEQUENTIAL_LAB_IMAGE')
    return executable, {'driver_freeze_sha256': args.driver_freeze_sha256,
        'network_freeze_sha256': args.network_freeze_sha256, 'driver_sha256': args.driver_sha256,
        'profile': network['profile'], 'source_sha256': network['source_sha256'],
        'binary_sha256': {name: item['sha256'] for name, item in network['binaries'].items()},
        'expected_trace_provenance': expected_provenance(driver, network, B),
        'sequential_build': {'schema': 'cec-e2e-frozen-build-manifest-v1',
            'binary_sha256': args.driver_sha256, 'source_sha256': driver['source_sha256']}}


def held_json(B, path, maximum, expected=None):
    """V2: hash and decode the same bounded stable bytes, never a re-encoding."""
    require(B.regular(path, True).st_size <= maximum, 'SEQUENTIAL_DRAIN_INPUT_BOUND')
    wanted = expected if expected is not None else B.sha(path)
    raw = B.reviewed_source(path, wanted)
    require(len(raw) <= maximum, 'SEQUENTIAL_DRAIN_INPUT_BOUND')
    value = json.loads(raw, object_pairs_hook=B.pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(Failure('SEQUENTIAL_JSON_NUMBER')))
    return value, hashlib.sha256(raw).hexdigest()


def validate_trace(directory, run, hashes, freezes, supervisor, summary, *, drain_validator=None):
    B, H = supervisor, summary
    path = directory / 'private/driver-plan.json'
    require(B.sha(path) == hashes['wrapper_sha256'] == hashes['reference_sha256'], 'SEQUENTIAL_PLAN_CHANGED')
    plan = B.read_json(path, 65536, True)
    trace_path = directory / 'driver/trace.json'
    trace = B.read_json(trace_path, B.MAX_PUBLIC_JSON, True)
    trace_sha = None
    if plan.get('schema') == 'cec-wallet-end-to-end-plan-v2':
        plan, _ = held_json(B, path, 65536, hashes['wrapper_sha256'])
        trace, trace_sha = held_json(B, trace_path, 16 * 1024**2)
    require(trace.get('provenance') == freezes['expected_trace_provenance'], 'SEQUENTIAL_TRACE_PROVENANCE')
    require(plan['run_id'] == run.manifest['run_id'] and plan['run_manifest_sha256'] == run.manifest_hash
            and plan['schema'] in ('cec-wallet-end-to-end-plan-v1', 'cec-wallet-end-to-end-plan-v2')
            and plan['output_directory'] == str(directory / 'driver')
            and plan['run_directory'] == str(run.path), 'SEQUENTIAL_PLAN_CONTEXT')
    require(type(trace.get('actions')) is list and len(trace['actions']) == len(plan['actions']),
            'SEQUENTIAL_TRACE_PLAN_COUNT')
    for action, observed in zip(plan['actions'], trace['actions']):
        require(all(observed[name] == action[name] for name in ('sample', 'depends_on')),
                'SEQUENTIAL_TRACE_PLAN_ACTION')
    for name in ('poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms', 'max_exact_retries'):
        require(trace['bounds'][name] == plan[name], 'SEQUENTIAL_TRACE_PLAN_BOUNDS')
    require(trace['bounds']['action_deadlines_seconds'] == [a['deadline_seconds'] for a in plan['actions']],
            'SEQUENTIAL_TRACE_PLAN_DEADLINES')
    context = {'planned_actions': len(plan['actions']), 'driver_sha256': freezes['driver_sha256'],
        'warmup_actions': sum(a['sample'] == 'warmup' for a in plan['actions']),
        'measured_actions': sum(a['sample'] == 'measured' for a in plan['actions'])}
    H.validate_trace(trace, run.manifest, run.manifest_hash, context, freezes['sequential_build'])
    result = {'schema': 'cec-sequential-driver-observation-v1', 'state': trace['state'],
        'planned_actions': len(plan['actions']),
        'warmup_actions': sum(a['sample'] == 'warmup' for a in trace['actions']),
        'measured_actions': sum(a['sample'] == 'measured' for a in trace['actions']),
        'trace_sha256': trace_sha if trace_sha is not None else B.sha(trace_path), 'plan_sha256': hashes['wrapper_sha256'],
        'populations': {sample: H.population(trace['actions'], sample) for sample in ('warmup', 'measured')},
        'scope': 'Closed-loop E2E actions in one Rust monotonic origin; exact native verification is performed by the frozen driver. '
                 'Open-loop rate, queue growth and separate drain duration are not measured by this adapter.'}
    if plan['schema'] == 'cec-wallet-end-to-end-plan-v2':
        require(drain_validator is not None, 'SEQUENTIAL_DRAIN_VALIDATOR_REQUIRED')
        drain_path = directory / 'driver/drain.json'
        drain, drain_sha = held_json(B, drain_path, 16 * 1024**2)
        validated = drain_validator.validate(drain, trace, plan,
            plan_sha256=hashes['wrapper_sha256'], trace_sha256=result['trace_sha256'],
            manifest=run.manifest, manifest_sha256=run.manifest_hash,
            build=freezes['sequential_build'], summary=H)
        require(B.sha(drain_path) == drain_sha and B.sha(trace_path) == result['trace_sha256']
                and B.sha(path) == hashes['wrapper_sha256'], 'SEQUENTIAL_DRAIN_INPUT_CHANGED')
        state = 'PASS' if trace['state'] == 'PASS' and validated['collection_state'] == 'COLLECTION_COMPLETE' else 'INCOMPLETE'
        result.update(schema='cec-sequential-driver-observation-v2', state=state,
            expected_driver_exit_code=0 if state == 'PASS' else 1,
            original_trace_state=trace['state'], drain_sha256=drain_sha, drain=validated,
            scope='Original action outcomes remain immutable; separate bounded drain collection and target resolution. '
                  'Resources cover the whole driver child, including actions and drain; no network-wide drain or phase resource claim.')
    return result
