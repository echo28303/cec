#!/usr/bin/env python3
"""The exact S18-P2 local BTC/CEC composition and its single original parent."""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
from contextlib import contextmanager
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import threading
import time

C = Path(__file__).resolve().parents[1]
FRESH_AUTHORITY_SHA256 = 'bf2a5b5d18f1090e583d340374e23b1581c69748458a5eaf26c939e8fbb23fab'
SELECTOR = 'nam_payments_native::swaps_s18::native_swaps_s18_phase'
DESIGN = '4a673c87f0e84fb5ffa4fa323fb8faefa9110cbf'
RUNTIME = {'engine', 'helper', 'node', 'wallet', 'generator', 'engine_guard', 'driver', 'artifact_helper'}
WORKERS = {'wallet_test', 'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier',
           'history', 'current_discovery', 'escrow', 'view_crypto', 'view_scopes', 'disclosure'}
ACTORS = ('alice', 'bob', 'carol')
DEVICES = ('p', 'q', 'r')


def module(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, str(path)))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


roots = module('s18_root_selection', C / 'scripts/swaps_s18_roots.py')
ROOT = roots.selected_root()


native = module('s18_shared_native', C / 'scripts/swaps-s04.py')
base = native.base
base.ROOT = ROOT
native.history_helpers.base = base
readiness = module('s18_current_readiness', C / 'scripts/swaps-s06.py')
readiness.base = base
renewal = module('s18_continuation_window', C / 'scripts/swaps_s18_continuation.py')
authority = module('s18_standing_authority', C / 'scripts/swaps_s18_authority.py')
namespaces = module('s18_execution_namespace', C / 'scripts/swaps_s18_namespace.py')
EXECUTION_NAMESPACE = None
need, read, save, exact, sha, private_dir = (
    base.need, base.read, base.save, base.exact, base.sha, base.private_dir)


def execution_authority(require_parent=False):
    if ROOT == roots.R3:
        return authority.validate(ROOT, require_parent=require_parent)


def fresh_attempt_binding(activate=False):
    """Five exact fresh roots share one new operational window; r1 is retained."""
    if ROOT == roots.R3:
        return authority.fresh_attempt_binding(ROOT, activate=activate)
    execution_authority()
    directory = ROOT.parent / 'fresh-attempts'
    grant_path = directory / 'authorization-0001.json'
    info = grant_path.lstat()
    need(grant_path.resolve(strict=True) == grant_path and stat.S_ISREG(info.st_mode)
         and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
         and info.st_nlink == 1 and info.st_size <= 262144, 'S18_FRESH_PRIVATE_AUTHORITY_FILE')
    need(sha(grant_path) == FRESH_AUTHORITY_SHA256, 'S18_FRESH_OWNER_AUTHORITY_PIN')
    grant = read(grant_path)
    fresh_roots = [str(ROOT.parent / f'r{n}') for n in range(2, 7)]
    need(grant['schema'] == 'cec-swaps-s18-fresh-attempt-authorization-v1'
         and grant['authority_message'] == 'I authorize 5 more attempts and a new deadline if needed.'
         and grant['root_parent'] == str(ROOT.parent) and grant['attempt_roots'] == fresh_roots
         and grant['maximum_attempts'] == 5 and grant['budget_seconds'] == 28800
         and grant['cleanup_reserve_seconds'] == 1800 and str(ROOT) in fresh_roots,
         'S18_FIVE_EXACT_FRESH_ATTEMPTS')
    ordinal = fresh_roots.index(str(ROOT)) + 1
    used = sorted(directory.glob('use-*.json'))
    need([p.name for p in used] == [f'use-{n:04}.json' for n in range(1, len(used) + 1)]
         and len(used) < 5 and ordinal == len(used) + 1, 'S18_NEXT_UNUSED_FRESH_ATTEMPT')
    prior_uses = []
    for n, path in enumerate(used, 1):
        value = read(path)
        need(value['schema'] == 'cec-swaps-s18-fresh-attempt-use-v1'
             and value['ordinal'] == n and value['root'] == fresh_roots[n - 1]
             and value['authorization_sha256'] == FRESH_AUTHORITY_SHA256,
             'S18_FRESH_ATTEMPT_HISTORY')
        prior_uses.append(value)
        cleanup = read(Path(fresh_roots[n - 1]) / 'cleanup.json')
        need(cleanup['native_stop_complete'] and not (Path(fresh_roots[n - 1]) / 'retention-pending.json').exists()
             and all(r['actual_exit'] is not None or r['actual_signal'] is not None
                     for r in cleanup['owned_children']), 'S18_FRESH_PREVIOUS_PROCESSES_STOPPED')
    preserved = ROOT.parent / 'r1'
    need(grant['preserved_root'] == str(preserved)
         and all(sha(preserved / name) == digest for name, digest in grant['preserved_files_sha256'].items()),
         'S18_FRESH_PRESERVES_ORIGINAL_R1')
    window_path = directory / 'window-0001.json'
    if not window_path.exists():
        need(not used, 'S18_FRESH_WINDOW_NEVER_REPLACED')
        if not activate:
            return None
        started = time.monotonic_ns()
        save(window_path, dict(schema='cec-swaps-s18-fresh-window-v1',
            authorization_sha256=FRESH_AUTHORITY_SHA256,
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=started, started_unix_seconds=int(time.time()),
            work_deadline_monotonic_ns=started + 27000 * 10**9,
            deadline_monotonic_ns=started + 28800 * 10**9,
            budget_seconds=28800, cleanup_reserve_seconds=1800))
    window = read(window_path)
    window_sha256 = sha(window_path)
    need(all(value['window_sha256'] == window_sha256 for value in prior_uses),
         'S18_FRESH_WINDOW_PREVIOUS_PIN')
    need(window['schema'] == 'cec-swaps-s18-fresh-window-v1'
         and window['authorization_sha256'] == FRESH_AUTHORITY_SHA256
         and window['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
         and window['budget_seconds'] == 28800 and window['cleanup_reserve_seconds'] == 1800
         and type(window['started_monotonic_ns']) is int
         and 0 < window['started_monotonic_ns'] <= time.monotonic_ns()
         and type(window['started_unix_seconds']) is int and window['started_unix_seconds'] > 0
         and window['deadline_monotonic_ns'] == window['started_monotonic_ns'] + 28800 * 10**9
         and window['work_deadline_monotonic_ns'] == window['deadline_monotonic_ns'] - 1800 * 10**9
         and time.monotonic_ns() < window['work_deadline_monotonic_ns'], 'S18_FRESH_SHARED_WINDOW')
    if activate:
        save(directory / f'use-{ordinal:04}.json', dict(schema='cec-swaps-s18-fresh-attempt-use-v1',
            ordinal=ordinal, root=str(ROOT), authorization_sha256=FRESH_AUTHORITY_SHA256,
            window_sha256=window_sha256, admitted_monotonic_ns=time.monotonic_ns(),
            offline_validation_sha256=sha(ROOT / 'offline-validation.json'),
            artifact_bindings_sha256=sha(ROOT / 'artifact-bindings.json')))
    return dict(window, ordinal=ordinal, authorization_sha256=FRESH_AUTHORITY_SHA256,
                window_sha256=window_sha256)


def default_plan():
    # These are prospective allocations, not measurements. In particular the
    # recovery budget includes cold audit and current Catalog/FENCE authority.
    return dict(schema='cec-swaps-s18-p2-plan-v1', checkpoint_interval_ms=12000,
        epoch_blocks=5, maximum_height=4096, final_cut_ceiling=4094,
        maximum_handovers=50, controller_seconds=28800, cleanup_reserve_seconds=1800,
        proof_timeout_seconds=1800, held_fund_seconds=600, withheld_ack_seconds=120,
        offered_fee_atoms=1, principal_atoms=40, external_atoms='1000000',
        external_fee_ceiling='10000', branch_fee_coin_satoshis=100000,
        history_address='127.0.0.1:19589',
        clock=dict(trust_seconds=86400, evidence_seconds=103680, unbonding_seconds=120960),
        optional_selection=dict(max_public_bytes=131072, max_work='20000000'),
        resource_policy=dict(max_public_bytes=131072, max_work='40000000',
            weights=[1, 63, 884499, 812, 1349, 84929, 134442]),
        prospective_budget=dict(native_gates=600, provider_owner_contacts=3600,
            negotiation=1800, dpos_preparation=1800, native_fund_handover=2700,
            bitcoin_fund=900, saved_material_recovery=5400, bitcoin_claim_observation=900,
            native_claim_intake=2700, receipt_onward_intake=2700,
            final_replay_accounting=1800, cleanup=1800, contingency=2100),
        basis=dict(report='reports/CEC-SWAPS/S09-P2/SUMMARY.md',
            reused_measurements=dict(native_startup=37.059, provider_startup=22.791,
                final_shared_wallet_collection=378.529,
                original_proof_jobs=[4.294, 5.779, 6.019, 4.271]),
            scope='Retained S09 phase observations; new handover and cold recovery are separately budgeted',
            assumptions=['all required old and target operators respond',
                'owner reviews and approves the first Claim before its original cutoff']))


def policy(path):
    value = read(path)
    expected = default_plan()
    # Ports may be selected prospectively, but none of the financial, cadence,
    # capacity or attempt limits can be supplied by an unreviewed input file.
    need(set(value) == set(expected), 'S18_EXACT_PLAN_FIELDS')
    for name in set(expected) - {'history_address', 'basis'}:
        need(value[name] == expected[name], 'S18_EXACT_PLAN_' + name.upper())
    host, port = value['history_address'].rsplit(':', 1)
    need(host == '127.0.0.1' and port.isdecimal() and 0 < int(port) < 65536,
         'S18_HISTORY_LOOPBACK')
    need(sum(value['prospective_budget'].values()) == value['controller_seconds'],
         'S18_PRICED_COMPLETE_PARENT')
    return value


def phase(capture, roles, name, height=1, native_ready=None, wrapper=None,
          inherited_fds=(), **extra):
    if name == 'retain-services':
        if ROOT == roots.R3:
            authority.validate_cleanup(ROOT)
    elif name not in ('identity', 'validate-profile'):
        execution_authority(require_parent=True)
    deadline = capture.deadline_ns
    need(time.monotonic_ns() < deadline, 'S18_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**os.environ, 'RAYON_NUM_THREADS': '2', 'RUST_TEST_THREADS': '1',
        'CEC_SWAPS_S18_ROOT': str(ROOT), 'CEC_SWAPS_S18_PHASE': name,
        'CEC_SWAPS_S18_HEIGHT': str(height), 'CEC_NAM_PHASE_DEADLINE_NS': str(deadline), **extra}
    if not inherited_fds:
        for leaf in ('CMDLINE', 'STAT', 'EXE'):
            env.pop(f'CEC_SWAPS_S18_CORE_{leaf}_FD', None)
    if native_ready is not None:
        env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    argv = [roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact',
            '--nocapture', '--test-threads=1']
    if wrapper is not None:
        argv = wrapper(argv)
    elif EXECUTION_NAMESPACE is not None:
        argv = EXECUTION_NAMESPACE.command(argv)
    folder = capture.call('s18-' + name, argv, env,
        timeout=max(.001, (deadline - time.monotonic_ns()) / 1e9),
        native_ready=native_ready,
        native_ready_deadline_ns=deadline if native_ready is not None else None,
        inherited_fds=inherited_fds,
        s18_userns_fd=EXECUTION_NAMESPACE.descriptor if EXECUTION_NAMESPACE is not None else None,
        completed_without_ready=True)
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'SWAPS_S18_PHASE_PASS' in stdout,
         'S18_NONEMPTY_EXACT_PHASE')
    return folder


def source_selection(metadata):
    changed = set()
    for argv in (['git', 'diff', '--name-only', '-z', 'HEAD'],
                 ['git', 'ls-files', '--others', '--exclude-standard', '-z']):
        changed.update(p.decode() for p in subprocess.check_output(argv, cwd=C).split(b'\0') if p)
    paths = {p for p in changed if p.startswith(('crates/', 'scripts/', 'tools/', 'artifacts/', 'experiments/'))
             and (C / p).is_file()}
    paths.update(CONTROLLER_ROLES.values())
    paths.update(HOST_SOURCE)
    paths.update(PROVIDER_SOURCE)
    if ROOT == roots.R3 and (ROOT / 'artifact-bindings.json').is_file():
        paths.update(read(ROOT / 'artifact-bindings.json')['runtime']['provenance']['source_files'])
    paths.update(('scripts/swaps-s18.py', 'scripts/swaps-s06.py', 'scripts/nam-payments.py', 'scripts/cec-lab',
        'scripts/swaps_s18_roots.py',
        'scripts/cec-swap-btc-s18-local.py', 'scripts/swaps_s18_accounting.py',
        'experiments/pndr-mailbox/src/store.rs', 'experiments/pndr-mailbox/src/admission.rs',
        'experiments/pndr-mailbox/src/publication.rs',
        'experiments/pndr-mailbox/src/bin/coordinator_common.rs',
        'artifacts/abci-observer-swaps-s18-lock.json',
        'artifacts/abci-engine-guard-swaps-s18-candidate-lock.json'))
    for p in paths:
        need((C / p).is_file() and not (C / p).is_symlink() and (C / p).resolve() == C / p,
             'S18_CANONICAL_EXECUTING_SOURCE')
    support = C.parent / 'swaps-s01-support'
    need(subprocess.check_output(['git', 'remote', 'get-url', 'origin'], cwd=support, text=True).strip()
         == 'git@github.com:echo28303/cec-support.git', 'S18_SUPPORT_ORIGIN')
    return dict(scope='CEC-SWAPS S18-P2 local handover and owner-approved recovery',
        source_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C, text=True).strip(),
        source_tree=subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=C, text=True).strip(),
        patch_sha256=hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest(),
        source_files={p: dict(sha256=sha(C / p), bytes=(C / p).stat().st_size) for p in sorted(paths)},
        cargo_locks={p: sha(C / p) for p in ('Cargo.lock', 'experiments/pndr-private/Cargo.lock',
            'experiments/pndr-mailbox/Cargo.lock')},
        support_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=support, text=True).strip(),
        design_head=DESIGN, build_metadata=metadata)


def publish_selection(path):
    value = read(path)
    metadata = value.pop('_build_metadata')
    need(set(value) == RUNTIME | WORKERS and isinstance(metadata, dict) and metadata,
         'S18_COMPLETE_ACTUAL_ROLE_SELECTION')
    paths = {n: Path(v['path'] if isinstance(v, dict) else v).resolve(strict=True)
             for n, v in value.items()}
    need(paths['driver'] == C / 'scripts/cec-lab'
         and paths['artifact_helper'] == C / 'scripts/cec_artifacts.py', 'S18_MAINTAINED_DRIVER')
    artifacts = module('s18_immutable_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store()
    provenance = source_selection(metadata)
    runtime_id = store.publish_build({n: paths[n] for n in RUNTIME}, provenance)
    worker_id = store.publish_build({n: paths[n] for n in WORKERS}, provenance)
    _, runtime = base.validated_build_selection(store, runtime_id)
    _, workers = base.validated_build_selection(store, worker_id)
    need(workers['roles']['current_discovery'] == workers['roles']['provider'],
         'S18_CURRENT_DISCOVERY_REQUIRES_COORDINATOR_ABI')
    roles = {n: dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])
             for n, row in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),
                           sha256_hex=runtime['roles']['helper']['sha256'])
    roles['wallet_cli'] = dict(path=str(store.object(runtime['roles']['wallet']['sha256'])),
                               sha256_hex=runtime['roles']['wallet']['sha256'])
    return store, runtime_id, worker_id, runtime, workers, roles


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and not os.path.lexists(ROOT), 'S18_ABSENT_EXACT_ROOT')
    if ROOT != roots.R3:
        fresh_attempt_binding()
    store, runtime_id, worker_id, runtime, workers, roles = publish_selection(args.roles)
    # .local is a shared build cache. The CEC-SWAPS/S18 boundary and the
    # private run own confidentiality; do not change unrelated cache modes.
    local = C / '.local'
    need(local.is_dir() and not local.is_symlink() and local.resolve() == local
         and local.stat().st_uid == os.geteuid(), 'S18_CANONICAL_OWNED_CACHE_PARENT')
    for directory in (C / '.local/CEC-SWAPS', ROOT.parent, ROOT,
                      *(ROOT / n for n in ('captures', 'history', 'requests', 'results', 'surfaces'))):
        private_dir(directory)
    save(ROOT / 'reviewed-plan.json', plan)
    save(ROOT / 'artifact-bindings.json', dict(runtime=runtime, workers=workers))
    save(ROOT / 'runtime.json', dict(schema='cec-swaps-s18-runtime-v1',
        native_directory=str(ROOT / 'native'), roles=roles, runtime_build=runtime_id,
        worker_build=worker_id, coordinator=roles['provider'], proof_timeout_seconds=1800,
        native_ready_parent_seconds=28800, current_discovery=roles['current_discovery'],
        escrow_worker=roles['escrow'], history_address=plan['history_address'],
        token_hex='01' * 32, token_b_hex='02' * 32, token_c_hex='03' * 32, token_d_hex='04' * 32))
    capture = base.Capture(ROOT / 'captures')
    # R3's offline preparation keeps the packet's short-component reserve.
    # This clock is separate from the still-unstarted live-service window.
    capture.deadline_ns = time.monotonic_ns() + (840 if ROOT == roots.R3 else 1800) * 10**9
    try:
        phase(capture, roles, 'identity')
        prepare_native(capture, store, runtime_id, runtime, roles, plan, args.engine_guard_candidate)
    finally:
        save(ROOT / 'prepare-cleanup.json', capture.stop())


def prepare_native(capture, store, runtime_id, runtime, roles, plan, engine_guard_candidate):
    """Finish offline genesis from the already retained identity; caller owns cleanup."""
    lab = module('s18_initializer', C / 'scripts/cec-lab')
    generator = runtime['roles']['generator']['sha256']
    profile, query, _ = lab.reference_profile_identity(store.object(generator), generator)
    save(ROOT / 'profile-query.json', query)
    value = read(C / 'crates/cec-lab/examples/local-plan.json')
    identities = read(ROOT / 'identities.json')
    value.update(wallets=list(ACTORS), validator_count=4, nam_owners=read(ROOT / 'owners.json'),
        nam_admission_key_hex=identities['admission_key_hex'], pndr_local_authorization=True,
        resource_policy=plan['resource_policy'])
    value['swaps_s18'] = dict(initial_height=1, protocol_minimum=1000000,
        local_profile_hex=profile['swaps_s18_local_profile_hex'], **plan['clock'])
    value['swaps_s18_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],
        validator_keys_hex=[value['nam_owners'][f'validator{n}'] for n in range(4)],
        owners=[dict(owner=n, owner_key_hex=value['nam_owners'][n],
            owner_root=str(ROOT / 'w' / d / 'account'), endpoint_root=str(ROOT / d))
            for n, d in zip(ACTORS, DEVICES)],
        workers={r: {**roles[r], 'abi': abi} for r, abi in base.fee_worker_abis().items()})
    value['swaps_s18_binding']['owners'].append(dict(owner='validator3',
        owner_key_hex=value['nam_owners']['validator3'],
        owner_root=str(ROOT / 'w/validator3/account'), endpoint_root=str(ROOT / 'validator3')))
    value['swaps_s18_binding']['workers']['escrow'] = {
        **roles['escrow'], 'abi': 'pndr-s04-escrow-stdio-v1'}
    value['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
        max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
    value['local'].update(optional_selection=plan['optional_selection'], checkpoint_interval_ms=12000,
        initializer_proof_threads=2, node_proof_threads=2, proof_workers=2, verification_workers=1,
        collector_workers=1, engine_workers=1, aggregate_worker_budget=24, request_timeout_ms=30000)
    save(ROOT / 'plan.json', value)
    capture.call('s18-initialize', [os.sys.executable, '-B', C / 'scripts/cec-lab', 'init',
        '--artifact-build', runtime_id, '--input', ROOT / 'plan.json', '--run', ROOT / 'native',
        '--engine-guard-candidate', engine_guard_candidate],
        {**os.environ, 'CEC_LAB_REPOSITORY': str(C)}, timeout=1800)
    phase(capture, roles, 'validate-profile')
    save(ROOT / 'offline-validation.json', dict(status='PASS', native_services_started=False,
        clocks_started=False, actual_epoch_blocks=5, block_interval_ms=12000,
        local_profile_hex=profile['swaps_s18_local_profile_hex']))


CONTROLLER_ROLES = {'entry': 'scripts/swaps-s18.py', 'base': 'scripts/nam-payments.py',
    'roots': 'scripts/swaps_s18_roots.py',
    'authority': 'scripts/swaps_s18_authority.py',
    'final': 'scripts/swaps_s18_final.py', 'renewal': 'scripts/swaps_s18_continuation.py',
    'namespace': 'scripts/swaps_s18_namespace.py', 'isolation': 'scripts/swaps_s18_isolation.py',
    'cap_drop': 'scripts/swaps_s18_cap_drop.py', 'core': 'scripts/cec-swap-btc-s18-local.py',
    'core_base': 'scripts/cec-swap-btc-local.py'}
CORRECTABLE_SOURCE = set(CONTROLLER_ROLES.values()) | {
    'scripts/swaps-s06.py',
    'scripts/test_swaps_s18_controller.py', 'scripts/test_swaps_s18_continuation.py',
    'scripts/test_swaps_s18_isolation.py', 'scripts/test_swaps_s18_final.py',
    'scripts/test_swaps_s18_pending_handover.py', 'scripts/test_swaps_s18_authority.py',
    'scripts/test_cec_lab_renewed.py'}
PRIMARY_SCHEMAS = {'cec-swaps-s18-funded-continuation-v1',
    'cec-swaps-s18-recovery-continuation-v1'}
R3_FUNDED_SCHEMA = 'cec-swaps-s18-r3-funded-continuation-v1'
R3_PRECLAIM_STAGE = 'restored-ready-before-claims'
R3_CONFIRMED_CLAIM_STAGE = 'bitcoin-claim-confirmed-before-native-claim'
R3_MANUAL_DENIAL_STAGE = 'public-secret-observed-manual-denial-before-native-review'
R3_ACCEPTED_NATIVE_STAGE = 'accepted-native-claim-uncertain-before-payout'
R3_POST_BITCOIN_STAGES = (R3_CONFIRMED_CLAIM_STAGE, R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE)
HOST_SOURCE = {'crates/cec-wallet/src/pndr_recovery.rs',
    'crates/cec-wallet/src/dpos_inventory.rs',
    'crates/cec-abci/src/cli.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs',
    'crates/cec-wallet/src/protected_recovered_owner.rs',
    'crates/cec-wallet/src/swap_recovery_activation.rs',
    'crates/cec-wallet/src/native_session_recovered_master.rs',
    'crates/cec-wallet/src/pndr_sender_restore.rs',
    'crates/cec-wallet/src/swaps_s18_master.rs',
    'crates/cec-wallet/src/swaps_s18_recovery.rs', 'crates/cec-wallet/src/swap_recovery.rs',
    'crates/cec-wallet/src/pndr_owner_backend.rs', 'crates/cec-wallet/src/pndr_owner_runtime.rs',
    'crates/cec-core/src/pndr_s28_grant.rs',
    'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/swaps_s09_resident.rs', 'crates/cec-wallet/src/swaps_s18_native.rs',
    'crates/cec-wallet/src/swaps_s18_recovered_resident.rs',
    'crates/cec-wallet/src/swaps_s18_dpos.rs',
    'crates/cec-wallet/src/runtime_client.rs', 'crates/cec-wallet/src/runtime_ipc.rs',
    'crates/cec-wallet/src/wallet_store.rs',
    'crates/cec-wallet/src/swap_claim_continuation.rs', 'crates/cec-wallet/src/swap_s18_continuation.rs',
    'crates/cec-wallet/src/swaps_s18_retention.rs', 'crates/cec-wallet/src/nam_payments_native.rs'}
DISCOVERY_SOURCE = {'crates/cec-core/src/pndr_s28_grant.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/delivery.rs'}
PROVIDER_SOURCE = DISCOVERY_SOURCE | {
    'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
    'experiments/pndr-mailbox/src/laboratory.rs'}


def host_source_for(selected=None):
    # Preserve the actual compiler-input vintages of immutable earlier hosts.
    files = HOST_SOURCE
    if selected is None or selected.get('sequence', 0) < 38:
        files = files - {'crates/cec-wallet/src/wallet_store.rs'}
    if selected is None or selected.get('sequence', 0) < 34:
        files = files - {'crates/cec-wallet/src/swap_claim_continuation.rs',
                         'crates/cec-wallet/src/swap_s18_continuation.rs'}
    return files if selected and (selected.get('scheduling_window') or selected.get('sequence', 0) >= 38) else (
        files - {'crates/cec-wallet/src/runtime_ipc.rs'})


def prelaunch_binding(path, digest):
    """Join a new controller/host to the SAME prepared R3 monetary context."""
    need(ROOT == roots.R3, 'S18_PRELAUNCH_R3_ONLY')
    selected = authority.validate_prelaunch(ROOT, path, digest)
    artifacts = module('s18_prelaunch_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    original = selected['original']
    _, runtime = base.validated_build_selection(store, original['runtime_build'])
    _, workers = base.validated_build_selection(store, original['worker_build'])
    _, controller = base.validated_build_selection(store, selected['controller_build'])
    _, host = base.validated_build_selection(store, selected['wallet_test_build'])
    need(set(runtime['roles']) == RUNTIME and set(workers['roles']) == WORKERS
         and runtime['provenance'] == workers['provenance']
         and set(controller['roles']) == {'controller'} and set(host['roles']) == {'wallet_test'},
         'S18_PRELAUNCH_ROLE_CLOSURE')
    manifest = read(ROOT / 'native/manifest.json')
    expected = dict(native_manifest_sha256=original['manifest_sha256'], run_id=manifest['run_id'],
        original_generator_sha256=manifest['binaries']['generator']['sha256'],
        original_driver_sha256=manifest['binaries']['driver']['sha256'],
        original_runtime_sha256=original['runtime_sha256'], standing_authority_sha256=authority.AUTHORITY_SHA256)
    need(all(all(build['provenance'].get(k) == v for k, v in expected.items())
             for build in (controller, host)), 'S18_PRELAUNCH_ORIGINAL_CONTEXT')
    source = selected['corrected_source']
    files = source['source_files']
    need(set(runtime['provenance']['source_files']) | set(CONTROLLER_ROLES.values()) | host_source_for() <= set(files)
         and source['cargo_locks'] == runtime['provenance']['cargo_locks'] == host['provenance']['cargo_locks'],
         'S18_PRELAUNCH_SOURCE_CLOSURE')
    for name, row in files.items():
        file = C / name
        need(not Path(name).is_absolute() and file.resolve(strict=True) == file and not file.is_symlink()
             and file.is_file() and sha(file) == row['sha256'] and file.stat().st_size == row['bytes'],
             'S18_PRELAUNCH_CURRENT_SOURCE')
    for name, value in source['cargo_locks'].items():
        need(sha(C / name) == value, 'S18_PRELAUNCH_CURRENT_LOCK')
    need(controller['roles']['controller']['sha256'] == files['scripts/cec-lab']['sha256']
         and all(host['provenance']['source_files'][name] == files[name] for name in host_source_for()),
         'S18_PRELAUNCH_COMPILED_SOURCE')
    return selected


def r3_host_correction(selected, original):
    correction = selected.get('host_correction')
    if correction is None:
        return None
    need(selected['stage'] in R3_POST_BITCOIN_STAGES and set(correction) == {'build_id', 'sha256'},
         'S18_R3_HOST_CORRECTION_SCOPE')
    artifacts = module('s18_compatible_host', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, host = base.validated_build_selection(store, correction['build_id'])
    manifest = read(ROOT / 'native/manifest.json')
    expected = dict(native_manifest_sha256=original['original']['manifest_sha256'], run_id=manifest['run_id'],
        original_generator_sha256=manifest['binaries']['generator']['sha256'],
        original_driver_sha256=manifest['binaries']['driver']['sha256'],
        original_runtime_sha256=original['original']['runtime_sha256'],
        standing_authority_sha256=authority.AUTHORITY_SHA256,
        parent_sha256=selected['parent_sha256'],
        prelaunch_selection_sha256=selected['prelaunch_selection']['sha256'],
        original_wallet_test_build=original['wallet_test_build'])
    provenance = host['provenance']
    need(set(host['roles']) == {'wallet_test'} and host['roles']['wallet_test']['sha256'] == correction['sha256']
         and all(provenance.get(key) == value for key, value in expected.items())
         and provenance['cargo_locks'] == original['corrected_source']['cargo_locks']
         and host_source_for(selected) <= set(provenance['source_files'])
         and host_source_for(selected) <= set(selected['corrected_source']['source_files'])
         and all(provenance['source_files'][name] == selected['corrected_source']['source_files'][name]
                 for name in host_source_for(selected)), 'S18_R3_COMPATIBLE_COMPILED_HOST')
    return dict(path=str(store.object(correction['sha256'])), sha256_hex=correction['sha256'])


def r3_provider_correction(selected, original):
    correction = selected.get('provider_correction')
    if correction is None:
        return None
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and set(correction)
         == {'build_id', 'worker', 'original_provider', 'original_current_discovery'},
         'S18_R3_PROVIDER_CORRECTION_SCOPE')
    artifacts = module('s18_compatible_provider', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, build = base.validated_build_selection(store, correction['build_id'])
    runtime = read(ROOT / 'runtime.json');manifest = read(ROOT / 'native/manifest.json')
    row = build['roles'].get('provider')
    expected = dict(native_manifest_sha256=original['original']['manifest_sha256'], run_id=manifest['run_id'],
        original_generator_sha256=manifest['binaries']['generator']['sha256'],
        original_driver_sha256=manifest['binaries']['driver']['sha256'],
        original_runtime_sha256=original['original']['runtime_sha256'],
        standing_authority_sha256=authority.AUTHORITY_SHA256, parent_sha256=selected['parent_sha256'],
        prelaunch_selection_sha256=selected['prelaunch_selection']['sha256'],
        original_worker_build=original['original']['worker_build'], original_coordinator=runtime['coordinator'],
        original_provider=runtime['roles']['provider'], original_current_discovery=runtime['roles']['current_discovery'])
    need(set(build['roles']) == {'provider', 'current_discovery'} and row == build['roles']['current_discovery']
         and correction['worker'] == dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])
         and correction['original_provider'] == expected['original_provider']
         and correction['original_current_discovery'] == expected['original_current_discovery']
         and all(build['provenance'].get(key) == value for key, value in expected.items())
         and build['provenance']['cargo_locks'] == original['corrected_source']['cargo_locks']
         and all(build['provenance']['source_files'][name] == selected['corrected_source']['source_files'][name]
                 for name in PROVIDER_SOURCE), 'S18_R3_COMPATIBLE_PROVIDER_EXECUTION')
    return correction['worker']


def r3_controller_correction(selected, original):
    correction = selected.get('controller_correction')
    if correction is None:
        need(not selected.get('scheduling_window') or Path(selected['scheduling_window']['path']).name == 'window-0001.json',
             'S18_R3_RESET_CONTROLLER_REQUIRED')
        return None
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(correction) is dict
         and set(correction) == {'build_id', 'sha256'} and selected.get('scheduling_window') is not None,
         'S18_R3_CONTROLLER_CORRECTION_SCOPE')
    artifacts = module('s18_compatible_controller', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, build = base.validated_build_selection(store, correction['build_id'])
    manifest = read(ROOT / 'native/manifest.json')
    expected = dict(native_manifest_sha256=original['original']['manifest_sha256'], run_id=manifest['run_id'],
        original_generator_sha256=manifest['binaries']['generator']['sha256'],
        original_driver_sha256=manifest['binaries']['driver']['sha256'],
        original_runtime_sha256=original['original']['runtime_sha256'],
        standing_authority_sha256=authority.AUTHORITY_SHA256,
        original_controller_build=original['controller_build'], original_parent_sha256=selected['parent_sha256'],
        original_window_sha256=selected['window_sha256'], scheduling_window=selected['scheduling_window'])
    need(set(build['roles']) == {'controller'} and build['roles']['controller']['sha256'] == correction['sha256']
         and all(build['provenance'].get(key) == value for key, value in expected.items())
         and selected['corrected_source']['source_files']['scripts/cec-lab']['sha256'] == correction['sha256'],
         'S18_R3_COMPATIBLE_CONTROLLER')
    return correction['build_id']


def r3_scheduling(selected, context):
    reference = selected.get('scheduling_window')
    if reference is None:
        need(context.get('active_window', {}).get('sequence', 1) == 1, 'S18_R3_ACTIVE_WINDOW_REQUIRED')
    else:
        need(type(reference) is dict and set(reference) == {'path', 'sha256'}
             and reference == dict(path=context['active_window_path'], sha256=context['active_window_sha256']),
             'S18_R3_ACTIVE_WINDOW_PIN')
        need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE
             and type(selected['selected_monotonic_ns']) is int
             and context['active_window']['started_monotonic_ns'] <= selected['selected_monotonic_ns']
             <= time.monotonic_ns(), 'S18_R3_ACTIVE_WINDOW_SELECTION')
    return reference


def r3_selection_environment(selected, path, digest):
    reference = selected.get('scheduling_window')
    if reference is not None:
        os.environ.update(CEC_SWAPS_S18_SCHEDULING_WINDOW_PATH=reference['path'],
            CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256=reference['sha256'])
    if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE or selected.get('controller_correction'):
        os.environ.update(CEC_SWAPS_S18_OPERATION_SELECTION=str(path),
            CEC_SWAPS_S18_OPERATION_SELECTION_SHA256=digest)


def r3_current_source(selected, original):
    """An entry correction does not relabel the original compiled source."""
    current = selected['corrected_source']
    old = original['corrected_source']
    files = current['source_files']
    host = r3_host_correction(selected, original)
    provider = r3_provider_correction(selected, original)
    controller = r3_controller_correction(selected, original)
    need(selected.get('sequence', 22) < 23 or 'scripts/swaps-s06.py' in files,
         'S18_R3_READINESS_SOURCE_REQUIRED')
    need(set(old['source_files']) <= set(files)
         and set(CONTROLLER_ROLES.values()) | host_source_for(selected) <= set(files)
         and current['cargo_locks'] == old['cargo_locks'], 'S18_R3_CONTINUATION_SOURCE_CLOSURE')
    for name, row in files.items():
        file = C / name
        prior = old['source_files'].get(name)
        if prior is None and provider is not None and name in PROVIDER_SOURCE:
            baseline = subprocess.check_output(['git', 'show', f"{old['source_head']}:{name}"], cwd=C)
            prior = dict(sha256=hashlib.sha256(baseline).hexdigest(), bytes=len(baseline))
        host_delta = {'crates/cec-wallet/src/pndr_owner_runtime.rs'}
        if selected.get('stage') == R3_ACCEPTED_NATIVE_STAGE:
            host_delta.update(('crates/cec-wallet/src/swaps_s18_recovered_resident.rs',
                               'crates/cec-wallet/src/pndr_owner_services.rs',
                               'crates/cec-wallet/src/swaps_s18_native.rs',
                               'crates/cec-wallet/src/runtime_ipc.rs',
                               'crates/cec-wallet/src/nam_payments_native.rs',
                               'crates/cec-wallet/src/pndr_owner_backend.rs',
                               'crates/cec-wallet/src/dpos_inventory.rs'))
            if selected.get('sequence', 0) >= 34:
                host_delta.update(('crates/cec-wallet/src/swap_claim_continuation.rs',
                                   'crates/cec-wallet/src/swap_s18_continuation.rs'))
            if selected.get('native_settlement') is not None:
                host_delta.add('crates/cec-wallet/src/swaps_s09_resident.rs')
            if selected.get('captured_financial') is not None:
                host_delta.update(('crates/cec-wallet/src/runtime_client.rs',
                                   'crates/cec-wallet/src/swaps_s18_dpos.rs'))
            if selected.get('completed_payout') is not None:
                host_delta.add('crates/cec-wallet/src/native_session_recovered_master.rs')
                if selected.get('sequence', 0) >= 38:
                    host_delta.add('crates/cec-wallet/src/wallet_store.rs')
        need(not Path(name).is_absolute() and '..' not in Path(name).parts
             and file.resolve(strict=True) == file and not file.is_symlink()
             and (name in CORRECTABLE_SOURCE or row == prior
                  or name in host_delta and host is not None
                  or name == 'scripts/cec-lab' and controller is not None
                  or name == 'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs' and provider is not None)
             and sha(file) == row['sha256'] and file.stat().st_size == row['bytes'],
             'S18_R3_CONTROLLER_ONLY_CORRECTION')
    for name, digest in old['cargo_locks'].items():
        need(sha(C / name) == digest, 'S18_R3_ORIGINAL_PROOF_LOCK')
    for directory, expression, key in ((C, 'HEAD', 'source_head'), (C, 'HEAD^{tree}', 'source_tree'),
            (C.parent / 'swaps-s01-support', 'HEAD', 'support_head')):
        need(subprocess.check_output(['git', 'rev-parse', expression], cwd=directory, text=True).strip()
             == current[key], 'S18_R3_CURRENT_SOURCE_PIN')
    need(hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest()
         == current['patch_sha256'], 'S18_R3_CURRENT_PATCH_PIN')


def r3_next_sequence():
    """Count only the canonical R3-local invocation ledger, starting at21."""
    folder = ROOT / 'live-uses'
    authority._directory(folder)
    numbers = []
    for file in folder.glob('use-*.json'):
        raw = file.name[4:-5]
        need(raw.isascii() and raw.isdigit() and int(raw) >= 21
             and file.name == f'use-{int(raw):04}.json', 'S18_R3_CANONICAL_LOCAL_USE')
        numbers.append(int(raw))
    need(sorted(numbers) == list(range(21, 21 + len(numbers))) and numbers,
         'S18_R3_CONTIGUOUS_LOCAL_USES')
    return 21 + len(numbers)


def r3_claim_preparation_refusals(selected):
    """Preserve closed replies; the live owning Status still checks attempts."""
    sequence = selected['sequence']
    if sequence < 24:
        return
    names = ['results/external-claim-prepare.json'] + [
        f'results/primary-{n:02}-external-claim-prepare.json' for n in range(24, sequence)]
    for name in names:
        path = ROOT / name
        if not os.path.lexists(path):
            # A stopped invocation can end before it sends preparation. Its
            # ordered resident inbox still refuses any incomplete request.
            continue
        need(name in selected['retained'], 'S18_R3_ALL_PREPARATION_REFUSALS_PINNED')
        value = read(path)
        response = value['response']
        need(value['schema'] == 'cec-wallet-runtime-client-output-v1'
             and value['original_command_id'] is None
             and response['schema'] == 'cec-wallet-runtime-ipc-v1'
             and response['status'] == 'refused' and response['error_code'] == 'HISTORY_NOT_READY'
             and all(response.get(key) is None for key in ('command_id', 'payload', 'swap',
                 'contact_payment', 'recovered_operation', 'staking', 'received_spendability')),
             'S18_R3_ONLY_CLOSED_HISTORY_REFUSAL')


def r3_bob_observation(sequence):
    number = 1
    while (ROOT / f'resident-1/results/{number:06}.json').exists():
        number += 1
    need(not (ROOT / f'resident-1/inbox/{number:06}.json').exists(), 'S18_R3_PENDING_ORIGINAL_BOB_REQUEST')
    return dict(label=f'primary-{sequence:02}-bob-public-secret', result=f'resident-1/results/{number:06}.json')


def r3_confirmed_bitcoin_claim(selected, cut, admission):
    """Bind the already delivered Claim; live queries still own canonicality."""
    claim = selected['bitcoin_claim']
    need(claim == cut['bitcoin_claim'] and selected['bob_observe_refusal'] == cut['bob_observe_refusal'],
         'S18_R3_SAME_CONFIRMED_BITCOIN_CLAIM')
    expected = dict(sign_result='results/external-claim-sign.json',
        submit_result='results/external-claim-submit.json',
        terminal_result='results/external-terminal-external-claim.json',
        delivery_result='results/external-claim-delivery.json')
    need(all(claim[key] == name for key, name in expected.items())
         and claim['prepare_result'].startswith('results/primary-')
         and claim['prepare_result'].endswith('-external-claim-prepare.json'),
         'S18_R3_EXACT_CONFIRMED_CLAIM_RECEIPTS')
    for key in ('prepare_result', *expected):
        need(claim[key] in selected['retained'], 'S18_R3_CONFIRMED_CLAIM_PIN_REQUIRED')
    terminal = read(ROOT / claim['terminal_result'])
    need(terminal['owner'] == 2 and terminal['action'] == 'Claim'
         and terminal['attempt_id_hex'] == claim['attempt_id_hex']
         and terminal['transaction_id_hex'] == claim['transaction_id_hex']
         and bytes(terminal['canonical_charge']['transaction']).hex() == claim['transaction_id_hex']
         and terminal['canonical_charge']['paid'] == 1000
         and bytes(terminal['checked_delivery']['transaction']).hex() == claim['transaction_id_hex']
         and terminal['checked_delivery']['principal_sats'] == 1000000
         and terminal['checked_delivery']['paid'] == 1000, 'S18_R3_ORIGINAL_CONFIRMED_CLAIM')
    for key in ('prepare_result', 'sign_result', 'submit_result', 'delivery_result'):
        receipt = read(ROOT / claim[key])
        response = receipt['response']
        swap = response['swap']
        need(receipt['schema'] == 'cec-wallet-runtime-client-output-v1'
             and response['schema'] == 'cec-wallet-runtime-ipc-v1'
             and response['status'] == 'observed' and response['error_code'] is None
             and swap['trade_id_hex'] == selected['trade_id_hex'] and swap['backend'] == 'bitcoin',
             'S18_R3_OWNING_CONFIRMED_CLAIM_RECEIPT')
        if key == 'prepare_result':
            need(swap['attempt_id_hex'] == claim['attempt_id_hex'], 'S18_R3_SAME_CLAIM_ATTEMPT')
        elif key in ('sign_result', 'submit_result'):
            need(swap['transaction_id_hex'] == claim['transaction_id_hex'], 'S18_R3_SAME_CLAIM_TRANSACTION')
        else:
            need(swap['checked_delivery'] == terminal['checked_delivery'], 'S18_R3_SAME_CLAIM_DELIVERY')
    refusal = selected['bob_observe_refusal']
    need(Path(refusal).parent == Path('resident-1/results') and refusal in selected['retained'],
         'S18_R3_ORIGINAL_BOB_OBSERVE_REPLY')
    refused = read(ROOT / refusal)
    old_response = refused['outcome']['result']['response']
    need(refused['schema'] == 'cec-swaps-s18-resident-result-v1' and refused['owner'] == 1
         and refused['label'] == 'bob-public-secret' and refused['outcome']['ok'] is True
         and old_response['status'] == 'refused' and old_response['error_code'] == 'RUNTIME_REFUSED',
         'S18_R3_EXACT_BOB_OBSERVE_LABEL')
    prefix = f"primary-{selected['sequence']:02}-bob-public-secret"
    observation = selected['bob_public_observation']
    path = Path(observation['result'])
    manual = selected['stage'] in (R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE)
    need(set(observation) == {'label', 'result'} and (manual or observation['label'] == prefix)
         and path.parent == Path('resident-1/results') and path.stem.isascii() and path.stem.isdigit()
         and path.name == f'{int(path.stem):06}.json'
         and (manual or not admission or observation == r3_bob_observation(selected['sequence'])),
         'S18_R3_SELECTED_CURRENT_PUBLIC_OBSERVATION')


def r3_manual_denial(selected, cut):
    manual = selected['manual_denial']
    need(manual == cut['manual_denial'] and manual == dict(report='manual-claim-refusal.json',
        observed=selected['bob_public_observation']), 'S18_R3_EXACT_COMPLETED_MANUAL_DENIAL')
    report = read(ROOT / manual['report'])
    stop = report['actor_stop_report']
    observed = manual['observed'];result = Path(observed['result'])
    request = f'resident-1/inbox/{result.name}'
    need(all(name in selected['retained'] for name in (manual['report'], stop, observed['result'], request))
         and report['status'] == 'PASS' and report['monitor_enrolled'] is False
         and report['denied'] == dict(approved=False, dispatched=False, retained=False, state='OWNER_DENIED')
         and report['activity_before'] == report['activity_after']
         and report['actor_stop_report_sha256'] == selected['retained'][stop],
         'S18_R3_COMPLETED_MANUAL_DENIAL_PROOF')
    stopped = read(ROOT / stop)
    need(stopped['schema'] == 'cec-pndr-owner-runtime-v3' and stopped['outcome'] == 'stopped'
         and stopped['proof_jobs_started'] == 0 and stopped['unfinished_workers'] == 0
         and stopped['terminal_error'] is None, 'S18_R3_MANUAL_DENIAL_NO_AUTOMATIC_PROOF')
    denied = []
    for name in selected['retained']:
        path = Path(name)
        if path.parent == Path('resident-1/results'):
            value = read(ROOT / path)
            if value.get('label') == 'first-claim-denied':
                denied.append((path, value))
    need(len(denied) == 1, 'S18_R3_ONE_ORIGINAL_MANUAL_DENIAL')
    denied_path, value = denied[0]
    denied_request = f'resident-1/inbox/{denied_path.name}'
    need(denied_request in selected['retained'] and value['owner'] == 1
         and value['sequence'] == int(denied_path.stem) and value['outcome']['ok'] is True
         and value['outcome']['result'] == report['denied']
         and value['request_sha256'] == selected['retained'][denied_request],
         'S18_R3_ACTUAL_ORIGINAL_MANUAL_DENIAL')
    row = read(ROOT / result);response = row['outcome']['result']['response']
    need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
         and row['label'] == observed['label'] and row['sequence'] == int(result.stem)
         and row['request_sha256'] == selected['retained'][request] and row['outcome']['ok'] is True
         and response['status'] == 'observed' and response['swap']['trade_id_hex'] == selected['trade_id_hex']
         and response['swap']['observed_preimage_transaction_id_hex'] == selected['bitcoin_claim']['transaction_id_hex'],
         'S18_R3_ORIGINAL_PUBLIC_OBSERVATION_RETAINED')


def r3_accepted_native_claim(selected, cut):
    original = selected['native_claim']
    fields = {'command_id_hex', 'original_label', 'review', 'request', 'accepted_result',
              'observed_query', 'failed_query', 'local_request_id', 'command_request_sha256'}
    expected_id = hashlib.sha256(b'CEC-SWAPS-S18-P2\0native-claim').digest()[:16].hex()
    need(set(original) == fields and original == cut['native_claim']
         and original['command_id_hex'] == original['local_request_id'] == expected_id
         and original['original_label'] == 'native-claim'
         and original['review'] == 'requests/native-claim-review.json'
         and original['request'] == 'resident-1/inbox/000034.json'
         and original['accepted_result'] == 'resident-1/results/000034.json'
         and original['observed_query'] == 'resident-1/results/000035.json'
         and original['failed_query'] == 'resident-1/results/000036.json', 'S18_R3_EXACT_ACCEPTED_NATIVE_CLAIM')
    names = [original[key] for key in ('review', 'request', 'accepted_result', 'observed_query', 'failed_query')]
    names += ['resident-1/inbox/000035.json', 'resident-1/inbox/000036.json']
    need(all(name in selected['retained'] for name in names), 'S18_R3_ACCEPTED_NATIVE_CONTEXT_PINS')
    review = read(ROOT / original['review']);trade = read(ROOT / 'trade.json')
    need(review['command_id'] == expected_id and review['trade_id_hex'] == selected['trade_id_hex']
         and review['terms_digest_hex'] == trade['terms_digest'] and review['owner'] == 'bob'
         and review['restored'] is True and review['approval'] is True and review['automatic_monitor'] is False
         and review['whole_native_atoms'] == 40 and review['independent_fee_atoms'] == 1,
         'S18_R3_ORIGINAL_NATIVE_CLAIM_REVIEW')
    for name, label in ((original['accepted_result'], 'native-claim'),
                        (original['observed_query'], 'native-claim-query-1'),
                        (original['failed_query'], 'native-claim-query-2')):
        row = read(ROOT / name);request = f'resident-1/inbox/{Path(name).name}'
        inbox = read(ROOT / request)
        need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
             and row['sequence'] == inbox['sequence'] == int(Path(name).stem)
             and row['label'] == inbox['label'] == label and row['request_sha256'] == selected['retained'][request],
             'S18_R3_ORIGINAL_NATIVE_REPLY_CONTEXT')
        if label == 'native-claim':
            need(inbox['action'] == 'swap' and inbox['approve'] is True
                 and inbox['operation'] == dict(op='protective_claim', command_id=expected_id,
                     trade_id_hex=selected['trade_id_hex'], fee=1), 'S18_R3_ORIGINAL_NATIVE_CLAIM_REQUEST')
        else:
            need(inbox['action'] == 'query' and inbox['original_label'] == 'native-claim',
                 'S18_R3_ORIGINAL_NATIVE_QUERY_ONLY')
        if label == 'native-claim-query-2':
            need(row['outcome']['ok'] is False and row['outcome']['error_class'] == 'S09_EXACT_RETAINED_QUERY',
                 'S18_R3_ORIGINAL_NATIVE_UNCERTAINTY')
        else:
            result = row['outcome']['result'];response = result['response']
            need(row['outcome']['ok'] is True and result['local_request_id'] == original['local_request_id']
                 and result['command_request_sha256'] == original['command_request_sha256']
                 and response['command_id'] == expected_id and response['error_code'] is None
                 and response['status'] == ('accepted' if label == 'native-claim' else 'observed'),
                 'S18_R3_SAME_ACCEPTED_NATIVE_ORIGINAL')
    reconciliation = selected['cleanup_reconciliation']
    need(reconciliation == cut['cleanup_reconciliation'] and reconciliation == dict(
        prior_cleanup=dict(path='cleanup-primary-26.json', sha256=selected['retained']['cleanup-primary-26.json']),
        required_mode='paused-owning-original-query'), 'S18_R3_PAUSED_COLD_RECONCILIATION_ONLY')


def r3_native_candidate(selected, cut):
    candidate = selected.get('native_candidate')
    need(candidate == cut.get('native_candidate'), 'S18_R3_SAME_NATIVE_CANDIDATE')
    if candidate is None:
        return
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(candidate) is dict
         and set(candidate) == {'transaction_id_hex', 'source_result'}, 'S18_R3_NATIVE_CANDIDATE_SCOPE')
    transaction, name = candidate['transaction_id_hex'], candidate['source_result']
    need(type(transaction) is str and len(transaction) == 64
         and all(c in '0123456789abcdef' for c in transaction)
         and type(name) is str and Path(name).parent == Path('resident-1/results')
         and Path(name).stem.isascii() and Path(name).stem.isdigit()
         and name == f"resident-1/results/{int(Path(name).stem):06}.json"
         and name in selected['retained'], 'S18_R3_NATIVE_CANDIDATE_PIN')
    request = f'resident-1/inbox/{Path(name).name}'
    need(request in selected['retained'], 'S18_R3_NATIVE_CANDIDATE_REQUEST_PIN')
    row = read(ROOT / name);inbox = read(ROOT / request);original = selected['native_claim']
    result = row.get('outcome', {}).get('result', {});response = result.get('response', {})
    operation = (response.get('contact_payment') or {}).get('operation') or {}
    need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
         and row['sequence'] == inbox['sequence'] == int(Path(name).stem)
         and row['label'] == inbox['label'] and row['request_sha256'] == selected['retained'][request]
         and inbox['action'] == 'query' and inbox['original_label'] == original['original_label']
         and row['outcome']['ok'] is True
         and result.get('local_request_id') == original['local_request_id']
         and result.get('command_request_sha256') == original['command_request_sha256']
         and response.get('status') == 'observed' and response.get('error_code') is None
         and response.get('command_id') == original['command_id_hex']
         and operation.get('transaction_id_hex') == transaction
         and (response.get('swap') or {}).get('transaction_id_hex') in (None, transaction),
         'S18_R3_NATIVE_CANDIDATE_ORIGINAL')


def r3_native_settlement(selected, cut):
    settled = selected.get('native_settlement')
    need(settled == cut.get('native_settlement'), 'S18_R3_SAME_NATIVE_SETTLEMENT')
    if settled is None:
        return
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(settled) is dict
         and set(settled) == {'transaction_id_hex', 'checkpoint_height', 'reconciliation'}
         and settled['transaction_id_hex'] == selected['native_candidate']['transaction_id_hex']
         and type(settled['checkpoint_height']) is int and settled['checkpoint_height'] == 663
         and settled['reconciliation'] == 'native-claim-reconciliation-0034.json', 'S18_R3_NATIVE_SETTLEMENT_SCOPE')
    name = settled['reconciliation'];query = 'resident-1/results/000102.json';request = 'resident-1/inbox/000102.json'
    need({name, query, request} <= set(selected['retained']), 'S18_R3_NATIVE_SETTLEMENT_PINS')
    audit = read(ROOT / name);original = selected['native_claim'];observed = audit['node_checkpointed']
    need(audit['schema'] == 'cec-swaps-s18-native-claim-reconciliation-v1'
         and audit['root'] == str(ROOT) and audit['sequence'] == 34
         and audit['original_command_id'] == original['command_id_hex']
         and audit['original_request_sha256'] == original['command_request_sha256']
         and audit['actual_settled_query'] == dict(path=query, sha256=selected['retained'][query])
         and observed['transaction_id_hex'] == settled['transaction_id_hex']
         and observed['observation']['tx_id_hex'] == settled['transaction_id_hex']
         and observed['observation']['status'] == 'CHECKPOINTED'
         and observed['observation']['checkpoint_height'] == settled['checkpoint_height']
         and observed['observation']['last_error'] is None, 'S18_R3_RETAINED_NATIVE_SETTLEMENT')
    row = read(ROOT / query);inbox = read(ROOT / request)
    result = row['outcome']['result'];response = result['response']
    transaction = (response.get('swap') or {}).get('transaction_id_hex')
    contact = ((response.get('contact_payment') or {}).get('operation') or {}).get('transaction_id_hex')
    need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == 1
         and row['sequence'] == inbox['sequence'] == 102 and row['label'] == inbox['label']
         and row['request_sha256'] == selected['retained'][request] and inbox['action'] == 'query'
         and inbox['original_label'] == 'native-claim' and row['outcome']['ok'] is True
         and result['local_request_id'] == original['local_request_id']
         and result['command_request_sha256'] == original['command_request_sha256']
         and response['status'] == 'observed' and response['error_code'] is None
         and response['command_id'] == original['command_id_hex']
         and (transaction or contact) == settled['transaction_id_hex']
         and all(tx is None or tx == settled['transaction_id_hex'] for tx in (transaction, contact)),
         'S18_R3_OWNING_SETTLED_NATIVE_ORIGINAL')


def r3_completed_payout(selected, cut):
    completed = selected.get('completed_payout')
    need(completed == cut.get('completed_payout'), 'S18_R3_SAME_COMPLETED_PAYOUT')
    if completed is None:
        return
    expected = dict(receipt_verification='receipt-verification.json', onward_result='recovery-results/onward.json',
        onward_query='resident-1/results/000213.json', alice_spendability='resident-0/results/000006.json',
        onward_command_id='8b4b406c3fcd757485b6e2226119be60',
        onward_transaction_id='cc444189a8f71c6e46df21b659b10df941ebfd83200cae304f0e504d38530ed2')
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and selected.get('native_settlement') is not None
         and completed == expected, 'S18_R3_COMPLETED_PAYOUT_SCOPE')
    required = {expected[k] for k in ('receipt_verification', 'onward_result', 'onward_query', 'alice_spendability')}
    required.update(('receipt-exports/selected-payout-receipt.bin', 'resident-1/results/000141.json',
        'resident-1/inbox/000141.json', 'resident-1/results/000143.json', 'resident-1/inbox/000143.json',
        'resident-1/results/000214.json', 'resident-1/inbox/000214.json',
        'resident-1/inbox/000213.json', 'resident-0/inbox/000006.json'))
    need(required <= set(selected['retained']), 'S18_R3_COMPLETED_PAYOUT_PINS')
    receipt = read(ROOT / expected['receipt_verification']);verified = receipt['verifier_result']
    claim = selected['native_settlement']['transaction_id_hex']
    need(receipt['status'] == 'PASS' and receipt['historical_selected_output'] is True
         and receipt['selected_receipt_sha256'] == selected['retained']['receipt-exports/selected-payout-receipt.bin']
         and verified['status'] == 'AUTHENTICATED_RECEIPT' and verified['transaction_id'] == claim
         and verified['output_index'] == 0 and verified['atomic_amount'] == '40'
         and verified['origin'] == 'swap_claim', 'S18_R3_COMPLETED_ORIGINAL_RECEIPT')
    exported = read(ROOT / 'resident-1/results/000141.json');export_request = read(ROOT / 'resident-1/inbox/000141.json')
    export = exported['outcome']['result']
    need(exported['schema'] == 'cec-swaps-s18-resident-result-v1' and exported['owner'] == 1
         and exported['sequence'] == export_request['sequence'] == 141
         and exported['label'] == export_request['label'] == 'selected-payout-receipt'
         and exported['request_sha256'] == selected['retained']['resident-1/inbox/000141.json']
         and exported['outcome']['ok'] is True and export['exported'] is True
         and export['explicit_private_export'] == str(ROOT / 'receipt-exports/selected-payout-receipt.bin')
         and export['compiled_wallet_cli'] == receipt['compiled_wallet_cli']['sha256_hex']
         and export_request['action'] == 'receipt_export' and export_request['approve'] is True
         and export_request['selector'] == receipt['selector']
         and export_request['preview_digest_hex'] == receipt['explicit_preview_digest_hex'],
         'S18_R3_COMPLETED_EXPLICIT_RECEIPT_EXPORT')
    onward = read(ROOT / expected['onward_result'])
    need(onward['schema'] == 'cec-swaps-s09-transfer-result-v1'
         and onward['transaction'] == expected['onward_transaction_id']
         and onward['command'] == expected['onward_command_id'] and onward['asset_hex'] == '00' * 32
         and type(onward['amount']) is int and onward['amount'] == 39
         and type(onward['fee']) is int and onward['fee'] == 1, 'S18_R3_COMPLETED_ORIGINAL_ONWARD')
    for owner, number, label in ((1, 213, 'onward-query-70'), (1, 214, 'onward'), (0, 6, 'onward-alice-spendability-4')):
        row = read(ROOT / f'resident-{owner}/results/{number:06}.json')
        request = f'resident-{owner}/inbox/{number:06}.json';inbox = read(ROOT / request)
        need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == owner
             and row['sequence'] == inbox['sequence'] == number and row['label'] == inbox['label'] == label
             and row['request_sha256'] == selected['retained'][request] and row['outcome']['ok'] is True,
             'S18_R3_COMPLETED_OWNING_RECEIPT')
        result = row['outcome']['result']
        if number == 214:
            need(inbox['action'] == 'transfer_result' and inbox['original_label'] == 'onward-confirm'
                 and result == onward, 'S18_R3_COMPLETED_ONWARD_EXPORT')
        elif owner == 1:
            response = result['response'];operation = (response.get('contact_payment') or {}).get('operation') or {}
            need(inbox['action'] == 'query' and inbox['original_label'] == 'onward-confirm'
                 and result['local_request_id'] == expected['onward_command_id']
                 and type(result['command_request_sha256']) is str and len(result['command_request_sha256']) == 64
                 and all(c in '0123456789abcdef' for c in result['command_request_sha256'])
                 and response['status'] == 'observed' and response['error_code'] is None
                 and response['command_id'] == expected['onward_command_id']
                 and operation.get('transaction_id_hex') == expected['onward_transaction_id'],
                 'S18_R3_COMPLETED_ONWARD_ORIGINAL_QUERY')
        else:
            response = result['response'];owned = response['received_spendability']
            need(inbox['action'] == 'spendability' and inbox['transaction'] == expected['onward_transaction_id']
                 and response['status'] == 'observed' and response['error_code'] is None
                 and owned['included'] is True and type(owned['owned_output_count']) is int
                 and type(owned['witness_verified_output_count']) is int
                 and owned['owned_output_count'] == owned['witness_verified_output_count'] == 1
                 and type(owned['verified_height']) is int and owned['private_scan_height'] == owned['verified_height']
                 and owned['verified_height'] > 0, 'S18_R3_COMPLETED_ALICE_ELIGIBILITY')


def r3_terminal_observations(selected, cut):
    terminal = selected.get('terminal_observations')
    need(terminal == cut.get('terminal_observations'), 'S18_R3_SAME_TERMINAL_OBSERVATIONS')
    if terminal is None:
        return
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(selected['sequence']) is int
         and selected['sequence'] >= 41 and selected.get('completed_payout') is not None
         and terminal == dict(bob='resident-1/results/000262.json', carol='resident-2/results/000113.json'),
         'S18_R3_TERMINAL_COLLECTION_SCOPE')
    required = {'live-uses/use-0040.json', 'cleanup-primary-40.json', 'native-claim-reconciliation-0040.json',
                'recovery-protection-ready-0040.json'}
    use = read(ROOT / 'live-uses/use-0040.json');selection = use['selection'];selection_path = Path(selection['path'])
    need(use['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and use['ordinal'] == 40 and use['root'] == str(ROOT)
         and use['parent_sha256'] == selected['parent_sha256'] and use['window_sha256'] == selected['window_sha256']
         and selection['path'] == str(selection_path)
         and selection_path.parent == ROOT / 'live-continuations'
         and selection_path.name == f"selection-0040-{selection['sha256'][:16]}.json",
         'S18_R3_TERMINAL_ANCHOR_USE')
    required.add(str(selection_path.relative_to(ROOT)))
    for actor, owner, number in (('bob',1,262),('carol',2,113)):
        name = terminal[actor];request = f'resident-{owner}/inbox/{number:06}.json'
        stop = f'resident-{owner}/results/{number+1:06}.json';stop_request = f'resident-{owner}/inbox/{number+1:06}.json'
        required.update((name, request, stop, stop_request))
        need(required <= set(selected['retained']), 'S18_R3_TERMINAL_OBSERVATION_PINS')
        row = read(ROOT / name);inbox = read(ROOT / request);response = row['outcome']['result']['response']
        swap = response['swap'];observation = swap['abort_observation']
        need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == owner
             and row['sequence'] == inbox['sequence'] == number
             and row['label'] == inbox['label'] == f'primary-40-terminal-external-{actor}'
             and row['request_sha256'] == selected['retained'][request] and row['outcome']['ok'] is True
             and inbox['action'] == 'swap' and inbox['approve'] is True
             and inbox['operation'] == dict(op='external',trade_id_hex=selected['trade_id_hex'],operation=dict(operation='abort'))
             and response['status'] == 'observed' and response['error_code'] is None
             and swap['backend'] == 'bitcoin' and swap['trade_id_hex'] == selected['trade_id_hex']
             and observation['decision'] == 'native_resolved' and observation['financial_effects'] is False
             and observation['native_funding_transaction_id_hex'] == selected['native_fund_transaction']
             and observation['native_consumed_by_transaction_id_hex'] == selected['native_settlement']['transaction_id_hex'],
             'S18_R3_ACTUAL_COMPLETED_TERMINAL_OBSERVATION')
        stopped = read(ROOT / stop);stop_input = read(ROOT / stop_request)
        need(stopped['schema'] == 'cec-swaps-s18-resident-result-v1' and stopped['owner'] == owner
             and stopped['sequence'] == stop_input['sequence'] == number+1
             and stopped['label'] == stop_input['label'] and stop_input['action'] == 'stop'
             and stopped['request_sha256'] == selected['retained'][stop_request] and stopped['outcome']['ok'] is True
             and stopped['outcome']['result'] == dict(state='STOP_REQUESTED'), 'S18_R3_TERMINAL_NORMAL_STOP_REQUEST')
    need(selected['retained'][str(selection_path.relative_to(ROOT))] == selection['sha256'], 'S18_R3_TERMINAL_ANCHOR_SELECTION')
    original = read(selection_path)
    need(original['schema'] == R3_FUNDED_SCHEMA and original['root'] == str(ROOT)
         and original['sequence'] == 40 and original['stage'] == R3_ACCEPTED_NATIVE_STAGE
         and all(original.get(key) == selected.get(key) for key in ('parent_sha256', 'window_sha256',
             'native_fund_transaction', 'bitcoin_fund_transaction', 'trade_id_hex', 'native_claim',
             'native_candidate', 'native_settlement', 'completed_payout', 'bitcoin_claim', 'manual_denial')),
         'S18_R3_TERMINAL_SAME_ORIGINAL_CONTEXT')
    cleanup = read(ROOT / 'cleanup-primary-40.json')
    need(cleanup['native_stop_complete'] is True and cleanup['owner_stop_errors'] == []
         and cleanup['owned_children'] and all(row.get('actual_exit') is not None
             or row.get('actual_signal') is not None for row in cleanup['owned_children']),
         'S18_R3_TERMINAL_ANCHOR_ACTORS_STOPPED')
    audit = read(ROOT / 'native-claim-reconciliation-0040.json')
    checkpoint = audit['node_checkpointed']; observation = checkpoint['observation']
    settlement = selected['native_settlement']; claim = selected['native_claim']
    need(audit['schema'] == 'cec-swaps-s18-native-claim-reconciliation-v1'
         and audit['root'] == str(ROOT) and audit['sequence'] == 40
         and audit['original_command_id'] == claim['command_id_hex']
         and audit['original_request_sha256'] == claim['command_request_sha256']
         and checkpoint['transaction_id_hex'] == observation['tx_id_hex'] == settlement['transaction_id_hex']
         and observation['status'] == 'CHECKPOINTED' and observation['last_error'] is None
         and observation['checkpoint_height'] == settlement['checkpoint_height'],
         'S18_R3_TERMINAL_ANCHOR_NATIVE_SETTLEMENT')
    need(selected['retained'].get(audit['actual_current_ready']['path']) == audit['actual_current_ready']['sha256'],
         'S18_R3_TERMINAL_RECONCILIATION_READY_PIN')
    required.add(audit['actual_current_ready']['path'])
    for key in ('actual_paused_status','actual_same_original_query','actual_normal_resume','actual_unpaused_status','actual_settled_query'):
        reference = audit[key];name = reference['path'];required.add(name)
        need(selected['retained'].get(name) == reference['sha256'], 'S18_R3_TERMINAL_RECONCILIATION_PIN')
        required.add(str(Path(name).parent.parent / 'inbox' / Path(name).name))
    need(required <= set(selected['retained']), 'S18_R3_TERMINAL_ANCHOR_PINS')



def r3_captured_financial(selected, cut):
    captures = selected.get('captured_financial')
    need(captures == cut.get('captured_financial'), 'S18_R3_SAME_CAPTURED_FINANCIAL')
    if captures is None:
        return
    expected = dict(fund='results/native-fund-financial.json', claim='recovery-results/native-claim-financial.json')
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(selected['sequence']) is int
         and selected['sequence'] >= 42 and selected.get('terminal_observations') is not None
         and selected.get('completed_payout') is not None and captures == expected,
         'S18_R3_CAPTURED_FINANCIAL_SCOPE')
    required = {*expected.values(), 'genesis-inputs.json', 'held-fund-identities.json'}
    for suffix in ('02', '03'):
        required.update(f'captures/s18-capture-command-{suffix}/{leaf}' for leaf in ('process.json', 'wait.json'))
    required.update(('requests/native-fund.json', 'recovery-inputs/requests/native-claim.json'))
    need(required <= set(selected['retained']), 'S18_R3_CAPTURED_FINANCIAL_PINS')
    genesis = read(ROOT / 'genesis-inputs.json')
    def digest(value):
        return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)
    for kind, owner, branch, suffix in (('fund', 2, 1, '02'), ('claim', 1, 2, '03')):
        label = 'native-' + kind
        command = hashlib.sha256(b'CEC-SWAPS-S18-P2\0' + label.encode()).digest()[:16].hex()
        transaction = selected['native_fund_transaction'] if kind == 'fund' else selected['native_settlement']['transaction_id_hex']
        capture = read(ROOT / expected[kind])
        inputs = ([row['nullifier'] for row in genesis['carol'] if row['amount'] in (30, 40)]
                  if kind == 'fund' else [row['nullifier'] for row in genesis['bob'] if row['amount'] == 30])
        need(capture['command_id'] == command and (kind != 'claim' or command == selected['native_claim']['command_id_hex'])
             and capture['trade_id'] == selected['trade_id_hex'] and capture['transaction'] == transaction
             and type(capture['branch']) is int and capture['branch'] == branch
             and type(capture['fee']) is int and capture['fee'] == 1
             and capture['proof_dispatched'] is True and capture['collector_error_grants_no_retry_or_release'] is True
             and capture['possibly_exposed'] is (kind == 'claim')
             and capture['native_observation'] == dict(transaction=transaction, status='CHECKPOINTED', last_error=None)
             and len(inputs) == (2 if kind == 'fund' else 1) and len(set(inputs)) == len(inputs)
             and len(capture['inputs']) == len(inputs) and set(capture['inputs']) == set(inputs)
             and all(digest(value) for value in (*inputs, capture['native_command'], capture['candidate_sha256'], capture['proof_sha256']))
             and capture['locks'] == [dict(nullifier=value, locked=False) for value in capture['inputs']]
             and [(row['index'], row['purpose']) for row in capture['frames']] == [(0, 'delivery'), (1, 'delivery')]
             and all(set(row) == {'index', 'purpose', 'sha256'} and digest(row['sha256']) for row in capture['frames']),
             'S18_R3_ORIGINAL_CAPTURED_FINANCIAL')
        if kind == 'fund':
            need(capture['candidate_sha256'] == read(ROOT / 'held-fund-identities.json')['candidate_sha256'],
                 'S18_R3_CAPTURED_HELD_CANDIDATE')
        request = ('requests' if kind == 'fund' else 'recovery-inputs/requests') + '/' + label + '.json'
        need(read(ROOT / request) == dict(schema='cec-swaps-s18-capture-v1', owner=owner, label=label,
             command=command, native_observation=capture['native_observation']), 'S18_R3_ORIGINAL_CAPTURE_REQUEST')
        process = read(ROOT / f'captures/s18-capture-command-{suffix}/process.json')
        wait = read(ROOT / f'captures/s18-capture-command-{suffix}/wait.json')
        need('nam_payments_native::swaps_s18::native_swaps_s18_phase' in process['argv']
             and wait['actual_exit'] == 0 and wait['timed_out'] is False, 'S18_R3_SUCCESSFUL_ORIGINAL_CAPTURE')


def r3_pending_owner_read(selected, cut, admission):
    pending = selected.get('pending_owner_read')
    need(pending == cut.get('pending_owner_read'), 'S18_R3_SAME_PENDING_OWNER_READ')
    if pending is None:
        return None
    name = 'resident-1/inbox/000073.json'
    need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and type(pending) is dict
         and set(pending) == {'owner', 'sequence', 'request', 'request_sha256'}
         and type(pending['owner']) is int and pending['owner'] == 1
         and type(pending['sequence']) is int and pending['sequence'] == 73
         and pending['request'] == name and name in selected['retained']
         and type(pending['request_sha256']) is str and len(pending['request_sha256']) == 64
         and all(c in '0123456789abcdef' for c in pending['request_sha256'])
         and pending['request_sha256'] == selected['retained'][name],
         'S18_R3_EXACT_PENDING_OWNER_READ')
    need(read(ROOT / name) == dict(schema='cec-swaps-s18-resident-request-v1', sequence=73,
         label='primary-33-accepted-native-query-8', action='query', original_label='native-claim'),
         'S18_R3_PENDING_QUERY_ONLY')
    need(not admission or not (ROOT / 'resident-1/results/000073.json').exists(),
         'S18_R3_PENDING_QUERY_NOT_REPLACED')
    return pending


S18_STOPPED_CUT_MAX_BYTES = 8 * 1024 * 1024
S18_STOPPED_METADATA_MAX_ENTRIES = 32768


def read_stopped_cut(path, expected):
    """Bound only the stopped metadata representation, never live authority."""
    raw_path = str(path);path = Path(path)
    prefix, suffix = 'stopped-cut-', '.json'
    number = path.name[len(prefix):-len(suffix)] if path.name.startswith(prefix) and path.name.endswith(suffix) else ''
    need(ROOT == roots.R3 and str(path) == raw_path and path.parent == ROOT / 'live-continuations'
         and number.isascii() and number.isdigit() and int(number) >= 21
         and path.name == f'stopped-cut-{int(number):04}.json', 'S18_R3_EXACT_STOPPED_CUT_READER')
    raw = authority._raw(path, maximum=S18_STOPPED_CUT_MAX_BYTES, strict=True)
    digest = hashlib.sha256(raw).hexdigest()
    need(type(expected) is str and digest == expected, 'S18_R3_STOPPED_CUT_HASH')
    value = json.loads(raw, object_pairs_hook=authority._pairs)
    need(type(value) is dict, 'S18_R3_STOPPED_CUT_OBJECT')
    return value, digest


def terminal_discovery_unanswered(response):
    return response.get('status') == 'unknown' and response.get('error_code') == 'QUERY_COMMAND'


def retained_data_sha256(name, expected):
    """Empty managed stderr is log DATA; authority documents remain nonempty."""
    relative = Path(name)
    need(type(name) is str and str(relative) == name and not relative.is_absolute()
         and '..' not in relative.parts, 'S18_R3_CANONICAL_RETAINED_DATA')
    path = ROOT / relative
    empty_sha = hashlib.sha256(b'').hexdigest()
    if expected != empty_sha:
        return hashlib.sha256(authority._raw(path, maximum=64 * 1024 * 1024)).hexdigest()
    need(name == 'captures/s18-resident-bob-20/stderr' and path.resolve(strict=True) == path,
         'S18_R3_EMPTY_ACTOR_STDERR_ONLY')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
             and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1 and before.st_size == 0,
             'S18_R3_PRIVATE_EMPTY_STDERR')
        need(stream.read(1) == b'', 'S18_R3_EMPTY_STDERR_EOF')
        after = os.fstat(stream.fileno())
    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                             info.st_uid, info.st_mode, info.st_nlink)
    need(identity(before) == identity(after), 'S18_R3_EMPTY_STDERR_CHANGED')
    return empty_sha


def r3_funded_binding(path, digest, admission=True):
    """Authenticate one stopped, already restored primary without new authority."""
    need(ROOT == roots.R3 and type(admission) is bool, 'S18_R3_FUNDED_SCOPE')
    path = Path(path)
    need(path.parent == ROOT / 'live-continuations' and path.resolve(strict=True) == path,
         'S18_R3_FUNDED_SELECTION_PATH')
    selected, _ = authority.read(path, digest, strict=True)
    context = (authority.validate(ROOT, require_parent=True, scheduling_window=selected.get('scheduling_window'))
               if admission else authority.validate_cleanup(ROOT, scheduling_window=selected.get('scheduling_window')))
    r3_scheduling(selected, context)
    need(selected['schema'] == R3_FUNDED_SCHEMA and selected['root'] == str(ROOT)
         and type(selected['sequence']) is int and selected['sequence'] >= 22
         and selected['stage'] in (R3_PRECLAIM_STAGE, *R3_POST_BITCOIN_STAGES)
         and selected['authorization_sha256'] == authority.AUTHORITY_SHA256
         and selected['parent_sha256'] == context['parent_sha256']
         and selected['window_sha256'] == context['window_sha256']
         and selected['original_use_sha256'] == context['last_use_sha256']
         and selected['prelaunch_selection'] == context['parent']['prelaunch_selection'],
         'S18_R3_SAME_ADMITTED_PRIMARY')
    sequence = selected['sequence']
    next_sequence = r3_next_sequence()
    need(sequence == next_sequence if admission else sequence < next_sequence,
         'S18_R3_NEXT_LOCAL_INVOCATION')
    previous = sequence - 1
    cut_path = ROOT / 'live-continuations' / f'stopped-cut-{previous:04}.json'
    need(selected['stopped_cut']['path'] == str(cut_path), 'S18_R3_STOPPED_CUT_PATH')
    cut, _ = read_stopped_cut(cut_path, selected['stopped_cut']['sha256'])
    confirmed = selected['stage'] in R3_POST_BITCOIN_STAGES
    need(not confirmed or sequence >= 25, 'S18_R3_CONFIRMED_CLAIM_STAGE_ORDER')
    need(selected['stage'] != R3_MANUAL_DENIAL_STAGE or sequence >= 26, 'S18_R3_MANUAL_DENIAL_STAGE_ORDER')
    need(selected['stage'] != R3_ACCEPTED_NATIVE_STAGE or sequence >= 27, 'S18_R3_ACCEPTED_NATIVE_STAGE_ORDER')
    need(selected['stage'] == cut.get('stage', R3_PRECLAIM_STAGE), 'S18_R3_EXACT_STOPPED_STAGE')
    need(cut['schema'] == 'cec-swaps-s18-r3-restored-stopped-cut-v1' and cut['root'] == str(ROOT)
         and cut['sequence'] == previous and cut['next_sequence'] == sequence
         and cut['standing_authority_sha256'] == authority.AUTHORITY_SHA256
         and cut['parent_sha256'] == context['parent_sha256']
         and cut['window_sha256'] == context['window_sha256']
         and cut['prelaunch_selection_sha256'] == context['parent']['prelaunch_selection_sha256']
         and cut['use21_sha256'] == context['last_use_sha256'], 'S18_R3_EXACT_STOPPED_CUT')
    pins = cut['retained_files_sha256']
    required = {'cleanup.json', 'retained-services.json', 'core/setup.json', 'trade.json',
        'negotiation.json', 'held-fund.json', 'dpos-submitted.json', 'original-owner-offline.json',
        'operational-windows/window-0001.json', 'live-uses/use-0021.json', 'prelaunch-selection-0001.json',
        'recovery-inputs/final-selection.json', 'recovery-view/prepared.json',
        'recovery-view/public-root/package-import.json', 'recovery-view/public-root/inactive-native-import.json',
        'recovery-view/public-root/native-activation-complete.json',
        'recovery-view/public-root/s18-recovered-bob-stop.json', 'stale-source-refusal.json',
        'results/external-terminal-external-fund.json',
        *(f's18-initial-reopened-owner-{n}-snapshot.json' for n in range(3))}
    cleanup_name = 'cleanup.json' if sequence == 22 else f'cleanup-primary-{previous:02}.json'
    report_name = 'retained-services.json' if sequence == 22 else f'retained-services-{previous}.json'
    source_cycle = 0 if sequence == 22 else previous
    required.update((cleanup_name, report_name))
    if sequence > 22:
        prior_path = ROOT / 'live-uses' / f'use-{previous:04}.json'
        prior, _ = authority.read(prior_path, cut['previous_use_sha256'], strict=True)
        previous_selection = cut['previous_selection']
        previous_path = Path(previous_selection['path'])
        need(prior['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and prior['ordinal'] == previous
             and prior['root'] == str(ROOT) and prior['authorization_sha256'] == authority.AUTHORITY_SHA256
             and prior['parent_sha256'] == context['parent_sha256']
             and prior['window_sha256'] == context['window_sha256']
             and prior['selection'] == previous_selection
             and previous_path.parent == ROOT / 'live-continuations'
             and selected['previous_use_sha256'] == cut['previous_use_sha256']
             and selected['previous_selection'] == previous_selection, 'S18_R3_IMMEDIATE_PREVIOUS_USE')
        previous_window = prior.get('scheduling_window')
        if selected.get('scheduling_window') != previous_window:
            original_window = dict(path=context['window_path'], sha256=context['window_sha256'])
            need(context['active_window']['sequence'] > 1
                 and context['active_window']['first_combined_invocation'] == sequence
                 and context['active_window']['previous_window'] == (previous_window or original_window),
                 'S18_R3_ACTIVE_WINDOW_SUCCESSOR')
        prior_selected, _ = authority.read(previous_path, previous_selection['sha256'], strict=True)
        need(prior_selected['schema'] == R3_FUNDED_SCHEMA and prior_selected['sequence'] == previous
             and prior_selected['root'] == str(ROOT)
             and (prior_selected['stage'] == selected['stage'] or
                  selected['stage'] == R3_CONFIRMED_CLAIM_STAGE and prior_selected['stage'] == R3_PRECLAIM_STAGE or
                  selected['stage'] == R3_MANUAL_DENIAL_STAGE and prior_selected['stage'] == R3_CONFIRMED_CLAIM_STAGE or
                  selected['stage'] == R3_ACCEPTED_NATIVE_STAGE and prior_selected['stage'] == R3_MANUAL_DENIAL_STAGE)
             and prior_selected['parent_sha256'] == context['parent_sha256']
             and prior_selected['window_sha256'] == context['window_sha256']
             and prior_selected['prelaunch_selection'] == selected['prelaunch_selection']
             and all(prior_selected[k] == selected[k] for k in ('native_fund_transaction',
                 'bitcoin_fund_transaction', 'trade_id_hex', 'native_fund_result', 'native_import_result')),
             'S18_R3_SAME_PREVIOUS_PRIMARY')
        need(prior_selected.get('native_candidate') is None
             or selected.get('native_candidate') == prior_selected['native_candidate'], 'S18_R3_SAME_PRIOR_NATIVE_CANDIDATE')
        need(prior_selected.get('native_settlement') is None
             or selected.get('native_settlement') == prior_selected['native_settlement'], 'S18_R3_SAME_PRIOR_NATIVE_SETTLEMENT')
        need(prior_selected.get('completed_payout') is None
             or selected.get('completed_payout') == prior_selected['completed_payout'], 'S18_R3_SAME_PRIOR_COMPLETED_PAYOUT')
        need(prior_selected.get('terminal_observations') is None
             or selected.get('terminal_observations') == prior_selected['terminal_observations'], 'S18_R3_SAME_PRIOR_TERMINAL_OBSERVATIONS')
        need(prior_selected.get('captured_financial') is None
             or selected.get('captured_financial') == prior_selected['captured_financial'], 'S18_R3_SAME_PRIOR_CAPTURED_FINANCIAL')
        need(all(pins.get(name) == expected for name, expected in prior_selected['retained'].items()),
             'S18_R3_ORIGINAL_RETAINED_PREFIX')
        if prior_selected['stage'] in R3_POST_BITCOIN_STAGES:
            need(selected['bitcoin_claim'] == prior_selected['bitcoin_claim'], 'S18_R3_SAME_PRIOR_CONFIRMED_CLAIM')
        if selected['stage'] in (R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE):
            need(selected['bob_public_observation'] == prior_selected['bob_public_observation'],
                 'S18_R3_SAME_PRIOR_PUBLIC_OBSERVATION')
        required.update((str(prior_path.relative_to(ROOT)), str(previous_path.relative_to(ROOT)),
            f'live-continuations/stopped-cut-{previous-1:04}.json'))
    if sequence >= 24:
        required.update(('recovery-protection-ready.json', 'results/external-claim-prepare.json'))
    if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE:
        # The source-denied SDK execution selector reads these exact public
        # joins. Require their pins here, before any service or view is started.
        required.update(('provider-plan', 'controller-parent.json', 'runtime.json',
                         'native/manifest.json', 'native/engine-genesis.json'))
    need(required <= set(pins) and selected['retained'] == pins, 'S18_R3_STOPPED_CONTEXT_COMPLETE')
    for name, expected in pins.items():
        need(retained_data_sha256(name, expected) == expected, 'S18_R3_STOPPED_CONTEXT_CHANGED')
    # A stopped owner failure remains an error, not a healthy-cleanup claim.
    # Only the exact retained accepted operation can enter the paused cold reader.
    if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE:
        r3_accepted_native_claim(selected, cut)
        r3_native_candidate(selected, cut)
        r3_native_settlement(selected, cut)
        r3_completed_payout(selected, cut)
        r3_terminal_observations(selected, cut)
        r3_captured_financial(selected, cut)
        pending_read = r3_pending_owner_read(selected, cut, admission)
    else:
        need('native_candidate' not in selected and 'native_candidate' not in cut
             and 'pending_owner_read' not in selected and 'pending_owner_read' not in cut
             and 'native_settlement' not in selected and 'native_settlement' not in cut
             and 'completed_payout' not in selected and 'completed_payout' not in cut
             and 'terminal_observations' not in selected and 'terminal_observations' not in cut
             and 'captured_financial' not in selected and 'captured_financial' not in cut, 'S18_R3_NATIVE_CANDIDATE_SCOPE')
    cleanup = read(ROOT / cleanup_name)
    paused_audit = (selected['stage'] == R3_ACCEPTED_NATIVE_STAGE
                    and selected['cleanup_reconciliation']['required_mode'] == 'paused-owning-original-query'
                    and (cleanup['owner_stop_errors'] == ['OWNER_1_RuntimeError']
                         or pending_read is not None and cleanup['owner_stop_errors'] == ['OWNER_1_FileExistsError']))
    need(cleanup['native_stop_complete'] is True and (cleanup['owner_stop_errors'] == [] or paused_audit)
         and cleanup['service_state_active'] is True and cleanup['retained_services'] == report_name
         and cleanup['owned_children'] and all(row['actual_exit'] is not None or row['actual_signal'] is not None
             for row in cleanup['owned_children']) and not (ROOT / 'retention-pending.json').exists(),
         'S18_R3_PREVIOUS_OWNERS_STOPPED')
    retention = dict(sequence=source_cycle, report=report_name, sha256=pins[report_name])
    need(selected['service_retention'] == retention, 'S18_R3_ORIGINAL_SERVICE_CUT')
    need(sequence == 22 or cut['service_retention'] == retention, 'S18_R3_LATEST_SERVICE_CUT')
    for field in ('native_fund_transaction', 'bitcoin_fund_transaction', 'trade_id_hex',
                  'native_fund_result', 'native_import_result'):
        need(selected[field] == cut[field], 'S18_R3_SAME_FUNDED_OPERATIONS')
    need(read(ROOT / 'held-fund.json')['transaction_hex'] == selected['native_fund_transaction']
         and read(ROOT / 'results/external-terminal-external-fund.json')['transaction_id_hex']
             == selected['bitcoin_fund_transaction'], 'S18_R3_EXACT_ORIGINAL_FUNDS')
    for key, owner, label in (('native_fund_result', 2, 'native-fund'), ('native_import_result', 1, 'native-import')):
        name = selected[key]
        need(Path(name).parent == Path(f'resident-{owner}/results') and name in pins,
             'S18_R3_ORIGINAL_RECEIPT_PATH')
        result = read(ROOT / name)
        swap = result['outcome']['result']['response']['swap']
        need(result['label'] == label and result['outcome']['ok'] is True
             and swap['trade_id_hex'] == selected['trade_id_hex']
             and (owner == 2 or swap['transaction_id_hex'] == selected['native_fund_transaction']),
             'S18_R3_ORIGINAL_RECEIPT')
    active = read(ROOT / 'recovery-view/public-root/native-activation-complete.json')
    stopped = read(ROOT / 'recovery-view/public-root/s18-recovered-bob-stop.json')
    need(active['schema'] == 'cec-swaps-s18-native-activation-v1'
         and active['disk_reopened'] is True and active['writer_generation'] > 0 and active['actors_started'] == 0
         and stopped['schema'] == 'cec-pndr-owner-runtime-v3'
         and stopped['outcome'] == 'stopped' and stopped['terminal_error'] is None
         and stopped['unfinished_workers'] == stopped['proof_jobs_started'] == stopped['network_jobs_started'] == 0,
         'S18_R3_COMPLETED_RESTORE_AND_STOP')
    need(selected['original_owner_offline_sha256'] == pins['original-owner-offline.json']
         and selected['recovery_view_prepared_sha256'] == pins['recovery-view/prepared.json'],
         'S18_R3_ORIGINAL_SOURCE_DENIAL')
    if confirmed:
        need(selected.get('host_correction') is not None, 'S18_R3_CONFIRMED_CLAIM_COMPATIBLE_HOST_REQUIRED')
        r3_confirmed_bitcoin_claim(selected, cut, admission)
        if selected['stage'] in (R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE):
            r3_manual_denial(selected, cut)
        if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE:
            need(selected.get('provider_correction') is not None, 'S18_R3_ACCEPTED_NATIVE_CHECKED_PROVIDER_REQUIRED')
    else:
        r3_claim_preparation_refusals(selected)
    use_path = ROOT / 'live-uses' / f'use-{sequence:04}.json'
    if admission:
        need(not os.path.lexists(use_path) and not (ROOT / f'recovery-view-live-{sequence:04}').exists()
             and not (ROOT / (f'recovery-protection-ready-{sequence:04}.json' if sequence >= 24
                             else 'recovery-protection-ready.json')).exists()
             and (confirmed or not any((ROOT / name).exists() for name in (
                 'results/external-terminal-external-claim.json', 'results/external-claim-sign.json',
                 'results/external-claim-submit.json')))
             and (selected['stage'] == R3_ACCEPTED_NATIVE_STAGE or
                  not (ROOT / 'requests/native-claim-review.json').exists()), 'S18_R3_NO_PRIOR_CLAIM_OR_ADMISSION')
        inventory = cut['restored_metadata']
        need(type(inventory) is dict and {'restored/master', 'restored/bob'} <= set(inventory)
             and len(inventory) <= S18_STOPPED_METADATA_MAX_ENTRIES, 'S18_R3_STOPPED_DESTINATION_INVENTORY')
        for name, expected in inventory.items():
            need(Path(name).is_relative_to('restored/master') or Path(name).is_relative_to('restored/bob'),
                 'S18_R3_DESTINATION_METADATA_SCOPE')
            file = ROOT / name
            need('..' not in Path(name).parts and file.resolve(strict=True) == file
                 and renewal._primary_master_metadata(file) == expected, 'S18_R3_DESTINATION_METADATA_CHANGED')
    else:
        used, _ = authority.read(use_path, strict=True)
        need(used['schema'] == 'cec-swaps-s18-r3-funded-use-v1' and used['ordinal'] == sequence
             and used['root'] == str(ROOT) and used['authorization_sha256'] == authority.AUTHORITY_SHA256
             and used['selection'] == dict(path=str(path), sha256=digest)
             and used['parent_sha256'] == context['parent_sha256']
             and used['window_sha256'] == context['window_sha256']
             and used.get('scheduling_window') == selected.get('scheduling_window'), 'S18_R3_CONSUMED_SELECTION')
    r3_current_source(selected, context['prelaunch'])
    return selected


def select_r3_funded(args):
    need(ROOT == roots.R3 and args.root == ROOT, 'S18_R3_FUNDED_SCOPE')
    context = authority.validate_cleanup(ROOT)
    sequence = r3_next_sequence()
    if getattr(args, 'reset_deadline', False):
        context = authority.create_reset(ROOT, sequence)
    else:
        prior_use, _ = authority.read(ROOT / f'live-uses/use-{sequence-1:04}.json', strict=True)
        context = authority.validate(ROOT, require_parent=True, scheduling_window=prior_use.get('scheduling_window'))

    cut_path = ROOT / 'live-continuations' / f'stopped-cut-{sequence-1:04}.json'
    cut, _ = read_stopped_cut(cut_path, args.stopped_cut_sha256)
    report = 'retained-services.json' if sequence == 22 else f'retained-services-{sequence-1}.json'
    selected = dict(schema=R3_FUNDED_SCHEMA, root=str(ROOT), sequence=sequence,
        stage=cut.get('stage', R3_PRECLAIM_STAGE), authorization_sha256=authority.AUTHORITY_SHA256,
        parent_sha256=context['parent_sha256'], window_sha256=context['window_sha256'],
        original_use_sha256=context['last_use_sha256'], prelaunch_selection=context['parent']['prelaunch_selection'],
        stopped_cut=dict(path=str(cut_path), sha256=args.stopped_cut_sha256),
        retained=cut['retained_files_sha256'],
        service_retention=dict(sequence=0 if sequence == 22 else sequence-1, report=report,
            sha256=cut['retained_files_sha256'][report]),
        corrected_source=source_selection(dict(scope='same funded R3 post-restore continuation')),
        original_owner_offline_sha256=cut['retained_files_sha256']['original-owner-offline.json'],
        recovery_view_prepared_sha256=cut['retained_files_sha256']['recovery-view/prepared.json'],
        selected_monotonic_ns=time.monotonic_ns(),
        **{key: cut[key] for key in ('native_fund_transaction', 'bitcoin_fund_transaction', 'trade_id_hex',
                                    'native_fund_result', 'native_import_result')})
    if context.get('active_window', {}).get('sequence', 1) > 1:
        selected['scheduling_window'] = dict(path=context['active_window_path'], sha256=context['active_window_sha256'])
    controller_build = getattr(args, 'controller_build', None)
    if controller_build:
        artifacts = module('s18_controller_selection', C / 'scripts/cec_artifacts.py')
        _, build = base.validated_build_selection(artifacts.Store(create=False), controller_build)
        need(set(build['roles']) == {'controller'}, 'S18_R3_CORRECTION_CONTROLLER_ROLE_ONLY')
        selected['controller_correction'] = dict(build_id=controller_build, sha256=build['roles']['controller']['sha256'])
    elif selected.get('scheduling_window'):
        prior, _ = authority.read(cut['previous_selection']['path'], cut['previous_selection']['sha256'], strict=True)
        selected['controller_correction'] = prior.get('controller_correction')
    if sequence > 22:
        selected.update(previous_use_sha256=cut['previous_use_sha256'], previous_selection=cut['previous_selection'])
    if selected['stage'] in R3_POST_BITCOIN_STAGES:
        selected.update(bitcoin_claim=cut['bitcoin_claim'], bob_observe_refusal=cut['bob_observe_refusal'],
            bob_public_observation=(cut['manual_denial']['observed'] if selected['stage'] in (R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE)
                                    else r3_bob_observation(sequence)))
        if selected['stage'] in (R3_MANUAL_DENIAL_STAGE, R3_ACCEPTED_NATIVE_STAGE):
            selected['manual_denial'] = cut['manual_denial']
        host_build = getattr(args, 'wallet_test_build', None)
        if host_build:
            artifacts = module('s18_claim_host_selection', C / 'scripts/cec_artifacts.py')
            _, host = base.validated_build_selection(artifacts.Store(create=False), host_build)
            need(set(host['roles']) == {'wallet_test'}, 'S18_R3_CORRECTION_HOST_ROLE_ONLY')
            selected['host_correction'] = dict(build_id=host_build, sha256=host['roles']['wallet_test']['sha256'])
        else:
            prior, _ = authority.read(Path(cut['previous_selection']['path']),
                cut['previous_selection']['sha256'], strict=True)
            selected['host_correction'] = prior.get('host_correction')
    if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE:
        selected.update(native_claim=cut['native_claim'], cleanup_reconciliation=cut['cleanup_reconciliation'])
        if 'native_candidate' in cut:
            selected['native_candidate'] = cut['native_candidate']
        if 'pending_owner_read' in cut:
            selected['pending_owner_read'] = cut['pending_owner_read']
        if 'native_settlement' in cut:
            selected['native_settlement'] = cut['native_settlement']
        if 'completed_payout' in cut:
            selected['completed_payout'] = cut['completed_payout']
        if 'terminal_observations' in cut:
            selected['terminal_observations'] = cut['terminal_observations']
        if 'captured_financial' in cut:
            selected['captured_financial'] = cut['captured_financial']
        provider_build = getattr(args, 'provider_build', None)
        need(provider_build is not None, 'S18_R3_ACCEPTED_NATIVE_PROVIDER_SELECTION')
        artifacts = module('s18_claim_provider_selection', C / 'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _, provider = base.validated_build_selection(store, provider_build)
        need(set(provider['roles']) == {'provider', 'current_discovery'}
             and provider['roles']['provider'] == provider['roles']['current_discovery'],
             'S18_R3_CORRECTION_PROVIDER_ROLE_PAIR')
        row = provider['roles']['provider'];runtime = read(ROOT / 'runtime.json')
        selected['provider_correction'] = dict(build_id=provider_build,
            worker=dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256']),
            original_provider=runtime['roles']['provider'], original_current_discovery=runtime['roles']['current_discovery'])
    raw = base.encoded(selected)
    path = ROOT / 'live-continuations' / f'selection-{sequence:04}-{hashlib.sha256(raw).hexdigest()[:16]}.json'
    exact(path, raw)
    r3_funded_binding(path, sha(path))
    print(json.dumps(dict(selection=str(path), sha256=sha(path), invocation=sequence, services_started=False)), flush=True)


def provider_artifact(store, build_id):
    _, build = base.validated_build_selection(store, build_id)
    parent = read(ROOT / 'controller-parent.json')
    runtime = read(ROOT / 'runtime.json')
    provenance = build['provenance']
    need(set(build['roles']) == {'provider_daemon'}
         and provenance['parent_sha256'] == sha(ROOT / 'controller-parent.json')
         and provenance['original_runtime_sha256'] == sha(ROOT / 'runtime.json')
         and provenance['original_coordinator'] == runtime['coordinator']
         and provenance['cargo_locks'] == parent['source']['cargo_locks'],
         'S18_EXACT_RETAINED_PROVIDER_CONTEXT')
    for name in PROVIDER_SOURCE:
        need(provenance['source_files'][name]['sha256'] == sha(C / name),
             'S18_PROVIDER_ACTUAL_COMPILATION_SOURCE')
    row = build['roles']['provider_daemon']
    return build, dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])


def discovery_artifact(store, build_id):
    _, build = base.validated_build_selection(store, build_id)
    parent = read(ROOT / 'controller-parent.json')
    runtime = read(ROOT / 'runtime.json')
    provenance = build['provenance']
    need(set(build['roles']) == {'current_discovery'}
         and provenance['parent_sha256'] == sha(ROOT / 'controller-parent.json')
         and provenance['original_runtime_sha256'] == sha(ROOT / 'runtime.json')
         and provenance['original_worker_build'] == runtime['worker_build']
         and provenance['original_current_discovery'] == runtime['current_discovery']
         and provenance['cargo_locks'] == parent['source']['cargo_locks'],
         'S18_EXACT_DISCOVERY_IMPLEMENTATION_CONTEXT')
    for name in DISCOVERY_SOURCE:
        need(provenance['source_files'][name]['sha256'] == sha(C / name),
             'S18_DISCOVERY_ACTUAL_COMPILATION_SOURCE')
    row = build['roles']['current_discovery']
    return build, dict(path=str(store.object(row['sha256'])), sha256_hex=row['sha256'])


def continuation_uses(folder, maximum=5):
    used = sorted(folder.glob('use-*.json'))
    need(len(used) <= maximum and [p.name for p in used] ==
         [f'use-{n:04}.json' for n in range(1, len(used) + 1)],
         'S18_FIVE_CONTINUATIONS_ONLY')
    return used


def dpos_preparation_inputs(root):
    """Completed Terms and original refused preparation, never a replacement swap."""
    names = ['genesis-inputs.json', 'native-context.json', 'trade.json', 'negotiation.json',
        'requests/terms.json', 'requests/expected-bob.json', 'requests/expected-carol.json',
        'requests/dpos-approval.json', 'dpos-initial-fee-note.json',
        'dpos-originals/dpos-adopt-prepare.retained']
    negotiation, trade = read(root / 'negotiation.json'), read(root / 'trade.json')
    need(negotiation['schema'] == 'cec-swaps-s18-negotiation-v1'
         and negotiation['managed_one_use_authority'] is True
         and negotiation['terms_digest'] == trade['terms_digest']
         and trade['schema'] == 'cec-swaps-s18-selected-trade-v1'
         and trade['genesis_principal_and_fee_verified'] is True
         and set(negotiation['approvals']) == {'bob', 'carol'}, 'S18_COMPLETED_ORIGINAL_TERMS')
    for actor in ('bob', 'carol'):
        name = f'results/approve-{actor}.json'
        response = read(root / name)['response']
        need(response['status'] == 'observed' and response['error_code'] is None
             and response['swap'] == dict(approved=True,
                approval_id_hex=negotiation['approvals'][actor]), 'S18_SAME_ORIGINAL_APPROVALS')
    expected_requests = {'terms.json', 'expected-bob.json', 'expected-carol.json', 'dpos-approval.json'}
    expected_results = {'accept.json', 'independent-ad-preview.json', 'bob-identity.json',
        'propose.json', 'approve-carol.json', 'finalize.json', 'carol-identity.json',
        'approve-bob.json', 'publish.json', *(f'state-initial-{n}.json' for n in range(3))}
    adopted = (root / 'results/dpos-adopt-prove.json').exists()
    adopt_results = {'dpos-adopt-prepare.json', 'dpos-adopt-prove.json', 'dpos-adopt-submit.json'}
    if adopted:
        prepared, proved, submitted = (read(root / 'results' / name) for name in
            ('dpos-adopt-prepare.json', 'dpos-adopt-prove.json', 'dpos-adopt-submit.json'))
        link = read(root / 'dpos-originals/dpos-adopt-prepare-history-continuation.json')
        need(prepared['local_request_id'] == link['child_local_request_id']
             and prepared['request_sha256'] == link['child_request_sha256']
             and prepared['staking']['plan'] == proved['staking']['plan'] == submitted['staking']['plan']
             and all(row['staking']['schema'] == 'cec-dpos-retained-plan-v2'
                     and row['staking']['audited'] is True and row['staking']['proof_started'] is True
                     for row in (proved, submitted))
             and proved['staking']['transaction'] == submitted['staking']['transaction']
             and proved['staking']['candidate_sha256'] == submitted['staking']['candidate_sha256'],
             'S18_SAME_PROVED_ADOPT_ORIGINAL')
        for label, row in (('dpos-adopt-prove', proved), ('dpos-adopt-submit', submitted)):
            need((root / f'dpos-originals/{label}.retained').read_text() == row['local_request_id'],
                 'S18_SAME_RETAINED_ADOPT_REQUEST')
        sync = read(root / 'dpos-observations/dpos-adopt-sync-delivery-000000.json')
        need(sync['status'] == 'refused' and sync['error_code'] == 'HISTORY_NOT_READY'
             and (root / 'dpos-originals/dpos-adopt-sync.retained').read_text() == sync['local_request_id'],
             'S18_ORIGINAL_ADOPT_SYNC_REFUSAL')
        if (root / 'dpos-adoption.json').exists():
            adoption = read(root / 'dpos-adoption.json')
            need(adoption['schema'] == 'cec-swaps-s18-adoption-v1'
                 and adoption['adopt_plan'] == proved['staking']['plan']
                 and adoption['adopt_transaction'] == proved['staking']['transaction']
                 and adoption['sync_height'] == adoption['checkpoint_height'] + 1,
                 'S18_ORIGINAL_ADOPTION_CHECKPOINT')
            names.append('dpos-adoption.json')
        expected_results |= adopt_results
    def history_record(name, suffix):
        if not name.startswith('dpos-history-') or not name.endswith(suffix):
            return False
        height = name[len('dpos-history-'):-len(suffix)]
        return height.isascii() and height.isdecimal() and str(int(height)) == height and 1 <= int(height) <= 4094
    result_names = {p.name for p in (root / 'results').iterdir()}
    need({p.name for p in (root / 'requests').iterdir()} == expected_requests
         and expected_results <= result_names
         and all(history_record(name, '.json') for name in result_names - expected_results),
         'S18_NO_LATER_FINANCIAL_REQUEST_OR_RESULT')
    originals = root / 'dpos-originals'
    allowed = {'dpos-adopt-prepare.retained', 'dpos-adopt-prepare-history-continuation.json'}
    if adopted:
        allowed |= {'dpos-adopt-prove.retained', 'dpos-adopt-submit.retained', 'dpos-adopt-sync.retained'}
    need(all(p.name in allowed or history_record(p.name, '.retained') for p in originals.iterdir())
         and not any((root / name).exists() for name in ('dpos-prepared.json', 'dpos-submitted.json')),
         'S18_ONLY_ORIGINAL_ADOPT_PREPARATION')
    names.extend(str(p.relative_to(root)) for p in originals.iterdir()
        if p.name != 'dpos-adopt-prepare.retained')
    names.extend('results/' + n for n in sorted(result_names))
    observations = root / 'dpos-observations'
    if observations.exists():
        need(observations.is_dir() and not observations.is_symlink(), 'S18_DPOS_OBSERVATIONS_DIRECTORY')
        names.extend(str(p.relative_to(root)) for p in sorted(observations.iterdir())
            if p.is_file() and p.suffix == '.json')
    cuts = []
    for n, balance in enumerate((1000, 30, 70)):
        name = f's18-initial-reopened-owner-{n}-snapshot.json'
        row, audit = read(root / name), read(root / f'results/state-initial-{n}.json')
        need(row['owner'] == DEVICES[n] and int(row['balances'].get('00' * 32, 0)) == balance
             and row['height'] == audit['height'] and audit['disk_reopened'] is True
             and audit['trade_closure_audited'] is True, 'S18_REUSE_ACTUAL_INITIAL_SNAPSHOT')
        cuts.append((row['height'], row['state_hash'], row['tree_root'], row['tree_size']))
        names.append(name)
    need(len(set(cuts)) == 1, 'S18_REUSE_SAME_INITIAL_CUT')
    return tuple(names)


def continuation_stage(root, sequence):
    """Resume only stopped setup; financial work requires its original protocol."""
    dpos = 12 <= sequence <= 20 and (root / 'negotiation.json').is_file()
    forbidden = ('recovery-protection-ready.json', 'held-fund.json') + (() if dpos else
        ('genesis-inputs.json', 'native-context.json', 'trade.json', 'negotiation.json'))
    need(not any((root / name).exists() for name in forbidden),
         'S18_CONTINUATION_HAS_NO_FINANCIAL_REPLACEMENT')
    need(not (root / 'setup-result.json').exists() or 10 <= sequence <= 20,
         'S18_CONTINUATION_HAS_NO_FINANCIAL_REPLACEMENT')
    need(not (root / 'contacts-result.json').exists() or 11 <= sequence <= 20,
         'S18_CONTINUATION_HAS_NO_FINANCIAL_REPLACEMENT')
    if not (root / 'create-result.json').exists():
        need(not any((root / name).exists() for name in
             ('setup-result.json', 'contacts-result.json', 'provider-plan', 'service-bootstrap-result.json')),
             'S18_CONTINUATION_HAS_NO_FINANCIAL_REPLACEMENT')
        return ('owner-initialization' if (root / 'core/setup.json').exists() else 'native-start-only'), None
    need(type(sequence) is int and 7 <= sequence <= 20
         and read(root / 'create-result.json') == dict(status='PASS', owners=4, authenticated_genesis=True)
         and all((root / name).is_file() for name in
             ('core/setup.json', 'service-bootstrap-result.json', 'provider-plan', 'provider-setup-plan',
              'provider-setup-inputs', 'funding-origin', 'service-retention/s18-plan.json'))
         and (dpos or all(not any((root / name).iterdir()) for name in ('requests', 'results'))),
         'S18_EXACT_STOPPED_OWNER_PROTECTION_STAGE')
    prior = read(root / f'cleanup-continuation-{sequence - 1:02}.json')
    cycle = 0 if sequence == 7 else sequence - 1
    report = 'retained-services.json' if cycle == 0 else f'retained-services-{cycle}.json'
    expected_digest = None
    if cycle and 'retained_services' not in prior:
        # A failed pre-service restore creates only disposable copies. Follow
        # that admitted selection back to its exact original encrypted cut;
        # never select a stale archive by scanning for a convenient generation.
        need(prior.get('service_state_active') is not True
             and all(row['label'] in ('s18-public-history', 's18-restore-retained-services')
                     for row in prior['owned_children']),
             'S18_NO_SERVICES_AFTER_FAILED_RESTORE')
        used = read(root / 'continuations' / f'use-{sequence - 1:04}.json')
        previous_path = Path(used['selection'])
        need(previous_path.parent == root / 'continuations'
             and previous_path.resolve(strict=True) == previous_path
             and sha(previous_path) == used['selection_sha256'], 'S18_EXACT_PREVIOUS_RESTORE_SELECTION')
        previous = read(previous_path)
        need(previous['stage'] in ('owner-protection', 'owner-contacts', 'initial-snapshot', 'dpos-preparation')
             and previous['sequence'] == sequence - 1,
             'S18_EXACT_PREVIOUS_RESTORE_STAGE')
        original = previous['service_retention']
        cycle, report, expected_digest = original['sequence'], original['report'], original['sha256']
        need(type(cycle) is int and 0 <= cycle < sequence - 1
             and report == ('retained-services.json' if cycle == 0 else f'retained-services-{cycle}.json'),
             'S18_EXACT_PREVIOUS_RESTORE_CUT')
    elif cycle:
        need(prior['retained_services'] == report, 'S18_IMMEDIATE_PREVIOUS_SERVICE_RETENTION')
    retained = read(root / report)
    need(retained['schema'] == 'cec-swaps-s18-retained-services-v1'
         and retained['controller_parent_sha256'] == sha(root / 'controller-parent.json')
         and retained['authenticated_eof_and_tar_structure_verified'] is True
         and (cycle == 0 or retained.get('root') == str(root) and retained.get('retention_sequence') == cycle)
         and [row['owner'] for row in retained['owners']] == ['alice', 'bob', 'carol', 'validator3']
         and retained['cleanup']['cleanup_finished_monotonic_ns'] <= prior['cleanup_finished_monotonic_ns']
         and (expected_digest is None or expected_digest == sha(root / report)),
         'S18_EXACT_STOPPED_SERVICE_RETENTION')
    stage = 'owner-protection'
    if (root / 'setup-result.json').exists():
        need(10 <= sequence <= 20 and read(root / 'setup-result.json') == dict(status='PASS', owners=4,
            actual_two_copy_protection=True, saved_kit_checked=True), 'S18_EXACT_COMPLETED_PROTECTION')
        stage = 'owner-contacts'
    if (root / 'contacts-result.json').exists():
        need(11 <= sequence <= 20 and stage == 'owner-contacts'
             and read(root / 'contacts-result.json') == dict(status='PASS', owners=4,
                managed_one_use_authority=True, trusted_current_contacts_per_owner=5),
             'S18_EXACT_COMPLETED_CONTACTS')
        stage = 'initial-snapshot'
    if dpos:
        need(stage == 'initial-snapshot', 'S18_DPOS_REUSES_COMPLETED_SETUP')
        dpos_preparation_inputs(root)
        stage = 'dpos-preparation'
    return stage, dict(sequence=cycle, report=report, sha256=sha(root / report))


def discovery_stage(stage, sequence):
    return type(sequence) is int and (stage == 'owner-protection' and 9 <= sequence <= 20
        or stage == 'owner-contacts' and 10 <= sequence <= 20
        or stage == 'initial-snapshot' and 11 <= sequence <= 20
        or stage == 'dpos-preparation' and 12 <= sequence <= 20)


def operational_window_path(selected):
    return (Path(selected['operational_window']) if selected['sequence'] > 10
            else ROOT / 'continuations/window-0002.json')


def continuation_artifact(selected):
    artifacts = module('s18_controller_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, build = base.validated_build_selection(store, selected['controller_build'])
    controller_roles = dict(CONTROLLER_ROLES)
    if ROOT == roots.R2 and 'scripts/swaps_s18_roots.py' not in selected['corrected_source']['source_files']:
        controller_roles.pop('roots')
    if ROOT == roots.R2 and 'scripts/swaps_s18_authority.py' not in selected['corrected_source']['source_files']:
        controller_roles.pop('authority')
    need(build['provenance']['parent_sha256'] == selected['parent_sha256']
         and build['provenance']['corrected_source'] == selected['corrected_source']
         and set(build['roles']) == (set(controller_roles) |
             ({'wallet_test'} if selected.get('host_build') else set()) |
             ({'provider_daemon'} if selected.get('provider_build') else set()) |
             ({'current_discovery'} if selected.get('discovery_build') else set())), 'S18_IMMUTABLE_CONTROLLER_BUILD')
    for role, name in controller_roles.items():
        need(build['roles'][role]['sha256'] == selected['corrected_source']['source_files'][name]['sha256'],
             'S18_IMMUTABLE_CONTROLLER_ROLE')
    if selected.get('host_build'):
        _, host = base.validated_build_selection(store, selected['host_build'])
        need(set(host['roles']) == {'wallet_test'} and build['roles']['wallet_test'] == host['roles']['wallet_test']
             and host['provenance']['parent_sha256'] == selected['parent_sha256']
             and host['provenance']['cargo_locks'] == read(ROOT / 'controller-parent.json')['source']['cargo_locks'],
             'S18_BOUND_COMPATIBLE_FIXTURE_HOST')
        for name in host_source_for():
            need(host['provenance']['source_files'][name]['sha256']
                 == selected['corrected_source']['source_files'][name]['sha256'],
                 'S18_FIXTURE_HOST_COMPILATION_SOURCE')
    if selected.get('provider_build'):
        worker, pin = provider_artifact(store, selected['provider_build'])
        need(selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
             and type(selected['sequence']) is int and 6 <= selected['sequence'] <= 20
             and selected['stage'] == 'captured-inactive-recovery'
             and selected['provider_daemon'] == pin
             and selected['original_provider_daemon'] == read(ROOT / 'runtime.json')['coordinator']
             and selected['retained']['runtime.json'] == sha(ROOT / 'runtime.json')
             and selected['retained']['provider-plan'] == sha(ROOT / 'provider-plan')
             and build['roles']['provider_daemon'] == worker['roles']['provider_daemon'],
             'S18_BOUND_RETAINED_PROVIDER_SERVER')
    if selected.get('discovery_build'):
        need(discovery_stage(selected['stage'], selected['sequence'])
             and selected['retained'].get('runtime.json') == sha(ROOT / 'runtime.json')
             and selected['retained'].get('provider-plan') == sha(ROOT / 'provider-plan'),
             'S18_DISCOVERY_CORRECTION_STAGE')
        worker, pin = discovery_artifact(store, selected['discovery_build'])
        need(selected['current_discovery'] == pin
             and selected['original_current_discovery'] == read(ROOT / 'runtime.json')['current_discovery']
             and (selected.get('reset_deadline') is True
                  or selected['operational_window_sha256'] == sha(operational_window_path(selected)))
             and build['roles']['current_discovery'] == worker['roles']['current_discovery'],
             'S18_BOUND_DISCOVERY_IMPLEMENTATION')
    return store, build


def selected_source_binding(selected, parent):
    old = parent['source']
    current = selected['corrected_source']
    need(set(old['source_files']) <= set(current['source_files'])
         and set(current['source_files']) - set(old['source_files']) <= HOST_SOURCE | CORRECTABLE_SOURCE | DISCOVERY_SOURCE | PROVIDER_SOURCE,
         'S18_COMPLETE_CONTINUATION_SOURCE')
    for name, replacement in current['source_files'].items():
        row = old['source_files'].get(name)
        need((name in CORRECTABLE_SOURCE or (name in HOST_SOURCE and selected.get('host_build'))
              or (name in DISCOVERY_SOURCE and selected.get('discovery_build'))
              or (name in PROVIDER_SOURCE and selected.get('provider_build')) or replacement == row)
             and sha(C / name) == replacement['sha256'], 'S18_CONTINUATION_ONLY_BOUND_CONTROLLER_CHANGE')
    for name, expected in old['cargo_locks'].items():
        need(sha(C / name) == expected, 'S18_CONTINUATION_ENROLLED_PROOF_LOCK_CHANGED')
    for name, expression in (('source_head', 'HEAD'), ('source_tree', 'HEAD^{tree}')):
        need(subprocess.check_output(['git', 'rev-parse', expression], cwd=C, text=True).strip()
             == current[name], 'S18_CONTINUATION_CURRENT_SOURCE_PIN')
    need(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C.parent / 'swaps-s01-support',
         text=True).strip() == current['support_head'], 'S18_CONTINUATION_SUPPORT_PIN')
    need(hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest()
         == current['patch_sha256'], 'S18_CONTINUATION_CURRENT_PATCH_PIN')
    continuation_artifact(selected)
    return selected


def continuation_binding(path, digest, admission=True):
    if ROOT == roots.R3:
        return r3_funded_binding(path, digest, admission=admission)
    need(ROOT != roots.R3, 'S18_R2_CONTINUATION_ONLY')
    execution_authority()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and path.parent in (ROOT / 'continuations', ROOT / 'primary-continuations') and sha(path) == digest,
         'S18_EXACT_CONTINUATION_SELECTION')
    selected = read(path)
    if selected['schema'] in PRIMARY_SCHEMAS:
        return funded_binding(path, selected, admission)
    need(path.parent == ROOT / 'continuations', 'S18_LEGACY_CONTINUATION_DIRECTORY')
    parent = read(ROOT / 'controller-parent.json')
    sequence = selected['sequence']
    need(type(sequence) is int and 1 <= sequence <= 20, 'S18_ORIGINAL_CONTINUATION_AUTHORITY')
    renewed = sequence > 5
    grant_path = ROOT / 'continuations' / ('authorization-0003.json' if sequence > 10 else
        'authorization-0002.json' if renewed else 'authorization.json')
    grant = renewal.authorization(ROOT, sequence) if renewed else read(grant_path)
    maximum = 20 if sequence > 10 else 10 if renewed else 5
    need(selected['schema'] == 'cec-swaps-s18-controller-continuation-v1'
         and selected['root'] == str(ROOT) and selected['parent_sha256'] == sha(ROOT / 'controller-parent.json')
         and selected['authorization_sha256'] == sha(grant_path)
         and type(grant['maximum_continuations']) is int
         and grant['maximum_continuations'] == maximum and grant['root'] == str(ROOT)
         and grant['parent_sha256'] == selected['parent_sha256']
         and type(selected['sequence']) is int
         and 1 <= selected['sequence'] <= maximum, 'S18_ORIGINAL_CONTINUATION_AUTHORITY')
    need(parent['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
         'S18_ORIGINAL_CONTINUATION_BOOT')
    active_window = renewal.window(ROOT, path) if renewed else parent
    if admission:
        used = continuation_uses(ROOT / 'continuations', maximum)
        need(selected['sequence'] == len(used) + 1 <= maximum,
             'S18_NEXT_UNUSED_CONTINUATION_ONLY')
        previous = ('cleanup.json' if not used else
                    f'cleanup-continuation-{len(used):02}.json')
        need(selected['previous_cleanup'] == previous,
             'S18_CONTINUATION_IMMEDIATE_PREVIOUS_CLEANUP')
        need(active_window is None or time.monotonic_ns() < active_window['work_deadline_monotonic_ns'],
             'S18_ORIGINAL_CONTINUATION_WORK_CUTOFF')
        stage, retained_services = continuation_stage(ROOT, sequence)
        need(selected['stage'] == stage and selected.get('service_retention') == retained_services,
             'S18_CONTINUATION_ORIGINAL_STAGE')
    for name, expected in selected['retained'].items():
        need(sha(ROOT / name) == expected, 'S18_CONTINUATION_RETAINED_CONTEXT_CHANGED')
    prior = read(ROOT / selected['previous_cleanup'])
    need(prior['native_stop_complete'] and not prior['owner_stop_errors'],
         'S18_CONTINUATION_PREVIOUS_SIGNERS_STOPPED')
    return selected_source_binding(selected, parent)


def funded_binding(path, selected, admission=True):
    need(ROOT != roots.R3, 'S18_R2_CONTINUATION_ONLY')
    execution_authority()
    recovering = selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
    context = (renewal.recovery_context if recovering else renewal.primary_context)(ROOT, admission=admission)
    grant = context['recovery_authorization'] if recovering else context['authorization']
    stage = 'captured-inactive-recovery' if recovering else 'funded-before-source-denial'
    sequence = selected['sequence']
    need(path.parent == ROOT / 'primary-continuations'
         and selected['schema'] in PRIMARY_SCHEMAS
         and selected['root'] == str(ROOT) and type(sequence) is int
         and sequence == context['sequence']
         and (5 <= sequence <= 20 if recovering else 2 <= sequence <= 5)
         and selected['stage'] == grant['allowed_stage'] == stage
         and selected['parent_sha256'] == grant['original_parent_sha256']
             == sha(ROOT / 'controller-parent.json')
         and selected['authorization_sha256'] == context['authorization_sha256']
         and selected['previous_cleanup'] == context['previous_cleanup']
         and selected['previous_cleanup_sha256'] == context['previous_cleanup_sha256']
         and selected['service_retention'] == context['service_retention']
         and selected['shared_window_sha256'] == context['window_sha256'],
         'S18_SAME_FUNDED_PRIMARY_SELECTION')
    expected = {**grant['retained_files_sha256'],
        context['previous_cleanup']: context['previous_cleanup_sha256'],
        context['service_retention']['report']: context['service_retention']['sha256']}
    need(set(expected) <= set(selected['retained']) and all(selected['retained'][n] == h for n, h in expected.items()),
         'S18_FUNDED_COMPLETE_ORIGINAL_CONTEXT')
    need(selected.get('terminal_startup_reconciliation')
         == context.get('terminal_startup_reconciliation'),
         'S18_EXACT_TERMINAL_STARTUP_RECONCILIATION')
    for name, digest in selected['retained'].items():
        need(not Path(name).is_absolute() and '..' not in Path(name).parts
             and (ROOT / name).resolve(strict=True) == ROOT / name and sha(ROOT / name) == digest,
             'S18_FUNDED_RETAINED_CONTEXT_CHANGED')
    if recovering:
        need(5 <= sequence <= 20 and selected['recovery_authorization_sha256']
             == context['recovery_authorization_sha256'], 'S18_CAPTURED_RECOVERY_AUTHORITY')
        if sequence >= 11:
            need(selected.get('post_fence_authorization')
                    == str(ROOT.parent / 'fresh-attempts/primary-0005.json')
                 and selected.get('post_fence_authorization_sha256')
                    == renewal.POST_FENCE_AUTHORIZATION_SHA256,
                 'S18_EXACT_POST_FENCE_AUTHORIZATION')
        need(selected.get('stopped_recovery_cut') == context.get('stopped_recovery_cut'),
             'S18_EXACT_STOPPED_RECOVERY_CUT')
        if sequence >= 8:
            operational = context.get('operational_window')
            need(operational is not None, 'S18_APPROVED_PRIMARY_WINDOW_REQUIRED')
            renewal._primary_operational_selection(ROOT, selected, sha(path), operational)
        for key, name in (
                ('original_owner_offline_sha256', 'original-owner-offline.json'),
                ('recovery_view_prepared_sha256', 'recovery-view/prepared.json'),
                ('package_import_sha256', 'recovery-view/public-root/package-import.json'),
                ('inactive_native_import_sha256', 'recovery-view/public-root/inactive-native-import.json')):
            need(selected[key] == grant['retained_files_sha256'][name], 'S18_ORIGINAL_CAPTURED_RECOVERY_PIN')
        imported = read(ROOT / 'recovery-view/public-root/package-import.json')
        inactive = read(ROOT / 'recovery-view/public-root/inactive-native-import.json')
        need(imported['inactive'] and not imported['fence_or_signature_or_dispatch']
             and imported['source_denial']['original_sources_denied']
             and inactive['actors'] == 0 and inactive['financial_operations'] == 0 and not inactive['fence'],
             'S18_ORIGINAL_INACTIVE_IMPORTS_ONLY')
        if admission:
            need(not (ROOT / f'recovery-view-primary-{sequence:02}').exists()
                 and not (ROOT / 'recovery-protection-ready.json').exists()
                 and not (ROOT / 'results/external-terminal-external-claim.json').exists()
                 and not (ROOT / 'recovery-results/native-claim-financial.json').exists(),
                 'S18_CAPTURED_RECOVERY_BEFORE_FIRST_ACTIVATION')
    elif admission:
        for name in ('original-owner-offline.json', 'checkpoints/native-capture-complete.json',
                     'native-activation-complete.json', 'package-import.json',
                     'results/external-terminal-external-claim.json', 'results/native-claim-financial.json'):
            need(not os.path.lexists(ROOT / name), 'S18_FUNDED_ONLY_PRELOSS_CAPTURE_REENTRY')
        need((ROOT / 'recovery-inputs/native-capture-started').is_file(),
             'S18_FUNDED_ORIGINAL_CAPTURE_REQUIRED')
    held = read(ROOT / 'held-fund.json')
    bitcoin = read(ROOT / 'results/external-terminal-external-fund.json')
    need(held['transaction_hex'] == grant['native_fund_transaction']
         and bitcoin['transaction_id_hex'] == grant['bitcoin_fund_transaction']
         and bitcoin['action'] == 'Fund', 'S18_FUNDED_EXACT_ORIGINALS_ONLY')
    for key, owner, label in (('native_fund_result', 2, 'native-fund'),
                              ('native_import_result', 1, 'native-import')):
        relative = selected[key]
        need(Path(relative).parent == Path(f'resident-{owner}/results')
             and relative in selected['retained'], 'S18_FUNDED_ORIGINAL_RECEIPT_PATH')
        result = read(ROOT / relative)
        value = result['outcome']['result']['response']['swap']
        need(result['label'] == label and result['outcome']['ok'] is True
             and value['trade_id_hex'] == selected['trade_id_hex'], 'S18_FUNDED_ORIGINAL_TRADE')
        if owner == 1:
            need(value['transaction_id_hex'] == grant['native_fund_transaction'],
                 'S18_FUNDED_ORIGINAL_IMPORT')
    return selected_source_binding(selected, read(ROOT / 'controller-parent.json'))


def select_funded_continuation(args):
    need(ROOT != roots.R3, 'S18_R2_CONTINUATION_ONLY')
    execution_authority()
    need(args.root == ROOT, 'S18_SAME_FUNDED_ROOT')
    recovering = args.action == 'select-recovery-continuation'
    reset = bool(getattr(args, 'reset_deadline', False))
    if recovering:
        if (ROOT.parent / 'fresh-attempts/primary-0005.json').exists():
            renewal.prepare_post_fence_cut(ROOT, reset=reset)
        context = renewal.recovery_selection_context(ROOT, reset=reset)
    else:
        need(not reset, 'S18_RESET_ONLY_RECOVERY')
        context = renewal.primary_context(ROOT)
    grant = context['recovery_authorization'] if recovering else context['authorization']
    parent = read(ROOT / 'controller-parent.json')
    folder = ROOT / 'primary-continuations'
    private_dir(folder)
    names = set(grant['retained_files_sha256'])
    names.update((context['previous_cleanup'], context['service_retention']['report']))
    if context.get('terminal_startup_reconciliation'):
        names.add(str(Path(context['terminal_startup_reconciliation']['path']).relative_to(ROOT)))
    provider_build = getattr(args, 'provider_daemon_build', None)
    if provider_build:
        need(recovering and 6 <= context['sequence'] <= 20, 'S18_PROVIDER_REPAIR_ONLY_ADDITIONAL_RECOVERY')
        names.update(('runtime.json', 'provider-plan'))
    for n in range(3):
        names.update((f's18-initial-reopened-owner-{n}-snapshot.json', f'results/state-initial-{n}.json'))
    original_results = {}
    trade = None
    for key, owner, label in (('native_fund_result', 2, 'native-fund'),
                              ('native_import_result', 1, 'native-import')):
        matches = []
        for path in sorted((ROOT / f'resident-{owner}/results').glob('*.json')):
            value = read(path)
            if value.get('label') == label:
                matches.append((path, value))
        need(len(matches) == 1, 'S18_FUNDED_ONE_ORIGINAL_RECEIPT')
        path, value = matches[0]
        found = value['outcome']['result']['response']['swap']['trade_id_hex']
        need(value['outcome']['ok'] is True and trade in (None, found), 'S18_FUNDED_SAME_ORIGINAL_TRADE')
        trade = found
        original_results[key] = str(path.relative_to(ROOT))
        names.add(original_results[key])
    source_names = set(parent['source']['source_files']) | CORRECTABLE_SOURCE | HOST_SOURCE
    if provider_build:
        source_names |= PROVIDER_SOURCE
    corrected = dict(
        source_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C, text=True).strip(),
        source_tree=subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=C, text=True).strip(),
        support_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C.parent / 'swaps-s01-support', text=True).strip(),
        patch_sha256=hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest(),
        source_files={n: dict(sha256=sha(C / n), bytes=(C / n).stat().st_size) for n in source_names})
    artifacts = module('s18_primary_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store()
    _, host = base.validated_build_selection(store, args.wallet_test_build)
    roles = {role: C / name for role, name in CONTROLLER_ROLES.items()}
    roles['wallet_test'] = store.object(host['roles']['wallet_test']['sha256'])
    provider_pin = None
    if provider_build:
        _, provider_pin = provider_artifact(store, provider_build)
        roles['provider_daemon'] = Path(provider_pin['path'])
    build = store.publish_build(roles, dict(scope='same funded S18 r2; checkpoint correction only; no Fund redispatch',
        parent_sha256=sha(ROOT / 'controller-parent.json'), corrected_source=corrected))
    selected = dict(schema=('cec-swaps-s18-recovery-continuation-v1' if recovering
            else 'cec-swaps-s18-funded-continuation-v1'), root=str(ROOT),
        sequence=context['sequence'], stage=grant['allowed_stage'],
        parent_sha256=sha(ROOT / 'controller-parent.json'),
        authorization_sha256=context['authorization_sha256'], shared_window_sha256=context['window_sha256'],
        previous_cleanup=context['previous_cleanup'], previous_cleanup_sha256=context['previous_cleanup_sha256'],
        service_retention=context['service_retention'], controller_build=build, host_build=args.wallet_test_build,
        trade_id_hex=trade, **original_results,
        corrected_source=corrected, retained={n: sha(ROOT / n) for n in names},
        selected_monotonic_ns=time.monotonic_ns())
    if context.get('terminal_startup_reconciliation'):
        selected['terminal_startup_reconciliation'] = context['terminal_startup_reconciliation']
    if provider_build:
        selected.update(provider_build=provider_build, provider_daemon=provider_pin,
            original_provider_daemon=read(ROOT / 'runtime.json')['coordinator'])
    if recovering:
        selected.update(recovery_authorization_sha256=context['recovery_authorization_sha256'],
            original_owner_offline_sha256=grant['original_owner_offline_sha256'],
            recovery_view_prepared_sha256=grant['recovery_view_prepared_sha256'],
            package_import_sha256=grant['retained_files_sha256']['recovery-view/public-root/package-import.json'],
            inactive_native_import_sha256=grant['retained_files_sha256']['recovery-view/public-root/inactive-native-import.json'])
        if context.get('stopped_recovery_cut'):
            selected['stopped_recovery_cut'] = context['stopped_recovery_cut']
        if context['sequence'] >= 11:
            selected.update(renewal.primary_reset_selection(ROOT, reset=reset))
            selected.update(post_fence_authorization=str(ROOT.parent / 'fresh-attempts/primary-0005.json'),
                post_fence_authorization_sha256=renewal.POST_FENCE_AUTHORIZATION_SHA256)
        elif context['sequence'] >= 8:
            operational = context.get('operational_window')
            selected.update(operational_window=str(ROOT / 'primary-continuations/window-0002.json'),
                operational_authorization=str(ROOT / 'primary-continuations/authorization-window-0002.json'),
                operational_authorization_sha256=renewal.PRIMARY_OPERATIONAL_AUTHORIZATION_SHA256,
                reset_operational_window=operational is None)
            if operational is not None:
                selected['operational_window_sha256'] = operational['sha256']
    raw = base.encoded(selected)
    path = folder / f"selection-{context['sequence']:04}-{hashlib.sha256(raw).hexdigest()[:16]}.json"
    exact(path, raw)
    selected_source_binding(selected, parent)
    if selected.get('reset_operational_window'):
        renewal.activate_operational_window(ROOT, path, sha(path))
    continuation_binding(path, sha(path))
    print(json.dumps(dict(selection=str(path), sha256=sha(path), attempt=context['sequence'],
        maximum=context.get('maximum_combined_attempts', 5), same_funded_primary=True,
        deadline_renewed=selected.get('reset_operational_window', False), services_started=False)), flush=True)


def select_continuation(args):
    need(ROOT != roots.R3, 'S18_R2_CONTINUATION_ONLY')
    execution_authority()
    need(args.root == ROOT and (ROOT / 'controller-parent.json').is_file(), 'S18_RETAINED_ORIGINAL_ROOT')
    folder = ROOT / 'continuations'
    private_dir(folder)
    parent_sha = sha(ROOT / 'controller-parent.json')
    used = renewal.uses(ROOT)
    sequence = len(used) + 1
    authorization = renewal.authorization(ROOT, sequence)
    maximum = authorization['maximum_continuations']
    grant = folder / ('authorization-0003.json' if sequence > 10 else
        'authorization-0002.json' if sequence > 5 else 'authorization.json')
    need(not args.reset_deadline or sequence > 10, 'S18_RESET_REQUIRES_NEW_OWNER_GRANT')
    window_fields = renewal.reset_selection(ROOT, sequence, args.reset_deadline) if sequence > 10 else {}
    parent = read(ROOT / 'controller-parent.json')
    previous = 'cleanup.json' if sequence == 1 else f'cleanup-continuation-{sequence - 1:02}.json'
    names = ('controller-parent.json', 'artifact-bindings.json', 'runtime.json', 'reviewed-plan.json',
        'native/manifest.json', 'native/engine-genesis.json', 'native/pndr-local-authorization.json',
        previous)
    names_source = (set(parent['source']['source_files']) | CORRECTABLE_SOURCE
                    | (HOST_SOURCE if args.wallet_test_build else set())
                    | (DISCOVERY_SOURCE if args.current_discovery_build else set()))
    files = {name: dict(sha256=sha(C / name), bytes=(C / name).stat().st_size) for name in names_source}
    corrected = dict(source_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C, text=True).strip(),
        source_tree=subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=C, text=True).strip(),
        support_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C.parent / 'swaps-s01-support', text=True).strip(),
        patch_sha256=hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest(),
        source_files=files)
    artifacts = module('s18_publish_controller', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store()
    controller_roles = {role: C / name for role, name in CONTROLLER_ROLES.items()}
    if args.wallet_test_build:
        _, host = base.validated_build_selection(store, args.wallet_test_build)
        controller_roles['wallet_test'] = store.object(host['roles']['wallet_test']['sha256'])
    discovery_pin = None
    if args.current_discovery_build:
        _, discovery_pin = discovery_artifact(store, args.current_discovery_build)
        controller_roles['current_discovery'] = Path(discovery_pin['path'])
    build = store.publish_build(controller_roles, dict(
            scope='authorized original S18 controller continuation; all financial roles unchanged',
            parent_sha256=parent_sha, corrected_source=corrected))
    stage, retained_services = continuation_stage(ROOT, sequence)
    if stage != 'native-start-only':
        names += ('core/setup.json',)
    if retained_services is not None:
        names += ('create-result.json', 'service-bootstrap-result.json', 'provider-plan',
            'provider-setup-plan', 'provider-setup-inputs', 'funding-origin',
            'service-retention/s18-plan.json', retained_services['report'])
    if stage in ('owner-contacts', 'initial-snapshot', 'dpos-preparation'):
        names += ('setup-result.json',)
    if stage in ('initial-snapshot', 'dpos-preparation'):
        names += ('contacts-result.json',)
    if stage == 'dpos-preparation':
        names += dpos_preparation_inputs(ROOT)
    value = dict(schema='cec-swaps-s18-controller-continuation-v1', root=str(ROOT), sequence=sequence,
        stage=stage, parent_sha256=parent_sha, authorization_sha256=sha(grant),
        controller_build=build, host_build=args.wallet_test_build,
        previous_cleanup=previous, retained={name: sha(ROOT / name) for name in names},
        corrected_source=corrected, selected_monotonic_ns=time.monotonic_ns(),
        original_deadline_monotonic_ns=parent['deadline_monotonic_ns'],
        original_work_deadline_monotonic_ns=parent['work_deadline_monotonic_ns'], **window_fields)
    if retained_services is not None:
        value['service_retention'] = retained_services
    if discovery_pin is not None:
        need(discovery_stage(stage, sequence), 'S18_DISCOVERY_CORRECTION_STAGE')
        value.update(discovery_build=args.current_discovery_build, current_discovery=discovery_pin,
            original_current_discovery=read(ROOT / 'runtime.json')['current_discovery'])
        if sequence <= 10:
            value['operational_window_sha256'] = sha(ROOT / 'continuations/window-0002.json')
    raw = base.encoded(value)
    path = folder / f'selection-{sequence:04}-{hashlib.sha256(raw).hexdigest()[:16]}.json'
    exact(path, raw)
    continuation_binding(path, sha(path))
    print(json.dumps(dict(selection=str(path), sha256=sha(path), continuation=sequence,
        maximum=maximum, services_started=False)), flush=True)


class Journey(native.Journey):
    """One parent and normal current services; no historical resume allowance."""
    financial_ready = readiness.Journey.financial_ready

    def __init__(self, continuation=None, continuation_sha256=None, prelaunch=None, prelaunch_sha256=None):
        execution_authority()
        self.prelaunch_path, self.prelaunch_sha256 = prelaunch, prelaunch_sha256
        self.prelaunch_selection = None
        if ROOT == roots.R3:
            if continuation is not None:
                selected = r3_funded_binding(continuation, continuation_sha256)
                r3_selection_environment(selected, continuation, continuation_sha256)
                prelaunch, prelaunch_sha256 = (selected['prelaunch_selection'][key] for key in ('path', 'sha256'))
                prelaunch = Path(prelaunch)
                self.prelaunch_selection = authority.validate_prelaunch(ROOT, prelaunch, prelaunch_sha256)
                self.prelaunch_path, self.prelaunch_sha256 = prelaunch, prelaunch_sha256
            else:
                need(prelaunch is not None and prelaunch_sha256 is not None, 'S18_R3_PRELAUNCH_REQUIRED')
                self.prelaunch_selection = prelaunch_binding(prelaunch, prelaunch_sha256)
            os.environ.update(CEC_SWAPS_S18_PRELAUNCH_SELECTION=str(prelaunch),
                CEC_SWAPS_S18_PRELAUNCH_SELECTION_SHA256=prelaunch_sha256)
        else:
            need(prelaunch is None and prelaunch_sha256 is None, 'S18_R3_PRELAUNCH_ONLY')
        self.continuation_path = continuation
        self.continuation_sha256 = continuation_sha256
        self.continuation_selection = (selected if ROOT == roots.R3 and continuation is not None else
            continuation_binding(continuation, continuation_sha256)
            if continuation is not None else None)
        self.plan = policy(ROOT / 'reviewed-plan.json')
        offline = read(ROOT / 'offline-validation.json')
        need(offline['status'] == 'PASS' and offline['actual_epoch_blocks'] == 5
             and offline['block_interval_ms'] == 12000, 'S18_OFFLINE_PROFILE_REQUIRED')
        # The current controller overlay is independent of the immutable original prelaunch.
        controller_build = self.prelaunch_selection['controller_build'] if self.prelaunch_selection is not None else None
        if ROOT == roots.R3 and self.continuation_selection is not None:
            r3_selection_environment(self.continuation_selection, continuation, continuation_sha256)
            controller_build = (r3_controller_correction(self.continuation_selection, self.prelaunch_selection)
                                or controller_build)
        # Skip the historical S04 constructor and its old correction selectors.
        base.Journey.__init__(self, **(dict(controller_build=controller_build) if controller_build else {}))
        artifacts = module('s18_selected_artifacts', C / 'scripts/cec_artifacts.py')
        self.store = artifacts.Store(create=False)
        _, runtime = base.validated_build_selection(self.store, self.runtime['runtime_build'])
        _, workers = base.validated_build_selection(self.store, self.runtime['worker_build'])
        need(set(runtime['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and runtime['provenance'] == workers['provenance'], 'S18_MATCHED_EXECUTABLE_CLOSURE')
        provenance = runtime['provenance']
        selected_source = (self.prelaunch_selection['corrected_source'] if self.prelaunch_selection is not None else
            self.continuation_selection['corrected_source']
            if self.continuation_selection is not None else provenance)
        if self.prelaunch_selection is None:
            for name, row in provenance['source_files'].items():
                need(sha(C / name) == selected_source['source_files'][name]['sha256'], 'S18_SELECTED_SOURCE_CHANGED')
            for name, digest in provenance['cargo_locks'].items():
                need(sha(C / name) == digest, 'S18_SELECTED_LOCK_CHANGED')
        expected = {n: dict(path=str(self.store.object(row['sha256'])), sha256_hex=row['sha256'])
                    for n, row in workers['roles'].items()}
        for name, role in (('helper', 'helper'), ('wallet_cli', 'wallet')):
            row = runtime['roles'][role]
            expected[name] = dict(path=str(self.store.object(row['sha256'])), sha256_hex=row['sha256'])
        need(self.runtime['schema'] == 'cec-swaps-s18-runtime-v1'
             and self.roles == expected and self.runtime['roles'] == expected,
             'S18_EXACT_RUNTIME_ROLES')
        if self.continuation_selection is not None and self.continuation_selection.get('host_build'):
            _, host = base.validated_build_selection(self.store, self.continuation_selection['host_build'])
            row = host['roles']['wallet_test']
            self.roles = {**self.roles, 'wallet_test':dict(path=str(self.store.object(row['sha256'])),
                sha256_hex=row['sha256'])}
        if self.prelaunch_selection is not None:
            _, host = base.validated_build_selection(self.store, self.prelaunch_selection['wallet_test_build'])
            row = host['roles']['wallet_test']
            self.roles = {**self.roles, 'wallet_test':dict(path=str(self.store.object(row['sha256'])), sha256_hex=row['sha256'])}
        if self.continuation_selection is not None and self.continuation_selection.get('host_correction'):
            # Original roles/prelaunch remain historical truth. Select the
            # narrowly checked current SDK only after that original validation.
            self.roles = {**self.roles, 'wallet_test':r3_host_correction(
                self.continuation_selection, self.prelaunch_selection)}
        if self.continuation_selection is not None and self.continuation_selection.get('provider_build'):
            _, self.coordinator = provider_artifact(self.store, self.continuation_selection['provider_build'])
        if self.continuation_selection is not None and self.continuation_selection.get('provider_correction'):
            self.coordinator = r3_provider_correction(self.continuation_selection, self.prelaunch_selection)
        self.provenance = (read(ROOT / 'controller-parent.json')['source']
            if ROOT == roots.R3 and continuation is not None else
            selected_source if self.prelaunch_selection is not None else provenance)
        self.active_indices = [0, 1, 2, 3]
        need(len(self.run.manifest['validators']) == 4 and self.run._swaps_s18,
             'S18_INDEPENDENT_NATIVE_FOUR')
        self.residents = {}
        self.owner_captures = []
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.ready_lock = threading.Lock()
        self.resident_locks = {n: threading.Lock() for n in range(4)}
        self.stopping = threading.Event()
        self.timings = []
        self.history_entries = []
        self.history_vectors = []
        self.history_format = None
        self.history_captured = 0
        if self.continuation_selection is not None:
            self.restore_history_data()
        self.ordinal = time.time_ns()
        self.recovery_view = None
        self.core_fds = ()
        self.final_selection_sha256 = None
        self.service_state_active = False

    def native_height_bounds(self):
        return self.plan['maximum_height'], self.plan['final_cut_ceiling']

    def enroll_parent(self):
        execution_authority()
        if self.continuation_selection is not None:
            selected = continuation_binding(self.continuation_path, self.continuation_sha256)
            parent = read(ROOT / 'controller-parent.json')
            if ROOT == roots.R3:
                # The original use21 remains the SDK's admission anchor. This
                # exclusive record counts a resumed invocation, not a new run.
                sequence = selected['sequence']
                context = authority.validate(ROOT, require_parent=True, scheduling_window=selected.get('scheduling_window'))
                r3_scheduling(selected, context)
                r3_selection_environment(selected, self.continuation_path, self.continuation_sha256)
                extra = dict(scheduling_window=selected['scheduling_window']) if selected.get('scheduling_window') else {}
                save(ROOT / 'live-uses' / f'use-{sequence:04}.json', dict(
                    schema='cec-swaps-s18-r3-funded-use-v1', ordinal=sequence, root=str(ROOT),
                    authorization_sha256=authority.AUTHORITY_SHA256,
                    parent_sha256=selected['parent_sha256'], window_sha256=selected['window_sha256'],
                    selection=dict(path=str(self.continuation_path), sha256=self.continuation_sha256),
                    admitted_monotonic_ns=time.monotonic_ns(), **extra))
                self.operational_window = context.get('active_window', parent)
                self.total_deadline_ns = self.operational_window['deadline_monotonic_ns']
                self.work_deadline_ns = self.operational_window['work_deadline_monotonic_ns']
                self.capture.deadline_ns = self.recovery_deadline_ns = self.work_deadline_ns
                retained = selected['service_retention']
                os.environ.update(CEC_SWAPS_S18_RETENTION_SEQUENCE=str(sequence),
                    CEC_SWAPS_S18_RESTORE_SEQUENCE=str(retained['sequence']),
                    CEC_SWAPS_S18_RESTORE_SHA256=retained['sha256'])
                if selected['stage'] == R3_ACCEPTED_NATIVE_STAGE:
                    os.environ.update(CEC_SWAPS_S18_OPERATION_SELECTION=str(self.continuation_path),
                        CEC_SWAPS_S18_OPERATION_SELECTION_SHA256=self.continuation_sha256)
                return
            if selected['schema'] in PRIMARY_SCHEMAS:
                admitted = renewal.primary_admit(ROOT, self.continuation_path, self.continuation_sha256)
                operational = admitted.get('operational_window')
                self.operational_window = operational['window'] if operational else parent
                self.total_deadline_ns = self.operational_window['deadline_monotonic_ns']
                self.work_deadline_ns = self.operational_window['work_deadline_monotonic_ns']
                self.capture.deadline_ns = self.recovery_deadline_ns = self.work_deadline_ns
                retained = selected['service_retention']
                os.environ.update(CEC_SWAPS_S18_RETENTION_SEQUENCE=str(selected['sequence']),
                    CEC_SWAPS_S18_RESTORE_SEQUENCE=str(retained['sequence']),
                    CEC_SWAPS_S18_RESTORE_SHA256=retained['sha256'])
                for key in ('CEC_SWAPS_S18_WINDOW_PATH', 'CEC_SWAPS_S18_WINDOW_SHA256',
                            'CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH',
                            'CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256',
                            'CEC_SWAPS_S18_CONTINUATION_SEQUENCE',
                            'CEC_SWAPS_S18_DISCOVERY_SELECTION', 'CEC_SWAPS_S18_DISCOVERY_SELECTION_SHA256',
                            'CEC_SWAPS_S18_HOLD_SOCKET', 'CEC_SWAPS_S18_HOLD_NONCE',
                            'CEC_SWAPS_S18_HOLD_DEADLINE_NS'):
                    os.environ.pop(key, None)
                if operational:
                    os.environ.update(CEC_SWAPS_S18_WINDOW_PATH=operational['path'],
                        CEC_SWAPS_S18_WINDOW_SHA256=operational['sha256'])
                if selected['sequence'] >= 11:
                    os.environ.update(
                        CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH=selected['post_fence_authorization'],
                        CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256=selected['post_fence_authorization_sha256'],
                        CEC_SWAPS_S18_CONTINUATION_SEQUENCE=str(selected['sequence']))
                return
            exact(ROOT / 'continuations' / f"use-{selected['sequence']:04}.json", base.encoded(dict(
                schema='cec-swaps-s18-continuation-use-v1', selection_sha256=self.continuation_sha256,
                selection=str(self.continuation_path), sequence=selected['sequence'],
                parent_sha256=sha(ROOT / 'controller-parent.json'), admitted_monotonic_ns=time.monotonic_ns())))
            self.operational_window = (renewal.window(ROOT, self.continuation_path, activate=True)
                if selected['sequence'] > 5 else parent)
            self.total_deadline_ns = self.operational_window['deadline_monotonic_ns']
            self.work_deadline_ns = self.operational_window['work_deadline_monotonic_ns']
            self.capture.deadline_ns = self.recovery_deadline_ns = self.work_deadline_ns
            if selected['sequence'] > 5:
                window_path = operational_window_path(selected)
                os.environ.update(CEC_SWAPS_S18_WINDOW_PATH=str(window_path),
                    CEC_SWAPS_S18_WINDOW_SHA256=sha(window_path))
            if selected.get('service_retention') is not None:
                retained = selected['service_retention']
                os.environ.update(CEC_SWAPS_S18_RETENTION_SEQUENCE=str(selected['sequence']),
                    CEC_SWAPS_S18_RESTORE_SEQUENCE=str(retained['sequence']),
                    CEC_SWAPS_S18_RESTORE_SHA256=retained['sha256'])
            if selected.get('discovery_build'):
                os.environ.update(CEC_SWAPS_S18_DISCOVERY_SELECTION=str(self.continuation_path),
                    CEC_SWAPS_S18_DISCOVERY_SELECTION_SHA256=self.continuation_sha256)
            return
        need(not os.path.lexists(ROOT / 'controller-parent.json'), 'S18_SINGLE_ORIGINAL_PARENT')
        fresh = fresh_attempt_binding(activate=True)
        started = fresh['started_monotonic_ns']
        self.total_deadline_ns = fresh['deadline_monotonic_ns']
        self.capture.deadline_ns = fresh['work_deadline_monotonic_ns']
        self.work_deadline_ns = self.capture.deadline_ns
        self.recovery_deadline_ns = self.capture.deadline_ns
        exact(ROOT / 'controller-parent.json', base.encoded(dict(schema='cec-swaps-s18-parent-v1',
            started_monotonic_ns=started, started_unix_seconds=fresh['started_unix_seconds'],
            attempt_admitted_monotonic_ns=time.monotonic_ns(), fresh_attempt_authority=fresh,
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            deadline_monotonic_ns=self.total_deadline_ns,
            work_deadline_monotonic_ns=self.capture.deadline_ns,
            budget_seconds=28800, cleanup_reserve_seconds=1800,
            funded_journeys_max=1, maximum_handovers=50,
            reviewed_plan_sha256=sha(ROOT / 'reviewed-plan.json'),
            artifact_bindings_sha256=sha(ROOT / 'artifact-bindings.json'),
            manifest_sha256=sha(ROOT / 'native/manifest.json'),
            native_genesis_sha256=sha(ROOT / 'native/engine-genesis.json'),
            permit_sha256=sha(ROOT / 'native/pndr-local-authorization.json'),
            source=self.provenance,
            **(dict(root=str(ROOT), fresh_instance_authorization_sha256=fresh['authorization_sha256'],
                    prelaunch_selection_sha256=self.prelaunch_sha256,
                    prelaunch_selection=dict(path=str(self.prelaunch_path), sha256=self.prelaunch_sha256))
               if ROOT == roots.R3 else {}))))

    def timed(self, name, action):
        started = time.monotonic_ns()
        result = 'FAIL'
        try:
            value = action()
            result = 'PASS'
            return value
        finally:
            row = dict(name=name, result=result, started_monotonic_ns=started,
                ended_monotonic_ns=time.monotonic_ns())
            self.timings.append(row)
            # save() deliberately refuses replacement. Timings are successive
            # events, so append each completed event and preserve earlier rows.
            descriptor = os.open(ROOT / 'phase-timings.jsonl',
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'ab') as output:
                info = os.fstat(output.fileno())
                need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                     and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                     'S18_PRIVATE_TIMING_EVENT_FILE')
                output.write(base.encoded(row) + b'\n')
                output.flush()
                os.fsync(output.fileno())

    @contextmanager
    def held_phase_deadline(self, deadline):
        # The original live Reserve exchange owns this shorter deadline. It
        # bounds readiness, phase execution and assembly without changing the
        # asynchronously running Fund owner's original parent.
        controller, recovery = self.capture.deadline_ns, self.recovery_deadline_ns
        need(time.monotonic_ns() < deadline <= controller, 'S18_HELD_PHASE_ORIGINAL_DEADLINE')
        self.capture.deadline_ns = deadline
        self.recovery_deadline_ns = min(recovery, deadline)
        try:
            yield
        finally:
            self.capture.deadline_ns, self.recovery_deadline_ns = controller, recovery

    def restore_history_data(self):
        """Recover retained public DATA; native consumers still own authentication."""
        directory = ROOT / 'history'
        retained = list(directory.glob('manifest-*.json'))
        if retained:
            path = max(retained, key=lambda p: int(p.stem.split('-')[-1]))
            value = read(path)
            need(value['schema'] == 'cec-retained-checkpoint-history-v3'
                 and type(value['archived_height']) is int
                 and 0 < value['archived_height'] <= self.plan['maximum_height']
                 and len(value['checkpoints']) == value['archived_height']
                 and [r['height'] for r in value['checkpoints']]
                     == list(range(1, value['archived_height'] + 1)),
                 'S18_RETAINED_PUBLIC_PREFIX_SHAPE')
            self.history_entries = value['checkpoints']
            self.history_vectors = value.get('native_validators', [])
            self.history_format = value['checkpoint_format']
            self.history_captured = value['archived_height']
        # A readiness capture can finish before a server is restarted, and an
        # interrupted capture can leave files beyond its last manifest. Never
        # refetch an existing tip: Comet may now return a different seen/canonical
        # commit. Recover complete dense triples without changing their bytes.
        heights = set()
        for kind in ('block', 'commit', 'replay'):
            for path in directory.glob(f'{kind}-*.json'):
                suffix = path.stem[len(kind) + 1:]
                need(suffix.isdecimal() and str(int(suffix)) == suffix
                     and 0 < int(suffix) <= self.plan['maximum_height'],
                     'S18_RETAINED_PUBLIC_HEIGHT')
                if int(suffix) > self.history_captured:
                    heights.add(int(suffix))
        if not heights:
            return
        need(sorted(heights) == list(range(self.history_captured + 1, max(heights) + 1)),
             'S18_RETAINED_PUBLIC_SUFFIX_GAP')

        def retained_bytes(kind, height, bound):
            path = directory / f'{kind}-{height}.json'
            need(os.path.lexists(path), 'S18_PARTIAL_RETAINED_PUBLIC_HISTORY')
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and info.st_nlink == 1 and 0 < info.st_size <= bound
                 and stat.S_IMODE(info.st_mode) in (0o400, 0o600),
                 'S18_OWNED_PUBLIC_HISTORY_FILE')
            return path.read_bytes()

        for height in sorted(heights):
            block = retained_bytes('block', height, self.lab.checkpoints.MAX_BLOCK)
            commit = retained_bytes('commit', height, self.lab.checkpoints.MAX_COMMIT)
            replay = json.loads(retained_bytes('replay', height, 4096), object_pairs_hook=self.lab.pairs)
            b = json.loads(block, object_pairs_hook=self.lab.pairs)
            c = json.loads(commit, object_pairs_hook=self.lab.pairs)
            form = 'cometbft_rpc_v1' if 'result' in b else 'cometbft_result_v1'
            need(self.history_format in (None, form) and ('result' in b) == ('result' in c),
                 'S18_SINGLE_NATIVE_HISTORY_FORMAT')
            b, c = b.get('result', b), c.get('result', c)['signed_header']
            header = b['block']['header']
            need(header == c['header'] and int(header['height']) == height
                 and int(c['commit']['height']) == height
                 and b['block_id'] == c['commit']['block_id']
                 and b['block_id']['hash'].lower() == replay['engine_block_hash_hex'],
                 'S18_RETAINED_PUBLIC_SUFFIX_BINDING')
            if header['validators_hash'] != header['next_validators_hash']:
                raw = retained_bytes('validators', height + 1, 1048576)
                vector = json.loads(raw, object_pairs_hook=self.lab.pairs)['result']
                need(int(vector['block_height']) == height + 1
                     and int(vector['count']) == int(vector['total']) == len(vector['validators']) == 4,
                     'S18_RETAINED_PUBLIC_VALIDATOR_VECTOR')
                self.history_vectors.append(dict(height=height + 1,
                    sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw)))
            self.history_entries.append(dict(height=height, replay=replay,
                block_sha256=hashlib.sha256(block).hexdigest(), block_bytes=len(block),
                commit_sha256=hashlib.sha256(commit).hexdigest(), commit_bytes=len(commit)))
            self.history_format = form
            self.history_captured = height

    def history_manifest(self, through):
        need(0 < through <= self.history_captured, 'S18_HISTORY_ALREADY_CAPTURED')
        manifest = ROOT / 'history' / f'manifest-{through}.json'
        exact(manifest, base.encoded(dict(schema='cec-retained-checkpoint-history-v3',
            checkpoint_format=self.history_format, archived_height=through,
            checkpoints=self.history_entries[:through],
            native_validators=[r for r in self.history_vectors if r['height'] <= through + 1])))
        return manifest

    def history(self, through):
        """Append new signed DATA once, preserving each original immutable prefix."""
        need(0 < through <= self.plan['maximum_height'], 'S18_BOUNDED_HISTORY')
        for height in range(self.history_captured + 1, through + 1):
            cp = self.api(0, 'get_checkpoint', height=height)
            need(type(cp) is self.lab.checkpoints.Checkpoint and cp.height == height,
                 'S18_AUTHENTICATED_CHECKPOINT_SEQUENCE')
            row = dict(height=height, replay=dict(state_hash_hex=cp.replay.state_hash.hex(),
                root_hex=cp.replay.root.hex(), tree_size=cp.replay.tree_size,
                engine_block_hash_hex=cp.replay.engine_block_hash.hex()))
            for name, raw, bound in (('block', cp.block, self.lab.checkpoints.MAX_BLOCK),
                                      ('commit', cp.commit, self.lab.checkpoints.MAX_COMMIT)):
                need(0 < len(raw) <= bound, 'S18_SIGNED_CAPTURE_BOUND')
                exact(ROOT / 'history' / f'{name}-{height}.json', raw)
                row[name + '_sha256'] = hashlib.sha256(raw).hexdigest()
                row[name + '_bytes'] = len(raw)
                if name == 'block':
                    value = json.loads(raw)
                    form = 'cometbft_rpc_v1' if 'result' in value else 'cometbft_result_v1'
                    need(self.history_format in (None, form), 'S18_SINGLE_NATIVE_HISTORY_FORMAT')
                    self.history_format = form
                    header = value.get('result', value)['block']['header']
            exact(ROOT / 'history' / f'replay-{height}.json', base.encoded(row['replay']))
            if header['validators_hash'] != header['next_validators_hash']:
                self.fee_capture_validator_vector(height, cp.block)
                path = ROOT / 'history' / f'validators-{height + 1}.json'
                self.history_vectors.append(dict(height=height + 1, sha256=sha(path), bytes=path.stat().st_size))
            self.history_entries.append(row)
            self.history_captured = height
        self.history_manifest(through)

    def start_recovery_history(self, through):
        execution_authority(require_parent=True)
        # Readiness can capture newer immutable pairs while the published
        # server still serves an older finite cut. Never publish behind DATA
        # already selected by the normal anti-rewind reader.
        through = max(through, self.history_captured)
        if self.history_server is not None and self.history_server.poll() is None \
                and getattr(self, 'history_through', 0) >= through:
            return
        manifest = self.history_manifest(through)
        files = [(manifest, manifest.stat().st_size)]
        for row in self.history_entries[:through]:
            files.extend((ROOT / 'history' / f'{kind}-{row["height"]}.json', row[kind + '_bytes'])
                         for kind in ('block', 'commit'))
        files.extend((ROOT / 'history' / f'validators-{row["height"]}.json', row['bytes'])
                     for row in self.history_vectors if row['height'] <= through + 1)
        for path, size in files:
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                 and info.st_nlink == 1 and info.st_size == size
                 and stat.S_IMODE(info.st_mode) in (0o400, 0o600), 'S18_OWNED_PUBLIC_HISTORY_FILE')
            # The normal loader owns complete length/hash/envelope validation;
            # freeze our selected DATA before handing it to that consumer.
            if stat.S_IMODE(info.st_mode) != 0o400:
                path.chmod(0o400)
        if self.history_server is not None:
            self.capture.stop_one(self.history_server)
        seconds = min(21600, int((self.capture.deadline_ns - time.monotonic_ns()) / 1e9))
        need(seconds > 0, 'S18_HISTORY_PARENT')
        self.history_server, _ = self.capture.spawn('s18-public-history', [self.roles['history']['path'],
            '--manifest', manifest, '--manifest-sha256', sha(manifest),
            '--address', self.runtime['history_address'], '--lifetime-seconds', str(seconds)])
        self.until(lambda: self.run.public_request(self.runtime['history_address'],
            dict(operation='get_checkpoint', height=through), timeout=5),
            lambda cp: type(cp) is self.lab.checkpoints.Checkpoint and cp.height == through,
            'S18_INDEPENDENT_PUBLIC_HISTORY_AVAILABLE', seconds=60)
        self.history_through = through

    def current_cut(self):
        cut = max(1, self.height() - 1)
        need(cut <= self.plan['final_cut_ceiling'], 'S18_FINAL_CUT_CAPACITY')
        return cut

    def step(self, name, height=None, release=False, wrapper=None, **extra):
        target = self.current_cut() if height is None else height
        need(0 < target <= self.plan['final_cut_ceiling'], 'S18_FINITE_NATIVE_CUT')
        self.until(self.height, lambda h: h > target, 'S18_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(target + 1)
        def ready(parent):
            with self.ready_lock:
                self.financial_ready(parent)
                self.start_recovery_history(self.history_captured)
        return phase(self.capture, self.roles, name, target,
            native_ready=ready if release else None, wrapper=wrapper,
            inherited_fds=self.core_fds if wrapper is not None else (), **extra)

    def command_id(self, label):
        return hashlib.sha256(b'CEC-SWAPS-S18-P2\0' + label.encode()).digest()[:16].hex()

    def start_providers(self):
        execution_authority(require_parent=True)
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big') + raw
        raw = b'PNDRSWAPS18D\x01\x01'
        for path in (ROOT, ROOT / 'clock', Path(self.roles['archive']['path'])):
            raw += blob(path)
        raw += bytes.fromhex(self.roles['archive']['sha256_hex'])
        for name in (*DEVICES, 'validator3'):
            for leaf in ('original', 'recovery-backend', 'receive-key.cipher', 'change-key.cipher'):
                raw += blob(ROOT / 'w' / name / leaf)
        exact(ROOT / 'provider-plan', raw)
        argv = ['/usr/bin/bwrap', *self.execution_namespace.bwrap_args(),
            '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
            '--bind', ROOT, ROOT, '--bind', ROOT / 'service-inputs/w', ROOT / 'w',
            '--tmpfs', ROOT / 'fixture-inputs',
            *self.execution_namespace.drop_command([self.coordinator['path'],
                '--swaps-s18-current', ROOT / 'provider-plan'])]
        self.provider, folder = self.capture.spawn('s18-providers', argv,
            {**os.environ, 'RAYON_NUM_THREADS': '4'},
            pass_fds=(self.execution_namespace.descriptor,))
        expected = Path(self.coordinator['path']).stat()
        def identity():
            need(self.provider.poll() is None, 'S18_PROVIDER_SUPERVISOR_TERMINAL')
            children = Path(f'/proc/{self.provider.pid}/task/{self.provider.pid}/children').read_text().split()
            found = []
            for text in children:
                try:
                    actual = Path(f'/proc/{text}/exe').stat()
                    fields = Path(f'/proc/{text}/stat').read_text().rsplit(')', 1)[1].split()
                except FileNotFoundError:
                    continue
                if (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino):
                    found.append(dict(pid=int(text), start_ticks=fields[19],
                        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
            need(len(found) <= 1, 'S18_ONE_SELECTED_COORDINATOR')
            return found[0] if found else None
        record = self.until(identity, bool, 'S18_SELECTED_PROVIDER_PROCESS', seconds=60)
        save(folder / 'coordinator-process.json', record)
        self.until(lambda: base.coordinator_available(record), bool,
            'S18_OWNED_PROVIDER_ENDPOINTS', seconds=1800)
        # Probe each normal private transport via a pinned directory handle;
        # canonical source paths exceed sun_path on this workstation.
        for name in (*DEVICES, 'validator3'):
            directory = ROOT / name
            fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            try:
                info = os.fstat(fd)
                need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                     'S18_PRIVATE_PROVIDER_ENDPOINT_PARENT')
                self.until(lambda: base.coordinator_transport_ready(self.provider,
                    Path(f'/proc/self/fd/{fd}/c.sock')), bool, 'S18_PROVIDER_TRANSPORT', seconds=120)
            finally:
                os.close(fd)

    def open_resident(self, n, money=False, wrapper=None, paused_start=False):
        execution_authority(require_parent=True)
        need(n in range(4) and n not in self.residents, 'S18_ONE_RESIDENT_PER_OWNER')
        selection = getattr(self, 'continuation_selection', None)
        accepted = (ROOT == roots.R3 and selection is not None
                    and selection['stage'] == R3_ACCEPTED_NATIVE_STAGE)
        need(not paused_start or accepted and n == 1 and money and wrapper is not None,
             'S18_R3_PAUSED_ORIGINAL_OWNER_ONLY')
        need(not accepted or n != 1 or paused_start or getattr(self, 'settled_original_native_claim', None) is not None,
             'S18_R3_PAUSED_QUERY_BEFORE_NORMAL_REOPEN')
        name = (*ACTORS, 'validator3')[n]
        target = self.current_cut()
        self.until(self.height, lambda h: h > target, 'S18_OWNER_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(target + 1)
        directory = ROOT / f'resident-{n}'
        sequence = 1
        while (directory / 'results' / f'{sequence:06}.json').exists():
            sequence += 1
        pending = selection.get('pending_owner_read') if accepted and paused_start and n == 1 else None
        if pending is not None:
            need(sequence == pending['sequence'] and (directory / 'inbox' / f'{sequence:06}.json').exists(),
                 'S18_R3_EXISTING_READ_BEFORE_NEW_READY')
            sequence += 1  # SDK consumes only the pinned old query, then exposes this fresh queue slot.
        need(not (directory / 'inbox' / f'{sequence:06}.json').exists(),
             'S18_PENDING_ORIGINAL_OWNER_REQUEST')
        owner_capture = base.Capture(ROOT / 'captures')
        restored = n == 1 and self.recovery_view is not None
        parent = self.work_deadline_ns
        owner_capture.deadline_ns = parent
        self.owner_captures.append(owner_capture)
        env = {**os.environ, 'RAYON_NUM_THREADS': '2', 'RUST_TEST_THREADS': '1',
            'CEC_SWAPS_S18_ROOT': str(ROOT), 'CEC_SWAPS_S18_PHASE': 'resident-' + name,
            'CEC_SWAPS_S18_HEIGHT': str(target),
            'CEC_NAM_PHASE_DEADLINE_NS': str(parent)}
        if not restored:
            for leaf in ('CMDLINE', 'STAT', 'EXE'):
                env.pop(f'CEC_SWAPS_S18_CORE_{leaf}_FD', None)
        if money:
            env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
        env.pop('CEC_SWAPS_S18_PAUSED_START', None)
        if paused_start:
            env['CEC_SWAPS_S18_PAUSED_START'] = '1'
        def ready(parent):
            with self.ready_lock:
                self.financial_ready(parent)
                self.start_recovery_history(self.history_captured)
        def worker():
            argv = [self.roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact',
                    '--nocapture', '--test-threads=1']
            if wrapper is not None:
                argv = wrapper(argv)
            else:
                argv = self.execution_namespace.command(argv)
            folder = owner_capture.call('s18-resident-' + name, argv, env,
                timeout=max(.001, (parent - time.monotonic_ns()) / 1e9),
                native_ready=ready if money else None,
                native_ready_deadline_ns=parent if money else None,
                inherited_fds=self.core_fds if restored else (),
                s18_userns_fd=self.execution_namespace.descriptor,
                completed_without_ready=True)
            need(b'SWAPS_S18_PHASE_PASS' in (folder / 'stdout').read_bytes(),
                 'S18_RESIDENT_HEALTHY_COMPLETION')
            return folder
        future = self.pool.submit(worker)
        self.residents[n] = dict(sequence=sequence, future=future)
        def available():
            if future.done():
                future.result()
                raise RuntimeError('S18_OWNER_STOPPED_BEFORE_READY')
            return (directory / f'ready-{sequence:06}.json').exists()
        self.until(available, bool, 'S18_MANAGED_OWNER_READY', seconds=1800)
        ready_value = read(directory / f'ready-{sequence:06}.json')
        need(ready_value['managed_one_use_authority'] is True, 'S18_ACTUAL_MANAGED_AUTHORITY')
        if paused_start:
            original = self.continuation_selection['native_claim']
            need(ready_value['paused_start'] is True and ready_value['paused'] is True
                 and ready_value['initial_status']['status'] == 'observed'
                 and ready_value['initial_status']['payload']['paused'] is True
                 and ready_value['operation_selection_sha256'] == self.continuation_sha256
                 and ready_value['accepted_command_id_hex'] == original['command_id_hex']
                 and ready_value['accepted_local_request_id'] == original['local_request_id']
                 and ready_value['accepted_command_request_sha256'] == original['command_request_sha256'],
                 'S18_R3_ACTUAL_PAUSED_ORIGINAL_READY')
        if money:
            # NativeReady may have captured a newer suffix while opening this
            # owner. Publish it before any subsequent owning financial request.
            self.start_recovery_history(self.history_captured)

    def resident(self, n, label, action, **fields):
        # The Fund query worker and cleanup share this owner's single ordered
        # inbox. Finish its current request before queuing Stop, and forbid a
        # background worker from queuing another request once cleanup begins.
        with self.resident_locks[n]:
            need(not self.stopping.is_set() or action in ('stop', 'prepare_retention'),
                 'S18_OWNER_STOPPING_NO_NEW_REQUEST')
            return self.resident_request(n, label, action, **fields)

    def resident_request(self, n, label, action, **fields):
        need(action in ('stop', 'prepare_retention')
             or time.monotonic_ns() < self.capture.deadline_ns,
             'S18_NEW_WORK_CUTOFF')
        state = self.residents[n]
        sequence = state['sequence']
        directory = ROOT / f'resident-{n}'
        request = directory / 'inbox' / f'{sequence:06}.json'
        temporary = request.with_suffix('.preparing')
        exact(temporary, base.encoded(dict(schema='cec-swaps-s18-resident-request-v1',
            sequence=sequence, label=label, action=action, **fields)))
        os.link(temporary, request)
        temporary.unlink()
        state['pending_read'] = dict(sequence=sequence, label=label, action=action, request_sha256=sha(request))
        state['pending_read_deadline_ns'] = min(self.capture.deadline_ns, time.monotonic_ns() + 1800 * 10**9)
        result = directory / 'results' / f'{sequence:06}.json'
        def finished():
            if result.exists():
                return True
            if state['future'].done():
                state['future'].result()
                raise RuntimeError('S18_OWNER_TERMINAL_QUERY_ORIGINAL')
            return False
        if action == 'stop':
            # A broken dependency cannot prevent collection of the already
            # queued original Stop. Its normal drain remains signing-safe.
            end = max(self.total_deadline_ns / 1e9, time.monotonic() + 300)
            while not finished():
                need(time.monotonic() < end, 'S18_ORIGINAL_STOP_REPORT_PENDING')
                time.sleep(.1)
        else:
            self.until(finished, bool, 'S18_ORIGINAL_OWNER_REPLY_PENDING', seconds=1800)
        row = read(result)
        need(row['request_sha256'] == sha(request) and row['sequence'] == sequence
             and row['label'] == label, 'S18_EXACT_OWNER_REPLY')
        state['sequence'] += 1
        state.pop('pending_read', None)
        state.pop('pending_read_deadline_ns', None)
        need(row['outcome']['ok'], 'S18_OWNER_' + str(row['outcome'].get('error_class', 'REFUSAL')))
        return row['outcome']['result']

    def drain_resident_read(self, n):
        """Join an already queued read without writing or repeating its request."""
        state = self.residents[n];sequence = state['sequence']
        directory = ROOT / f'resident-{n}';request = directory / 'inbox' / f'{sequence:06}.json'
        if not request.exists():
            return
        inbox = read(request)
        need(inbox.get('schema') == 'cec-swaps-s18-resident-request-v1'
             and inbox.get('sequence') == sequence and inbox.get('action') == 'query'
             and set(inbox) == {'schema', 'sequence', 'label', 'action', 'original_label'},
             'S18_CLEANUP_PENDING_READ_ONLY')
        committed = state.get('pending_read')
        expected = dict(sequence=sequence,label=inbox['label'],action='query',request_sha256=sha(request))
        need(committed is None or committed == expected, 'S18_CLEANUP_EXACT_PENDING_READ')
        result = directory / 'results' / f'{sequence:06}.json'
        end = min(self.total_deadline_ns, state.get('pending_read_deadline_ns', self.capture.deadline_ns))
        while not result.exists():
            need(not state['future'].done(), 'S18_CLEANUP_PENDING_READ_OWNER_TERMINAL')
            need(time.monotonic_ns() < end, 'S18_CLEANUP_PENDING_READ_UNAVAILABLE')
            time.sleep(.1)
        row = read(result)
        need(row['schema'] == 'cec-swaps-s18-resident-result-v1' and row['owner'] == n
             and row['sequence'] == sequence and row['label'] == inbox['label']
             and row['request_sha256'] == expected['request_sha256'], 'S18_CLEANUP_EXACT_READ_REPLY')
        state['sequence'] += 1
        state.pop('pending_read', None)
        state.pop('pending_read_deadline_ns', None)
        # A failed/unknown read remains its actual receipt; it cannot authorize work.

    def close_resident(self, n, label):
        with self.resident_locks[n]:
            state = self.residents[n]
            self.drain_resident_read(n)
            if not state['future'].done():
                self.resident_request(n, label, 'stop')
            state['future'].result(timeout=max(1, (self.total_deadline_ns - time.monotonic_ns()) / 1e9))
            del self.residents[n]

    def swap(self, n, label, operation, financial=False, secret=False, approve=True):
        result = self.resident(n, label, 'bitcoin_claim_sign' if secret else 'swap',
            operation=operation, approve=approve)
        if not approve:
            need(result.get('state') == 'OWNER_DENIED' and not result.get('retained')
                 and not result.get('dispatched'), 'S18_DENIED_APPROVAL_HAS_NO_DISPATCH')
            return result
        response = result['response']
        known = {}
        serial = 0
        continued = False
        while True:
            need(response['status'] not in ('refused', 'stopped'), 'S18_ORIGINAL_SWAP_REFUSED')
            known.update(response.get('swap') or {})
            if financial:
                native_operation = (response.get('contact_payment') or {}).get('operation') or {}
                tx = known.get('transaction_id_hex') or native_operation.get('transaction_id_hex')
                if tx and self.api(n, 'get_payment_status', tx_id_hex=tx).get('status') == 'CHECKPOINTED':
                    known['transaction_id_hex'] = tx
                    return known
            elif response['status'] == 'observed':
                return known
            if response['status'] == 'deferred' and not continued \
                    and financial and response.get('error_code') == 'TRANSPORT_BUSY':
                # Maintained same-original continuation; its own native consent,
                # original candidate and current guards still apply. No new
                # quote, original, reconstruction grant or proof is selected.
                response = self.resident(n, label + '-continue', 'continue_swap',
                    original_label=label, approve=True)['response']
                continued = True
                continue
            # Ambiguous delivery is reconciled by its exact retained command.
            need(response['status'] != 'deferred', 'S18_ORIGINAL_CONTINUATION_REQUIRED')
            serial += 1
            time.sleep(.25)
            response = self.resident(n, f'{label}-query-{serial}', 'query', original_label=label)['response']

    def intake(self, n, label, transaction=None, *, terminal_discovery=False):
        need(type(terminal_discovery) is bool and (not terminal_discovery or transaction is None),
             'S18_TERMINAL_DISCOVERY_IS_NONFINANCIAL')
        target = self.current_cut()
        self.until(self.height, lambda h: h > target, 'S18_INTAKE_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(target + 1)
        self.resident(n, label + '-sync', 'sync')
        result = self.resident(n, label + '-discover', 'discover')['response']
        need(result['status'] in ('accepted', 'observed')
             or terminal_discovery and terminal_discovery_unanswered(result), 'S18_INTAKE_REFUSED')
        if transaction is None:
            return result
        serial = 0
        def observed():
            nonlocal serial
            serial += 1
            result = self.resident(n, f'{label}-spendability-{serial}', 'spendability',
                transaction=transaction)['response']
            return result.get('received_spendability') or {}
        self.until(observed, lambda r: r.get('included') is True and r.get('owned_output_count', 0) > 0
            and r.get('witness_verified_output_count') == r['owned_output_count']
            and r.get('private_scan_height') == r.get('verified_height')
            and r.get('verified_height', 0) >= target, 'S18_PROTECTED_RECEIVING_ELIGIBILITY', seconds=1800)

    def offer(self, n, label, operation):
        result = self.swap(n, label, dict(op='offer', operation=operation))
        need(result.get('state') == 'COMPLETED', 'S18_ORIGINAL_NEGOTIATION_PENDING')
        return result['result']

    def root_id(self, n):
        return (ROOT / 'public-contacts' / DEVICES[n] / 'receive-bundle').read_bytes()[11:43].hex()

    def negotiate(self, setup):
        self.open_resident(2)
        carol = self.offer(2, 'carol-identity', dict(operation='identity',
            command_id=self.command_id('carol-identity')))['identity_hex']
        now = int(time.time())
        expires = now + 25200
        draft = dict(format='CEC-NAM-SWAP-ADVERTISEMENT-v2', offer_id=list(os.urandom(32)),
            issuer=list(bytes.fromhex(carol)), context=read(ROOT / 'native-context.json'),
            native_asset=[0] * 32, external=dict(family='bitcoin',
                genesis=list(bytes.fromhex(setup['genesis'])[::-1]),
                protocol='p2wsh-sha256-timestamp-cltv-v1'), issuer_role='native-contributor',
            native_atoms='40', external_atoms='1000000', expires_at=expires)
        published = self.offer(2, 'publish', dict(operation='publish',
            command_id=self.command_id('publish'),
            advertisement_b64=base64.b64encode(base.encoded(draft)).decode()))
        exported = self.resident(2, 'direct-file-ad', 'export_public', original_label='publish')
        public_path = Path(exported['public_advertisement_file'])
        public = base64.b64encode(public_path.read_bytes()).decode()
        self.open_resident(1)
        preview = self.swap(1, 'independent-ad-preview', dict(op='offer',
            operation=dict(operation='preview', advertisement_b64=public)))
        need(preview['signature_verified'] and preview['context_matches'] and not preview['expired'],
             'S18_INDEPENDENT_SIGNED_OFFER_PREVIEW')
        bob = self.offer(1, 'bob-identity', dict(operation='identity',
            command_id=self.command_id('bob-identity')))['identity_hex']
        self.close_resident(1, 'bob-policy-handoff-stop')
        self.close_resident(2, 'carol-policy-handoff-stop')
        timing = dict(quote_expiry=expires, last_new_exposure=expires + 300,
            native_refund=now + 43200, external_refund=now + 32400,
            native_clock_lag=300, external_clock_lag=300, clock_uncertainty=2,
            max_observation_age=300, external_resolution=600, secret_observation=120,
            native_claim=2700, native_recovery=5400, external_claim=900, safety_margin=600)
        exact(ROOT / 'requests/terms.json', base.encoded(dict(asset_hex='00' * 32,
            principal_atoms=40, fee=1, external_atoms='1000000', external_fee_ceiling='10000',
            timing=timing, native_identity_hex=carol, external_identity_hex=bob)))
        self.step('trade-requests')
        selected = read(ROOT / 'trade.json')
        self.open_resident(2, money=True)
        self.open_resident(1, money=True)
        proposal = self.offer(2, 'propose', dict(operation='propose',
            command_id=self.command_id('propose'), advertisement_b64=published['advertisement_b64'],
            request_id_hex=os.urandom(32).hex(), terms_b64=selected['terms_b64'],
            role='native-contributor'))
        acceptance = self.offer(1, 'accept', dict(operation='accept',
            command_id=self.command_id('accept'), proposal_b64=proposal['proposal_b64'],
            terms_b64=selected['terms_b64'], role='external-contributor'))
        final = self.offer(2, 'finalize', dict(operation='finalize',
            command_id=self.command_id('finalize'), acceptance_b64=acceptance['acceptance_b64']))
        need(final['signed_terms_b64'] == acceptance['signed_terms_b64'], 'S18_BILATERAL_EXACT_TERMS')
        approvals = {}
        for n, actor in ((2, 'carol'), (1, 'bob')):
            expected = read(ROOT / 'requests' / f'expected-{actor}.json')
            approvals[actor] = self.swap(n, 'approve-' + actor, dict(op='approve',
                agreement_b64=final['signed_terms_b64'], **expected))['approval_id_hex']
        save(ROOT / 'negotiation.json', dict(schema='cec-swaps-s18-negotiation-v1',
            direct_private_fixture_exchange=True, terms_digest=selected['terms_digest'],
            identities=dict(carol=carol, bob=bob), approvals=approvals,
            advertisement_file=str(public_path.relative_to(ROOT)),
            exact_terms_sha256=hashlib.sha256(base64.b64decode(final['signed_terms_b64'])).hexdigest(),
            managed_one_use_authority=True))

    def require_tail(self, stage, disclosure=False, protective=False):
        ordered = ['native_fund_handover', 'bitcoin_fund', 'saved_material_recovery',
            'bitcoin_claim_observation', 'native_claim_intake', 'receipt_onward_intake',
            'final_replay_accounting', 'cleanup', 'contingency']
        selected = ordered[ordered.index(stage):]
        seconds = sum(self.plan['prospective_budget'][name] for name in selected)
        remaining = (self.total_deadline_ns - time.monotonic_ns()) / 1e9
        height = self.height()
        need(remaining > seconds and height + int(seconds / 12) + 2 < 4095,
             'S18_COMPLETE_TAIL_MUST_FIT_PARENT_AND_HISTORY')
        statuses = [self.fee_control(node, 'status') for node in self.run.manifest['validators']]
        # Normal writers additionally reserve exact candidate/dependency debt.
        # This conservative run-level cut reserve does not replace those checks.
        cut_debt = {'native_fund_handover': 24, 'bitcoin_fund': 20,
            'saved_material_recovery': 20, 'bitcoin_claim_observation': 16,
            'native_claim_intake': 12, 'receipt_onward_intake': 8,
            'final_replay_accounting': 0}[stage]
        need(all(row['remaining_handovers'] >= cut_debt
                 and row['reserved_journal_bytes'] <= row['max_journal_bytes'] for row in statuses),
             'S18_COMPLETE_FINANCIAL_CUT_DEBT')
        terms = read(ROOT / 'trade.json')['terms']['timing']
        now = time.time()
        if stage in ('native_fund_handover', 'bitcoin_fund'):
            funding = self.plan['prospective_budget']['bitcoin_fund']
            if stage == 'native_fund_handover':
                funding += self.plan['prospective_budget']['native_fund_handover']
            need(min(terms['quote_expiry'], terms['last_new_exposure']) - now > funding,
                 'S18_ORIGINAL_NEW_EXPOSURE_CUTOFF')
        if disclosure or protective:
            reveal_before = terms['external_refund'] + 1 - 2 * terms['clock_uncertainty'] \
                - terms['external_claim'] - terms['safety_margin']
            need((not disclosure or now < reveal_before) and terms['native_refund'] - now > seconds,
                 'S18_ORIGINAL_REVEAL_AND_PROTECTIVE_TAIL')
            need(all(row['financial_ready'] and row['consensus_ready'] for row in statuses),
                 'S18_ACTUAL_CURRENT_PROTECTIVE_AUTHORITY')
            need(1 in self.residents, 'S18_RESTORED_OWNER_ACTUALLY_OPEN_BEFORE_REVEAL')
        selected = self.continuation_selection
        suffix = (f"-primary-{selected['sequence']:02}"
            if selected and selected['schema'] in PRIMARY_SCHEMAS | {R3_FUNDED_SCHEMA} else '')
        save(ROOT / f'forecast-{stage}{suffix}.json', dict(stage=stage, selected_tail_seconds=seconds,
            remaining_parent_seconds=remaining, priced_monotonic_ns=time.monotonic_ns(),
            actual_height=height, reserved_financial_cuts=cut_debt, current_statuses=statuses,
            original_terms_sha256=sha(ROOT / 'trade.json'), disclosure=disclosure,
            **(dict(protective=True) if protective else {}),
            assumptions=['every required operator remains available', 'timely explicit owner review']))

    def external(self, label, n, trade, operation, secret=False):
        self.core.refresh()
        return self.swap(n, label, dict(op='external', trade_id_hex=trade, operation=operation), secret=secret)

    def transact_bitcoin(self, label, n, trade, action, secret=False, prepare_label=None):
        prepared = self.external(prepare_label or label + '-prepare', n, trade,
            dict(operation='prepare_bitcoin', action=action))
        attempt = prepared['attempt_id_hex']
        signed = self.external(label + '-sign', n, trade,
            dict(operation='sign_bitcoin', attempt_id_hex=attempt, preimage_hex=None), secret=secret)
        submitted = self.external(label + '-submit', n, trade,
            dict(operation='submit', attempt_id_hex=attempt))
        need(submitted['transaction_id_hex'] == signed['transaction_id_hex'], 'S18_EXACT_SIGNED_BTC_ORIGINAL')
        serial = 0
        while True:
            observed = self.external(f'{label}-query-{serial}', n, trade,
                dict(operation='query', attempt_id_hex=attempt))
            charge = observed.get('canonical_charge')
            if charge is not None:
                break
            self.core.mine(2)
            serial += 1
        delivery = self.external(label + '-delivery', n, trade,
            dict(operation='verify_delivery', transaction_id_hex=submitted['transaction_id_hex'],
                action=action['kind']))
        save(ROOT / 'results' / f'external-terminal-{label}.json', dict(owner=n, action=action['kind'],
            attempt_id_hex=attempt, transaction_id_hex=submitted['transaction_id_hex'],
            canonical_charge=charge, checked_delivery=delivery['checked_delivery']))
        return submitted

    def prepare_hold_channel(self):
        need(not os.path.lexists(ROOT / 'hook.sock'), 'S18_ABSENT_HOLD_ENDPOINT')
        self.hold_root_fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        self.hold_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.hold_socket.bind(f'/proc/self/fd/{self.hold_root_fd}/hook.sock')
        (ROOT / 'hook.sock').chmod(0o600)
        self.hold_socket.listen(1)
        self.hold_nonce = os.urandom(32).hex()
        self.hold_image = (ROOT / 'hook.sock').lstat()
        os.environ.update(CEC_SWAPS_S18_HOLD_SOCKET=str(ROOT / 'hook.sock'),
            CEC_SWAPS_S18_HOLD_NONCE=self.hold_nonce,
            CEC_SWAPS_S18_HOLD_DEADLINE_NS=str(self.capture.deadline_ns))
        record = ('hold-channel.json' if self.continuation_selection is None else
            f"hold-channel-continuation-{self.continuation_selection['sequence']:02}.json")
        save(ROOT / record, dict(schema='cec-swaps-s18-hold-channel-v1',
            socket=str(ROOT / 'hook.sock'), nonce_hex=self.hold_nonce,
            maximum_hold_seconds=600, original_deadline_monotonic_ns=self.capture.deadline_ns,
            uid=self.hold_image.st_uid, device=self.hold_image.st_dev, inode=self.hold_image.st_ino))

    def withheld_handover(self, held):
        nodes = self.run.manifest['validators']
        self.fee_height = self.current_cut()
        self.history(self.fee_height + 1)
        transition = self.fee_control(nodes[0], 'transition')
        transition_b64 = transition['transition_b64']
        reports = [self.fee_control(node, 'seal_transition',
            transition_b64=transition_b64)['report_b64'] for node in nodes]
        manifest = self.fee_assemble(dict(operation='manifest',
            reports_hex=[base64.b64decode(r, validate=True).hex() for r in reports]))
        acks = []
        for node in nodes:
            digest = self.fee_upload(node, 'manifest', bytes.fromhex(manifest['manifest_hex']))
            acks.append(self.fee_control(node, 'install', sha256_hex=digest)['ack_b64'])
        before = self.height()
        started = time.monotonic_ns()
        states = [self.fee_control(node, 'status') for node in nodes]
        need(all(not row['financial_ready'] for row in states), 'S18_MISSING_ACK_FINANCIAL_CLOSURE')
        need(self.api(2, 'get_payment_status', tx_id_hex=held['transaction_hex'])['status']
             not in ('RECEIPTED', 'CHECKPOINTED'), 'S18_HELD_FUND_HAS_NO_PUBLICATION')
        source = ROOT / 'held-missing-ack-input.json'
        target = ROOT / 'held-missing-ack-output.json'
        exact(source, base.encoded(dict(operation='completion', manifest_hex=manifest['manifest_hex'],
            acks_hex=[base64.b64decode(r, validate=True).hex() for r in acks[:3]])))
        process, capture = self.capture.spawn('s18-incomplete-ack-assembly',
            [self.run.binary('generator'), '__p5_assemble', self.native_directory, ROOT / 'history',
             self.fee_height, source, target], {**os.environ, 'RAYON_NUM_THREADS': '4'})
        left = (min(started + 120 * 10**9, self.capture.deadline_ns) - time.monotonic_ns()) / 1e9
        need(left > 0, 'S18_WITHHELD_ACK_ORIGINAL_OBSERVATION_BOUND')
        try:
            code = process.wait(timeout=left)
        except subprocess.TimeoutExpired:
            self.capture.stop_one(process)
            raise RuntimeError('S18_INCOMPLETE_ACK_ASSEMBLY_TIMED_OUT')
        need(code == 1 and not target.exists()
             and b'CEC_LAB_FAILURE: INVALID_CERTIFICATE' in (capture / 'stderr').read_bytes().splitlines(),
             'S18_ACTUAL_INCOMPLETE_ACK_COMPLETION_REFUSES')
        self.until(self.height, lambda h: h >= before + 2,
            'S18_NATIVE_PROGRESS_WITH_FINANCIAL_CLOSURE', seconds=self.plan['withheld_ack_seconds'])
        after_states = [self.fee_control(node, 'status') for node in nodes]
        need(all(not row['financial_ready'] for row in after_states), 'S18_NATIVE_BLOCKS_GRANT_NO_SIGNING')
        need((time.monotonic_ns() - started) / 1e9 <= self.plan['withheld_ack_seconds'],
             'S18_WITHHELD_ACK_ORIGINAL_OBSERVATION_BOUND')
        # The fourth genuine ACK was durably returned by its target but withheld
        # from the release collector. Supply exactly that response for this cut.
        completion = self.fee_assemble(dict(operation='completion',
            manifest_hex=manifest['manifest_hex'],
            acks_hex=[base64.b64decode(r, validate=True).hex() for r in acks]))
        for node in nodes:
            digest = self.fee_upload(node, 'completion', bytes.fromhex(completion['completion_hex']))
            self.fee_control(node, 'release', sha256_hex=digest)
        save(ROOT / 'held-handover.json', dict(schema='cec-swaps-s18-held-handover-v1',
            transition=transition, reports_b64=reports, manifest=manifest, acks_b64=acks,
            withheld_ack_index=3, before_height=before, after_height=self.height(),
            withhold_started_monotonic_ns=started, completed_monotonic_ns=time.monotonic_ns(),
            states_while_withheld=states, states_after_native_progress=after_states,
            completion=completion, original_transaction=held['transaction_hex']))
        # An overtaken target requires the maintained next cut; this never
        # repins the completed one or substitutes a cached ready observation.
        self.financial_ready(self.capture.deadline_ns / 1e9)

    def fund_across_handover(self, approval):
        job = self.pool.submit(lambda: self.swap(2, 'native-fund', dict(op='fund',
            command_id=self.command_id('native-fund'), approval_id_hex=approval,
            claimant_root_hex=self.root_id(1), fee=1), financial=True))
        self.hold_socket.settimeout(min(self.plan['prospective_budget']['native_fund_handover'],
            max(.001, (self.capture.deadline_ns - time.monotonic_ns()) / 1e9)))
        channel, _ = self.hold_socket.accept()
        with channel:
            import struct
            pid, uid, _gid = struct.unpack('3i', channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            need(uid == os.geteuid(), 'S18_OWNED_HOLD_PEER')
            expected = Path(self.run.binary('node')).stat()
            actual = Path(f'/proc/{pid}/exe').stat()
            need((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
                 'S18_HOLD_ACTUAL_SELECTED_NODE')
            deadline = min(self.capture.deadline_ns, time.monotonic_ns() + 600 * 10**9)
            def receive(count):
                value = bytearray()
                while len(value) < count:
                    left = (deadline - time.monotonic_ns()) / 1e9
                    need(left > 0, 'S18_ORIGINAL_HOLD_DEADLINE')
                    channel.settimeout(left)
                    part = channel.recv(count - len(value))
                    need(part, 'S18_HELD_ORIGINAL_CHANNEL_CLOSED')
                    value.extend(part)
                return bytes(value)
            size = int.from_bytes(receive(4), 'little')
            need(0 < size <= 131072, 'S18_BOUNDED_HELD_FUND_DATA')
            raw = receive(size)
            held = json.loads(raw, object_pairs_hook=self.lab.pairs)
            need(held['schema'] == 'cec-swaps-s18-held-fund-v1'
                 and held['nonce_hex'] == self.hold_nonce and held['node_pid'] == pid
                 and held['native_genesis_hex'] == sha(ROOT / 'native/engine-genesis.json'),
                 'S18_EXACT_ORIGINAL_FUND_HOLD_CONTEXT')
            exact(ROOT / 'held-fund.json', raw)
            save(ROOT / 'held-fund-identities.json', dict(peer_pid=pid,
                candidate_sha256=hashlib.sha256(base64.b64decode(held['candidate_b64'], validate=True)).hexdigest(),
                old_reserve_sha256=hashlib.sha256(base64.b64decode(held['reserve_b64'], validate=True)).hexdigest(),
                request_sha256=hashlib.sha256(raw).hexdigest(),
                original_deadline_monotonic_ns=deadline))
            with self.held_phase_deadline(deadline):
                self.release_held_fund(channel, raw, held, deadline)
        result = job.result(timeout=max(.001, (self.capture.deadline_ns - time.monotonic_ns()) / 1e9))
        need(result['transaction_id_hex'] == held['transaction_hex'], 'S18_SAME_ORIGINAL_FUND_INCLUDED')
        return result

    def release_held_fund(self, channel, raw, held, deadline):
        self.timed('independent_original_dpos_submit', lambda: self.step('dpos-submit', release=True))
        submitted = read(ROOT / 'dpos-submitted.json')['result']
        exit_tx = submitted['transaction']
        included = self.until(lambda: self.api(3, 'get_payment_status', tx_id_hex=exit_tx),
            lambda row: row.get('status') == 'CHECKPOINTED',
            'S18_ORIGINAL_DPOS_EXIT_COMMITTED', seconds=120)
        effective = included['checkpoint_height'] + 2
        self.until(self.height, lambda height: height >= effective,
            'S18_GENUINE_DPOS_H_PLUS_TWO', seconds=120)
        save(ROOT / 'dpos-effective-boundary.json', dict(transaction=exit_tx,
            inclusion_height=included['checkpoint_height'], effective_height=effective,
            actually_observed_height=self.height(), original_held_transaction=held['transaction_hex']))
        self.until(lambda: [self.fee_control(node, 'status') for node in self.run.manifest['validators']],
            lambda rows: all(not row['financial_ready'] for row in rows),
            'S18_REAL_DPOS_TARGET_FINANCIAL_BOUNDARY', seconds=120)
        self.timed('actual_power_handover_with_missing_ack', lambda: self.withheld_handover(held))
        need(time.monotonic_ns() < deadline, 'S18_HELD_ORIGINAL_DEADLINE_BEFORE_RELEASE')
        response = base.encoded(dict(schema='cec-swaps-s18-release-held-fund-v1',
            nonce_hex=self.hold_nonce, request_sha256_hex=hashlib.sha256(raw).hexdigest()))
        channel.settimeout(max(.001, (deadline - time.monotonic_ns()) / 1e9))
        channel.sendall(len(response).to_bytes(4, 'little') + response)

    def snapshot(self, name, owners=(0, 1, 2), height=None):
        need(not self.residents, 'S18_SNAPSHOT_OWNERS_STOPPED')
        # A dynamic owner may already hold the latest published checkpoint.
        # Select at least every current native head, then publish its signed
        # successor; a head-minus-one cut could ask that owner to rewind.
        target = (max(self.api(i, 'get_health')['height'] for i in self.active_indices)
                  if height is None else height)
        need(0 < target <= self.plan['final_cut_ceiling'], 'S18_FINAL_CUT_CAPACITY')
        rows, audits = [], []
        for n in owners:
            restored = n == 1 and self.recovery_view is not None
            directory = ROOT / 'recovery-results' if restored else ROOT
            path = directory / f's18-{name}-reopened-owner-{n}-snapshot.json'
            audit = (ROOT / 'recovery-results' if restored else ROOT / 'results') / f'state-{name}-{n}.json'
            need(not path.exists() and not audit.exists(), 'S18_ONE_ORIGINAL_SNAPSHOT_SELECTION')
            self.step('snapshot', target, release=True,
                wrapper=self.recovery_view.wrapper if restored else None,
                CEC_SWAPS_S18_LABEL=name, CEC_SWAPS_S18_OWNER=str(n))
            row, checked = read(path), read(audit)
            need(row['height'] == target and row['owner'] == DEVICES[n]
                 and checked['height'] == target and checked['disk_reopened']
                 and checked['trade_closure_audited'], 'S18_ACTUAL_REOPENED_SNAPSHOT_AUDIT')
            rows.append(row)
            audits.append(checked)
        need(len({(r['height'], r['state_hash'], r['tree_root'], r['tree_size']) for r in rows}) == 1
             and len({base.encoded(a['native_context']) for a in audits}) == 1,
             'S18_SAME_AUTHENTICATED_SNAPSHOT_CUT')
        return rows

    def capture_financial(self, n, label, command, transaction):
        restored = n == 1 and self.recovery_view is not None
        directory = ROOT / 'recovery-inputs/requests' if restored else ROOT / 'requests'
        private_dir(directory)
        request = directory / f'{label}.json'
        exact(request, base.encoded(dict(schema='cec-swaps-s18-capture-v1', owner=n,
            label=label, command=command,
            native_observation=dict(transaction=transaction, status='CHECKPOINTED', last_error=None))))
        self.step('capture-command', wrapper=self.recovery_view.wrapper if restored else None,
            CEC_SWAPS_S18_REQUEST=str(request))

    def transfer_payout(self):
        self.resident(1, 'onward-quote', 'transfer_quote', recipient=0, amount=39, fee=1)
        response = self.resident(1, 'onward-confirm', 'transfer_confirm',
            original_label='onward-quote', approve=True)['response']
        continued, serial = False, 0
        while True:
            need(response['status'] not in ('refused', 'stopped'), 'S18_ORIGINAL_ONWARD_REFUSED')
            operation = (response.get('contact_payment') or {}).get('operation') or {}
            transaction = operation.get('transaction_id_hex')
            if transaction and self.api(1, 'get_payment_status', tx_id_hex=transaction).get('status') == 'CHECKPOINTED':
                break
            if response['status'] == 'deferred' and operation and not continued:
                need(response.get('error_code') == 'TRANSPORT_BUSY', 'S18_ORIGINAL_ONWARD_DEFERRED')
                response = self.resident(1, 'onward-continue', 'continue_transfer',
                    original_label='onward-confirm', approve=True)['response']
                continued = True
                continue
            need(response['status'] != 'deferred' or response.get('error_code') == 'TRANSPORT_BUSY',
                 'S18_QUERY_ORIGINAL_ONWARD_REQUIRED')
            serial += 1
            time.sleep(.25)
            response = self.resident(1, f'onward-query-{serial}', 'query',
                original_label='onward-confirm')['response']
        self.included(transaction)
        return self.resident(1, 'onward', 'transfer_result', original_label='onward-confirm')

    def recover_original(self, trade):
        # The two captures use the same quiescent source and independently
        # selected cut; neither capture starts a new financial operation.
        self.close_resident(1, 'bob-pre-capture-stop')
        selection = ROOT / 'checkpoints/native-capture-selection.json'
        target = read(selection)['target_height'] if selection.exists() else self.current_cut()
        self.step('capture-native-master', target)
        self.step('package-capture', target, CEC_SWAPS_S18_TRADE=trade)
        intended = read(ROOT / 'checkpoints/swap-intended.json')
        selection = ROOT / 'recovery-inputs/final-selection.json'
        exact(selection, base.encoded(dict(schema='cec-swaps-s18-final-selection-v1', root=str(ROOT),
            terms_digest_hex=read(ROOT / 'trade.json')['terms_digest'],
            native_checkpoint_hex=intended['native_checkpoint'],
            swap_intended_sha256=sha(ROOT / 'checkpoints/swap-intended.json'))))
        self.final_selection_sha256 = sha(selection)
        parent_path = ROOT / 'controller-parent.json'
        parent_sha = sha(parent_path)
        # Original owner Stop and all exact captures have completed before this
        # marker selects a source-denied child. Original files remain retained.
        loss = dict(
            schema='cec-swaps-s18-device-loss-v1', root=str(ROOT),
            restored_owner=str(ROOT / 'restored/bob'), original_owner_processes_stopped=True,
            original_private_sources_excluded=True, original_deadline=read(parent_path),
            controller_parent_sha256=parent_sha)
        if os.environ.get('CEC_SWAPS_S18_WINDOW_SHA256'):
            loss.update(operational_window=self.operational_window,
                operational_window_sha256=os.environ['CEC_SWAPS_S18_WINDOW_SHA256'])
        exact(ROOT / 'original-owner-offline.json', base.encoded(loss))
        self.prepare_recovery_view()
        self.step('package-import', wrapper=self.recovery_view.wrapper)
        imported = read(self.recovery_view.result_path('package-import.json'))
        need(imported['inactive'] and not imported['fence_or_signature_or_dispatch']
             and imported['source_denial']['original_sources_denied'], 'S18_INACTIVE_IMPORT_HAS_NO_ACTOR')
        self.step('import-native-master', wrapper=self.recovery_view.wrapper)
        inactive = read(self.recovery_view.result_path('inactive-native-import.json'))
        need(inactive['actors'] == 0 and inactive['financial_operations'] == 0 and not inactive['fence'],
             'S18_INACTIVE_MASTER_HAS_NO_EFFECT')
        self.activate_recovery()

    def resume_captured_recovery(self):
        """Reopen the original destination; capture and import are unreachable."""
        selected = self.continuation_selection
        need(selected['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
             and type(selected['sequence']) is int and 5 <= selected['sequence'] <= 20,
             'S18_EXACT_CAPTURED_RECOVERY_ONLY')
        self.final_selection_sha256 = sha(ROOT / 'recovery-inputs/final-selection.json')
        self.prepare_recovery_view(selected)
        self.activate_recovery(resume=True)

    def prepare_recovery_view(self, selected=None):
        parent_sha = sha(ROOT / 'controller-parent.json')
        os.environ['CEC_SWAPS_S18_NATIVE_READY_PARENT_SHA256'] = parent_sha
        os.environ['CEC_SWAPS_S18_FINAL_SELECTION_SHA256'] = self.final_selection_sha256
        # These are narrow kernel objects, never a proc directory, source root,
        # serialized target or reusable verified=true assertion.
        need(self.core.process.poll() is None, 'S18_ORIGINAL_CORE_STILL_OWNED')
        pid = self.core.process.pid
        descriptors = []
        try:
            for leaf, flags in (('cmdline', os.O_RDONLY | os.O_NOFOLLOW),
                                ('stat', os.O_RDONLY | os.O_NOFOLLOW),
                                ('exe', os.O_PATH | os.O_NOFOLLOW)):
                descriptors.append(os.open(f'/proc/{pid}/{leaf}', flags | os.O_CLOEXEC))
        except BaseException:
            for fd in descriptors:
                os.close(fd)
            raise
        self.core_fds = tuple(descriptors)
        for name, fd in zip(('CMDLINE', 'STAT', 'EXE'), self.core_fds):
            os.environ[f'CEC_SWAPS_S18_CORE_{name}_FD'] = str(fd)
        isolation = module('s18_saved_material_view', C / 'scripts/swaps_s18_isolation.py')
        self.recovery_view = isolation.prepare(ROOT, self.execution_namespace,
            continuation_selection=selected)

    def activate_recovery(self, resume=False):
        self.step('activate-native-master', wrapper=self.recovery_view.wrapper,
            **({'CEC_SWAPS_S18_RECOVERY_RESUME': '1'} if resume else {}))
        active = read(self.recovery_view.result_path('native-activation-complete.json'))
        need(active['disk_reopened'] and active['writer_generation'] > 0 and active['actors_started'] == 0,
             'S18_ACTUAL_ORIGINAL_ROOTED_FENCE')
        self.step('stale-source-refusal')
        self.open_resident(1, money=True, wrapper=self.recovery_view.wrapper)
        self.financial_ready(self.capture.deadline_ns / 1e9)
        save(ROOT / 'recovery-protection-ready.json', dict(schema='cec-swaps-s18-protective-ready-v1',
            activation_sha256=sha(self.recovery_view.result_path('native-activation-complete.json')),
            independent_swap_expectation_sha256=sha(ROOT / 'checkpoints/swap-intended.json'),
            independently_selected_receipt_sha256=sha(ROOT / 'checkpoints/latest-swap-receipt.json'),
            final_selection_sha256=self.final_selection_sha256, actual_open_resident=True,
            checked_monotonic_ns=time.monotonic_ns(), native_height=self.height()))

    def export_payout_receipt(self, claim_tx):
        selector = dict(source='incoming', transaction_id=list(bytes.fromhex(claim_tx)),
            output_index=0, include_change=False)
        label = 'selected-payout-receipt'
        preview = self.resident(1, label, 'receipt_preview', selector=selector)
        need(not preview['exported'] and preview['preview']['atomic_amount'] == '40',
             'S18_EXPLICIT_WHOLE_PAYOUT_PREVIEW')
        digest = bytes(preview['preview']['preview_digest']).hex()
        denied = self.resident(1, label, 'receipt_export', selector=selector,
            preview_digest_hex=digest, approve=False)
        need(denied['state'] == 'OWNER_DENIED' and not denied['exported'],
             'S18_DENIED_RECEIPT_HAS_NO_EXPORT')
        exported = self.resident(1, label, 'receipt_export', selector=selector,
            preview_digest_hex=digest, approve=True)
        need(exported['exported'] and exported['compiled_wallet_cli'] == self.roles['wallet_cli']['sha256_hex'],
             'S18_ACTUAL_NORMAL_COMPILED_RECEIPT_EXPORT')
        path = Path(exported['explicit_private_export'])
        need(path == ROOT / 'receipt-exports' / f'{label}.bin' and path.is_file() and not path.is_symlink(),
             'S18_SELECTED_PRIVATE_RECEIPT_DESTINATION')
        height = self.current_cut()
        self.history(height + 1)
        context = read(ROOT / 'native-context.json')
        config = context['configuration']
        config = bytes(config).hex() if type(config) is list else config
        verifier_env = {**os.environ, 'RAYON_NUM_THREADS': '2'}
        for leaf in ('CMDLINE', 'STAT', 'EXE'):
            verifier_env.pop(f'CEC_SWAPS_S18_CORE_{leaf}_FD', None)
        folder = self.capture.call('s18-independent-payout-verifier',
            [self.roles['disclosure']['path'], 'verify', '--disclosure', path,
             '--profile', ROOT / 'native/profile', '--native-helper', self.roles['helper']['path'],
             '--genesis', ROOT / 'native/engine-genesis.json',
             '--genesis-sha256', sha(ROOT / 'native/engine-genesis.json'), '--config-hash', config,
             '--blocks', ROOT / 'history', '--height', str(height),
             '--local-authorization', ROOT / 'native/pndr-local-authorization.json', '--swaps-s18-local'],
            verifier_env,
            timeout=max(.001, (self.capture.deadline_ns - time.monotonic_ns()) / 1e9))
        verified = read(folder / 'stdout')
        need(verified['status'] == 'AUTHENTICATED_RECEIPT'
             and verified['transaction_id'] == claim_tx and verified['output_index'] == 0
             and verified['atomic_amount'] == '40' and verified['origin'] == 'swap_claim',
             'S18_INDEPENDENT_ORIGINAL_PAYOUT_RECEIPT')
        save(ROOT / 'receipt-verification.json', dict(status='PASS', selector=selector,
            selected_receipt_sha256=sha(path), explicit_preview_digest_hex=digest,
            compiled_wallet_cli=self.roles['wallet_cli'], independent_verifier=self.roles['disclosure'],
            checked_height=height, verifier_result=verified, historical_selected_output=True))

    def execute(self):
        execution_authority()
        if self.continuation_selection is not None \
                and self.continuation_selection['schema'] in PRIMARY_SCHEMAS | {R3_FUNDED_SCHEMA}:
            return self.execute_funded_primary()
        global EXECUTION_NAMESPACE
        self.enroll_parent()
        success = False
        try:
            self.execution_namespace = namespaces.SharedNamespace()
            EXECUTION_NAMESPACE = self.execution_namespace
            self.clock(resume=self.continuation_selection is not None)
            self.prepare_hold_channel()
            if self.history_captured:
                self.start_recovery_history(self.history_captured)
            continued_stage = self.continuation_selection['stage'] if self.continuation_selection else None
            retained_stages = ('owner-protection', 'owner-contacts', 'initial-snapshot', 'dpos-preparation')
            continued = continued_stage in ('owner-initialization', *retained_stages)
            if continued_stage == 'owner-initialization':
                need(self.history_captured >= 11, 'S18_REUSE_COMPLETED_EPOCH_GATES')
                # Original owner-zero enrollment needs only its authenticated
                # retained H1 view and original custody. Resolve this exact
                # local continuation before another native/Core startup.
                self.timed('original_owner_enrollment_continuation', lambda: phase(
                    self.capture, self.roles, 'continue-create', 1))
                phase(self.capture, self.roles, 'prepare-retention', 1)
            if continued_stage in retained_stages:
                self.timed('original_stopped_service_restore', lambda: phase(
                    self.capture, self.roles, 'restore-retained-services', 1))
                self.service_state_active = True
            self.timed('native_startup', lambda: self.lifecycle('s18-native-start', 'start',
                deadline_ns=self.capture.deadline_ns))
            for label, height in (('one_block', 1), ('one_epoch', 5), ('two_epochs', 10)):
                self.timed('gate_' + label, lambda h=height: self.until(self.height,
                    lambda at: at >= h, 'S18_NATIVE_' + label.upper(), seconds=240))
                print(json.dumps(dict(stage=label, status='PASS', height=self.height(), epoch_blocks=5)), flush=True)
            self.until(self.height, lambda at: at >= 11, 'S18_INITIAL_SIGNED_SUCCESSOR', seconds=60)
            self.history(11)
            self.start_recovery_history(11)
            btc = module('s18_local_core', C / 'scripts/cec-swap-btc-s18-local.py')
            with btc.LocalCore(execution_namespace=self.execution_namespace) as self.core:
                setup = self.timed('bitcoin_original_setup' if self.core.validated_setup else 'bitcoin_fresh_setup',
                    lambda: self.core.validated_setup if self.core.validated_setup is not None else self.core.preflight())
                if not continued:
                    self.timed('owner_initialization', lambda: self.step('create', 1))
                    self.step('prepare-retention', 1)
                if continued_stage not in retained_stages:
                    self.service_state_active = True
                    self.step('service-bootstrap', 1)
                self.timed('provider_startup', self.start_providers)
                if continued_stage not in ('owner-contacts', 'initial-snapshot', 'dpos-preparation'):
                    self.timed('protected_owner_readback', lambda: self.step('protect', 1))
                if continued_stage not in ('initial-snapshot', 'dpos-preparation'):
                    self.timed('explicit_current_contacts', lambda: self.step('contacts', 1))
                if continued_stage == 'dpos-preparation':
                    initial = [read(ROOT / f's18-initial-reopened-owner-{n}-snapshot.json') for n in range(3)]
                else:
                    initial = self.timed('initial_same_cut_wallets', lambda: self.snapshot('initial'))
                need([int(row['balances'].get('00' * 32, 0)) for row in initial] == [1000, 30, 70],
                     'S18_PROSPECTIVE_ACTOR_STOCK')
                if continued_stage != 'dpos-preparation':
                    self.step('genesis-inputs', initial[0]['height'])
                    self.step('native-context')
                    self.timed('bilateral_terms_approval', lambda: self.negotiate(setup))
                    # DPoS preparation owns separate protected validator3 fee stock.
                    self.close_resident(1, 'bob-dpos-preparation-stop')
                    self.close_resident(2, 'carol-dpos-preparation-stop')
                    owners = read(ROOT / 'owners.json')
                    exact(ROOT / 'requests/dpos-approval.json', base.encoded(dict(
                        schema='cec-swaps-s18-dpos-approval-v1', owner='validator3',
                        owner_hex=owners['validator3'], approve=True, fee_per_action=1, exit_atoms=1)))
                self.timed('independent_dpos_adopt', lambda: self.step('dpos-prepare', release=True))
                adoption = read(ROOT / 'dpos-adoption.json')
                sync_height = adoption['sync_height']
                need(adoption['schema'] == 'cec-swaps-s18-adoption-v1'
                     and type(sync_height) is int
                     and sync_height == adoption['checkpoint_height'] + 1,
                     'S18_ORIGINAL_ADOPTION_SIGNED_SUCCESSOR')
                # The Adopt committed while its managed owner was running.
                # Publish the newly required signed suffix before the next
                # owner opens and replays it; a tip alone supplies no history.
                self.timed('independent_dpos_exit_prepare', lambda: self.step(
                    'dpos-prepare-exit', sync_height, release=True))
                self.open_resident(2, money=True)
                self.open_resident(1, money=True)
                self.require_tail('native_fund_handover')
                approvals = read(ROOT / 'negotiation.json')['approvals']
                funding = self.timed('original_fund_across_real_handover',
                    lambda: self.fund_across_handover(approvals['carol']))
                trade, fund_tx = funding['trade_id_hex'], funding['transaction_id_hex']
                self.included(fund_tx)
                self.intake(1, 'funded-bob')
                self.intake(2, 'funded-carol')
                imported = self.swap(1, 'native-import', dict(op='import_escrow',
                    approval_id_hex=approvals['bob'], funder_root_hex=self.root_id(2),
                    funding_tx_hex=fund_tx, frame_b64=''))
                need(imported['trade_id_hex'] == trade, 'S18_ORIGINAL_BILATERAL_ESCROW')
                self.require_tail('bitcoin_fund')
                funded = self.timed('bitcoin_fund', lambda: self.transact_bitcoin('external-fund', 1, trade,
                    dict(kind='Fund', inputs=[setup['coins']['bob_funding']],
                        change_script=setup['actors']['bob']['script'], fee_sats=1000)))
                self.external('carol-track-funding', 2, trade,
                    dict(operation='track_funding', transaction_id_hex=funded['transaction_id_hex']))
                self.finish_funded(setup, initial, trade, fund_tx)
                success = True
        finally:
            self.shutdown(success)
        if success:
            self.timed('one_independent_final_replay', lambda: self.final_adapter('s18_final_join').verify(self))

    def execute_funded_primary(self):
        """Resume only the captured originals; neither Fund path is reachable."""
        execution_authority()
        global EXECUTION_NAMESPACE
        restored = self.continuation_selection['schema'] == R3_FUNDED_SCHEMA
        recovering = restored or self.continuation_selection['schema'] == 'cec-swaps-s18-recovery-continuation-v1'
        self.enroll_parent()
        success = False
        try:
            self.execution_namespace = namespaces.SharedNamespace()
            EXECUTION_NAMESPACE = self.execution_namespace
            self.clock(resume=True)
            if self.history_captured:
                self.start_recovery_history(self.history_captured)
            self.timed('original_stopped_service_restore', lambda: phase(
                self.capture, self.roles, 'restore-retained-services', 1))
            self.service_state_active = True
            self.timed('native_original_restart', lambda: self.lifecycle('s18-native-start', 'start',
                deadline_ns=self.capture.deadline_ns))
            if ROOT == roots.R3 and self.continuation_selection.get('native_candidate') is not None:
                self.observe_native_candidate_start()
            btc = module('s18_same_original_core', C / 'scripts/cec-swap-btc-s18-local.py')
            with btc.LocalCore(execution_namespace=self.execution_namespace) as self.core:
                need(self.core.validated_setup is not None, 'S18_FUNDED_ORIGINAL_CORE_REQUIRED_NO_PREFLIGHT')
                setup = self.core.validated_setup
                self.timed('provider_original_restart', self.start_providers)
                context = (self.continuation_selection if restored else
                    renewal.primary_context(ROOT, admission=False)['authorization'])
                fund_tx, external_tx = context['native_fund_transaction'], context['bitcoin_fund_transaction']
                exit_tx = read(ROOT / 'dpos-submitted.json')['result']['transaction']
                collecting = restored and self.continuation_selection.get('terminal_observations') is not None
                for label, tx in (('original_fund', fund_tx), ('original_exit', exit_tx)):
                    self.timed('reconcile_' + label, lambda tx=tx: self.until(
                        lambda: self.api(3, 'get_payment_status', tx_id_hex=tx),
                        lambda row, tx=tx: row.get('status') == 'CHECKPOINTED' and (not collecting or
                            row.get('tx_id_hex') == tx and 'last_error' in row and row['last_error'] is None
                            and type(row.get('checkpoint_height')) is int and row['checkpoint_height'] > 0),
                        'S18_FUNDED_QUERY_EXACT_ORIGINAL', seconds=120))
                trade = self.continuation_selection['trade_id_hex']
                prefix = f"primary-{self.continuation_selection['sequence']:02}-"
                initial = [read(ROOT / f's18-initial-reopened-owner-{n}-snapshot.json') for n in range(3)]
                if collecting:
                    self.final_selection_sha256 = sha(ROOT / 'recovery-inputs/final-selection.json')
                    self.prepare_recovery_view(self.continuation_selection)
                    claim_tx = self.continuation_selection['native_settlement']['transaction_id_hex']
                    onward = read(ROOT / self.continuation_selection['completed_payout']['onward_result'])
                    for transaction in (claim_tx, onward['transaction']):
                        self.until(lambda tx=transaction:self.api(3,'get_payment_status',tx_id_hex=tx),
                            lambda row:row.get('status')=='CHECKPOINTED' and row.get('tx_id_hex')==transaction
                                and 'last_error' in row and row['last_error'] is None
                                and type(row.get('checkpoint_height')) is int and row['checkpoint_height']>0
                                and (transaction != claim_tx or row['checkpoint_height'] ==
                                     self.continuation_selection['native_settlement']['checkpoint_height']), 'S18_COLLECTION_ORIGINAL_NATIVE_CHECKPOINT', seconds=120)
                    observations = {actor:read(ROOT / name)['outcome']['result']['response']['swap']
                                    for actor,name in self.continuation_selection['terminal_observations'].items()}
                    self.collect_financial_tail(setup, initial, trade, fund_tx, claim_tx, onward, observations)
                else:
                    self.execute_funded_owner_tail(setup, context, fund_tx, external_tx, trade, prefix, initial, restored, recovering)
                success = True
        finally:
            self.shutdown(success)
        if success:
            self.timed('one_independent_final_replay', lambda: self.final_adapter('s18_final_join').verify(self))

    def execute_funded_owner_tail(self, setup, context, fund_tx, external_tx, trade, prefix, initial, restored, recovering):
        self.open_resident(2, money=True)
        if not recovering:
            self.open_resident(1)
        response = self.resident(2, prefix + 'native-fund-query', 'query',
            original_label='native-fund')['response']
        operation = (response.get('contact_payment') or {}).get('operation') or {}
        need(response.get('status') == 'observed' and operation.get('transaction_id_hex') == fund_tx,
             'S18_FUNDED_OWNING_ORIGINAL_IDENTITY')
        # A stopped regtest tip can exceed the unchanged 300-second
        # freshness guard. Advance the SAME Core chain with real
        # blocks; never adjust mocktime, Terms or confirmation rules.
        self.timed('refresh_original_core_tip', lambda: self.core.mine(2))
        checked = self.external(prefix + 'external-fund-delivery', 2 if recovering else 1, trade,
            dict(operation='verify_delivery', transaction_id_hex=external_tx, action='Fund'))
        need(checked.get('checked_delivery') is not None, 'S18_FUNDED_EXTERNAL_ORIGINAL_DELIVERY')
        if not recovering and not (ROOT / 'checkpoints/native-capture-selection.json').exists():
            self.intake(1, prefix + 'funded-bob')
        if restored:
            if self.continuation_selection['stage'] == R3_ACCEPTED_NATIVE_STAGE:
                claim_tx = self.timed('same_original_native_claim_reconciliation', self.resume_accepted_native_claim)
                if self.continuation_selection.get('completed_payout') is not None:
                    onward = self.reconcile_completed_payout()
                    self.finish(setup, initial, trade, fund_tx, claim_tx, onward)
                else:
                    self.finish_settled_native_claim(setup, initial, trade, fund_tx, claim_tx)
            else:
                self.timed('reopen_original_restored_owner', self.resume_restored_primary)
                self.finish_recovered(setup, initial, trade, fund_tx)
        elif recovering:
            self.require_tail('saved_material_recovery')
            self.timed('saved_material_source_denied_recovery', self.resume_captured_recovery)
            self.finish_recovered(setup, initial, trade, fund_tx)
        else:
            self.finish_funded(setup, initial, trade, fund_tx)

    def finish_funded(self, setup, initial, trade, fund_tx):
        self.require_tail('saved_material_recovery')
        self.timed('saved_material_source_denied_recovery', lambda: self.recover_original(trade))
        self.finish_recovered(setup, initial, trade, fund_tx)

    def resume_restored_primary(self):
        """The original FENCE/relocation have completed; only reopen and ready."""
        need(self.continuation_selection['schema'] == R3_FUNDED_SCHEMA,
             'S18_R3_RESTORED_PRIMARY_ONLY')
        self.final_selection_sha256 = sha(ROOT / 'recovery-inputs/final-selection.json')
        self.prepare_recovery_view(self.continuation_selection)
        self.open_resident(1, money=True, wrapper=self.recovery_view.wrapper)
        # A stopped interval can age the cached native tip beyond the normal
        # freshness bound. Capture a newly signed successor before readiness,
        # including when readiness can return immediately without more DATA.
        target = self.height() + 1
        self.until(self.height, lambda height: height > target, 'S18_RESTORED_FRESH_SIGNED_SUCCESSOR', seconds=240)
        self.history(target)
        self.financial_ready(self.capture.deadline_ns / 1e9)
        sequence = self.continuation_selection['sequence']
        ready_path = ROOT / (f'recovery-protection-ready-{sequence:04}.json' if sequence >= 24
                            else 'recovery-protection-ready.json')
        save(ready_path, dict(schema='cec-swaps-s18-protective-ready-v1',
            activation_sha256=sha(ROOT / 'recovery-view/public-root/native-activation-complete.json'),
            independent_swap_expectation_sha256=sha(ROOT / 'checkpoints/swap-intended.json'),
            independently_selected_receipt_sha256=sha(ROOT / 'checkpoints/latest-swap-receipt.json'),
            final_selection_sha256=self.final_selection_sha256, actual_open_resident=True,
            checked_monotonic_ns=time.monotonic_ns(), native_height=self.height(),
            **(dict(continuation_sequence=sequence, continuation_selection_sha256=self.continuation_sha256,
                original_parent_sha256=sha(ROOT / 'controller-parent.json')) if sequence >= 24 else {})))

    def original_native_claim_query(self, label, deadline_ns=None):
        original = self.continuation_selection['native_claim']
        end = min(self.capture.deadline_ns, deadline_ns if deadline_ns is not None else
                  time.monotonic_ns() + int(self.plan['proof_timeout_seconds'] * 10**9))
        attempts = 0
        def current():
            nonlocal attempts
            attempts += 1
            result = self.resident(1, label if attempts == 1 else f'{label}-busy-{attempts-1}',
                'query', original_label=original['original_label'])
            response = result['response']
            need(result['local_request_id'] == original['local_request_id']
                 and result['command_request_sha256'] == original['command_request_sha256']
                 and response.get('command_id') == original['command_id_hex'],
                 'S18_R3_FRESH_OWNING_SAME_NATIVE_ORIGINAL')
            self.check_native_candidate(response)
            if response.get('status') == 'deferred' and response.get('error_code') == 'TRANSPORT_BUSY':
                return None  # Busy DATA earns no approval and schedules no work.
            need(response.get('status') == 'observed' and response.get('error_code') is None,
                 'S18_R3_FRESH_OWNING_SAME_NATIVE_ORIGINAL')
            need(time.monotonic_ns() < end, 'S18_R3_ORIGINAL_QUERY_DEADLINE')
            return response
        left = (end - time.monotonic_ns()) / 1e9
        need(left > 0, 'S18_R3_ORIGINAL_QUERY_DEADLINE')
        return self.until(current, lambda row: row is not None, 'S18_R3_SAME_NATIVE_BUSY_QUERY', seconds=left)

    def resident_receipt_ref(self, owner):
        number = self.residents[owner]['sequence'] - 1
        path = ROOT / f'resident-{owner}/results/{number:06}.json'
        return dict(path=str(path.relative_to(ROOT)), sha256=sha(path))

    def check_native_candidate(self, response):
        operation = (response.get('contact_payment') or {}).get('operation') or {}
        transaction = (response.get('swap') or {}).get('transaction_id_hex') or operation.get('transaction_id_hex')
        candidate = self.continuation_selection.get('native_candidate')
        need(candidate is None or all(tx is None or tx == candidate['transaction_id_hex'] for tx in (
             (response.get('swap') or {}).get('transaction_id_hex'), operation.get('transaction_id_hex'))),
             'S18_R3_RETAINED_NATIVE_CANDIDATE_CHANGED')
        return transaction

    def native_status_observation(self, transaction, phase, exclusive=False):
        selected = self.continuation_selection
        candidate = selected.get('native_candidate')
        need(candidate is None or transaction == candidate['transaction_id_hex'],
             'S18_R3_RETAINED_NATIVE_CANDIDATE_CHANGED')
        path = ROOT / f"native-claim-node-status-{selected['sequence']:04}.jsonl"
        if exclusive:
            need(not os.path.lexists(path), 'S18_R3_NATIVE_STATUS_NO_CLOBBER')
        row = dict(schema='cec-swaps-s18-native-status-observation-v1', root=str(ROOT),
            sequence=selected['sequence'], phase=phase, transaction_id_hex=transaction, node_index=1,
            selection_sha256=self.continuation_sha256, original_parent_sha256=selected['parent_sha256'],
            original_window_sha256=selected['window_sha256'], scheduling_window=selected.get('scheduling_window'),
            original_command_id=selected['native_claim']['command_id_hex'],
            original_request_sha256=selected['native_claim']['command_request_sha256'],
            source_result=(dict(path=candidate['source_result'],sha256=selected['retained'][candidate['source_result']])
                           if candidate is not None else None),
            started_monotonic_ns=time.monotonic_ns())
        try:
            observed = self.run.public_request(self.run.manifest['validators'][1]['api_address'],
                dict(operation='get_payment_status', tx_id_hex=transaction), timeout=5, return_envelope=True)
            row['response'] = observed
            return observed
        except BaseException as error:
            row['api_error_class'] = type(error).__name__
            raise
        finally:
            row['finished_monotonic_ns'] = time.monotonic_ns()
            flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_EXCL if exclusive else os.O_APPEND)
            descriptor = os.open(path, flags, 0o600)
            with os.fdopen(descriptor, 'ab') as output:
                info = os.fstat(output.fileno())
                need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                     and stat.S_IMODE(info.st_mode) == 0o600, 'S18_R3_PRIVATE_NATIVE_STATUS_FILE')
                output.write(base.encoded(row) + b'\n');output.flush();os.fsync(output.fileno())

    def observe_native_candidate_start(self):
        candidate = self.continuation_selection['native_candidate']
        # The normal public API owns its unchanged five-second read timeout.
        # This DATA observation cannot select a financial operation or settle it.
        return self.native_status_observation(candidate['transaction_id_hex'], 'startup-before-owner-open', exclusive=True)

    def settled_native_claim(self, response):
        transaction = self.check_native_candidate(response)
        if transaction is None:
            return None
        need(type(transaction) is str and len(transaction) == 64
             and all(c in '0123456789abcdef' for c in transaction), 'S18_R3_ORIGINAL_NATIVE_TRANSACTION')
        envelope = self.native_status_observation(transaction, 'owning-original-query')
        if type(envelope) is not dict or envelope.get('ok') is not True or envelope.get('code') is not None \
                or type(envelope.get('data')) is not dict:
            return None  # Preserve the raw refusal; it establishes no settlement.
        observed = envelope['data']
        if observed.get('status') != 'CHECKPOINTED':
            return None
        need(type(observed.get('checkpoint_height')) is int and observed['checkpoint_height'] > 0
             and observed.get('tx_id_hex') == transaction and 'last_error' in observed
             and observed['last_error'] is None, 'S18_R3_ORIGINAL_NATIVE_CHECKPOINT')
        return dict(transaction_id_hex=transaction, observation=observed)

    def resume_accepted_native_claim(self):
        """Cold-open paused, query the accepted original, then resume only it."""
        selected = self.continuation_selection
        need(selected['stage'] == R3_ACCEPTED_NATIVE_STAGE, 'S18_R3_ACCEPTED_NATIVE_ONLY')
        sequence = selected['sequence'];prefix = f'primary-{sequence:02}-'
        target = self.height() + 1
        self.until(self.height, lambda height: height > target, 'S18_ACCEPTED_NATIVE_SIGNED_SUCCESSOR', seconds=240)
        self.history(target);self.start_recovery_history(self.history_captured)
        self.final_selection_sha256 = sha(ROOT / 'recovery-inputs/final-selection.json')
        self.prepare_recovery_view(selected)
        self.open_resident(1, money=True, wrapper=self.recovery_view.wrapper, paused_start=True)
        ready_path = ROOT / f"resident-1/ready-{self.residents[1]['sequence']:06}.json"
        status = self.resident(1, prefix + 'accepted-native-paused-status', 'status')['response']
        need(status['status'] == 'observed' and status['payload']['paused'] is True,
             'S18_R3_ACCEPTED_NATIVE_ACTUALLY_PAUSED')
        paused_status = self.resident_receipt_ref(1)
        query_deadline_ns = min(self.capture.deadline_ns, time.monotonic_ns()
            + int(self.plan['proof_timeout_seconds'] * 10**9))
        response = self.original_native_claim_query(prefix + 'accepted-native-first-query', query_deadline_ns)
        original_query = self.resident_receipt_ref(1)
        settled_query = original_query
        settled = self.settled_native_claim(response)
        settled_cursor = selected.get('native_settlement')
        if settled_cursor is not None:
            need(settled is not None and settled['transaction_id_hex'] == settled_cursor['transaction_id_hex']
                 and settled['observation']['checkpoint_height'] == settled_cursor['checkpoint_height'],
                 'S18_R3_FRESH_SETTLED_ORIGINAL_REQUIRED')
        audit = dict(schema='cec-swaps-s18-native-claim-reconciliation-v1', root=str(ROOT), sequence=sequence,
            original_command_id=selected['native_claim']['command_id_hex'],
            original_request_sha256=selected['native_claim']['command_request_sha256'],
            prior_cleanup=selected['cleanup_reconciliation']['prior_cleanup'],
            actual_current_ready=dict(path=str(ready_path.relative_to(ROOT)), sha256=sha(ready_path)),
            actual_paused_status=paused_status, actual_same_original_query=original_query)
        if settled is not None:
            audit['node_checkpointed'] = settled
        # Pause is durable. Restore ordinary policy even if the original was
        # already settled; Resume alone queues no financial operation.
        resumed = self.resident(1, prefix + 'accepted-native-resume', 'resume',
            original_label=selected['native_claim']['original_label'], approve=True)['response']
        need(resumed['status'] in ('accepted', 'observed') and resumed['error_code'] is None,
             'S18_R3_NORMAL_ORIGINAL_RESUME')
        audit['actual_normal_resume'] = self.resident_receipt_ref(1)
        status_polls = 0
        def unpaused():
            nonlocal status_polls
            status_polls += 1
            active = self.resident(1, prefix + f'accepted-native-unpaused-status-{status_polls}', 'status')['response']
            need(active['status'] == 'observed' and active['error_code'] is None
                 and type(active.get('payload')) is dict and type(active['payload'].get('paused')) is bool,
                 'S18_R3_ORIGINAL_POLICY_STATUS')
            return active if active['payload']['paused'] is False else None
        self.until(unpaused, lambda row: row is not None, 'S18_R3_ORIGINAL_POLICY_UNPAUSED', seconds=120)
        audit['actual_unpaused_status'] = self.resident_receipt_ref(1)
        if settled is None:
            with self.ready_lock:
                self.financial_ready(self.capture.deadline_ns / 1e9)
                self.start_recovery_history(self.history_captured)
            continued = self.resident(1, prefix + 'accepted-native-continue', 'continue_swap',
                original_label=selected['native_claim']['original_label'], approve=True)['response']
            need(continued['status'] in ('accepted', 'observed', 'deferred')
                 and continued.get('command_id') in (None, selected['native_claim']['command_id_hex']),
                 'S18_R3_CONTINUE_SAME_NATIVE_ORIGINAL')
            audit['actual_original_continue'] = self.resident_receipt_ref(1)
            polls = 0
            def observed():
                nonlocal polls, settled_query
                polls += 1
                current = self.original_native_claim_query(prefix + f'accepted-native-query-{polls}', query_deadline_ns)
                settled_query = self.resident_receipt_ref(1)
                return self.settled_native_claim(current)
            settled = self.until(observed, lambda row: row is not None,
                'S18_R3_ORIGINAL_NATIVE_CLAIM_PENDING',
                seconds=max(.001, (query_deadline_ns-time.monotonic_ns()) / 1e9))
        self.included(settled['transaction_id_hex'])
        audit.update(actual_settled_query=settled_query, node_checkpointed=settled)
        save(ROOT / f'native-claim-reconciliation-{sequence:04}.json', audit)
        self.settled_original_native_claim = settled['transaction_id_hex']
        self.close_resident(1, prefix + 'accepted-native-settled-stop')
        self.open_resident(1, money=True, wrapper=self.recovery_view.wrapper)
        self.financial_ready(self.capture.deadline_ns / 1e9)
        self.start_recovery_history(self.history_captured)
        save(ROOT / f'recovery-protection-ready-{sequence:04}.json', dict(
            schema='cec-swaps-s18-protective-ready-v1',
            activation_sha256=sha(ROOT / 'recovery-view/public-root/native-activation-complete.json'),
            independent_swap_expectation_sha256=sha(ROOT / 'checkpoints/swap-intended.json'),
            independently_selected_receipt_sha256=sha(ROOT / 'checkpoints/latest-swap-receipt.json'),
            final_selection_sha256=self.final_selection_sha256, actual_open_resident=True,
            checked_monotonic_ns=time.monotonic_ns(), native_height=self.height(),
            continuation_sequence=sequence, continuation_selection_sha256=self.continuation_sha256,
            original_parent_sha256=sha(ROOT / 'controller-parent.json')))
        return settled['transaction_id_hex']

    def reconcile_completed_payout(self):
        selected = self.continuation_selection;completed = selected['completed_payout']
        original = read(ROOT / completed['onward_query'])['outcome']['result']
        serial = 0
        def observed():
            nonlocal serial
            serial += 1
            result = self.resident(1, f"primary-{selected['sequence']:02}-completed-onward-query-{serial}",
                'query', original_label='onward-confirm')
            response = result['response']
            need(result['local_request_id'] == completed['onward_command_id']
                 and result['command_request_sha256'] == original['command_request_sha256']
                 and response.get('command_id') == completed['onward_command_id'], 'S18_R3_FRESH_ORIGINAL_ONWARD')
            if response.get('status') == 'deferred' and response.get('error_code') == 'TRANSPORT_BUSY':
                return None
            operation = (response.get('contact_payment') or {}).get('operation') or {}
            need(response.get('status') == 'observed' and response.get('error_code') is None
                 and operation.get('transaction_id_hex') == completed['onward_transaction_id'],
                 'S18_R3_FRESH_SETTLED_ONWARD_REQUIRED')
            node = self.api(1, 'get_payment_status', tx_id_hex=completed['onward_transaction_id'])
            if node.get('status') != 'CHECKPOINTED':
                return None
            need(node.get('tx_id_hex') == completed['onward_transaction_id'] and 'last_error' in node
                 and node['last_error'] is None and type(node.get('checkpoint_height')) is int
                 and node['checkpoint_height'] > 0, 'S18_R3_FRESH_ONWARD_NODE_CHECKPOINT')
            return node
        self.until(observed, lambda row: row is not None, 'S18_R3_QUERY_COMPLETED_ONWARD',
            seconds=self.plan['proof_timeout_seconds'])
        self.included(completed['onward_transaction_id'])
        return read(ROOT / completed['onward_result'])

    def terminal_intake(self, n, label, transaction):
        # Both original senders retain their independently checked change. Bob's
        # forty-atom payout is now spent, so only its other owned output is free.
        initial = self.intake(n, label, terminal_discovery=True)
        need((initial.get('status') in ('accepted', 'observed') and initial.get('error_code') is None)
             or terminal_discovery_unanswered(initial),
             'S18_TERMINAL_INITIAL_DISCOVERY')
        target = self.history_through
        discovery_serial = 0
        discovery_end = min(self.capture.deadline_ns, time.monotonic_ns() + 1800 * 10**9)
        def remaining_discovery():
            left = (discovery_end - time.monotonic_ns()) / 1e9
            need(left > 0, 'S18_TERMINAL_DISCOVERY_PARENT')
            return left
        def complete_discovery():
            nonlocal discovery_serial
            discovery_serial += 1
            barrier_serial = 0
            def barrier():
                nonlocal barrier_serial
                barrier_serial += 1
                return self.resident(n, f'{label}-discovery-barrier-{discovery_serial}-{barrier_serial}', 'status')['response']
            # Status is Read. Wait behind inline work before minting another
            # ordinary Discover approval; its existing lifetime stays unchanged.
            self.until(barrier, lambda row: row.get('status') == 'observed' and row.get('error_code') is None,
                'S18_TERMINAL_DISCOVERY_READ_BARRIER', seconds=remaining_discovery())
            remaining_discovery()  # A late read cannot authorize a new ordinary dispatch.
            reply = self.resident(n, f'{label}-discovery-completion-{discovery_serial}', 'discover')['response']
            need(time.monotonic_ns() < discovery_end, 'S18_TERMINAL_DISCOVERY_PARENT')
            need((reply.get('status') in ('accepted', 'observed') and reply.get('error_code') is None)
                 or terminal_discovery_unanswered(reply),
                 'S18_TERMINAL_DISCOVERY_COMPLETION_REPLY')
            return reply
        # Sync may have queued new work while an older last_discovery was still
        # available. Consume at most that old reply, then observe the queued pass.
        if terminal_discovery_unanswered(initial):
            # A lost initial reply cannot tell whether an old completion was
            # consumed. Obtain a known admission/completion before that decision.
            initial = self.until(complete_discovery, lambda row: not terminal_discovery_unanswered(row),
                'S18_TERMINAL_DISCOVERY_INITIAL_PENDING', seconds=remaining_discovery())
        completion = complete_discovery() if initial['status'] == 'observed' else initial
        if completion['status'] != 'observed':
            self.until(complete_discovery, lambda row: row['status'] == 'observed',
                'S18_TERMINAL_DISCOVERY_COMPLETED', seconds=remaining_discovery())
        serial = 0
        def observed():
            nonlocal serial
            serial += 1
            response = self.resident(n, f'{label}-remaining-change-{serial}', 'spendability', transaction=transaction)['response']
            return response.get('received_spendability') if response.get('status') == 'observed' else None
        def eligible(row):
            return (type(row) is dict and row.get('included') is True
                and type(row.get('owned_output_count')) is int and row['owned_output_count'] == (2 if n == 1 else 1)
                and type(row.get('witness_verified_output_count')) is int and row['witness_verified_output_count'] == 1
                and type(row.get('verified_height')) is int and row['verified_height'] >= target
                and row.get('private_scan_height') == row['verified_height'])
        return self.until(observed, eligible, 'S18_TERMINAL_CURRENT_CHANGE_WITNESS', seconds=1800)

    def finish_recovered(self, setup, initial, trade, fund_tx):
        selected = self.continuation_selection
        prefix = f"primary-{selected['sequence']:02}-" if selected else ''
        # Financial readiness already captured the signed suffix. Publish all
        # of it before the normal external command refreshes its owning wallet;
        # an older finite server must not appear to rewind that retained DATA.
        self.start_recovery_history(self.history_captured)
        confirmed = (selected is not None and selected['schema'] == R3_FUNDED_SCHEMA
                     and selected['stage'] in R3_POST_BITCOIN_STAGES)
        if confirmed:
            self.reconcile_bitcoin_claim(trade)
        else:
            self.prepare_first_bitcoin_claim(setup, trade, selected, prefix)
        if confirmed and selected['stage'] == R3_MANUAL_DENIAL_STAGE:
            self.finish_native_claim(setup, initial, trade, fund_tx)
            return
        observation = (selected['bob_public_observation']['label'] if confirmed else 'bob-public-secret')
        if confirmed:
            result = Path(selected['bob_public_observation']['result'])
            need(self.residents[1]['sequence'] == int(result.stem) and not (ROOT / result).exists(),
                 'S18_R3_BOB_OBSERVATION_SEQUENCE_UNCHANGED')
        observed = self.timed('bob_independent_public_secret', lambda: self.external(observation, 1,
            trade, dict(operation='observe')))
        if confirmed:
            need(observed.get('trade_id_hex') == trade
                 and observed.get('observed_preimage_transaction_id_hex') == selected['bitcoin_claim']['transaction_id_hex'],
                 'S18_R3_ORIGINAL_PUBLIC_CLAIM_OBSERVATION')
            receipt = read(ROOT / result)
            request = ROOT / 'resident-1/inbox' / result.name
            need(receipt['schema'] == 'cec-swaps-s18-resident-result-v1' and receipt['owner'] == 1
                 and receipt['sequence'] == int(result.stem) and receipt['label'] == observation
                 and receipt['request_sha256'] == sha(request) and receipt['outcome']['ok'] is True
                 and receipt['outcome']['result']['response']['status'] == 'observed'
                 and receipt['outcome']['result']['response']['swap'] == observed,
                 'S18_R3_ACTUAL_PUBLIC_OBSERVATION_RECEIPT')
        self.finish_native_claim(setup, initial, trade, fund_tx)

    def reconcile_bitcoin_claim(self, trade):
        """Query the retained canonical attempt; no preparing or signing route."""
        selected = self.continuation_selection
        claim = selected['bitcoin_claim']
        terminal = read(ROOT / claim['terminal_result'])
        prefix = f"primary-{selected['sequence']:02}-"
        observed = self.external(prefix + 'confirmed-bitcoin-claim-query', 2, trade,
            dict(operation='query', attempt_id_hex=claim['attempt_id_hex']))
        need(observed.get('trade_id_hex') == trade and observed.get('backend') == 'bitcoin'
             and observed.get('attempt_ids_hex') == [claim['attempt_id_hex']]
             and observed.get('canonical_charge') == terminal['canonical_charge'],
             'S18_R3_ORIGINAL_BITCOIN_CLAIM_CANONICALITY')
        delivered = self.external(prefix + 'confirmed-bitcoin-claim-delivery', 2, trade,
            dict(operation='verify_delivery', transaction_id_hex=claim['transaction_id_hex'], action='Claim'))
        need(delivered.get('trade_id_hex') == trade and delivered.get('backend') == 'bitcoin'
             and delivered.get('checked_delivery') == terminal['checked_delivery'],
             'S18_R3_ORIGINAL_BITCOIN_CLAIM_DELIVERY')

    def prepare_first_bitcoin_claim(self, setup, trade, selected, prefix):
        retry = selected is not None and selected['schema'] == R3_FUNDED_SCHEMA and selected['sequence'] >= 24
        if retry:
            r3_claim_preparation_refusals(selected)
            # A History refusal can occur after adapter.prepare retained an
            # attempt. Only this current owning journal reconciliation proves
            # that a new request will not replace an accepted/unknown attempt.
            original = self.external(prefix + 'external-claim-before-prepare-status', 2, trade,
                dict(operation='status'))
            need(original.get('trade_id_hex') == trade and original.get('backend') == 'bitcoin'
                 and original.get('attempt_ids_hex') == [] and original.get('possibly_exposed') is False,
                 'S18_R3_ORIGINAL_EXTERNAL_ATTEMPT_RECONCILIATION_REQUIRED')
        self.require_tail('bitcoin_claim_observation', disclosure=True)
        self.timed('explicit_carol_bitcoin_claim', lambda: self.transact_bitcoin('external-claim',
            2, trade, dict(kind='Claim', fee_coin=setup['coins']['carol_claim_fee'], fee_sats=1000), secret=True,
            **(dict(prepare_label=prefix + 'external-claim-prepare') if retry else {})))

    def deny_first_native_claim(self, trade):
        before = self.resident(1, 'before-claim-activity', 'activity')
        for serial in range(3):
            self.resident(1, f'observation-only-status-{serial}', 'status')
        after = self.resident(1, 'after-status-activity', 'activity')
        need(before == after, 'S18_STATUS_HAS_NO_NEW_FINANCIAL_OPERATION')
        denied = self.swap(1, 'first-claim-denied', dict(op='protective_claim',
            command_id=self.command_id('first-claim-denied'), trade_id_hex=trade, fee=1), approve=False)
        self.close_resident(1, 'observation-only-bob-stop')
        reports = sorted(self.recovery_view.public_root.glob('s18-recovered-bob-stop*.json'),
            key=lambda p: p.stat().st_mtime_ns)
        need(reports, 'S18_ACTUAL_OBSERVATION_ACTOR_STOP_REPORT')
        report = read(reports[-1])
        need(report['proof_jobs_started'] == 0 and report['unfinished_workers'] == 0
             and report['terminal_error'] is None, 'S18_NO_AUTOMATIC_FIRST_CLAIM_PROOF')
        save(ROOT / 'manual-claim-refusal.json', dict(status='PASS', denied=denied,
            actor_stop_report=str(reports[-1].relative_to(ROOT)), actor_stop_report_sha256=sha(reports[-1]),
            activity_before=before, activity_after=after, monitor_enrolled=False))
        self.open_resident(1, money=True, wrapper=self.recovery_view.wrapper)

    def native_claim_readiness(self, prefix):
        """Converge current authority and Bob's owning view under one deadline."""
        serial = 0
        while True:
            need(time.monotonic_ns() < self.capture.deadline_ns, 'S18_NATIVE_CLAIM_CURRENT_PARENT')
            with self.ready_lock:
                self.financial_ready(self.capture.deadline_ns / 1e9)
                self.start_recovery_history(self.history_captured)
            target = self.history_captured
            discovered = self.resident(1, f'{prefix}native-claim-discover-{serial}', 'discover')['response']
            need(discovered['status'] in ('accepted', 'observed'), 'S18_NATIVE_CLAIM_DISCOVERY_REFUSED')
            polls = 0
            def observed():
                nonlocal polls
                polls += 1
                response = self.resident(1, f'{prefix}native-claim-history-{serial}-{polls}', 'status')['response']
                return response.get('payload') if response.get('status') == 'observed' else None
            def current(row):
                return (type(row) is dict and type(row.get('verified_height')) is int
                    and row['verified_height'] >= target
                    and row.get('private_scan_height') == row['verified_height']
                    and row.get('pending_commands') == 0 and row.get('paused') is False
                    and row.get('seed_only_guard') is False and row.get('contradiction_guard') is False)
            self.until(observed, current, 'S18_NATIVE_CLAIM_OWNING_HISTORY', seconds=1800)
            statuses = [self.fee_control(node, 'status') for node in self.run.manifest['validators']]
            if all(row['financial_ready'] and row['consensus_ready'] for row in statuses):
                return
            # A slow first catch-up can cross E5. Reuse the checked prefix and
            # reestablish only current authority/history; never reopen or sign.
            serial += 1

    def finish_native_claim(self, setup, initial, trade, fund_tx):
        selected = self.continuation_selection
        completed = (selected is not None and selected['schema'] == R3_FUNDED_SCHEMA
                     and selected['stage'] == R3_MANUAL_DENIAL_STAGE)
        if not completed:
            self.deny_first_native_claim(trade)
        prefix = f"primary-{selected['sequence']:02}-" if selected else ''
        self.native_claim_readiness(prefix)
        protective = (selected is not None and selected['schema'] == R3_FUNDED_SCHEMA
                      and selected['stage'] in R3_POST_BITCOIN_STAGES)
        self.require_tail('native_claim_intake', **(dict(protective=True) if protective else {}))
        reviewed = self.swap(1, 'fresh-first-claim-review', dict(op='status', trade_id_hex=trade))
        need(reviewed['trade_id_hex'] == trade
             and reviewed['consumed_by_transaction_id_hex'] is None,
             'S18_CURRENT_ORIGINAL_CLAIM_REVIEW')
        terms = read(ROOT / 'trade.json')
        exact(ROOT / 'requests/native-claim-review.json', base.encoded(dict(
            schema='cec-swaps-s18-first-claim-review-v1', owner='bob', restored=True,
            native_destination=terms['terms']['beneficiaries']['native_claim'],
            whole_native_atoms=40, independent_fee_atoms=1, trade_id_hex=trade,
            terms_digest_hex=terms['terms_digest'], timing=terms['terms']['timing'],
            current_original=reviewed, approval=True, automatic_monitor=False,
            reviewed_monotonic_ns=time.monotonic_ns(),
            command_id=self.command_id('native-claim'))))
        claimed = self.timed('fresh_explicit_first_native_claim', lambda: self.swap(1, 'native-claim',
            dict(op='protective_claim', command_id=self.command_id('native-claim'),
                trade_id_hex=trade, fee=1), financial=True))
        claim_tx = claimed['transaction_id_hex']
        self.finish_settled_native_claim(setup, initial, trade, fund_tx, claim_tx)

    def finish_settled_native_claim(self, setup, initial, trade, fund_tx, claim_tx):
        need(self.continuation_selection is None or self.continuation_selection.get('completed_payout') is None,
             'S18_R3_COMPLETED_PAYOUT_NO_NEW_MONEY')
        self.included(claim_tx)
        selected = self.continuation_selection
        intake_label = (f"primary-{selected['sequence']:02}-claim-payout-bob"
                        if selected is not None and selected['schema'] == R3_FUNDED_SCHEMA else 'claim-payout-bob')
        self.intake(1, intake_label, claim_tx)
        self.timed('selected_receipt_and_independent_verifier', lambda: self.export_payout_receipt(claim_tx))
        self.require_tail('receipt_onward_intake')
        self.open_resident(0, money=True)
        onward = self.timed('exact_payout_only_onward', self.transfer_payout)
        self.intake(0, 'onward-alice', onward['transaction'])
        self.intake(1, 'onward-bob')
        self.finish(setup, initial, trade, fund_tx, claim_tx, onward)

    def final_adapter(self, name):
        if self.continuation_selection is None or self.continuation_selection['schema'] == R3_FUNDED_SCHEMA:
            return module(name, C / 'scripts/swaps_s18_final.py')
        store, build = continuation_artifact(self.continuation_selection)
        return base.module(name, C / 'scripts/swaps_s18_final.py',
            immutable=store.object(build['roles']['final']['sha256']))

    def finish(self, setup, initial, trade, fund_tx, claim_tx, onward):
        observations = {}
        selected = self.continuation_selection
        prefix = (f"primary-{selected['sequence']:02}-" if selected is not None
                  and selected['schema'] == R3_FUNDED_SCHEMA else '')
        self.core.mine(2)  # Fresh genuine blocks on the same original Core chain.
        for n, actor in ((1, 'bob'), (2, 'carol')):
            owned = self.terminal_intake(n, prefix + 'terminal-' + actor, claim_tx if n == 1 else fund_tx)
            floor = owned['verified_height']
            need(type(floor) is int and floor > 0, 'S18_TERMINAL_ACTUAL_OWNER_FLOOR')
            successor = max(self.current_cut() + 1, floor + 1)
            self.until(self.height, lambda height: height > successor, 'S18_TERMINAL_PUBLIC_SIGNED_SUCCESSOR', seconds=240)
            self.history(successor)
            self.start_recovery_history(successor)
            need(self.history_through > floor, 'S18_TERMINAL_PUBLIC_SUCCESSOR_AVAILABLE')
            # No wallet refresh here: NativeAbort owns replay of the successor
            # above its still-current owning floor under the normal history guard.
            observed = self.external(prefix + 'terminal-external-' + actor, n, trade, dict(operation='abort'))
            backing = observed.get('abort_observation') or {}
            need(backing.get('decision') == 'native_resolved'
                 and backing.get('native_funding_transaction_id_hex') == fund_tx
                 and backing.get('native_consumed_by_transaction_id_hex') == claim_tx,
                 'S18_ACTUAL_TERMINAL_ORIGINAL_RESOLUTION')
            observations[actor] = observed
        for n in list(self.residents):
            self.close_resident(n, 'final-financial-owner-stop')
        self.collect_financial_tail(setup, initial, trade, fund_tx, claim_tx, onward, observations)

    def collect_financial_tail(self, setup, initial, trade, fund_tx, claim_tx, onward, observations):
        need(not self.residents, 'S18_FINANCIAL_COLLECTION_OWNERS_STOPPED')
        if not (self.continuation_selection or {}).get('captured_financial'):
            self.capture_financial(2, 'native-fund', self.command_id('native-fund'), fund_tx)
            self.capture_financial(1, 'native-claim', self.command_id('native-claim'), claim_tx)
        # The retained Exit must be visible to the owning staking Sync. Select
        # a genuine current target and publish its signed successor first.
        target = self.height()
        self.until(self.height, lambda height: height > target + 1, 'S18_DPOS_CAPTURE_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(self.history_captured)
        self.step('dpos-capture', target, release=True)
        self.require_tail('final_replay_accounting')
        final = self.timed('final_same_cut_cold_wallets', lambda: self.snapshot('final'))
        cut = final[0]['height']
        self.step('onward-inputs', cut, wrapper=self.recovery_view.wrapper,
            CEC_SWAPS_S18_FINAL_SELECTION_SHA256=self.final_selection_sha256)
        need([int(row['balances'].get('00' * 32, 0)) for row in final] == [1039, 29, 29],
             'S18_FINAL_ORDINARY_BALANCES')
        self.history(cut + 1)
        initial_paths = [ROOT / f's18-initial-reopened-owner-{n}-snapshot.json' for n in range(3)]
        final_paths = [ROOT / f's18-final-reopened-owner-{n}-snapshot.json' if n != 1 else
                       ROOT / 'recovery-results/s18-final-reopened-owner-1-snapshot.json' for n in range(3)]
        self.final_adapter('s18_collect_final').collect(
            self, setup, trade, fund_tx, claim_tx, onward, initial_paths, final_paths,
            observations=observations)

    def shutdown(self, success):
        # Cleanup uses its original reserve. It grants no new financial work.
        self.stopping.set()
        cleanup_deadline = max(self.total_deadline_ns, time.monotonic_ns() + 300 * 10**9)
        self.capture.deadline_ns = cleanup_deadline
        self.recovery_deadline_ns = cleanup_deadline
        errors = []
        try:
            if not (ROOT / 'service-retention/s18-plan.json').is_file() \
                    and time.monotonic_ns() < self.work_deadline_ns \
                    and (ROOT / 'contacts-result.json').is_file() and self.provider is not None \
                    and self.provider.poll() is None:
                if 0 not in self.residents:
                    self.open_resident(0)
                self.resident(0, 'cleanup-retention-recipient', 'prepare_retention', approve=True)
        except BaseException as problem:
            errors.append('RETENTION_PREPARE_' + type(problem).__name__)
        for n in list(self.residents):
            try:
                self.close_resident(n, 'orderly-cleanup-stop')
            except BaseException as problem:
                errors.append('OWNER_' + str(n) + '_' + type(problem).__name__)
        self.stop_clock.set()
        if self.clock_thread:
            self.clock_thread.join(timeout=2)
        stopped = []
        for capture in (self.capture, *self.owner_captures):
            try:
                stopped.extend(capture.stop())
            except BaseException as problem:
                errors.append('CAPTURE_' + type(problem).__name__)
        native_stopped = False
        try:
            # The maintained stop owns its process identities and finite waits.
            # An expired admission parent cannot suppress signer-safe cleanup.
            self.lifecycle('s18-native-stop', 'stop')
            native_stopped = True
        except BaseException as problem:
            errors.append('NATIVE_' + type(problem).__name__)
        # The actual source bytes live on tmpfs. Preserve encrypted service
        # state before this namespace is permitted to exit.
        if self.service_state_active:
            try:
                self.timed('stopped_service_encrypted_retention', lambda: phase(
                    self.capture, self.roles, 'retain-services', 1))
            except BaseException as problem:
                errors.append('RETENTION_' + type(problem).__name__)
                save(ROOT / 'retention-pending.json', dict(status='BLOCKED',
                    error_class=type(problem).__name__, namespace_holder_pid=os.getpid(),
                    stopped_native=native_stopped, private_tmpfs_sources_preserved=True))
                print('S18_RETENTION_PENDING_NAMESPACE_HELD', flush=True)
                # This passive holder preserves stopped sources for diagnosis;
                # it cannot admit work, sign, advance clocks or start services.
                while True:
                    time.sleep(5)
        if self.recovery_view is not None:
            self.recovery_view.cleanup(stopped)
        for descriptor in self.core_fds:
            os.close(descriptor)
        self.core_fds = ()
        for leaf in ('CMDLINE', 'STAT', 'EXE'):
            os.environ.pop(f'CEC_SWAPS_S18_CORE_{leaf}_FD', None)
        if hasattr(self, 'hold_socket'):
            self.hold_socket.close()
            image = (ROOT / 'hook.sock').lstat()
            need((image.st_dev, image.st_ino, image.st_uid, image.st_nlink)
                 == (self.hold_image.st_dev, self.hold_image.st_ino, os.geteuid(), 1),
                 'S18_UNCHANGED_OWNED_HOLD_ENDPOINT')
            (ROOT / 'hook.sock').unlink()
            os.close(self.hold_root_fd)
        self.pool.shutdown(wait=True, cancel_futures=True)
        if getattr(self, 'execution_namespace', None) is not None:
            self.execution_namespace.close()
        self.cleanup_result_path = ROOT / ('cleanup.json' if self.continuation_selection is None else
            (f"cleanup-primary-{self.continuation_selection['sequence']:02}.json"
             if self.continuation_selection['schema'] in PRIMARY_SCHEMAS | {R3_FUNDED_SCHEMA} else
             f"cleanup-continuation-{self.continuation_selection['sequence']:02}.json"))
        cleanup = dict(success=success and native_stopped and not errors,
            owned_children=stopped, native_stop_complete=native_stopped, owner_stop_errors=errors,
            service_state_active=self.service_state_active,
            original_parent_deadline_ns=read(ROOT / 'controller-parent.json')['deadline_monotonic_ns'],
            cleanup_finished_monotonic_ns=time.monotonic_ns(),
            cleanup_overrun_seconds=max(0, (time.monotonic_ns() - self.total_deadline_ns) / 1e9))
        if ROOT == roots.R3 and os.environ.get('CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256'):
            cleanup.update(operational_window_sha256=os.environ['CEC_SWAPS_S18_SCHEDULING_WINDOW_SHA256'],
                operational_deadline_monotonic_ns=self.total_deadline_ns)
        elif os.environ.get('CEC_SWAPS_S18_WINDOW_SHA256'):
            cleanup.update(operational_window_sha256=os.environ['CEC_SWAPS_S18_WINDOW_SHA256'],
                operational_deadline_monotonic_ns=self.total_deadline_ns)
        if self.service_state_active:
            cycle = os.environ.get('CEC_SWAPS_S18_RETENTION_SEQUENCE')
            cleanup['retained_services'] = f'retained-services-{cycle}.json' if cycle else 'retained-services.json'
        save(self.cleanup_result_path, cleanup)
        need(not errors, 'S18_OWNED_CLEANUP_INCOMPLETE')


def main():
    global ROOT
    ROOT = roots.selected_root()
    base.ROOT, renewal.ROOT = ROOT, ROOT
    os.environ['CEC_SWAPS_S18_ROOT'] = str(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    commands = parser.add_subparsers(dest='action', required=True)
    command = commands.add_parser('default-plan')
    command.add_argument('--root', type=Path, default=ROOT)
    command = commands.add_parser('prepare')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--plan', type=Path, required=True)
    command.add_argument('--roles', type=Path, required=True)
    command.add_argument('--engine-guard-candidate', type=Path, default=C / 'artifacts/abci-engine-guard-swaps-s18-candidate-lock.json')
    command = commands.add_parser('run')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--prelaunch-selection', type=Path)
    command.add_argument('--selection-sha256')
    command = commands.add_parser('select-continuation')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--wallet-test-build')
    command.add_argument('--current-discovery-build')
    command.add_argument('--reset-deadline', action='store_true')
    command = commands.add_parser('select-funded-continuation')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--wallet-test-build', required=True)
    command = commands.add_parser('select-recovery-continuation')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--wallet-test-build', required=True)
    command.add_argument('--provider-daemon-build')
    command.add_argument('--reset-deadline', action='store_true')
    command = commands.add_parser('continue')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--selection', type=Path, required=True)
    command.add_argument('--selection-sha256', required=True)
    command = commands.add_parser('select-r3-funded-continuation')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--stopped-cut-sha256', required=True)
    command.add_argument('--wallet-test-build')
    command.add_argument('--provider-build')
    command.add_argument('--controller-build')
    command.add_argument('--reset-deadline', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == 'default-plan':
        print(json.dumps(default_plan(), sort_keys=True, indent=2))
    elif args.action == 'prepare':
        prepare(args)
    elif args.action == 'select-continuation':
        select_continuation(args)
    elif args.action in ('select-funded-continuation', 'select-recovery-continuation'):
        select_funded_continuation(args)
    elif args.action == 'select-r3-funded-continuation':
        select_r3_funded(args)
    else:
        execution_authority()
        need(args.root == ROOT and not ROOT.is_symlink(), 'S18_EXACT_RUN_ROOT')
        continuing = args.action == 'continue'
        if ROOT == roots.R3:
            if continuing:
                selected = r3_funded_binding(args.selection, args.selection_sha256)
                original_prelaunch = selected['prelaunch_selection']
            else:
                need(args.prelaunch_selection is not None and args.selection_sha256 is not None,
                     'S18_R3_PRELAUNCH_REQUIRED')
                prelaunch_binding(args.prelaunch_selection, args.selection_sha256)
                original_prelaunch = dict(path=str(args.prelaunch_selection), sha256=args.selection_sha256)
            for key in ('CEC_SWAPS_S18_WINDOW_PATH', 'CEC_SWAPS_S18_WINDOW_SHA256',
                        'CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_PATH', 'CEC_SWAPS_S18_RECOVERY_AUTHORIZATION_SHA256',
                        'CEC_SWAPS_S18_CONTINUATION_SEQUENCE', 'CEC_SWAPS_S18_RETENTION_SEQUENCE',
                        'CEC_SWAPS_S18_RESTORE_SEQUENCE', 'CEC_SWAPS_S18_RESTORE_SHA256',
                        'CEC_SWAPS_S18_HOLD_SOCKET', 'CEC_SWAPS_S18_HOLD_NONCE', 'CEC_SWAPS_S18_HOLD_DEADLINE_NS'):
                os.environ.pop(key, None)
            os.environ.update(CEC_SWAPS_S18_PRELAUNCH_SELECTION=original_prelaunch['path'],
                CEC_SWAPS_S18_PRELAUNCH_SELECTION_SHA256=original_prelaunch['sha256'])
        elif not continuing:
            need(args.prelaunch_selection is None and args.selection_sha256 is None, 'S18_R3_PRELAUNCH_ONLY')
        need((ROOT / 'offline-validation.json').is_file()
             and ((ROOT / 'controller-parent.json').exists() == continuing), 'S18_ONE_PREPARED_ORIGINAL_RUN')
        if continuing and ROOT != roots.R3:
            continuation_binding(args.selection, args.selection_sha256)
        if os.environ.get('CEC_SWAPS_S18_NAMESPACE') != '1':
            mounted = [ROOT / name for name in
                ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts', 'ipc')]
            for directory in mounted:
                need(not directory.exists() or not any(directory.iterdir()),
                     'S18_NEVER_HIDE_RETAINED_SERVICE_STATE')
                private_dir(directory)
            # Namespace UID0 maps only the invoking ordinary UID. SETFCAP is
            # dropped permanently after creating the shared nonzero execution
            # namespace; consumers enter that namespace with zero capabilities.
            argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--uid', '0', '--gid', '0', '--unshare-pid', '--unshare-net',
                '--die-with-parent', '--cap-drop', 'ALL', '--cap-add', 'CAP_SYS_ADMIN',
                '--cap-add', 'CAP_SETPCAP', '--cap-add', 'CAP_SETFCAP',
                '--bind', str(ROOT), str(ROOT), '--tmpfs', '/tmp']
            if ROOT == roots.R3:
                grant = ROOT.parent / 'authority/standing-0001.json'
                argv += ['--ro-bind', str(grant), str(grant)]
            else:
                authority_dir = ROOT.parent / 'fresh-attempts'
                argv += ['--bind', str(authority_dir), str(authority_dir)]
                for ordinal in (18, 19):
                    resolution = ROOT / f'primary-continuations/terminal-startup-{ordinal:04}.json'
                    if resolution.exists():
                        argv += ['--ro-bind', str(resolution), str(resolution)]
                for leaf in ('authorization-0001.json', 'primary-0001.json', 'primary-0002.json',
                             'primary-0003.json', 'primary-0004.json', 'primary-0005.json',
                             'recovery-cut-0006.json', 'recovery-cut-0007.json', 'recovery-cut-0008.json',
                             'recovery-cut-0009.json'):
                    grant = authority_dir / leaf
                    if grant.exists():
                        argv += ['--ro-bind', str(grant), str(grant)]
            for directory in mounted:
                argv += ['--tmpfs', str(directory)]
            argv += [os.sys.executable, '-B', str(Path(__file__).resolve()), args.action, '--root', str(ROOT)]
            if continuing:
                argv += ['--selection', str(args.selection), '--selection-sha256', args.selection_sha256]
            elif ROOT == roots.R3:
                argv += ['--prelaunch-selection', str(args.prelaunch_selection), '--selection-sha256', args.selection_sha256]
            os.execve(argv[0], argv, {**os.environ, 'CEC_SWAPS_S18_NAMESPACE': '1',
                'CEC_LAB_REPOSITORY': str(C)})
        for name in ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts', 'ipc'):
            (ROOT / name).chmod(0o700)
        Journey(args.selection if continuing else None,
            args.selection_sha256 if continuing else None,
            prelaunch=args.prelaunch_selection if ROOT == roots.R3 and not continuing else None,
            prelaunch_sha256=args.selection_sha256 if ROOT == roots.R3 and not continuing else None).execute()


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda signum, _frame: (_ for _ in ()).throw(SystemExit(128 + signum)))
    main()
