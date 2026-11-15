#!/usr/bin/env python3
"""The exact S18-P2 local BTC/CEC composition and its single original parent."""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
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
ROOT = C / '.local/CEC-SWAPS/S18-P2/r1'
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


native = module('s18_shared_native', C / 'scripts/swaps-s04.py')
base = native.base
base.ROOT = ROOT
native.history_helpers.base = base
readiness = module('s18_current_readiness', C / 'scripts/swaps-s06.py')
readiness.base = base
need, read, save, exact, sha, private_dir = (
    base.need, base.read, base.save, base.exact, base.sha, base.private_dir)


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
    folder = capture.call('s18-' + name, argv, env,
        timeout=max(.001, (deadline - time.monotonic_ns()) / 1e9),
        native_ready=native_ready,
        native_ready_deadline_ns=deadline if native_ready is not None else None,
        inherited_fds=inherited_fds,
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
    paths.update(('scripts/swaps-s18.py', 'scripts/nam-payments.py', 'scripts/cec-lab',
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
    capture.deadline_ns = time.monotonic_ns() + 1800 * 10**9
    try:
        phase(capture, roles, 'identity')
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
            '--engine-guard-candidate', args.engine_guard_candidate],
            {**os.environ, 'CEC_LAB_REPOSITORY': str(C)}, timeout=1800)
        phase(capture, roles, 'validate-profile')
        save(ROOT / 'offline-validation.json', dict(status='PASS', native_services_started=False,
            clocks_started=False, actual_epoch_blocks=5, block_interval_ms=12000,
            local_profile_hex=profile['swaps_s18_local_profile_hex']))
    finally:
        save(ROOT / 'prepare-cleanup.json', capture.stop())


CORRECTABLE_SOURCE = {'scripts/swaps-s18.py', 'scripts/swaps_s18_final.py', 'scripts/nam-payments.py'}
HOST_SOURCE = {'crates/cec-wallet/src/pndr_recovery.rs',
    'crates/cec-wallet/src/swaps_s09_resident.rs', 'crates/cec-wallet/src/swaps_s18_native.rs',
    'crates/cec-wallet/src/swaps_s18_retention.rs'}


def continuation_uses(folder):
    used = sorted(folder.glob('use-*.json'))
    need(len(used) <= 5 and [p.name for p in used] ==
         [f'use-{n:04}.json' for n in range(1, len(used) + 1)],
         'S18_FIVE_CONTINUATIONS_ONLY')
    return used


def continuation_artifact(selected):
    artifacts = module('s18_controller_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, build = base.validated_build_selection(store, selected['controller_build'])
    need(build['provenance']['parent_sha256'] == selected['parent_sha256']
         and build['provenance']['corrected_source'] == selected['corrected_source']
         and set(build['roles']) == ({'entry', 'base', 'final'} |
             ({'wallet_test'} if selected.get('host_build') else set())), 'S18_IMMUTABLE_CONTROLLER_BUILD')
    for role, name in (('entry', 'scripts/swaps-s18.py'), ('base', 'scripts/nam-payments.py'),
                       ('final', 'scripts/swaps_s18_final.py')):
        need(build['roles'][role]['sha256'] == selected['corrected_source']['source_files'][name]['sha256'],
             'S18_IMMUTABLE_CONTROLLER_ROLE')
    if selected.get('host_build'):
        _, host = base.validated_build_selection(store, selected['host_build'])
        need(set(host['roles']) == {'wallet_test'} and build['roles']['wallet_test'] == host['roles']['wallet_test']
             and host['provenance']['parent_sha256'] == selected['parent_sha256']
             and host['provenance']['cargo_locks'] == read(ROOT / 'controller-parent.json')['source']['cargo_locks'],
             'S18_BOUND_COMPATIBLE_FIXTURE_HOST')
        for name in HOST_SOURCE:
            need(host['provenance']['source_files'][name]['sha256']
                 == selected['corrected_source']['source_files'][name]['sha256'],
                 'S18_FIXTURE_HOST_COMPILATION_SOURCE')
    return store, build


def continuation_binding(path, digest, admission=True):
    need(path.is_absolute() and path.resolve(strict=True) == path
         and path.parent == ROOT / 'continuations' and sha(path) == digest,
         'S18_EXACT_CONTINUATION_SELECTION')
    selected = read(path)
    parent = read(ROOT / 'controller-parent.json')
    grant = read(ROOT / 'continuations/authorization.json')
    need(selected['schema'] == 'cec-swaps-s18-controller-continuation-v1'
         and selected['root'] == str(ROOT) and selected['parent_sha256'] == sha(ROOT / 'controller-parent.json')
         and selected['authorization_sha256'] == sha(ROOT / 'continuations/authorization.json')
         and type(grant['maximum_continuations']) is int
         and grant['maximum_continuations'] == 5 and grant['root'] == str(ROOT)
         and grant['parent_sha256'] == selected['parent_sha256']
         and type(selected['sequence']) is int
         and 1 <= selected['sequence'] <= 5, 'S18_ORIGINAL_CONTINUATION_AUTHORITY')
    need(parent['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
         'S18_ORIGINAL_CONTINUATION_BOOT')
    if admission:
        used = continuation_uses(ROOT / 'continuations')
        need(selected['sequence'] == len(used) + 1 <= 5,
             'S18_NEXT_UNUSED_CONTINUATION_ONLY')
        previous = ('cleanup.json' if not used else
                    f'cleanup-continuation-{len(used):02}.json')
        need(selected['previous_cleanup'] == previous,
             'S18_CONTINUATION_IMMEDIATE_PREVIOUS_CLEANUP')
        need(time.monotonic_ns() < parent['work_deadline_monotonic_ns'],
             'S18_ORIGINAL_CONTINUATION_WORK_CUTOFF')
        need(selected['stage'] in ('native-start-only', 'owner-initialization')
             and all(not (ROOT / name).exists() for name in
                 ('create-result.json', 'provider-plan', 'service-bootstrap-result.json',
                  'trade.json', 'held-fund.json', 'negotiation.json')),
             'S18_CONTINUATION_HAS_NO_FINANCIAL_REPLACEMENT')
        need((selected['stage'] == 'owner-initialization') == (ROOT / 'core/setup.json').exists(),
             'S18_CONTINUATION_ORIGINAL_CORE_STAGE')
    for name, expected in selected['retained'].items():
        need(sha(ROOT / name) == expected, 'S18_CONTINUATION_RETAINED_CONTEXT_CHANGED')
    prior = read(ROOT / selected['previous_cleanup'])
    need(prior['native_stop_complete'] and not prior['owner_stop_errors'],
         'S18_CONTINUATION_PREVIOUS_SIGNERS_STOPPED')
    old = parent['source']
    current = selected['corrected_source']
    need(set(old['source_files']) <= set(current['source_files'])
         and set(current['source_files']) - set(old['source_files']) <= HOST_SOURCE,
         'S18_COMPLETE_CONTINUATION_SOURCE')
    for name, replacement in current['source_files'].items():
        row = old['source_files'].get(name)
        need((name in CORRECTABLE_SOURCE or (name in HOST_SOURCE and selected.get('host_build')) or replacement == row)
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


def select_continuation(args):
    need(args.root == ROOT and (ROOT / 'controller-parent.json').is_file(), 'S18_RETAINED_ORIGINAL_ROOT')
    folder = ROOT / 'continuations'
    private_dir(folder)
    parent_sha = sha(ROOT / 'controller-parent.json')
    grant = folder / 'authorization.json'
    if not grant.exists():
        exact(grant, base.encoded(dict(schema='cec-swaps-s18-owner-continuation-authorization-v1',
            root=str(ROOT), parent_sha256=parent_sha, maximum_continuations=5,
            authority='I authorize 5 more continuations',
            scope='same original r1, state, clock, deadline and limits; no financial replacement')))
    used = continuation_uses(folder)
    need(len(used) < 5, 'S18_FIVE_CONTINUATIONS_ONLY')
    sequence = len(used) + 1
    parent = read(ROOT / 'controller-parent.json')
    previous = 'cleanup.json' if sequence == 1 else f'cleanup-continuation-{sequence - 1:02}.json'
    names = ('controller-parent.json', 'artifact-bindings.json', 'runtime.json', 'reviewed-plan.json',
        'native/manifest.json', 'native/engine-genesis.json', 'native/pndr-local-authorization.json',
        previous)
    names_source = set(parent['source']['source_files']) | (HOST_SOURCE if args.wallet_test_build else set())
    files = {name: dict(sha256=sha(C / name), bytes=(C / name).stat().st_size) for name in names_source}
    corrected = dict(source_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C, text=True).strip(),
        source_tree=subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=C, text=True).strip(),
        support_head=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=C.parent / 'swaps-s01-support', text=True).strip(),
        patch_sha256=hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=C)).hexdigest(),
        source_files=files)
    artifacts = module('s18_publish_controller', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store()
    controller_roles = {role: C / name for role, name in
        (('entry', 'scripts/swaps-s18.py'), ('base', 'scripts/nam-payments.py'),
         ('final', 'scripts/swaps_s18_final.py'))}
    if args.wallet_test_build:
        _, host = base.validated_build_selection(store, args.wallet_test_build)
        controller_roles['wallet_test'] = store.object(host['roles']['wallet_test']['sha256'])
    build = store.publish_build(controller_roles, dict(
            scope='authorized original S18 controller continuation; all financial roles unchanged',
            parent_sha256=parent_sha, corrected_source=corrected))
    stage = 'owner-initialization' if (ROOT / 'core/setup.json').exists() else 'native-start-only'
    if stage == 'owner-initialization':
        names += ('core/setup.json',)
    value = dict(schema='cec-swaps-s18-controller-continuation-v1', root=str(ROOT), sequence=sequence,
        stage=stage, parent_sha256=parent_sha, authorization_sha256=sha(grant),
        controller_build=build, host_build=args.wallet_test_build,
        previous_cleanup=previous, retained={name: sha(ROOT / name) for name in names},
        corrected_source=corrected, selected_monotonic_ns=time.monotonic_ns(),
        original_deadline_monotonic_ns=parent['deadline_monotonic_ns'],
        original_work_deadline_monotonic_ns=parent['work_deadline_monotonic_ns'])
    raw = base.encoded(value)
    path = folder / f'selection-{sequence:04}-{hashlib.sha256(raw).hexdigest()[:16]}.json'
    exact(path, raw)
    continuation_binding(path, sha(path))
    print(json.dumps(dict(selection=str(path), sha256=sha(path), continuation=sequence,
        maximum=5, services_started=False)), flush=True)


class Journey(native.Journey):
    """One parent and normal current services; no historical resume allowance."""
    financial_ready = readiness.Journey.financial_ready

    def __init__(self, continuation=None, continuation_sha256=None):
        self.continuation_path = continuation
        self.continuation_sha256 = continuation_sha256
        self.continuation_selection = (continuation_binding(continuation, continuation_sha256)
            if continuation is not None else None)
        self.plan = policy(ROOT / 'reviewed-plan.json')
        offline = read(ROOT / 'offline-validation.json')
        need(offline['status'] == 'PASS' and offline['actual_epoch_blocks'] == 5
             and offline['block_interval_ms'] == 12000, 'S18_OFFLINE_PROFILE_REQUIRED')
        # Skip the historical S04 constructor and its old correction selectors.
        base.Journey.__init__(self)
        artifacts = module('s18_selected_artifacts', C / 'scripts/cec_artifacts.py')
        self.store = artifacts.Store(create=False)
        _, runtime = base.validated_build_selection(self.store, self.runtime['runtime_build'])
        _, workers = base.validated_build_selection(self.store, self.runtime['worker_build'])
        need(set(runtime['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and runtime['provenance'] == workers['provenance'], 'S18_MATCHED_EXECUTABLE_CLOSURE')
        provenance = runtime['provenance']
        selected_source = (self.continuation_selection['corrected_source']
            if self.continuation_selection is not None else provenance)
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
        self.provenance = provenance
        self.active_indices = [0, 1, 2, 3]
        need(len(self.run.manifest['validators']) == 4 and self.run._swaps_s18,
             'S18_INDEPENDENT_NATIVE_FOUR')
        self.residents = {}
        self.owner_captures = []
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.ready_lock = threading.Lock()
        self.timings = []
        self.history_entries = []
        self.history_vectors = []
        self.history_format = None
        self.history_captured = 0
        if self.continuation_selection is not None:
            retained = list((ROOT / 'history').glob('manifest-*.json'))
            if retained:
                path = max(retained, key=lambda p: int(p.stem.split('-')[-1]))
                value = read(path)
                need(value['schema'] == 'cec-retained-checkpoint-history-v3'
                     and len(value['checkpoints']) == value['archived_height']
                     and [r['height'] for r in value['checkpoints']]
                         == list(range(1, value['archived_height'] + 1)),
                     'S18_RETAINED_PUBLIC_PREFIX_SHAPE')
                # These retained DATA rows are checked by the normal history
                # server and each genuine history consumer. They confer no
                # trusted flag, current authority or private signing history.
                self.history_entries = value['checkpoints']
                self.history_vectors = value.get('native_validators', [])
                self.history_format = value['checkpoint_format']
                self.history_captured = value['archived_height']
        self.ordinal = time.time_ns()
        self.recovery_view = None
        self.core_fds = ()
        self.final_selection_sha256 = None

    def native_height_bounds(self):
        return self.plan['maximum_height'], self.plan['final_cut_ceiling']

    def enroll_parent(self):
        if self.continuation_selection is not None:
            selected = continuation_binding(self.continuation_path, self.continuation_sha256)
            parent = read(ROOT / 'controller-parent.json')
            self.total_deadline_ns = parent['deadline_monotonic_ns']
            self.work_deadline_ns = parent['work_deadline_monotonic_ns']
            self.capture.deadline_ns = self.recovery_deadline_ns = self.work_deadline_ns
            exact(ROOT / 'continuations' / f"use-{selected['sequence']:04}.json", base.encoded(dict(
                schema='cec-swaps-s18-continuation-use-v1', selection_sha256=self.continuation_sha256,
                selection=str(self.continuation_path), sequence=selected['sequence'],
                parent_sha256=sha(ROOT / 'controller-parent.json'), admitted_monotonic_ns=time.monotonic_ns())))
            return
        need(not os.path.lexists(ROOT / 'controller-parent.json'), 'S18_SINGLE_ORIGINAL_PARENT')
        started = time.monotonic_ns()
        self.total_deadline_ns = started + self.plan['controller_seconds'] * 10**9
        self.capture.deadline_ns = self.total_deadline_ns - self.plan['cleanup_reserve_seconds'] * 10**9
        self.work_deadline_ns = self.capture.deadline_ns
        self.recovery_deadline_ns = self.capture.deadline_ns
        exact(ROOT / 'controller-parent.json', base.encoded(dict(schema='cec-swaps-s18-parent-v1',
            started_monotonic_ns=started, started_unix_seconds=int(time.time()),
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
            source=self.provenance)))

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

    def start_recovery_history(self, through):
        if self.history_server is not None and self.history_server.poll() is None \
                and getattr(self, 'history_through', 0) >= through:
            return
        need(through <= self.history_captured, 'S18_HISTORY_ALREADY_CAPTURED')
        manifest = ROOT / 'history' / f'manifest-{through}.json'
        exact(manifest, base.encoded(dict(schema='cec-retained-checkpoint-history-v3',
            checkpoint_format=self.history_format, archived_height=through,
            checkpoints=self.history_entries[:through],
            native_validators=[r for r in self.history_vectors if r['height'] <= through + 1])))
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
        return phase(self.capture, self.roles, name, target,
            native_ready=ready if release else None, wrapper=wrapper,
            inherited_fds=self.core_fds if wrapper is not None else (), **extra)

    def command_id(self, label):
        return hashlib.sha256(b'CEC-SWAPS-S18-P2\0' + label.encode()).digest()[:16].hex()

    def start_providers(self):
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
        argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
            '--bind', ROOT, ROOT, '--bind', ROOT / 'service-inputs/w', ROOT / 'w',
            '--tmpfs', ROOT / 'fixture-inputs', self.coordinator['path'],
            '--swaps-s18-current', ROOT / 'provider-plan']
        self.provider, folder = self.capture.spawn('s18-providers', argv,
            {**os.environ, 'RAYON_NUM_THREADS': '4'})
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

    def open_resident(self, n, money=False, wrapper=None):
        need(n in range(4) and n not in self.residents, 'S18_ONE_RESIDENT_PER_OWNER')
        name = (*ACTORS, 'validator3')[n]
        target = self.current_cut()
        self.until(self.height, lambda h: h > target, 'S18_OWNER_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(target + 1)
        directory = ROOT / f'resident-{n}'
        sequence = 1
        while (directory / 'results' / f'{sequence:06}.json').exists():
            sequence += 1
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
        def ready(parent):
            with self.ready_lock:
                self.financial_ready(parent)
        def worker():
            argv = [self.roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact',
                    '--nocapture', '--test-threads=1']
            if wrapper is not None:
                argv = wrapper(argv)
            folder = owner_capture.call('s18-resident-' + name, argv, env,
                timeout=max(.001, (parent - time.monotonic_ns()) / 1e9),
                native_ready=ready if money else None,
                native_ready_deadline_ns=parent if money else None,
                inherited_fds=self.core_fds if restored else (),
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

    def resident(self, n, label, action, **fields):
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
        need(row['outcome']['ok'], 'S18_OWNER_' + str(row['outcome'].get('error_class', 'REFUSAL')))
        return row['outcome']['result']

    def close_resident(self, n, label):
        state = self.residents[n]
        if not state['future'].done():
            self.resident(n, label, 'stop')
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

    def intake(self, n, label, transaction=None):
        target = self.current_cut()
        self.until(self.height, lambda h: h > target, 'S18_INTAKE_SIGNED_SUCCESSOR', seconds=240)
        self.history(target + 1)
        self.start_recovery_history(target + 1)
        self.resident(n, label + '-sync', 'sync')
        result = self.resident(n, label + '-discover', 'discover')['response']
        need(result['status'] in ('accepted', 'observed'), 'S18_INTAKE_REFUSED')
        if transaction is None:
            return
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

    def require_tail(self, stage, disclosure=False):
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
        if disclosure:
            reveal_before = terms['external_refund'] + 1 - 2 * terms['clock_uncertainty'] \
                - terms['external_claim'] - terms['safety_margin']
            need(now < reveal_before and terms['native_refund'] - now > seconds,
                 'S18_ORIGINAL_REVEAL_AND_PROTECTIVE_TAIL')
            need(all(row['financial_ready'] and row['consensus_ready'] for row in statuses),
                 'S18_ACTUAL_CURRENT_PROTECTIVE_AUTHORITY')
            need(1 in self.residents, 'S18_RESTORED_OWNER_ACTUALLY_OPEN_BEFORE_REVEAL')
        save(ROOT / f'forecast-{stage}.json', dict(stage=stage, selected_tail_seconds=seconds,
            remaining_parent_seconds=remaining, priced_monotonic_ns=time.monotonic_ns(),
            actual_height=height, reserved_financial_cuts=cut_debt, current_statuses=statuses,
            original_terms_sha256=sha(ROOT / 'trade.json'), disclosure=disclosure,
            assumptions=['every required operator remains available', 'timely explicit owner review']))

    def external(self, label, n, trade, operation, secret=False):
        self.core.refresh()
        return self.swap(n, label, dict(op='external', trade_id_hex=trade, operation=operation), secret=secret)

    def transact_bitcoin(self, label, n, trade, action, secret=False):
        prepared = self.external(label + '-prepare', n, trade,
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
        left = (started + 120 * 10**9 - time.monotonic_ns()) / 1e9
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
            channel.sendall(len(response).to_bytes(4, 'little') + response)
        result = job.result(timeout=max(.001, (self.capture.deadline_ns - time.monotonic_ns()) / 1e9))
        need(result['transaction_id_hex'] == held['transaction_hex'], 'S18_SAME_ORIGINAL_FUND_INCLUDED')
        return result

    def snapshot(self, name, owners=(0, 1, 2), height=None):
        target = self.current_cut() if height is None else height
        rows, audits = [], []
        for n in owners:
            restored = n == 1 and self.recovery_view is not None
            directory = ROOT / 'recovery-results' if restored else ROOT
            path = directory / f's18-{name}-reopened-owner-{n}-snapshot.json'
            audit = (ROOT / 'recovery-results' if restored else ROOT / 'results') / f'state-{name}-{n}.json'
            need(not path.exists() and not audit.exists(), 'S18_ONE_ORIGINAL_SNAPSHOT_SELECTION')
            self.step('snapshot', target,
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
        target = self.current_cut()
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
        exact(ROOT / 'original-owner-offline.json', base.encoded(dict(
            schema='cec-swaps-s18-device-loss-v1', root=str(ROOT),
            restored_owner=str(ROOT / 'restored/bob'), original_owner_processes_stopped=True,
            original_private_sources_excluded=True, original_deadline=read(parent_path),
            controller_parent_sha256=parent_sha)))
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
        self.recovery_view = isolation.prepare(ROOT)
        self.step('package-import', wrapper=self.recovery_view.wrapper)
        imported = read(self.recovery_view.result_path('package-import.json'))
        need(imported['inactive'] and not imported['fence_or_signature_or_dispatch']
             and imported['source_denial']['original_sources_denied'], 'S18_INACTIVE_IMPORT_HAS_NO_ACTOR')
        self.step('import-native-master', wrapper=self.recovery_view.wrapper)
        inactive = read(self.recovery_view.result_path('inactive-native-import.json'))
        need(inactive['actors'] == 0 and inactive['financial_operations'] == 0 and not inactive['fence'],
             'S18_INACTIVE_MASTER_HAS_NO_EFFECT')
        self.step('activate-native-master', wrapper=self.recovery_view.wrapper)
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
        folder = self.capture.call('s18-independent-payout-verifier',
            [self.roles['disclosure']['path'], 'verify', '--disclosure', path,
             '--profile', ROOT / 'native/profile', '--native-helper', self.roles['helper']['path'],
             '--genesis', ROOT / 'native/engine-genesis.json',
             '--genesis-sha256', sha(ROOT / 'native/engine-genesis.json'), '--config-hash', config,
             '--blocks', ROOT / 'history', '--height', str(height),
             '--local-authorization', ROOT / 'native/pndr-local-authorization.json', '--swaps-s18-local'],
            {**os.environ, 'RAYON_NUM_THREADS': '2'},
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
        self.enroll_parent()
        success = False
        try:
            self.clock(resume=self.continuation_selection is not None)
            self.prepare_hold_channel()
            if self.history_captured:
                self.start_recovery_history(self.history_captured)
            continued = self.continuation_selection is not None and self.continuation_selection['stage'] == 'owner-initialization'
            if continued:
                need(self.history_captured >= 11, 'S18_REUSE_COMPLETED_EPOCH_GATES')
                # Original owner-zero enrollment needs only its authenticated
                # retained H1 view and original custody. Resolve this exact
                # local continuation before another native/Core startup.
                self.timed('original_owner_enrollment_continuation', lambda: phase(
                    self.capture, self.roles, 'continue-create', 1))
                phase(self.capture, self.roles, 'prepare-retention', 1)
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
            with btc.LocalCore() as self.core:
                setup = self.timed('bitcoin_original_setup' if self.core.validated_setup else 'bitcoin_fresh_setup',
                    lambda: self.core.validated_setup if self.core.validated_setup is not None else self.core.preflight())
                if not continued:
                    self.timed('owner_initialization', lambda: self.step('create', 1))
                    self.step('prepare-retention', 1)
                self.step('service-bootstrap', 1)
                self.timed('provider_startup', self.start_providers)
                self.timed('protected_owner_readback', lambda: self.step('protect', 1))
                self.timed('explicit_current_contacts', lambda: self.step('contacts', 1))
                initial = self.timed('initial_same_cut_wallets', lambda: self.snapshot('initial'))
                need([int(row['balances'].get('00' * 32, 0)) for row in initial] == [1000, 30, 70],
                     'S18_PROSPECTIVE_ACTOR_STOCK')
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
                self.timed('independent_dpos_prepare', lambda: self.step('dpos-prepare', release=True))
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
                self.require_tail('saved_material_recovery')
                self.timed('saved_material_source_denied_recovery', lambda: self.recover_original(trade))
                self.require_tail('bitcoin_claim_observation', disclosure=True)
                self.timed('explicit_carol_bitcoin_claim', lambda: self.transact_bitcoin('external-claim',
                    2, trade, dict(kind='Claim', fee_coin=setup['coins']['carol_claim_fee'], fee_sats=1000), secret=True))
                self.timed('bob_independent_public_secret', lambda: self.external('bob-public-secret', 1,
                    trade, dict(operation='observe')))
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
                self.require_tail('native_claim_intake')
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
                self.included(claim_tx)
                self.intake(1, 'claim-payout-bob', claim_tx)
                self.timed('selected_receipt_and_independent_verifier', lambda: self.export_payout_receipt(claim_tx))
                self.require_tail('receipt_onward_intake')
                self.open_resident(0, money=True)
                onward = self.timed('exact_payout_only_onward', self.transfer_payout)
                self.intake(0, 'onward-alice', onward['transaction'])
                self.intake(1, 'onward-bob')
                self.finish(setup, initial, trade, fund_tx, claim_tx, onward)
                success = True
        finally:
            self.shutdown(success)
        if success:
            self.timed('one_independent_final_replay', lambda: self.final_adapter('s18_final_join').verify(self))

    def final_adapter(self, name):
        if self.continuation_selection is None:
            return module(name, C / 'scripts/swaps_s18_final.py')
        store, build = continuation_artifact(self.continuation_selection)
        return base.module(name, C / 'scripts/swaps_s18_final.py',
            immutable=store.object(build['roles']['final']['sha256']))

    def finish(self, setup, initial, trade, fund_tx, claim_tx, onward):
        observations = {}
        for n, actor in ((1, 'bob'), (2, 'carol')):
            self.intake(n, 'terminal-' + actor)
            observed = self.external('terminal-external-' + actor, n, trade, dict(operation='abort'))
            backing = observed.get('abort_observation') or {}
            need(backing.get('decision') == 'native_resolved'
                 and backing.get('native_funding_transaction_id_hex') == fund_tx
                 and backing.get('native_consumed_by_transaction_id_hex') == claim_tx,
                 'S18_ACTUAL_TERMINAL_ORIGINAL_RESOLUTION')
            observations[actor] = observed
        for n in list(self.residents):
            self.close_resident(n, 'final-financial-owner-stop')
        self.capture_financial(2, 'native-fund', self.command_id('native-fund'), fund_tx)
        self.capture_financial(1, 'native-claim', self.command_id('native-claim'), claim_tx)
        self.step('dpos-capture', release=True)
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
        if (ROOT / 'service-bootstrap-result.json').is_file():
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
        if hasattr(self, 'hold_socket'):
            self.hold_socket.close()
            image = (ROOT / 'hook.sock').lstat()
            need((image.st_dev, image.st_ino, image.st_uid, image.st_nlink)
                 == (self.hold_image.st_dev, self.hold_image.st_ino, os.geteuid(), 1),
                 'S18_UNCHANGED_OWNED_HOLD_ENDPOINT')
            (ROOT / 'hook.sock').unlink()
            os.close(self.hold_root_fd)
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.cleanup_result_path = ROOT / ('cleanup.json' if self.continuation_selection is None else
            f"cleanup-continuation-{self.continuation_selection['sequence']:02}.json")
        save(self.cleanup_result_path, dict(success=success and native_stopped and not errors,
            owned_children=stopped, native_stop_complete=native_stopped, owner_stop_errors=errors,
            original_parent_deadline_ns=self.total_deadline_ns,
            cleanup_finished_monotonic_ns=time.monotonic_ns(),
            cleanup_overrun_seconds=max(0, (time.monotonic_ns() - self.total_deadline_ns) / 1e9)))
        need(not errors, 'S18_OWNED_CLEANUP_INCOMPLETE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('default-plan')
    command = commands.add_parser('prepare')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--plan', type=Path, required=True)
    command.add_argument('--roles', type=Path, required=True)
    command.add_argument('--engine-guard-candidate', type=Path, default=C / 'artifacts/abci-engine-guard-swaps-s18-candidate-lock.json')
    command = commands.add_parser('run')
    command.add_argument('--root', type=Path, default=ROOT)
    command = commands.add_parser('select-continuation')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--wallet-test-build')
    command = commands.add_parser('continue')
    command.add_argument('--root', type=Path, default=ROOT)
    command.add_argument('--selection', type=Path, required=True)
    command.add_argument('--selection-sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == 'default-plan':
        print(json.dumps(default_plan(), sort_keys=True, indent=2))
    elif args.action == 'prepare':
        prepare(args)
    elif args.action == 'select-continuation':
        select_continuation(args)
    else:
        need(args.root == ROOT and not ROOT.is_symlink(), 'S18_EXACT_RUN_ROOT')
        continuing = args.action == 'continue'
        need((ROOT / 'offline-validation.json').is_file()
             and ((ROOT / 'controller-parent.json').exists() == continuing), 'S18_ONE_PREPARED_ORIGINAL_RUN')
        if continuing:
            continuation_binding(args.selection, args.selection_sha256)
        if os.environ.get('CEC_SWAPS_S18_NAMESPACE') != '1':
            mounted = [ROOT / name for name in
                ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts')]
            for directory in mounted:
                need(not directory.exists() or not any(directory.iterdir()),
                     'S18_NEVER_HIDE_RETAINED_SERVICE_STATE')
                private_dir(directory)
            # Root is only namespace UID0 mapped to the invoking ordinary UID.
            # The trusted controller retains two namespace capabilities solely
            # to create a same-userNS private-PID recovery child; its final
            # bootstrap drops every capability before native wallet code runs.
            argv = ['/usr/bin/bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--unshare-user', '--uid', '0', '--gid', '0', '--unshare-pid', '--unshare-net',
                '--die-with-parent', '--cap-drop', 'ALL', '--cap-add', 'CAP_SYS_ADMIN',
                '--cap-add', 'CAP_SETPCAP', '--bind', str(ROOT), str(ROOT), '--tmpfs', '/tmp']
            for directory in mounted:
                argv += ['--tmpfs', str(directory)]
            argv += [os.sys.executable, '-B', str(Path(__file__).resolve()), args.action, '--root', str(ROOT)]
            if continuing:
                argv += ['--selection', str(args.selection), '--selection-sha256', args.selection_sha256]
            os.execve(argv[0], argv, {**os.environ, 'CEC_SWAPS_S18_NAMESPACE': '1',
                'CEC_LAB_REPOSITORY': str(C)})
        for name in ('p', 'q', 'r', 'validator3', 'service-inputs', 'public-contacts'):
            (ROOT / name).chmod(0o700)
        Journey(args.selection if continuing else None,
            args.selection_sha256 if continuing else None).execute()


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda signum, _frame: (_ for _ in ()).throw(SystemExit(128 + signum)))
    main()
