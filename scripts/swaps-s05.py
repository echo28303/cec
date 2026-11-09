#!/usr/bin/env python3
"""One current-NAM/local fixed-token exchange; no historical recovery campaign."""
from __future__ import annotations
import argparse
import contextlib
import os
from pathlib import Path
import signal
import stat
import subprocess
import time

C = Path(__file__).resolve().parents[1]
import importlib.machinery
import importlib.util

def module(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, str(path)))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

native = module('swaps_s05_native_helpers', C/'scripts/swaps-s04.py')
base = native.base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
ROOT = C/'.local/CEC-SWAPS/S05/r1'
SELECTOR = 'nam_payments_native::swaps_s05::native_swaps_s05_phase'
RUNTIME, WORKERS = native.RUNTIME, native.WORKERS
ROLES, DEVICES, CEC, TOKEN = native.ROLES, native.DEVICES, native.CEC, native.TOKEN


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s05-reviewed-plan-v1', 'S05_REVIEWED_PLAN')
    need(plan['checkpoint_interval_ms'] == 12000 and plan['maximum_height'] == 4096
         and type(plan['controller_seconds']) is int and 3600 <= plan['controller_seconds'] <= 21600
         and plan['cleanup_reserve_seconds'] >= 300 and plan['cleanup_reserve_seconds'] < plan['controller_seconds']//4
         and plan['offered_fee_atoms'] == 1 and plan['principal_atoms'] == 250
         and plan['external_atoms'] == '5000000', 'S05_FINITE_SELECTED_POLICY')
    need(set(plan['clock']) == {'trust_seconds','evidence_seconds','unbonding_seconds'}
         and all(type(n) is int and 0 < n <= 604800 for n in plan['clock'].values()), 'S05_NATIVE_CLOCK_POLICY')
    host, port = plan['history_address'].rsplit(':',1)
    need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536, 'S05_HISTORY_LOOPBACK')
    return plan


def phase(capture, roles, name, height=1, native_ready=None, completed_without_ready=False, **extra):
    label = 's05-'+name
    deadline = min(capture.deadline_ns, time.monotonic_ns()+7200*10**9)
    if name in ('command','transfer'):
        req = read(extra['CEC_SWAPS_S05_REQUEST'])
        label += '-'+req.get('original_label',req['label'])
        original = capture.retained_native_ready_parent(label)
        if original is not None: deadline = min(deadline,original)
    need(time.monotonic_ns() < deadline, 'S05_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**{k:v for k,v in os.environ.items() if k != 'CEC_SWAPS_S05_CLAIM_CONTINUATION'},'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
        'CEC_SWAPS_S05_ROOT':str(ROOT),'CEC_SWAPS_S05_PHASE':name,'CEC_SWAPS_S05_HEIGHT':str(height),
        **extra,'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
    if native_ready is not None: env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    folder = capture.call(label,[roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1'],env,
        timeout=max(.001,(deadline-time.monotonic_ns())/10**9),native_ready=native_ready,
        native_ready_deadline_ns=deadline if native_ready else None,completed_without_ready=completed_without_ready)
    output = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in output and b'SWAPS_S05_PHASE_PASS' in output,'S05_NONEMPTY_PHASE')


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and not os.path.lexists(ROOT),'S05_FRESH_EXACT_ROOT')
    selection = read(args.roles)
    metadata = selection.pop('_build_metadata')
    need(set(selection) == RUNTIME|WORKERS and metadata,'S05_MATCHING_ARTIFACT_ROLES')
    paths = {n:Path(v['path'] if isinstance(v,dict) else v).resolve(strict=True) for n,v in selection.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S05_CURRENT_LAUNCHERS')
    artifacts = module('swaps_s05_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'],['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(n.decode() for n in subprocess.check_output(command,cwd=C).split(b'\0') if n)
    sources = {n for n in changed if n.startswith(('crates/','experiments/','scripts/','tools/','artifacts/')) and (C/n).is_file()}
    sources.update(('scripts/swaps-s05.py','scripts/swaps-s04.py','scripts/nam-payments.py','scripts/dpos-s06.py',
                    'scripts/cec-swap-base-local.py','scripts/cec-lab','scripts/cec_artifacts.py',
                    'contracts/base-usdc-swap/src/BaseUsdcSwap.sol','contracts/base-usdc-swap/test/TokenFixture.sol',
                    'contracts/base-usdc-swap/foundry.toml','artifacts/abci-observer-swaps-s04-lock.json','artifacts/abci-engine-lock.json'))
    provenance = dict(scope='CEC-SWAPS S05 one current-NAM local synthetic-token pair',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        source_files={n:dict(sha256=sha(C/n),bytes=(C/n).stat().st_size) for n in sorted(sources)},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in (C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock')},build_metadata=metadata)
    runtime_id = store.publish_build({n:paths[n] for n in RUNTIME},provenance)
    worker_id = store.publish_build({n:paths[n] for n in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    for path in (C/'.local/CEC-SWAPS',C/'.local/CEC-SWAPS/S05',ROOT): private_dir(path)
    for name in ('captures','history','requests','results','surfaces'): private_dir(ROOT/name)
    save(ROOT/'reviewed-plan.json',plan)
    save(ROOT/'artifact-bindings.json',dict(runtime=runtime,workers=workers,provenance=provenance))
    save(ROOT/'runtime.json',dict(schema='cec-swaps-s05-runtime-v1',native_directory=str(ROOT/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],proof_timeout_seconds=1800,
        native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'],
        history_address=plan['history_address'],token_hex=TOKEN,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(ROOT/'captures')
    capture.deadline_ns = time.monotonic_ns()+1800*10**9
    try:
        phase(capture,roles,'identity')
        lab = module('swaps_s05_initializer',C/'scripts/cec-lab')
        profile,_,_ = lab.reference_profile_identity(Path(store.object(runtime['roles']['generator']['sha256'])),runtime['roles']['generator']['sha256'])
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(ROOT/'owners.json'),
            nam_admission_key_hex=read(ROOT/'identities.json')['admission_key_hex'],pndr_local_authorization=True,resource_policy=plan['resource_policy'])
        value['swaps_s05'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['swaps_s05_local_profile_hex'],**plan['clock'])
        value['swaps_s05_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],restored_owner_root=str(ROOT/'restored/bob'),
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(ROOT/'w'/d),endpoint_root=str(ROOT/d)) for n,d in zip(ROLES,DEVICES)],
            workers={r:{**roles[r],'abi':abi} for r,abi in native.worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,collector_workers=1,engine_workers=1,
            aggregate_worker_budget=24,request_timeout_ms=30000)
        save(ROOT/'plan.json',value)
        capture.call('s05-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,'--input',ROOT/'plan.json',
            '--run',ROOT/'native','--engine-guard-candidate',args.engine_guard_candidate],{**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
        phase(capture,roles,'validate-profile')
        save(ROOT/'offline-validation.json',dict(status='PASS',clocks_started=False,native_services_started=False))
    finally: save(ROOT/'prepare-cleanup.json',capture.stop())


class Journey(native.Journey):
    def __init__(self, owner_build=None, supplement=None, supplement_sha256=None, continuation_stage=None):
        self.plan = policy(ROOT/'reviewed-plan.json')
        runtime = read(ROOT/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s05-runtime-v1','S05_RUNTIME')
        artifacts = module('swaps_s05_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS,'S05_ROLE_SET')
        self.continuation = None
        if continuation_stage is None:
            need(owner_build is None and supplement is None and supplement_sha256 is None,'S05_CONTINUATION_SELECTION_PAIR')
            for name,row in build['provenance']['source_files'].items(): need(sha(C/name) == row['sha256'],'S05_FROZEN_SOURCE')
        else:
            self.continuation = self.select_continuation(store,build,owner_build,supplement,supplement_sha256,continuation_stage)
        expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == expected and runtime['escrow_worker'] == expected['escrow'],'S05_FROZEN_ROLE_BINDING')
        base.Journey.__init__(self,owner_build=owner_build)
        parent = ROOT/'controller-parent.json'
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        need(continuation_stage is None or parent.is_file(),'S05_ORIGINAL_CONTINUATION_PARENT_REQUIRED')
        if not parent.exists(): save(parent,dict(schema='cec-swaps-s05-parent-v1',boot_id=boot,budget_seconds=self.plan['controller_seconds'],
            deadline_monotonic_ns=time.monotonic_ns()+self.plan['controller_seconds']*10**9))
        original = read(parent)
        need(original['schema'] == 'cec-swaps-s05-parent-v1' and original['boot_id'] == boot
             and original['budget_seconds'] == self.plan['controller_seconds']
             and 0 < original['deadline_monotonic_ns']-time.monotonic_ns() <= self.plan['controller_seconds']*10**9,'S05_ORIGINAL_PARENT')
        self.total_deadline_ns = original['deadline_monotonic_ns']
        self.capture.deadline_ns = self.total_deadline_ns-self.plan['cleanup_reserve_seconds']*10**9
        self.recovery_deadline_ns = self.capture.deadline_ns
        self.active_indices = [0,1,2,3]
        self.ordinal = time.time_ns()

    def select_continuation(self,store,original_build,owner_build,path,expected,stage):
        """Select a compatible owner correction without changing enrolled roles."""
        claim_stage = stage in ('query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec')
        funding_resume = stage in ('resume-funding','query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec')
        clocks = stage in ('resume-clocks','resume-funding','query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec')
        need(stage in ('resume','resume-clocks','resume-funding','query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec') and path == ROOT/('continuation-claim-codec.json' if stage == 'resume-claim-codec' else 'continuation-query-claim-socket.json' if stage == 'query-claim-socket-retry' else 'continuation-query-claim.json' if stage == 'query-claim' else 'continuation-claim.json' if stage == 'resume-claim' else 'continuation-funding.json' if funding_resume else 'continuation-clocks.json' if clocks else 'continuation.json')
             and path.is_file() and not path.is_symlink() and sha(path) == expected,
             'S05_EXACT_CONTINUATION_SUPPLEMENT')
        selected = read(path)
        need(selected.get('schema') == ('cec-swaps-s05-original-claim-codec-continuation-v1' if stage == 'resume-claim-codec' else 'cec-swaps-s05-original-query-claim-socket-retry-v1' if stage == 'query-claim-socket-retry' else 'cec-swaps-s05-original-query-claim-v1' if stage == 'query-claim' else 'cec-swaps-s05-original-claim-continuation-v1' if stage == 'resume-claim' else 'cec-swaps-s05-original-funding-continuation-v1' if funding_resume else 'cec-swaps-s05-original-clock-continuation-v1' if clocks else 'cec-swaps-s05-original-continuation-v1')
             and selected.get('root') == str(ROOT)
             and selected.get('owner_build_id') == owner_build,'S05_CONTINUATION_SCHEMA')
        _,owner = base.validated_build_selection(store,owner_build)
        need(set(owner['roles']) == {'wallet_test'}
             and owner['provenance'].get('original_runtime_sha256') == sha(ROOT/'runtime.json')
             and owner['provenance'].get('native_manifest_sha256') == sha(ROOT/'native/manifest.json'),
             'S05_CONTINUATION_OWNER_CONTEXT')
        delta = selected['source_delta']
        allowed = {'scripts/swaps-s05.py','crates/cec-wallet/src/pndr_owner_backend.rs',
                   'crates/cec-wallet/PNDR-OWNER-API.md'}
        if clocks: allowed |= {'scripts/cec-swap-base-local.py','contracts/base-usdc-swap/README.md'}
        new_claim_codec = 'crates/cec-wallet/src/swap_claim_continuation.rs'
        if claim_stage:
            allowed |= {new_claim_codec,'crates/cec-wallet/src/pndr_owner_runtime.rs',
                'crates/cec-wallet/src/nam_payments_native.rs','crates/cec-wallet/src/swaps_s04_native.rs',
                'crates/cec-wallet/src/swaps_s05_native.rs','crates/cec-lab/src/dpos_p5.rs'}
        need(type(delta) is dict and {'scripts/swaps-s05.py','crates/cec-wallet/src/pndr_owner_backend.rs'} <= set(delta) <= allowed
             and owner['provenance'].get('source_delta') == delta,'S05_CONTINUATION_SOURCE_SCOPE')
        original = original_build['provenance']
        for name,row in delta.items():
            need(type(row) is dict and set(row) == {'before_sha256','after_sha256'},'S05_CONTINUATION_SOURCE_FIELDS')
            before = original['source_files'].get(name,{}).get('sha256')
            if claim_stage and name == new_claim_codec:
                need(before is None and row['before_sha256'] is None
                     and subprocess.check_output(['git','ls-tree','-z',original['source_head'],'--',name],
                         cwd=C,timeout=15) == b''
                     and row['after_sha256'] == sha(C/name),'S05_CLAIM_CODEC_ORIGINAL_ABSENCE')
                continue
            if before is None:
                before = base.hashlib.sha256(subprocess.check_output(
                    ['git','show',original['source_head']+':'+name],cwd=C,timeout=15)).hexdigest()
            need(row['before_sha256'] == before and row['after_sha256'] == sha(C/name),
                 'S05_CONTINUATION_EXACT_SOURCE_DELTA')
        for name,row in original['source_files'].items():
            need(sha(C/name) == (delta[name]['after_sha256'] if name in delta else row['sha256']),
                 'S05_CONTINUATION_UNCHANGED_SOURCE_CLOSURE')
        required = {'runtime.json','native/manifest.json','native/engine-genesis.json','native/pndr-local-authorization.json',
            'controller-parent.json','reviewed-plan.json','trade.json','evm/deployment.json','evm/fixture-config.json',
            'evm/anvil-state.json','evm/keys.json','w/p/swap-external-selection.json','w/q/swap-external-selection.json',
            'requests/native-fund.json','results/native-fund.json','results/native-fund-financial.json',
            'requests/native-import.json','results/native-import.json','results/state-native-funded-1.json',
            'requests/approve-alice.json','requests/approve-bob.json','results/approve-alice.json','results/approve-bob.json',
            'requests/abort-native-only.json','results/abort-native-only.json',
            'captures/s05-command-abort-native-only/process.json','captures/s05-command-abort-native-only/stdout',
            'captures/s05-command-abort-native-only/stderr','captures/s05-command-abort-native-only/wait.json',
            'cleanup-1794174749390417616.json'}
        if clocks:
            required |= {'continuation.json','continuation-started.json','requests/abort-native-only-refreshed.json',
                'results/abort-native-only-refreshed.json','s05-abort-native-only-refreshed-actor.json',
                'captures/s05-command-abort-native-only-refreshed/process.json',
                'captures/s05-command-abort-native-only-refreshed/stdout',
                'captures/s05-command-abort-native-only-refreshed/stderr',
                'captures/s05-command-abort-native-only-refreshed/wait.json','cleanup-1794175613280121819.json'}
        if funding_resume:
            required |= {'continuation-clocks.json','continuation-clocks-started.json',
                'continuation-clocks-native-advance.json','continuation-clocks-observation.json',
                'results/abort-both-funded.json','results/external-terminal-external-approve.json',
                'results/external-terminal-external-fund.json','cleanup-1794177168725017287.json',
                'requests/external-failed-claim-prepare.json','requests/external-failed-claim-prepare.retained',
                'results/external-failed-claim-prepare.json','s05-external-failed-claim-prepare-config.json',
                's05-external-failed-claim-prepare-actor.json',
                'captures/s05-command-external-failed-claim-prepare/process.json',
                'captures/s05-command-external-failed-claim-prepare/stdout',
                'captures/s05-command-external-failed-claim-prepare/stderr',
                'captures/s05-command-external-failed-claim-prepare/wait.json'}
            required |= {f'{folder}/{label}-{action}.json' for folder in ('requests','results')
                         for label in ('external-approve','external-fund')
                         for action in ('prepare','sign','submit','query')}
            required |= {'requests/external-fund-delivery.json','results/external-fund-delivery.json'}
        if claim_stage:
            required |= {'continuation-funding.json','continuation-funding-started.json',
                'continuation-funding-native-advance.json','continuation-funding-observation.json',
                'cleanup-1794178848513134234.json','external-interruption.json','failed-exposure.json',
                'results/external-terminal-external-failed-claim.json','requests/native-claim.json','requests/native-claim.retained',
                'w/q/client/08f3f999ac683faf46af2490cac9571e.request.json',
                'w/q/client/08f3f999ac683faf46af2490cac9571e.receipt.json','s05-native-claim-config.json',
                'fee-assemble-0-input.json','captures/fee-assemble/process.json','captures/fee-assemble/stdout',
                'captures/fee-assemble/stderr','captures/fee-assemble/wait.json'}
            required |= {f'captures/s05-command-native-claim/{name}' for name in
                         ('process.json','stdout','stderr','wait.json','native-ready-parent.json')}
            required |= {f'{folder}/{label}.json' for folder in ('requests','results') for label in
                ('external-failed-claim-original-funding-prepare','external-failed-claim-sign',
                 'external-failed-claim-submit','external-failed-claim-interruption-query','external-failed-claim-query',
                 'alice-track-original-funding','bob-observe-public-preimage')}
        if stage in ('query-claim-socket-retry','resume-claim','resume-claim-codec'):
            required |= {'continuation-query-claim.json','continuation-query-claim-started.json',
                'continuation-query-claim-native-advance.json','cleanup-1794180810555354274.json',
                's05-native-claim-original-query-config.json','query-socket-quarantine.json'}
            required |= {f'captures/s05-query-original-claim/{name}' for name in ('process.json','stdout','stderr','wait.json')}
        if stage in ('resume-claim','resume-claim-codec'):
            required |= {'continuation-query-claim-socket.json','continuation-query-claim-socket-started.json',
                'continuation-query-claim-socket-result.json','results/native-claim-original-query.json',
                'results/native-claim-original-query-financial.json','s05-native-claim-original-query-attempt-1-actor.json',
                'w/q/swap-claim-continuation.json'}
            need(type(selected.get('query_cleanup_file')) is str
                 and Path(selected['query_cleanup_file']).name == selected['query_cleanup_file']
                 and selected['query_cleanup_file'].startswith('cleanup-') and selected['query_cleanup_file'].endswith('.json'),
                 'S05_CLAIM_QUERY_CLEANUP_PATH')
            required.add(selected['query_cleanup_file'])
        if stage == 'resume-claim-codec':
            need(selected['query_cleanup_file'] == 'cleanup-1794181542007715829.json','S05_CODEC_ORIGINAL_QUERY_CLEANUP')
            required |= {'continuation-claim.json','continuation-claim-started.json','continuation-claim-native-advance.json',
                'cleanup-1794181790806281396.json','requests/native-claim-continue.json',
                's05-native-claim-continue-config.json','results/native-claim-continue-financial.json',
                'offline-capability-validation.json'}
            required |= {f'captures/s05-command-native-claim-02/{name}' for name in ('process.json','stdout','stderr','wait.json')}
        need(type(selected.get('retained_files')) is dict and set(selected['retained_files']) == required,
             'S05_CONTINUATION_RETAINED_FILES')
        for name,digest in selected['retained_files'].items():
            need(sha(ROOT/name) == digest,'S05_CONTINUATION_RETAINED_BYTES')
        cleanup = read(ROOT/'cleanup-1794174749390417616.json')
        need(cleanup['success'] is False and cleanup['scope'] == 's05-pair'
             and all(r['actual_exit'] == 0 and r['actual_signal'] is None for r in cleanup['owned_children']),
             'S05_ORIGINAL_HEALTHY_FAILED_EXIT')
        failed = read(ROOT/'results/abort-native-only.json')
        need(failed['response']['status'] == 'refused' and failed['response']['error_code'] == 'HISTORY_NOT_READY',
             'S05_ORIGINAL_ABORT_REFUSAL')
        funding,imported = (read(ROOT/'results'/f'{label}.json')['response'] for label in ('native-fund','native-import'))
        need(funding['status'] == imported['status'] == 'observed'
             and funding['swap']['trade_id_hex'] == imported['swap']['trade_id_hex']
             and funding['swap']['transaction_id_hex'] == imported['swap']['transaction_id_hex'],
             'S05_ORIGINAL_FUNDED_IMPORTED_TRADE')
        if clocks:
            prior = read(ROOT/'continuation-started.json')
            original_parent = read(ROOT/'controller-parent.json')
            need(prior['schema'] == 'cec-swaps-s05-continuation-started-v1'
                 and prior['supplement_sha256'] == sha(ROOT/'continuation.json')
                 and prior['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and prior['deadline_monotonic_ns'] == original_parent['deadline_monotonic_ns']
                 and prior['original_trade'] == funding['swap']['trade_id_hex']
                 and prior['original_funding'] == funding['swap']['transaction_id_hex'],
                 'S05_CLOCK_CORRECTION_ORIGINAL_CONTINUATION')
            second = read(ROOT/'results/abort-native-only-refreshed.json')
            stopped = read(ROOT/'cleanup-1794175613280121819.json')
            need(second['response']['status'] == 'refused' and second['response']['error_code'] == 'AUTHORITY_GUARDED'
                 and stopped['success'] is False and stopped['scope'] == 's05-continuation'
                 and all(r['actual_exit'] == 0 and r['actual_signal'] is None for r in stopped['owned_children']),
                 'S05_CLOCK_CORRECTION_RETAINED_REFUSAL_AND_STOP')
        if funding_resume:
            previous = read(ROOT/'continuation-clocks-started.json')
            failed_prepare = read(ROOT/'results/external-failed-claim-prepare.json')
            actor = read(ROOT/'s05-external-failed-claim-prepare-actor.json')
            stopped = read(ROOT/'cleanup-1794177168725017287.json')
            need(previous['supplement_sha256'] == sha(ROOT/'continuation-clocks.json')
                 and previous['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and previous['deadline_monotonic_ns'] == read(ROOT/'controller-parent.json')['deadline_monotonic_ns']
                 and previous['original_trade'] == funding['swap']['trade_id_hex']
                 and previous['original_funding'] == funding['swap']['transaction_id_hex'],
                 'S05_FUNDING_CONTINUATION_ORIGINAL_PARENT')
            need(failed_prepare['response']['status'] == 'refused'
                 and failed_prepare['response']['error_code'] == 'AUTHORITY_GUARDED'
                 and actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                 and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures'))
                 and stopped['success'] is False and stopped['scope'] == 's05-continuation-clocks'
                 and all(r['actual_exit'] == 0 and r['actual_signal'] is None for r in stopped['owned_children']),
                 'S05_FUNDING_CONTINUATION_PRE_ATTEMPT_REFUSAL')
            for label in ('external-approve','external-fund'):
                terminal = read(ROOT/'results'/f'external-terminal-{label}.json')
                need(terminal['owner'] == 1 and terminal['canonical_charge']['success'] is True
                     and terminal['transaction_id_hex'] == read(ROOT/'results'/f'{label}-submit.json')['response']['swap']['transaction_id_hex'],
                     'S05_ORIGINAL_EXTERNAL_FUNDING_COMPLETED')
            need(read(ROOT/'results/external-fund-delivery.json')['response']['status'] == 'observed'
                 and read(ROOT/'results/abort-both-funded.json')['response']['swap']['abort_observation']['decision']
                     == 'both_funded_without_locally_known_exposure','S05_RETAINED_BOTH_FUNDED_OBSERVATION')
        if claim_stage:
            previous = read(ROOT/'continuation-funding-started.json')
            parent = read(ROOT/'controller-parent.json')
            packet = read(ROOT/'requests/native-claim.json')
            claim_parent = read(ROOT/'captures/s05-command-native-claim/native-ready-parent.json')
            need(previous['supplement_sha256'] == sha(ROOT/'continuation-funding.json')
                 and previous['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and previous['deadline_monotonic_ns'] == parent['deadline_monotonic_ns']
                 and packet['owner'] == 1 and packet['operation'] == dict(op='protective_claim',
                    command_id='08f3f999ac683faf46af2490cac9571e',trade_id_hex=funding['swap']['trade_id_hex'],fee=1)
                 and (ROOT/'requests/native-claim.retained').read_text() == '08f3f999ac683faf46af2490cac9571e'
                 and claim_parent['label'] == 's05-command-native-claim'
                 and type(claim_parent['deadline_monotonic_ns']) is int,
                 'S05_ORIGINAL_CLAIM_AND_PARENT')
            stopped = read(ROOT/'cleanup-1794178848513134234.json')
            exceptional = {r['label']:(r.get('actual_exit'),r.get('actual_signal')) for r in stopped['owned_children']
                           if r.get('actual_exit') != 0 or r.get('actual_signal') is not None}
            need(stopped['success'] is False and stopped['scope'] == 's05-continuation-funding'
                 and exceptional == {'fee-assemble':(1,None),'s05-command-native-claim':(None,15)},
                 'S05_ORIGINAL_CLAIM_COLLECTOR_FAILURE')
            failed_external = read(ROOT/'results/external-terminal-external-failed-claim.json')
            observed = read(ROOT/'results/bob-observe-public-preimage.json')['response']['swap']
            need(failed_external['canonical_charge']['success'] is False and observed['possibly_exposed'] is True
                 and observed['observed_preimage_transaction_id_hex'] == failed_external['transaction_id_hex'],
                 'S05_ORIGINAL_PUBLIC_EXPOSURE_RETAINED')
            need(selected.get('handover_build_id') == '966f168492c0659a5b1e02acf536aeb0a29e404c08a646a802588b3a396e6e86',
                 'S05_EXACT_HANDOVER_ASSEMBLER_BUILD')
            _,handover = base.validated_build_selection(store,selected['handover_build_id'])
            need(set(handover['roles']) == {'generator'}
                 and handover['roles']['generator']['sha256'] == 'b8c849c8dbdaf04ee1458027f67255e6b7ab1b1fe07d49b693eb57e2dd0a0f01'
                 and handover['provenance']['original_runtime_sha256'] == sha(ROOT/'runtime.json')
                 and handover['provenance']['native_manifest_sha256'] == sha(ROOT/'native/manifest.json'),
                 'S05_EXACT_HANDOVER_ASSEMBLER_CONTEXT')
            self.handover_assembler = str(store.object(handover['roles']['generator']['sha256']))
        if stage in ('query-claim-socket-retry','resume-claim','resume-claim-codec'):
            query_parent = read(ROOT/'continuation-query-claim-started.json')
            stopped = read(ROOT/'cleanup-1794180810555354274.json')
            wait = read(ROOT/'captures/s05-query-original-claim/wait.json')
            exceptions = {r['label']:(r.get('actual_exit'),r.get('actual_signal')) for r in stopped['owned_children']
                          if r.get('actual_exit') != 0 or r.get('actual_signal') is not None}
            need(query_parent['supplement_sha256'] == sha(ROOT/'continuation-query-claim.json')
                 and query_parent['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and query_parent['original_claim_deadline_ns'] == read(ROOT/'captures/s05-command-native-claim/native-ready-parent.json')['deadline_monotonic_ns']
                 and stopped['scope'] == 's05-query-claim' and stopped['success'] is False
                 and exceptions == {'s05-query-original-claim':(101,None)}
                 and wait['actual_exit'] == 101 and wait['timed_out'] is False,
                 'S05_EXACT_FIRST_QUERY_SOCKET_FAILURE')
            quarantine = read(ROOT/'query-socket-quarantine.json')
            need(quarantine.get('schema') == 'cec-swaps-s05-query-socket-quarantine-v1'
                 and quarantine.get('root') == str(ROOT)
                 and quarantine.get('original_query_capture_sha256') == sha(ROOT/'captures/s05-query-original-claim/process.json')
                 and type(quarantine.get('entries')) is list and len(quarantine['entries']) == 2,
                 'S05_QUERY_SOCKET_QUARANTINE_EVIDENCE')
            wanted = {str(ROOT/'owner-1.sock'):62078989,str(ROOT/'owner-1.sock.control'):62079004}
            need({row.get('original_path'):row.get('inode') for row in quarantine['entries']} == wanted,
                 'S05_QUERY_SOCKET_QUARANTINE_EXACT_INODES')
            for row in quarantine['entries']:
                target = Path(row['quarantine_path'])
                metadata = target.lstat()
                need(not os.path.lexists(row['original_path']) and target.parent == ROOT/'captures/s05-command-native-claim'
                     and target.name == 'retained-'+Path(row['original_path']).name
                     and target.resolve(strict=True) == target and stat.S_ISSOCK(metadata.st_mode)
                     and metadata.st_uid == os.getuid() and metadata.st_ino == row['inode']
                     and row['connect_errno'] == 'ECONNREFUSED' and row['old_pid_absent'] is True,
                     'S05_QUERY_SOCKET_QUARANTINE_RETAINED')
            if stage == 'query-claim-socket-retry':
                need(not any(os.path.lexists(ROOT/name) for name in ('results/native-claim-original-query.json',
                     'results/native-claim-original-query-financial.json','s05-native-claim-original-query-actor.json',
                     's05-native-claim-original-query-attempt-1-actor.json')),'S05_FIRST_QUERY_FAILED_BEFORE_REPORT')
        if stage in ('resume-claim','resume-claim-codec'):
            query = read(ROOT/'results/native-claim-original-query.json')
            metrics = read(ROOT/'s05-native-claim-original-query-attempt-1-actor.json')
            query_stop = read(ROOT/selected['query_cleanup_file'])
            query_parent = read(ROOT/'continuation-query-claim-socket-started.json')
            query_result = read(ROOT/'continuation-query-claim-socket-result.json')
            need(query_parent['supplement_sha256'] == sha(ROOT/'continuation-query-claim-socket.json')
                 and query_parent['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and query_parent['original_claim_deadline_ns'] == read(ROOT/'captures/s05-command-native-claim/native-ready-parent.json')['deadline_monotonic_ns']
                 and query_result['status'] == 'PASS' and query_result['query_only'] is True
                 and query_result['query_sha256'] == sha(ROOT/'results/native-claim-original-query.json')
                 and query_result['financial_sha256'] == sha(ROOT/'results/native-claim-original-query-financial.json')
                 and query_result['actor_sha256'] == sha(ROOT/'s05-native-claim-original-query-attempt-1-actor.json'),
                 'S05_ORIGINAL_QUERY_EVIDENCE_JOIN')
            need(query['schema'] == 'cec-swaps-s05-original-claim-query-v1'
                 and query['local_request_id'] == '08f3f999ac683faf46af2490cac9571e'
                 and query['request_sha256'] == read(ROOT/'w/q/client/08f3f999ac683faf46af2490cac9571e.request.json')['request_sha256_hex']
                 and metrics['outcome'] == 'stopped' and metrics['terminal_error'] is None
                 and all(metrics[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures'))
                 and query_stop['success'] is True and query_stop['scope'] == 's05-query-claim-socket-retry'
                 and all(r['actual_exit'] == 0 and r['actual_signal'] is None for r in query_stop['owned_children']),
                 'S05_HEALTHY_ORIGINAL_CLAIM_QUERY_REQUIRED')
        if stage == 'resume-claim-codec':
            old_marker = read(ROOT/'continuation-claim-started.json')
            old_config = read(ROOT/'s05-native-claim-continue-config.json')
            stopped = read(ROOT/'cleanup-1794181790806281396.json')
            wait = read(ROOT/'captures/s05-command-native-claim-02/wait.json')
            exceptions = {r['label']:(r.get('actual_exit'),r.get('actual_signal')) for r in stopped['owned_children']
                          if r.get('actual_exit') != 0 or r.get('actual_signal') is not None}
            cap_hash = sha(ROOT/'w/q/swap-claim-continuation.json')
            need(old_marker['supplement_sha256'] == sha(ROOT/'continuation-claim.json')
                 and old_marker['original_parent_sha256'] == sha(ROOT/'controller-parent.json')
                 and old_marker['original_claim_deadline_ns'] == read(ROOT/'captures/s05-command-native-claim/native-ready-parent.json')['deadline_monotonic_ns']
                 and old_marker['deadline_monotonic_ns'] == old_marker['original_claim_deadline_ns']
                 and old_marker['query_only'] is False
                 and stopped['scope'] == 's05-resume-claim' and stopped['success'] is False
                 and exceptions == {'s05-command-native-claim':(101,None)}
                 and wait['actual_exit'] == 101 and wait['timed_out'] is False
                 and old_config['swap_claim_continuation'] == dict(path=str(ROOT/'w/q/swap-claim-continuation.json'),sha256_hex=cap_hash),
                 'S05_EXACT_PRE_ACTOR_CLAIM_CODEC_FAILURE')
            need(not any(os.path.lexists(ROOT/name) for name in ('w/q/swap-claim-continuation.used',
                 'results/native-claim-continue.json','s05-native-claim-continue-actor.json',
                 's05-native-claim-continue-codec-actor.json','s05-native-claim-continue-codec-config.json',
                 'results/native-claim-continue-codec.json','results/native-claim-continue-codec-financial.json')),
                 'S05_CODEC_FAILURE_BEFORE_ACTOR_OR_CAP_USE')
            original = read(ROOT/'results/native-claim-original-query-financial.json')
            failed = read(ROOT/'results/native-claim-continue-financial.json')
            for key in ('command_id','native_command','trade_id','branch','fee','transaction',
                        'candidate_sha256','proof_sha256','frames','inputs'):
                need(failed[key] == original[key],'S05_CODEC_ORIGINAL_FINANCIAL_'+key.upper())
            validation = read(ROOT/'offline-capability-validation.json')
            need(validation.get('schema') == 'cec-swaps-s05-offline-capability-validation-v1'
                 and validation.get('status') == 'PASS' and validation.get('owner_build_id') == owner_build
                 and validation.get('wallet_test_sha256') == owner['roles']['wallet_test']['sha256']
                 and validation.get('failed_config_sha256') == sha(ROOT/'s05-native-claim-continue-config.json')
                 and validation.get('cap_sha256') == cap_hash,'S05_ACTUAL_OFFLINE_CAPABILITY_LOAD_REQUIRED')
        return dict(value=selected,path=path,sha256=expected,owner_build_id=owner_build,clocks=clocks,funding_resume=funding_resume,claim_stage=stage if claim_stage else None,
                    trade=funding['swap']['trade_id_hex'],funding=funding['swap']['transaction_id_hex'])

    def continue_original(self):
        """Finish the retained funded trade after a corrected read-only first gate."""
        selection = self.continuation
        need(selection is not None,'S05_CONTINUATION_SELECTED')
        if selection['claim_stage'] is not None: return self.continue_claim()
        marker = ROOT/('continuation-funding-started.json' if selection['funding_resume'] else 'continuation-clocks-started.json' if selection['clocks'] else 'continuation-started.json')
        need(not os.path.lexists(marker),'S05_CONTINUATION_ALREADY_CONSUMED')
        need(time.monotonic_ns() < self.capture.deadline_ns,'S05_CONTINUATION_PARENT_EXPIRED')
        timing = read(ROOT/'trade.json')['terms']['timing']
        need(int(time.time()) < min(timing['quote_expiry'],timing['last_new_exposure']),
             'S05_ORIGINAL_TERMS_NO_NEW_EXPOSURE_EXPIRED')
        # This is an offline profile query before clocks or services.
        phase(self.capture,self.roles,'validate-profile')
        need(self.run.processes() == [] or not any(self.run.check_process(r) for r in self.run.processes()),
             'S05_CONTINUATION_SERVICES_MUST_BE_STOPPED')
        save(marker,dict(schema='cec-swaps-s05-continuation-started-v1',
            supplement_sha256=selection['sha256'],owner_build_id=selection['owner_build_id'],
            original_parent_sha256=sha(ROOT/'controller-parent.json'),deadline_monotonic_ns=self.total_deadline_ns,
            original_funding=selection['funding'],original_trade=selection['trade']))
        success = False
        evm = module('swaps_s05_continued_evm',C/'scripts/cec-swap-base-local.py')
        selected_rpc = read(ROOT/'w/p/swap-external-selection.json')['rpc']
        need(read(ROOT/'w/q/swap-external-selection.json')['rpc'] == selected_rpc,'S05_ORIGINAL_BOTH_RPC_PINS')
        host,port = selected_rpc.rsplit(':',1)
        need(host == '127.0.0.1' and port.isdigit(),'S05_ORIGINAL_LOOPBACK_RPC')
        deployment = read(ROOT/'evm/deployment.json')
        try:
            with evm.LocalChain(ROOT/'evm',port=int(port),block_time_seconds=deployment['block_time_seconds']) as chain:
                need(chain.endpoint == 'http://'+selected_rpc
                     and chain.config['genesis_hash'] == deployment['genesis_hash']
                     and chain.config['genesis_timestamp'] == deployment['genesis_timestamp'],
                     'S05_ORIGINAL_EVM_GENESIS_AND_ENDPOINT')
                need(time.monotonic_ns() < self.capture.deadline_ns,'S05_CONTINUATION_PARENT_EXPIRED')
                for actor in ('alice','bob'):
                    need(all(int(chain.rpc.call('eth_getTransactionCount',[deployment['roles'][actor],tag]),16) == (2 if selection['funding_resume'] and actor == 'bob' else 0)
                             for tag in ('latest','pending')),'S05_ORIGINAL_EXTERNAL_NONCES')
                if selection['funding_resume']: self.verify_original_external_transactions(chain,deployment)
                self.clock()
                self.lifecycle('s05-continued-native-start','start',deadline_ns=self.capture.deadline_ns)
                before,after = self.fresh_restart_height()
                save(ROOT/('continuation-funding-native-advance.json' if selection['funding_resume'] else 'continuation-clocks-native-advance.json' if selection['clocks'] else 'continuation-native-advance.json'),
                     dict(height_after_start=before,height_after_fresh_blocks=after,required_advance=3))
                cut = max(2,self.height()-1)
                self.history(cut); self.start_recovery_history(cut)
                self.start_providers()
                # Terminal refusal is retained. This distinct read-only request
                # observes the same trade after the corrected authenticated refresh.
                if selection['funding_resume']:
                    alice = self.external('alice-before-claim-status',0,selection['trade'],dict(operation='status'))
                    need(alice['attempt_ids_hex'] == [] and alice['possibly_exposed'] is False
                         and all(int(row['actual_paid']) == int(row['unresolved_reserved']) == 0 for row in alice['accounting']),
                         'S05_ALICE_HAS_NO_PRIOR_ATTEMPT_OR_EXPOSURE')
                label = 'abort-both-funded-original-continuation' if selection['funding_resume'] else 'abort-native-only-fresh-clocks' if selection['clocks'] else 'abort-native-only-refreshed'
                abort = self.external(label,1,selection['trade'],dict(operation='abort'))['abort_observation']
                actor = read(ROOT/f's05-{label}-actor.json')
                need(actor['outcome'] == 'stopped' and actor['terminal_error'] is None
                     and all(actor[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                     'S05_CORRECTED_ABORT_HEALTHY_READONLY_ACTOR')
                need(abort['decision'] == ('both_funded_without_locally_known_exposure' if selection['funding_resume'] else 'native_only_funded') and abort['financial_effects'] is False
                     and abort['native_funding_transaction_id_hex'] == selection['funding']
                     and abort['native_consumed_by_transaction_id_hex'] is None
                     and abort['native_verified_height'] >= max(cut,read(ROOT/'results/state-native-funded-1.json')['height'])
                     and abort['external']['state'] == ('FundedWithoutLocallyKnownExposure' if selection['funding_resume'] else 'Absent')
                     and abort['external']['locally_known_exposure'] is False,
                     'S05_CORRECTED_ORIGINAL_NATIVE_ONLY_ABORT')
                save(ROOT/('continuation-funding-observation.json' if selection['funding_resume'] else 'continuation-clocks-observation.json' if selection['clocks'] else 'continuation-observation.json'),dict(status='PASS',owner_build_id=selection['owner_build_id'],
                    trade_id_hex=selection['trade'],native_funding_transaction_id_hex=selection['funding'],
                    result_sha256=sha(ROOT/'results'/f'{label}.json'),actor_sha256=sha(ROOT/f's05-{label}-actor.json'),
                    native_observation=abort,
                    supplement_sha256=selection['sha256'],original_failed_abort_sha256=sha(ROOT/'results/abort-native-only.json')))
                self.complete_pair(evm,chain,deployment,selection['trade'],selection['funding'])
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s05-continuation-funding' if selection['funding_resume'] else 's05-continuation-clocks' if selection['clocks'] else 's05-continuation')
        if success: self.verify_final()

    def continue_claim(self):
        selection = self.continuation
        socket_retry = selection['claim_stage'] == 'query-claim-socket-retry'
        query_only = selection['claim_stage'] in ('query-claim','query-claim-socket-retry')
        codec_retry = selection['claim_stage'] == 'resume-claim-codec'
        stem = 'continuation-claim-codec' if codec_retry else 'continuation-query-claim-socket' if socket_retry else 'continuation-query-claim' if query_only else 'continuation-claim'
        marker = ROOT/f'{stem}-started.json'
        need(not os.path.lexists(marker),'S05_CONTINUATION_ALREADY_CONSUMED')
        original_phase = read(ROOT/'captures/s05-command-native-claim/native-ready-parent.json')['deadline_monotonic_ns']
        self.capture.deadline_ns = min(self.capture.deadline_ns,original_phase)
        self.recovery_deadline_ns = self.capture.deadline_ns
        need(time.monotonic_ns() < self.capture.deadline_ns,'S05_ORIGINAL_CLAIM_PHASE_EXPIRED')
        phase(self.capture,self.roles,'validate-profile')
        need(not any(self.run.check_process(r) for r in self.run.processes()),'S05_CONTINUATION_SERVICES_MUST_BE_STOPPED')
        save(marker,dict(schema='cec-swaps-s05-claim-controller-started-v1',
            supplement_sha256=selection['sha256'],owner_build_id=selection['owner_build_id'],
            original_parent_sha256=sha(ROOT/'controller-parent.json'),original_claim_deadline_ns=original_phase,
            deadline_monotonic_ns=self.capture.deadline_ns,query_only=query_only))
        success = False
        evm = None
        deployment = read(ROOT/'evm/deployment.json')
        context = contextlib.nullcontext(None)
        if not query_only:
            evm = module('swaps_s05_claim_evm',C/'scripts/cec-swap-base-local.py')
            rpc = read(ROOT/'w/p/swap-external-selection.json')['rpc']
            need(read(ROOT/'w/q/swap-external-selection.json')['rpc'] == rpc,'S05_ORIGINAL_BOTH_RPC_PINS')
            host,port = rpc.rsplit(':',1)
            need(host == '127.0.0.1' and port.isdigit(),'S05_ORIGINAL_LOOPBACK_RPC')
            context = evm.LocalChain(ROOT/'evm',port=int(port),block_time_seconds=deployment['block_time_seconds'])
        try:
            with context as chain:
                if chain is not None:
                    need(chain.config['genesis_hash'] == deployment['genesis_hash']
                         and chain.config['genesis_timestamp'] == deployment['genesis_timestamp'],
                         'S05_ORIGINAL_EVM_GENESIS_AND_ENDPOINT')
                    for actor,nonce in (('alice',1),('bob',2)):
                        need(all(int(chain.rpc.call('eth_getTransactionCount',[deployment['roles'][actor],tag]),16) == nonce
                                 for tag in ('latest','pending')),'S05_ORIGINAL_CLAIM_EXTERNAL_NONCES')
                    self.verify_original_external_transactions(chain,deployment,include_failed_claim=True)
                self.clock()
                self.lifecycle('s05-claim-native-start','start',deadline_ns=self.capture.deadline_ns)
                before,after = self.fresh_restart_height()
                save(ROOT/f'{stem}-native-advance.json',dict(height_after_start=before,height_after_fresh_blocks=after))
                cut = max(2,self.height()-1)
                self.history(cut); self.start_recovery_history(cut); self.start_providers()
                if query_only:
                    self.step('query-original-claim')
                    query = read(ROOT/'results/native-claim-original-query.json')
                    metrics_path = ROOT/('s05-native-claim-original-query-attempt-1-actor.json' if socket_retry else 's05-native-claim-original-query-actor.json')
                    metrics = read(metrics_path)
                    need(query['local_request_id'] == '08f3f999ac683faf46af2490cac9571e'
                         and query['request_sha256'] == read(ROOT/'w/q/client/08f3f999ac683faf46af2490cac9571e.request.json')['request_sha256_hex']
                         and metrics['outcome'] == 'stopped' and metrics['terminal_error'] is None
                         and all(metrics[k] == 0 for k in ('proof_jobs_started','network_jobs_started','worker_failures')),
                         'S05_ORIGINAL_CLAIM_QUERY_ZERO_JOBS')
                    save(ROOT/f'{stem}-result.json',dict(status='PASS',query_only=True,
                        query_sha256=sha(ROOT/'results/native-claim-original-query.json'),
                        financial_sha256=sha(ROOT/'results/native-claim-original-query-financial.json'),
                        actor_sha256=sha(metrics_path),
                        original_claim_deadline_ns=original_phase,supplement_sha256=selection['sha256']))
                else:
                    original = read(ROOT/'results/native-claim-original-query-financial.json')
                    label = 'native-claim-continue-codec' if codec_retry else 'native-claim-continue'
                    claimed = self.command(label,1,
                        dict(op='continue',command_id='08f3f999ac683faf46af2490cac9571e'),original_label='native-claim',
                        claim_continuation=ROOT/'w/q/swap-claim-continuation.json')
                    metrics = read(ROOT/f's05-{label}-actor.json')
                    need(metrics['outcome'] == 'stopped' and metrics['terminal_error'] is None
                         and metrics['proof_jobs_started'] == metrics['worker_failures'] == 0,
                         'S05_ORIGINAL_CLAIM_CONTINUATION_ZERO_NEW_PROOFS')
                    current = read(ROOT/'results'/f'{label}-financial.json')
                    for field in ('command_id','native_command','trade_id','branch','fee','transaction',
                                  'candidate_sha256','proof_sha256','frames','inputs'):
                        need(current[field] == original[field],'S05_ORIGINAL_CLAIM_CONTINUATION_'+field.upper())
                    tx = claimed['transaction_id_hex']
                    need(tx == original['transaction'],'S05_ORIGINAL_CLAIM_TRANSACTION')
                    self.included(tx)
                    self.complete_after_claim(evm,chain,deployment,selection['trade'],selection['funding'],tx)
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s05-query-claim-socket-retry' if socket_retry else 's05-query-claim' if query_only else 's05-resume-claim-codec' if codec_retry else 's05-resume-claim')
        if success and not query_only: self.verify_final()

    def fee_assemble(self,request):
        helper = getattr(self,'handover_assembler',None)
        if helper is None: return super().fee_assemble(request)
        keys = self.financial_member_keys() if request['operation'] == 'manifest' else None
        serial = 0
        while (ROOT/f'claim-fee-assemble-{serial}-input.json').exists(): serial += 1
        source,target = (ROOT/f'claim-fee-assemble-{serial}-{kind}.json' for kind in ('input','output'))
        save(source,request)
        self.capture.call('claim-fee-assemble',[helper,'__p5_assemble',self.native_directory,ROOT/'history',
            self.fee_height,source,target],{**os.environ,'RAYON_NUM_THREADS':'4'},timeout=1800)
        value = read(target)
        if request['operation'] == 'manifest':
            for side in ('old','target'):
                need(len(value[side+'_members']) == 4 and {r['cec_key_hex'] for r in value[side+'_members']} == keys,
                     'S05_HANDOVER_EXACT_ORIGINAL_FOUR')
            reference = value['target_authority']['effective_height']-1
            need(type(reference) is int and 0 < reference < 4096,'S05_HANDOVER_REFERENCE')
            self.history(reference+1); self.fee_height = reference
        return value

    def verify_original_external_transactions(self,chain,deployment,include_failed_claim=False):
        operations = [('external-approve',0,'bob','token',True),('external-fund',1,'bob','escrow',True)]
        if include_failed_claim: operations.append(('external-failed-claim',0,'alice','escrow',False))
        for label,nonce,actor,destination,succeeded in operations:
            original = read(ROOT/'results'/f'external-terminal-{label}.json')
            txid = '0x'+original['transaction_id_hex']
            receipt = chain.rpc.call('eth_getTransactionReceipt',[txid])
            tx = chain.rpc.call('eth_getTransactionByHash',[txid])
            charge = original['canonical_charge']
            need(receipt is not None and tx is not None and receipt['status'] == ('0x1' if succeeded else '0x0')
                 and receipt['transactionHash'].lower() == txid and tx['hash'].lower() == txid
                 and int(tx['nonce'],16) == nonce and tx['from'].lower() == deployment['roles'][actor].lower()
                 and tx['to'].lower() == deployment[destination].lower()
                 and receipt['blockHash'] == tx['blockHash']
                 and int(receipt['blockNumber'],16) == charge['block']['number']
                 and list(bytes.fromhex(receipt['blockHash'][2:])) == charge['block']['hash']
                 and int(receipt['gasUsed'],16)*int(receipt['effectiveGasPrice'],16) == int(charge['paid']),
                 'S05_ORIGINAL_EXTERNAL_TRANSACTION')
            block = chain.rpc.call('eth_getBlockByNumber',[receipt['blockNumber'],False])
            need(block['hash'] == receipt['blockHash'],'S05_ORIGINAL_EXTERNAL_CANONICAL_BLOCK')

    def fresh_restart_height(self):
        # Stored API height is already readable during native restart. Require
        # three new blocks from every original validator before selecting DATA.
        before = self.height()
        need(type(before) is int and 0 <= before <= 4092,'S05_FRESH_RESTART_HEIGHT_CAPACITY')
        after = self.until(self.height,lambda height:type(height) is int and height >= before+3,
                           'S05_FRESH_RESTART_NATIVE_ADVANCE',seconds=240)
        return before,after

    def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
        target = max(1,self.height()-1) if height is None else height
        need(0 < target < 4095,'S05_FINITE_CUT')
        self.until(self.height,lambda h:h>target,'S05_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1); self.start_recovery_history(target+1)
        def ready(deadline):
            need(all(self.api(i,'get_health')['height'] >= target for i in self.active_indices),'S05_ORIGINAL_FOUR')
            self.financial_ready(deadline)
        phase(self.capture,self.roles,name,target,native_ready=ready if release else None,completed_without_ready=completed_without_ready,**extra)

    def snapshot(self,name,owners=(0,1,2),height=None):
        paths = [ROOT/f's05-{name}-reopened-owner-{n}-snapshot.json' for n in owners]
        audits = [ROOT/'results'/f'state-{name}-{n}.json' for n in owners]
        present = [p.exists() for p in (*paths,*audits)]
        need(not any(present) or all(present),'S05_PARTIAL_OBSERVATION_RETAIN_ORIGINAL')
        if not any(present):
            target = max(1,self.height()-1) if height is None else height
            for n in owners: self.step('snapshot',target,CEC_SWAPS_S05_OWNER=str(n),CEC_SWAPS_S05_LABEL=name)
        rows = [read(p) for p in paths]
        checks = [read(p) for p in audits]
        need(len({(r['height'],r['state_hash']) for r in rows}) == 1
             and all(c['height'] == r['height'] and c['disk_reopened'] and c['trade_closure_audited'] for r,c in zip(rows,checks))
             and len({base.encoded(c['native_context']) for c in checks}) == 1,'S05_EXACT_REOPENED_SHARED_CUT')
        need(height is None or rows[0]['height'] == height,'S05_SELECTED_CUT')
        return rows

    def command_id(self,label):
        return base.hashlib.sha256(b'CEC-SWAPS-S05-command-v1\0'+str(ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def command(self,label,owner,operation,original_label=None,claim_continuation=None):
        request = ROOT/'requests'/f'{label}.json'
        content = dict(schema='cec-swaps-s05-command-v1',label=label,owner=owner,operation=operation,drop_native_ack=False)
        if original_label: content['original_label'] = original_label
        exact(request,base.encoded(content))
        result = ROOT/'results'/f'{label}.json'
        selected_cap = {}
        if claim_continuation is not None:
            need(self.continuation is not None and self.continuation['claim_stage'] in ('resume-claim','resume-claim-codec')
                 and claim_continuation == ROOT/'w/q/swap-claim-continuation.json'
                 and sha(claim_continuation) == self.continuation['value']['retained_files']['w/q/swap-claim-continuation.json']
                 and original_label == 'native-claim' and operation['op'] == 'continue',
                 'S05_EXPLICIT_ORIGINAL_CLAIM_CAP')
            selected_cap['CEC_SWAPS_S05_CLAIM_CONTINUATION'] = str(claim_continuation)
        if not result.exists(): self.step('command',release=operation['op'] in ('fund','claim','protective_claim','refund','continue'),
            completed_without_ready=(ROOT/'requests'/f'{original_label or label}.retained').exists(),CEC_SWAPS_S05_REQUEST=str(request),**selected_cap)
        value = read(result)
        need(value['request_sha256'] == sha(request) and value['response']['status'] not in ('refused','deferred','stopped','unknown'),'S05_ACTUAL_COMMAND_COMPLETION')
        return value['response']['swap']

    def external(self,label,owner,trade,operation):
        return self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation))

    def transact(self,label,owner,trade,action,secret=None,gas=300000,expected_success=True,prepare_label=None):
        operation = dict(operation='prepare',action=action,gas_limit=gas,max_fee_per_gas=2000000000,max_priority_fee_per_gas=1000000000)
        if secret is not None: operation['preimage_hex'] = secret
        prepared = self.external(prepare_label or label+'-prepare',owner,trade,operation)
        attempt = prepared['attempt_id_hex']
        signed = self.external(label+'-sign',owner,trade,dict(operation='sign',attempt_id_hex=attempt))
        if action == 'Claim' and not expected_success:
            # The sole owner process has stopped after durable exposure and exact
            # signature. Reopen queries that same original before any submission.
            queried = self.external(label+'-interruption-query',owner,trade,dict(operation='query',attempt_id_hex=attempt))
            need(queried['possibly_exposed'] and attempt in queried['attempt_ids_hex'],'S05_REOPEN_RETAINS_EXPOSURE_AND_ORIGINAL_ATTEMPT')
            save(ROOT/'external-interruption.json',dict(status='PASS',boundary='durable exposed and signed; owner stop/reopen before submit',attempt_id_hex=attempt,
                original_signed_result_sha256=sha(ROOT/'results'/f'{label}-sign.json'),query_result_sha256=sha(ROOT/'results'/f'{label}-interruption-query.json'),
                replacement_created=False))
        submitted = self.external(label+'-submit',owner,trade,dict(operation='submit',attempt_id_hex=attempt))
        original_parent = self.capture.deadline_ns
        query_deadline = min(original_parent,time.monotonic_ns()+300*10**9)
        query_index = 0
        try:
            self.capture.deadline_ns = query_deadline
            while True:
                query_label = label+'-query'+('' if query_index == 0 else f'-{query_index}')
                queried = self.external(query_label,owner,trade,dict(operation='query',attempt_id_hex=attempt))
                charge = queried['canonical_charge']
                if charge is not None: break
                need(time.monotonic_ns() < query_deadline,'S05_ORIGINAL_EXTERNAL_OUTCOME_UNKNOWN')
                time.sleep(1)
                query_index += 1
        finally:
            self.capture.deadline_ns = original_parent
        need(isinstance(charge,dict) and charge['success'] is expected_success,'S05_EXACT_CANONICAL_EXTERNAL_OUTCOME')
        if action == 'Claim' and not expected_success:
            need(queried['possibly_exposed'],'S05_FAILED_CLAIM_EXPOSURE_RETAINED')
            save(ROOT/'failed-exposure.json',dict(status='PASS',attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge,
                possibly_exposed=True,original_attempt_reopened=True))
        if expected_success and action in ('Fund','Claim','Refund'):
            self.external(label+'-delivery',owner,trade,dict(operation='verify_delivery',transaction_id_hex=submitted['transaction_id_hex'],action=action))
        exact(ROOT/'results'/f'external-terminal-{label}.json',base.encoded(dict(owner=owner,action=action,
            attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge)))
        return attempt, submitted, queried

    def transfer(self,name,owner,recipient,asset,amount,required):
        path = ROOT/'requests'/f'{name}.json'
        exact(path,base.encoded(dict(schema='cec-swaps-s05-transfer-v1',label=name,owner=owner,recipient=recipient,
            asset_hex=asset,amount=amount,fee=self.plan['offered_fee_atoms'],required_input=required)))
        if not (ROOT/'results'/f'{name}-inputs.json').exists(): self.step('transfer',release=True,
            completed_without_ready=(ROOT/'requests'/f'{name}-approval.json').exists(),CEC_SWAPS_S05_REQUEST=str(path))
        result = read(ROOT/'results'/f'{name}.json'); inputs = read(ROOT/'results'/f'{name}-inputs.json')
        self.included(result['transaction'])
        rows = self.snapshot(name+'-received',(owner,recipient))
        need(inputs['transaction'] == result['transaction'] and inputs['inputs'].count(required) == 1,'S05_ORIGINAL_PAYOUT_CONSUMED_ONCE')
        spent = [n for n in rows[0]['notes'] if n['nullifier'] == required]
        received = [n for n in rows[1]['notes'] if n['origin'] == result['transaction'] and n['asset'] == asset and int(n['amount']) == amount]
        need(len(spent) == len(received) == 1 and spent[0]['spent'] and not spent[0]['eligible'] and received[0]['eligible'],'S05_AUTHENTICATED_PAYOUT_SPEND_AND_CAROL_DELIVERY')
        return result['transaction'],rows

    def select_evm(self,chain,deployment):
        keys = read(ROOT/'evm/keys.json')
        decode = lambda v:list(bytes.fromhex(v.removeprefix('0x')))
        selected = dict(genesis=decode(deployment['genesis_hash']),token=decode(deployment['token']),token_code_hash=decode(deployment['token_runtime_keccak']),
            escrow=decode(deployment['escrow']),escrow_code_hash=decode(deployment['escrow_runtime_keccak']),maximum_head_age=30,maximum_ancestry=8192)
        for n,actor in ((0,'alice'),(1,'bob')):
            key = ROOT/'w'/DEVICES[n]/'swap-external-key'
            exact(key,bytes.fromhex(keys[actor]['private_key']))
            exact(key.parent/'swap-external-selection.json',base.encoded(dict(rpc=chain.endpoint.removeprefix('http://'),policy=selected,
                signer_key=dict(path=str(key),sha256_hex=sha(key)),emergency_reserve=10**16)))

    def check_external_accounting(self,evm,chain,deployment,external):
        receipts = [read(ROOT/'results'/f'external-terminal-{name}.json') for name in
                    ('external-approve','external-fund','external-failed-claim','external-claim')]
        need(len({r['transaction_id_hex'] for r in receipts}) == 4,'S05_FOUR_DISTINCT_EXTERNAL_ORIGINALS')
        actors = {}
        for owner,actor in ((0,'alice'),(1,'bob')):
            state = external[actor]
            fees = state['accounting']
            need(all(int(f['unresolved_reserved']) == 0 and int(f['actual_paid']) <= int(f['ceiling']) for f in fees)
                 and int(state['residual_allowance']) == 0,'S05_EXTERNAL_NO_UNRESOLVED_FEES_OR_ALLOWANCE')
            charges = [r['canonical_charge'] for r in receipts if r['owner'] == owner]
            need(all(int(c['paid']) == int(c['gas_used'])*int(c['effective_gas_price']) for c in charges),'S05_LOCAL_GAS_ACTUAL_COST')
            paid = sum(int(c['paid']) for c in charges)
            balance = int(chain.rpc.call('eth_getBalance',[deployment['roles'][actor],'latest']),16)
            need(paid == sum(int(f['actual_paid']) for f in fees)
                 and deployment['initial_actor_eth_wei']-balance == paid,'S05_EXACT_ACTOR_ETH_DEBIT')
            tokens = evm.execute(chain.rpc,dict(action='balance',token=deployment['token'],recipient=deployment['roles'][actor]))['units']
            need(tokens == 5000000,'S05_ACTUAL_FINAL_EXTERNAL_TOKEN_DELIVERY')
            actors[actor] = dict(address=deployment['roles'][actor],token_units=tokens,eth_before=deployment['initial_actor_eth_wei'],
                                eth_after=balance,gas_paid_wei=paid,accounting=fees,residual_allowance=0)
        held = evm.execute(chain.rpc,dict(action='balance',token=deployment['token'],recipient=deployment['escrow']))['units']
        liabilities = int(chain.rpc.call('eth_call',[dict(to=deployment['escrow'],data=evm.data('liabilities()',[])),'latest']),16)
        need(held == liabilities == 0,'S05_EXTERNAL_ESCROW_FULLY_SETTLED')
        head = evm.latest(chain.rpc)
        save(ROOT/'external-accounting.json',dict(status='PASS',chain_id=deployment['chain_id'],genesis_hash=deployment['genesis_hash'],
            token=deployment['token'],token_runtime_keccak=deployment['token_runtime_keccak'],escrow=deployment['escrow'],
            escrow_runtime_keccak=deployment['escrow_runtime_keccak'],actors=actors,escrow_units=held,liabilities=liabilities,
            local_l1_fee_wei=0,receipts=receipts,head={k:head[k] for k in ('number','hash','timestamp')},
            operator_setup_transactions=deployment['setup_transactions']))

    def complete_pair(self,evm,chain,deployment,trade,fund_tx):
        self.transact('external-approve',1,trade,'Approve')
        _,external_fund,_ = self.transact('external-fund',1,trade,'Fund')
        self.external('alice-track-original-funding',0,trade,dict(operation='track_funding',
            transaction_id_hex=external_fund['transaction_id_hex']))
        abort = self.external('abort-both-funded',1,trade,dict(operation='abort'))['abort_observation']
        need(abort['decision'] == 'both_funded_without_locally_known_exposure' and abort['financial_effects'] is False,'S05_BOTH_FUNDED_ABORT_OBSERVATION')
        secret = (ROOT/'w/p/swap-secret').read_bytes().hex()
        retry_prepare = 'external-failed-claim-original-funding-prepare' if self.continuation is not None and self.continuation['funding_resume'] else None
        self.transact('external-failed-claim',0,trade,'Claim',secret,gas=30000,expected_success=False,prepare_label=retry_prepare)
        observed = self.external('bob-observe-public-preimage',1,trade,dict(operation='observe'))
        claimed = self.command('native-claim',1,dict(op='protective_claim',command_id=self.command_id('native-claim'),trade_id_hex=trade,fee=1))
        claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
        self.complete_after_claim(evm,chain,deployment,trade,fund_tx,claim_tx)

    def complete_after_claim(self,evm,chain,deployment,trade,fund_tx,claim_tx):
        secret = (ROOT/'w/p/swap-secret').read_bytes().hex()
        # Bob's real protective Claim follows the failed public disclosure.
        # Alice then completes the same external payout with its next nonce.
        self.transact('external-claim',0,trade,'Claim',secret)
        payout = self.payout('native-payout',1,claim_tx,TOKEN,250)
        onward, rows = self.transfer('native-onward',1,2,TOKEN,250,payout)
        final = self.snapshot('final-alice',(0,),height=rows[0]['height'])+rows
        need([int(r['balances'].get(CEC,0)) for r in final] == [999,28,70]
             and [int(r['balances'].get(TOKEN,0)) for r in final] == [450,0,250],'S05_FINAL_PRINCIPAL_AND_THREE_FEES')
        external = {actor:self.external('final-external-'+actor,n,trade,dict(operation='status')) for n,actor in ((0,'alice'),(1,'bob'))}
        self.check_external_accounting(evm,chain,deployment,external)
        cut = final[0]['height']; self.history(cut+1)
        save(ROOT/'journey-completion.json',dict(status='COMPLETE_PENDING_REPLAY',scope='S05 selected local implementation',asset_hex=TOKEN,
            checked_height=cut,signed_successor=cut+1,native_transactions=[fund_tx,claim_tx,onward],native_fees=3,
            original_payout=payout,external=external,final_snapshots=['s05-final-alice-reopened-owner-0-snapshot.json',
            's05-native-onward-received-reopened-owner-1-snapshot.json','s05-native-onward-received-reopened-owner-2-snapshot.json']))

    def execute(self):
        success = False
        evm = module('swaps_s05_evm',C/'scripts/cec-swap-base-local.py')
        phase(self.capture,self.roles,'validate-profile')
        need(read(ROOT/'offline-validation.json')['status'] == 'PASS','S05_OFFLINE_GATE')
        try:
            with evm.LocalChain(ROOT/'evm',block_time_seconds=2) as chain:
                deployment = chain.deploy()
                need(time.monotonic_ns() < self.capture.deadline_ns,'S05_PARENT_EXPIRED_BEFORE_NATIVE_START')
                self.clock()
                self.lifecycle('s05-native-start','start',deadline_ns=self.capture.deadline_ns)
                self.until(self.height,lambda h:h>=2,'S05_INITIAL_NATIVE_HISTORY',seconds=900)
                self.history(2); self.start_recovery_history(2)
                self.step('create',1); self.start_providers(); self.step('protect',1); self.step('contacts',1)
                self.select_evm(chain,deployment)
                initial = self.snapshot('original')
                need([int(r['balances'].get(CEC,0)) for r in initial] == [1000,30,70]
                     and [int(r['balances'].get(TOKEN,0)) for r in initial] == [700,0,0],'S05_ACTUAL_GENESIS_ALLOCATIONS')
                now = int(time.time())
                timing = dict(quote_expiry=now+7200,last_new_exposure=now+7500,native_refund=now+14400,external_refund=now+10800,
                    native_clock_lag=300,external_clock_lag=30,clock_uncertainty=2,max_observation_age=300,
                    external_resolution=60,secret_observation=120,native_claim=1800,native_recovery=600,external_claim=300,safety_margin=300)
                exact(ROOT/'requests/terms.json',base.encoded(dict(asset_hex=TOKEN,principal_atoms=250,fee=1,external_atoms='5000000',external_fee_ceiling=str(10**16),timing=timing)))
                self.step('trade-requests')
                approvals = {}
                for n,actor in ((0,'alice'),(1,'bob')):
                    request = read(ROOT/'requests'/f'approve-{actor}.json')
                    approvals[actor] = self.command(request['label'],n,request['operation'])['approval_id_hex']
                funding = self.command('native-fund',0,dict(op='fund',command_id=self.command_id('native-fund'),approval_id_hex=approvals['alice'],claimant_root_hex=self.root_id(1),fee=1))
                trade, fund_tx = funding['trade_id_hex'],funding['transaction_id_hex']
                self.included(fund_tx); self.snapshot('native-funded',(0,1))
                imported = self.command('native-import',1,dict(op='import_escrow',approval_id_hex=approvals['bob'],funder_root_hex=self.root_id(0),funding_tx_hex=fund_tx,frame_b64=''))
                need(imported['trade_id_hex'] == trade,'S05_ORIGINAL_IMPORTED_TRADE')
                abort = self.external('abort-native-only',1,trade,dict(operation='abort'))['abort_observation']
                need(abort['decision'] == 'native_only_funded' and abort['financial_effects'] is False,'S05_NATIVE_ONLY_ABORT_OBSERVATION')
                self.complete_pair(evm,chain,deployment,trade,fund_tx)
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s05-pair')
        if success: self.verify_final()

    def verify_final(self):
        journey = read(ROOT/'journey-completion.json')
        cut = journey['checked_height']
        capture = base.Capture(ROOT/'captures')
        capture.deadline_ns = self.total_deadline_ns
        try:
            folder = capture.call('s05-final-signed-replay',[self.run.binary('generator'),'__replay',ROOT/'native',ROOT/'history',str(cut)],
                {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=min(1800,max(1,(self.total_deadline_ns-time.monotonic_ns())/10**9)))
            replay = read(folder/'stdout')
            records = replay['monetary_records']; applied = replay['applied_transactions']
            expected = journey['native_transactions']
            need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
                 and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut+1,'S05_ACTUAL_SIGNED_FINAL_CUT')
            need(len(records) == len(applied) == len(expected) == len(set(expected)) == 3
                 and {r['transaction'] for r in records} == {r['transaction'] for r in applied} == set(expected),'S05_COMPLETE_MONETARY_AND_APPLIED_SETS')
            need(all(r['fee'] == 1 for r in records) and int(replay['staking']['funded_fee_atoms']) == 3
                 and int(replay['collected_fees_atomic']) == int(replay['outstanding_fee_holdings_atomic']) == 0,'S05_THREE_EXPLICIT_NATIVE_FEES')
            nullifiers = [n for r in records for n in r['nullifiers']]
            need(len(nullifiers) == len(set(nullifiers)) and nullifiers.count(journey['original_payout']) == 1,'S05_NO_DUPLICATE_CONSUMPTION')
            by_tx = {r['transaction']:r for r in records}
            need(journey['original_payout'] in by_tx[expected[2]]['nullifiers'],'S05_EXACT_ONWARD_INPUT_IN_SIGNED_HISTORY')
            final = [read(ROOT/p) for p in journey['final_snapshots']]
            need(all(r['height'] == cut and r['state_hash'] == replay['state_hash_hex'] for r in final),'S05_REOPENED_WALLETS_MATCH_SIGNED_REPLAY')
            funding_c = by_tx[expected[0]]['outputs'][0]
            need(all(n.get('commitment') != funding_c for r in final for n in r['notes']),'S05_PROTECTED_ESCROW_NOT_ORDINARY_BALANCE')
            original = [read(ROOT/f's05-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
            for before,after in zip(original,final):
                need(before['balances'].get('02'*32,0) == after['balances'].get('02'*32,0),'S05_UNRELATED_TOKEN_BALANCE')
                need(before['supplies']['tokens'] == after['supplies']['tokens'] and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex'],'S05_REGISTRY_UNCHANGED_AND_AUTHENTICATED')
                need({k:str(v) for k,v in after['supplies']['native'].items()} == {k:str(v) for k,v in replay['native_supply'].items()},'S05_SUBSIDY_SUPPLY_ACCOUNTED_SEPARATELY')
            summary = dict(status='PASS',checked_height=cut,signed_successor=cut+1,signed_checkpoint=replay['signed_state_checkpoint'],
                monetary_records=records,applied_transactions=applied,explicit_cec_fees=3,native_supply=replay['native_supply'],
                registry_digest_hex=replay['registry_digest_hex'],registry_records_sha256_hex=replay['registry_records_sha256_hex'],
                replay_capture=str(folder.relative_to(ROOT)),full_replay_sha256=sha(folder/'stdout'))
            save(ROOT/'final-replay.json',summary)
            journey['status'] = 'PASS'; journey['final_replay_sha256'] = sha(ROOT/'final-replay.json')
            save(ROOT/'journey-result.json',journey)
        finally: save(ROOT/'replay-cleanup.json',capture.stop())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','run','phase','resume','resume-clocks','resume-funding','query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path); parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path); parser.add_argument('--phase'); parser.add_argument('--height',type=int,default=1)
    parser.add_argument('--owner-build'); parser.add_argument('--supplement',type=Path); parser.add_argument('--supplement-sha256')
    args = parser.parse_args()
    need(args.root == ROOT and not ROOT.is_symlink(),'S05_EXACT_ROOT')
    base.ROOT = ROOT
    if args.action == 'prepare': prepare(args)
    else:
        stage = args.action if args.action in ('resume','resume-clocks','resume-funding','query-claim','query-claim-socket-retry','resume-claim','resume-claim-codec') else None
        journey = Journey(args.owner_build,args.supplement,args.supplement_sha256,stage)
        if stage is not None: journey.continue_original()
        elif args.action == 'phase': phase(journey.capture,journey.roles,args.phase,args.height)
        else: journey.execute()

if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
