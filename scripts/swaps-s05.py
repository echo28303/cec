#!/usr/bin/env python3
"""One current-NAM/local fixed-token exchange; no historical recovery campaign."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import signal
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
    env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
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
    def __init__(self):
        self.plan = policy(ROOT/'reviewed-plan.json')
        runtime = read(ROOT/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s05-runtime-v1','S05_RUNTIME')
        artifacts = module('swaps_s05_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS,'S05_ROLE_SET')
        for name,row in build['provenance']['source_files'].items(): need(sha(C/name) == row['sha256'],'S05_FROZEN_SOURCE')
        expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == expected and runtime['escrow_worker'] == expected['escrow'],'S05_FROZEN_ROLE_BINDING')
        base.Journey.__init__(self)
        parent = ROOT/'controller-parent.json'
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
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

    def command(self,label,owner,operation,original_label=None):
        request = ROOT/'requests'/f'{label}.json'
        content = dict(schema='cec-swaps-s05-command-v1',label=label,owner=owner,operation=operation,drop_native_ack=False)
        if original_label: content['original_label'] = original_label
        exact(request,base.encoded(content))
        result = ROOT/'results'/f'{label}.json'
        if not result.exists(): self.step('command',release=operation['op'] in ('fund','claim','protective_claim','refund','continue'),
            completed_without_ready=(ROOT/'requests'/f'{original_label or label}.retained').exists(),CEC_SWAPS_S05_REQUEST=str(request))
        value = read(result)
        need(value['request_sha256'] == sha(request) and value['response']['status'] not in ('refused','deferred','stopped','unknown'),'S05_ACTUAL_COMMAND_COMPLETION')
        return value['response']['swap']

    def external(self,label,owner,trade,operation):
        return self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation))

    def transact(self,label,owner,trade,action,secret=None,gas=300000,expected_success=True):
        operation = dict(operation='prepare',action=action,gas_limit=gas,max_fee_per_gas=2000000000,max_priority_fee_per_gas=1000000000)
        if secret is not None: operation['preimage_hex'] = secret
        prepared = self.external(label+'-prepare',owner,trade,operation)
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
                self.transact('external-approve',1,trade,'Approve')
                self.transact('external-fund',1,trade,'Fund')
                abort = self.external('abort-both-funded',1,trade,dict(operation='abort'))['abort_observation']
                need(abort['decision'] == 'both_funded_without_locally_known_exposure' and abort['financial_effects'] is False,'S05_BOTH_FUNDED_ABORT_OBSERVATION')
                secret = (ROOT/'w/p/swap-secret').read_bytes().hex()
                self.transact('external-failed-claim',0,trade,'Claim',secret,gas=30000,expected_success=False)
                observed = self.external('bob-observe-public-preimage',1,trade,dict(operation='observe'))
                claimed = self.command('native-claim',1,dict(op='protective_claim',command_id=self.command_id('native-claim'),trade_id_hex=trade,fee=1))
                claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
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
    parser.add_argument('action',choices=('prepare','run','phase'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path); parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path); parser.add_argument('--phase'); parser.add_argument('--height',type=int,default=1)
    args = parser.parse_args()
    need(args.root == ROOT and not ROOT.is_symlink(),'S05_EXACT_ROOT')
    base.ROOT = ROOT
    if args.action == 'prepare': prepare(args)
    else:
        journey = Journey()
        if args.action == 'phase': phase(journey.capture,journey.roles,args.phase,args.height)
        else: journey.execute()

if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
