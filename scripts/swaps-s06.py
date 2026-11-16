#!/usr/bin/env python3
"""One fresh current-NAM CEC/native-ETH pair and exact original-payout onward spend."""
from __future__ import annotations
import argparse
import base64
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

native = module('swaps_s06_native_helpers', C/'scripts/swaps-s04.py')
base = native.base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
ROOT = C/'.local/CEC-SWAPS/S06/r3'
SELECTOR = 'nam_payments_native::swaps_s06::native_swaps_s06_phase'
RUNTIME, WORKERS = native.RUNTIME, native.WORKERS
ROLES, DEVICES, CEC, TOKEN = native.ROLES, native.DEVICES, native.CEC, native.TOKEN


def default_plan():
    # Prospective allowances use S05/S04 wall observations; they are not claims
    # that the new ETH route has already run, nor renewable stage deadlines.
    return dict(schema='cec-swaps-s06-reviewed-plan-v1',checkpoint_interval_ms=12000,
        epoch_blocks=5,maximum_height=4096,controller_seconds=14400,cleanup_reserve_seconds=480,
        offered_fee_atoms=1,principal_atoms=40,external_atoms=str(10**17),external_fee_ceiling=str(10**16),
        history_address='127.0.0.1:19436',clock=dict(trust_seconds=86400,evidence_seconds=103680,unbonding_seconds=120960),
        optional_selection=dict(max_public_bytes=131072,max_work='20000000'),
        resource_policy=dict(max_public_bytes=131072,max_work='40000000',weights=[1,63,884499,812,1349,84929,134442]),
        prospective_budget=dict(startup_owners_contacts_baseline=600,terms_approvals_external=900,
            fund_and_intakes=2100,claim_reconciliation_payout=2700,onward_and_intakes=3000,
            final_cut_accounting_replay=600,cleanup=480,contingency=4020),
        basis=dict(source='retained S05 summary and S04 R15 timings selected by S05',
            epoch_selection='fresh corrected S06/r3, five-block epochs; r1/r2 and their original clocks/state retained',
            native_start_seconds=74.316,setup_kit_check_seconds=426.154,
            fund_with_intakes_seconds=1489.292,claim_continue_payout_seconds=1580.257,
            onward_with_intakes_seconds=2101.066,final_replay_seconds=13.591,
            scope='component wall spans; not proof time or measured S06 completion',
            changes='three native monetary effects, ETH Fund/Claim/Withdraw; no setup transfer or historical continuation ladder'))


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s06-reviewed-plan-v1','S06_REVIEWED_PLAN')
    need(plan['checkpoint_interval_ms'] == 12000 and plan['epoch_blocks'] == 5
         and plan['maximum_height'] == 4096 and type(plan['controller_seconds']) is int
         and 7200 <= plan['controller_seconds'] <= 21600
         and type(plan['cleanup_reserve_seconds']) is int
         and 300 <= plan['cleanup_reserve_seconds'] < plan['controller_seconds']//4
         and plan['offered_fee_atoms'] == 1 and plan['principal_atoms'] == 40,'S06_FINITE_SELECTED_POLICY')
    for field in ('external_atoms','external_fee_ceiling'):
        value = plan[field]
        need(isinstance(value,str) and value.isascii() and value.isdecimal()
             and str(int(value)) == value and 0 < int(value) < 2**128,'S06_EXACT_POSITIVE_U128')
    need(int(plan['external_atoms'])+3*int(plan['external_fee_ceiling']) < 100*10**18,'S06_DISPOSABLE_ETH_CAPACITY')
    budget = plan['prospective_budget']
    need(isinstance(budget,dict) and all(type(v) is int and v > 0 for v in budget.values())
         and sum(budget.values()) == plan['controller_seconds']
         and budget['cleanup'] == plan['cleanup_reserve_seconds'],'S06_FINITE_PROSPECTIVE_BUDGET')
    need(set(plan['clock']) == {'trust_seconds','evidence_seconds','unbonding_seconds'}
         and all(type(n) is int and 0 < n <= 604800 for n in plan['clock'].values()),'S06_NATIVE_CLOCK_POLICY')
    host,port = plan['history_address'].rsplit(':',1)
    need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536,'S06_HISTORY_LOOPBACK')
    need(isinstance(plan['resource_policy'],dict) and isinstance(plan['optional_selection'],dict),'S06_RESOURCE_POLICY')
    return plan

def phase(capture,roles,name,height=1,native_ready=None,completed_without_ready=False,**extra):
    label = 's06-'+name
    deadline = min(capture.deadline_ns,time.monotonic_ns()+7200*10**9)
    if name in ('command','transfer'):
        request = read(extra['CEC_SWAPS_S06_REQUEST'])
        label += '-'+request['label']
        original = capture.retained_native_ready_parent(label)
        if original is not None: deadline = min(deadline,original)
    need(time.monotonic_ns() < deadline,'S06_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
        'CEC_SWAPS_S06_ROOT':str(ROOT),'CEC_SWAPS_S06_PHASE':name,'CEC_SWAPS_S06_HEIGHT':str(height),
        **extra,'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
    if native_ready is not None: env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    folder = capture.call(label,[roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1'],env,
        timeout=max(.001,(deadline-time.monotonic_ns())/10**9),native_ready=native_ready,
        native_ready_deadline_ns=deadline if native_ready else None,completed_without_ready=completed_without_ready)
    output = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in output and b'SWAPS_S06_PHASE_PASS' in output,'S06_NONEMPTY_PHASE')


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and not os.path.lexists(ROOT),'S06_FRESH_EXACT_ROOT')
    selection = read(args.roles)
    metadata = selection.pop('_build_metadata')
    need(set(selection) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata,'S06_MATCHING_ARTIFACT_ROLES')
    paths = {n:Path(v['path'] if isinstance(v,dict) else v).resolve(strict=True) for n,v in selection.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S06_CURRENT_LAUNCHERS')
    artifacts = module('swaps_s06_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'],['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(n.decode() for n in subprocess.check_output(command,cwd=C).split(b'\0') if n)
    sources = {n for n in changed if n.startswith(('crates/','experiments/','scripts/','tools/','artifacts/')) and (C/n).is_file()}
    sources.update(('scripts/swaps-s06.py','scripts/swaps-s04.py','scripts/nam-payments.py','scripts/dpos-s06.py',
                    'scripts/cec-swap-base-local.py','scripts/cec-lab','scripts/cec_artifacts.py',
                    'contracts/native-eth-swap/src/NativeEthSwap.sol','contracts/native-eth-swap/foundry.toml','artifacts/abci-observer-swaps-s06-lock.json','artifacts/abci-engine-lock.json'))
    for name in sources:
        need((C/name).is_file() and not (C/name).is_symlink() and (C/name).resolve() == C/name,'S06_EXACT_SOURCE_INVENTORY')
    provenance = dict(scope='CEC-SWAPS S06 one current-NAM CEC/native ETH pair',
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
    for path in (C/'.local/CEC-SWAPS',C/'.local/CEC-SWAPS/S06',ROOT): private_dir(path)
    for name in ('captures','history','requests','results','surfaces'): private_dir(ROOT/name)
    save(ROOT/'reviewed-plan.json',plan)
    save(ROOT/'artifact-bindings.json',dict(runtime=runtime,workers=workers,provenance=provenance))
    save(ROOT/'runtime.json',dict(schema='cec-swaps-s06-runtime-v1',native_directory=str(ROOT/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],proof_timeout_seconds=1800,
        native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'],
        history_address=plan['history_address'],token_hex=TOKEN,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(ROOT/'captures')
    capture.deadline_ns = time.monotonic_ns()+1800*10**9
    try:
        phase(capture,roles,'identity')
        lab = module('swaps_s06_initializer',C/'scripts/cec-lab')
        profile,_,_ = lab.reference_profile_identity(Path(store.object(runtime['roles']['generator']['sha256'])),runtime['roles']['generator']['sha256'])
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(ROOT/'owners.json'),
            nam_admission_key_hex=read(ROOT/'identities.json')['admission_key_hex'],pndr_local_authorization=True,resource_policy=plan['resource_policy'])
        value['swaps_s06'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['swaps_s06_local_profile_hex'],**plan['clock'])
        value['swaps_s06_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],restored_owner_root=str(ROOT/'restored/bob'),
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(ROOT/'w'/d),endpoint_root=str(ROOT/d)) for n,d in zip(ROLES,DEVICES)],
            workers={r:{**roles[r],'abi':abi} for r,abi in native.worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,collector_workers=1,engine_workers=1,
            aggregate_worker_budget=24,request_timeout_ms=30000)
        save(ROOT/'plan.json',value)
        capture.call('s06-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,'--input',ROOT/'plan.json',
            '--run',ROOT/'native','--engine-guard-candidate',args.engine_guard_candidate],{**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
        phase(capture,roles,'validate-profile')
        save(ROOT/'offline-validation.json',dict(status='PASS',clocks_started=False,native_services_started=False,
            actual_epoch_blocks=5,local_profile_hex=profile['swaps_s06_local_profile_hex']))
    finally: save(ROOT/'prepare-cleanup.json',capture.stop())


def _finish_s18_pending_handover(journey, nodes, rows):
    """Finish an existing sealed cut, never select a replacement transition."""
    if getattr(journey.run, '_swaps_s18', False) is not True or len(rows) != 4:
        return False
    if not all(row.get('consensus_ready') is True and not row.get('halted', False) for row in rows):
        return False
    if not any(row.get('sealed') or row.get('pending_transition_id_hex') is not None
               or row.get('pending_transition_b64') is not None for row in rows):
        return False
    need(str(journey.native_directory) in tuple(str(C / '.local/CEC-SWAPS/S18-P2' / leaf / 'native')
         for leaf in ('r2', 'r3')), 'S18_PENDING_EXACT_NATIVE_ROOT')
    need(len(nodes) == 4 and all(row.get('sealed') is True and row.get('financial_ready') is False
         for row in rows), 'S18_PENDING_ALL_ORIGINAL_SEALS')
    transition_id, encoded = rows[0]['pending_transition_id_hex'], rows[0]['pending_transition_b64']
    need(type(transition_id) is str and len(transition_id) == 64
         and bytes.fromhex(transition_id).hex() == transition_id and transition_id != '00' * 32
         and type(encoded) is str and all(row['pending_transition_id_hex'] == transition_id
         and row['pending_transition_b64'] == encoded for row in rows), 'S18_PENDING_COMMON_ORIGINAL')
    raw = base64.b64decode(encoded, validate=True)
    need(0 < len(raw) <= 1024 and base64.b64encode(raw).decode() == encoded, 'S18_PENDING_CANONICAL_TRANSITION')
    views = [journey.fee_control(node, 'transition') for node in nodes]
    selected = views[0]
    need(all(view == selected and view.get('pending') is True
         and view.get('transition_id_hex') == transition_id and view.get('transition_b64') == encoded
         for view in views), 'S18_PENDING_NATIVE_SELECTION')
    keys = journey.financial_member_keys()
    for side in ('old', 'target'):
        members = selected[side + '_members']
        need(len(members) == 4 and {row['key_hex'] for row in members} == keys
             and [row['signer'] for row in members] == list(range(4))
             and selected[side + '_signers'] == list(range(4))
             and all(type(row['power']) is int and row['power'] > 0 for row in members),
             'S18_PENDING_EXACT_ORIGINAL_FOUR')
    tags = {}
    for side in ('old', 'target'):
        tag = selected[side + '_authority_hex']
        need(type(tag) is str and len(tag) == 80 and bytes.fromhex(tag).hex() == tag,
             'S18_PENDING_AUTHORITY_TAG')
        raw_tag = bytes.fromhex(tag)
        tags[side] = dict(effective_height=int.from_bytes(raw_tag[:8], 'little'), identity=list(raw_tag[8:]))
    reference = tags['target']['effective_height'] - 1
    need(0 < reference < journey.native_height_bounds()[0], 'S18_PENDING_ORIGINAL_REFERENCE')
    journey.fee_height = reference
    need(time.monotonic_ns() < journey.capture.deadline_ns, 'S06_ORIGINAL_READY_PARENT_EXPIRED')
    # The normal writer returns the same retained report for this exact cut.
    reports = [journey.fee_control(node, 'seal_transition', transition_b64=encoded)['report_b64'] for node in nodes]
    manifest = journey.fee_assemble(dict(operation='manifest', reports_hex=[
        base64.b64decode(report, validate=True).hex() for report in reports]))
    for side in ('old', 'target'):
        need(manifest[side + '_authority'] == tags[side]
             and {row['cec_key_hex']: row['power'] for row in manifest[side + '_members']}
                 == {row['key_hex']: row['power'] for row in selected[side + '_members']}
             and len(manifest[side + '_members']) == 4, 'S18_PENDING_ASSEMBLED_ORIGINAL')
    acks = []
    for node in nodes:
        digest = journey.fee_upload(node, 'manifest', bytes.fromhex(manifest['manifest_hex']))
        installed = journey.fee_control(node, 'install', sha256_hex=digest)
        need(installed['installed_root_hex'] == manifest['root_hex'], 'S18_PENDING_ORIGINAL_INSTALL')
        acks.append(installed['ack_b64'])
    completion = journey.fee_assemble(dict(operation='completion', manifest_hex=manifest['manifest_hex'],
        acks_hex=[base64.b64decode(ack, validate=True).hex() for ack in acks]))
    for node in nodes:
        digest = journey.fee_upload(node, 'completion', bytes.fromhex(completion['completion_hex']))
        need(journey.fee_control(node, 'release', sha256_hex=digest)['released'] is True,
             'S18_PENDING_ORIGINAL_RELEASE')
    need(time.monotonic_ns() < journey.capture.deadline_ns, 'S06_ORIGINAL_READY_PARENT_EXPIRED')
    journey.fee_record('s18-pending-handover-completed', dict(transition_id_hex=transition_id,
        target_authority_hex=selected['target_authority_hex'], original_reference=reference,
        financial_readiness_inferred=False))
    return True


class Journey(native.Journey):
    def __init__(self):
        self.plan = policy(ROOT/'reviewed-plan.json')
        runtime = read(ROOT/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s06-runtime-v1','S06_RUNTIME')
        artifacts = module('swaps_s06_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and build['provenance'] == workers['provenance'],'S06_MATCHING_ROLE_PROVENANCE')
        for name,row in build['provenance']['source_files'].items():
            need(sha(C/name) == row['sha256'],'S06_FROZEN_SOURCE')
        for name,digest in build['provenance']['cargo_locks'].items():
            need(sha(C/name) == digest,'S06_FROZEN_CARGO_LOCK')
        expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == expected and runtime['escrow_worker'] == expected['escrow'],'S06_FROZEN_ROLE_BINDING')
        base.Journey.__init__(self)
        self.active_indices = [0,1,2,3]
        self.total_deadline_ns = None
        self.capture.deadline_ns = time.monotonic_ns()+1800*10**9

    def enroll_parent(self):
        # A second `run` cannot reset an old allowance or repeat a financial
        # command. Any uncertain failure needs explicit separate owner work.
        parent = ROOT/'controller-parent.json'
        need(not os.path.lexists(parent),'S06_FRESH_CONTROLLER_ONCE')
        started = time.monotonic_ns()
        self.total_deadline_ns = started+self.plan['controller_seconds']*10**9
        exact(parent,base.encoded(dict(schema='cec-swaps-s06-parent-v1',
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=started,deadline_monotonic_ns=self.total_deadline_ns,
            budget_seconds=self.plan['controller_seconds'],cleanup_reserve_seconds=self.plan['cleanup_reserve_seconds'])))
        self.capture.deadline_ns = self.total_deadline_ns-self.plan['cleanup_reserve_seconds']*10**9
        self.recovery_deadline_ns = self.capture.deadline_ns

    def financial_ready(self,deadline):
        # Start the one existing handover near a fresh five-block boundary.
        # A completed cut can already be stale if sealed late in its epoch.
        controller,recovery = self.capture.deadline_ns,self.recovery_deadline_ns
        self.capture.deadline_ns = min(controller,int(deadline*10**9))
        self.recovery_deadline_ns = min(recovery,self.capture.deadline_ns)
        started = time.monotonic_ns()
        trace = dict(started_monotonic_ns=started,history=[])
        nodes = self.run.manifest['validators']
        def statuses():
            return [row for node in nodes
                    if (row := self.fee_control(node,'status',allow_status_busy=True)) is not None]
        def clean(rows):
            return len(rows) == 4 and all(r['consensus_ready'] and not r['sealed']
                and r['pending_transition_id_hex'] is None and r['pending_transition_b64'] is None
                and not r.get('halted',False) for r in rows)
        def capture_history(through):
            before = time.monotonic_ns()
            try:
                self.history(through)
            finally:
                trace['history'].append(dict(through=through,elapsed_ms=(time.monotonic_ns()-before)//10**6))
        def record_status(label,rows):
            trace[label] = [{k:r.get(k) for k in ('consensus_ready','financial_ready','sealed',
                'effective_authority_hex','financial_authority_hex','installed_root_hex','pending_transition_id_hex')} for r in rows]
        try:
            need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
            completed_pending = False
            def before_clean():
                nonlocal completed_pending
                values = statuses()
                if not completed_pending and _finish_s18_pending_handover(self, nodes, values):
                    completed_pending = True
                    record_status('retained_handover_completed', values)
                    return statuses()
                return values
            rows = self.until(before_clean,clean,'S06_CLEAN_BEFORE_HANDOVER',seconds=120)
            if all(r['financial_ready'] for r in rows):
                need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
                return
            # Catch up the old proof/protection interval before selecting a
            # window; history waits for a signed successor on uncached prefixes.
            self.fee_height = max(1,self.height()-1)
            capture_history(self.fee_height+1)
            rows = self.until(statuses,clean,'S06_CLEAN_AFTER_HISTORY',seconds=120)
            record_status('baseline_statuses',rows)
            need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
            if all(r['financial_ready'] for r in rows): return
            baseline = {r['effective_authority_hex'] for r in rows}
            need(len(baseline) == 1,'S06_COMMON_AUTHORITY')
            def observe():
                values = statuses()
                return values if clean(values) else []
            rows = self.until(observe,lambda values:len(values) == 4
                and len({r['effective_authority_hex'] for r in values}) == 1
                and values[0]['effective_authority_hex'] not in baseline,
                'S06_NEW_COMMON_AUTHORITY_WINDOW',seconds=90)
            window = rows[0]['effective_authority_hex']
            window_opened = time.monotonic_ns()
            trace.update(window=window,window_observed_monotonic_ns=window_opened)
            record_status('window_statuses',rows)
            authority = bytes.fromhex(window)
            need(len(authority) == 40,'S06_WINDOW_AUTHORITY_TAG')
            self.fee_height = int.from_bytes(authority[:8],'little')-1
            need(0 < self.fee_height < self.native_height_bounds()[0],'S06_WINDOW_REFERENCE')
            # Handover assembly uses validated genesis and signed reports/ACKs.
            # Keep history catch-up before the window to leave time for final ESCAPE.
            def wait_current(label,financial):
                # The node's 250-ms synchronization monitor can briefly clear
                # readiness across commit. Require a fresh positive observation;
                # any authority change invalidates this exact window at once.
                left = min((self.capture.deadline_ns-time.monotonic_ns())/10**9,
                    (window_opened+60*10**9-time.monotonic_ns())/10**9)
                need(left > 0,'S06_ORIGINAL_READY_PARENT_EXPIRED')
                poll_seconds = min(20,left)
                poll_end = min(self.capture.deadline_ns,window_opened+60*10**9,
                    time.monotonic_ns()+int(poll_seconds*10**9))
                code = 'S06_HANDOVER_READY' if financial else 'S06_WINDOW_CONSENSUS_READY'
                def observe_current():
                    values = statuses()
                    record_status(label,values)
                    # A busy node supplies no data. Even in a partial sample,
                    # a positive observation of a different authority refuses.
                    need(all(r['effective_authority_hex'] == window for r in values),
                         'S06_WINDOW_STILL_CURRENT')
                    need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
                    need(time.monotonic_ns() < poll_end,code)
                    return values
                values = self.until(observe_current,
                    lambda values:clean(values) and (not financial or all(r['financial_ready'] for r in values)),
                    code,seconds=poll_seconds)
                need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
                return values
            before = wait_current('before_handover_statuses',False)
            if not all(row['financial_ready'] for row in before):
                self.fee_handover(nodes)
            wait_current('after_handover_statuses',True)
            need(time.monotonic_ns() < self.capture.deadline_ns,'S06_ORIGINAL_READY_PARENT_EXPIRED')
        except BaseException as error:
            trace.update(failure=str(error),elapsed_ms=(time.monotonic_ns()-started)//10**6)
            self.fee_record('s06-readiness-failure',trace)
            raise
        finally:
            self.capture.deadline_ns,self.recovery_deadline_ns = controller,recovery

    def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
        target = max(1,self.height()-1) if height is None else height
        need(0 < target < self.native_height_bounds()[1],'S06_FINITE_CUT')
        self.until(self.height,lambda h:h>target,'S06_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1); self.start_recovery_history(target+1)
        def ready(deadline):
            need(all(self.api(i,'get_health')['height'] >= target for i in self.active_indices),'S06_ORIGINAL_FOUR')
            self.financial_ready(deadline)
        phase(self.capture,self.roles,name,target,native_ready=ready if release else None,completed_without_ready=completed_without_ready,**extra)

    def snapshot(self,name,owners=(0,1,2),height=None):
        paths = [ROOT/f's06-{name}-reopened-owner-{n}-snapshot.json' for n in owners]
        audits = [ROOT/'results'/f'state-{name}-{n}.json' for n in owners]
        present = [p.exists() for p in (*paths,*audits)]
        need(not any(present) or all(present),'S06_PARTIAL_OBSERVATION_RETAIN_ORIGINAL')
        if not any(present):
            target = max(1,self.height()-1) if height is None else height
            for n in owners: self.step('snapshot',target,CEC_SWAPS_S06_OWNER=str(n),CEC_SWAPS_S06_LABEL=name)
        rows = [read(p) for p in paths]
        checks = [read(p) for p in audits]
        need(len({(r['height'],r['state_hash']) for r in rows}) == 1
             and all(c['height'] == r['height'] and c['disk_reopened'] and c['trade_closure_audited'] for r,c in zip(rows,checks))
             and len({base.encoded(c['native_context']) for c in checks}) == 1,'S06_EXACT_REOPENED_SHARED_CUT')
        need(height is None or rows[0]['height'] == height,'S06_SELECTED_CUT')
        return rows

    def command_id(self,label):
        return base.hashlib.sha256(b'CEC-SWAPS-S06-command-v1\0'+str(ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def command(self,label,owner,operation):
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s06-command-v1',label=label,owner=owner,
            operation=operation,drop_native_ack=False)))
        result = ROOT/'results'/f'{label}.json'
        need(not result.exists(),'S06_COMMAND_IS_SINGLE_USE')
        self.step('command',release=operation['op'] in ('fund','claim','protective_claim','refund','continue'),
            CEC_SWAPS_S06_REQUEST=str(request))
        value = read(result)
        need(value['request_sha256'] == sha(request)
             and value['response']['status'] not in ('refused','deferred','stopped','unknown'),
             'S06_ACTUAL_COMMAND_COMPLETION')
        return value['response']['swap']

    def external(self,label,owner,trade,operation):
        return self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation))

    def require_tail_budget(self,timing,disclosure=False):
        budget = self.plan['prospective_budget']
        # These existing prospective stage allowances include observation,
        # wallet opening and protection, rather than proof time alone.
        remaining = (self.total_deadline_ns-time.monotonic_ns())/10**9
        tail = sum(budget[n] for n in ('claim_reconciliation_payout','onward_and_intakes',
                                      'final_cut_accounting_replay','terms_approvals_external','cleanup'))
        if not disclosure:
            tail += budget['fund_and_intakes']
            funding = budget['fund_and_intakes']+budget['terms_approvals_external']
            need(min(timing['quote_expiry'],timing['last_new_exposure'])-time.time() > funding,
                 'S06_QUOTE_HAS_FUND_INTAKES_IMPORT_AND_ETH_FUND_BUDGET')
        need(remaining > tail,'S06_REMAINING_COMPLETE_TAIL_AND_CLEANUP_BUDGET')


    def transact(self,label,owner,trade,action,secret=None,interrupt=False):
        operation = dict(operation='prepare',action=action,gas_limit=300000,
            max_fee_per_gas=2000000000,max_priority_fee_per_gas=1000000000)
        if secret is not None: operation['preimage_hex'] = secret
        prepared = self.external(label+'-prepare',owner,trade,operation)
        attempt = prepared['attempt_id_hex']
        signed = self.external(label+'-sign',owner,trade,dict(operation='sign',attempt_id_hex=attempt))
        if interrupt:
            # Each owner command stops its actor. Query after reopening must
            # retain precisely this signed withdrawal before original-only send.
            reopened = self.external(label+'-interruption-query',owner,trade,dict(operation='query',attempt_id_hex=attempt))
            need(action == 'Withdraw' and attempt in reopened['attempt_ids_hex']
                 and reopened['canonical_charge'] is None,'S06_REOPEN_EXACT_UNSUBMITTED_WITHDRAWAL')
            save(ROOT/'withdrawal-interruption.json',dict(status='PASS',
                boundary='signed durable withdrawal; stopped owner reopened before original-only dispatch',
                attempt_id_hex=attempt,transaction_id_hex=signed['transaction_id_hex'],replacement_created=False,
                signed_result_sha256=sha(ROOT/'results'/f'{label}-sign.json'),
                query_result_sha256=sha(ROOT/'results'/f'{label}-interruption-query.json')))
        operation_name = 'continue_original' if interrupt else 'submit'
        submitted = self.external(label+'-submit',owner,trade,dict(operation=operation_name,attempt_id_hex=attempt))
        need(submitted['transaction_id_hex'] == signed['transaction_id_hex'],'S06_ORIGINAL_SIGNED_TRANSACTION')
        original_parent = self.capture.deadline_ns
        query_deadline = min(original_parent,time.monotonic_ns()+300*10**9)
        query_index = 0
        try:
            self.capture.deadline_ns = query_deadline
            while True:
                queried = self.external(label+f'-query-{query_index}',owner,trade,dict(operation='query',attempt_id_hex=attempt))
                charge = queried['canonical_charge']
                if charge is not None: break
                need(time.monotonic_ns() < query_deadline,'S06_ORIGINAL_EXTERNAL_OUTCOME_UNKNOWN')
                time.sleep(1)
                query_index += 1
        finally:
            self.capture.deadline_ns = original_parent
        need(isinstance(charge,dict) and charge['success'] is True,'S06_CANONICAL_EXTERNAL_SUCCESS')
        delivered = self.external(label+'-delivery',owner,trade,dict(operation='verify_delivery',
            transaction_id_hex=submitted['transaction_id_hex'],action=action))
        delivery = delivered['checked_delivery']
        need(delivery['action'] == action and int(delivery['amount']) == int(self.plan['external_atoms'])
             and delivery['delivered'] is (action == 'Withdraw'),'S06_CREDIT_AND_DELIVERY_ARE_DISTINCT')
        if action == 'Claim':
            need(int(delivery['credit_before']) == 0 and int(delivery['credit_after']) == int(self.plan['external_atoms']),
                 'S06_CLAIM_CREATES_EXACT_CREDIT')
        if action == 'Withdraw':
            need(int(delivery['credit_before']) == int(self.plan['external_atoms']) and int(delivery['credit_after']) == 0
                 and int(delivery['recipient_after'])-int(delivery['recipient_before']) == int(self.plan['external_atoms'])-int(delivery['gas_paid']),
                 'S06_AUTHENTICATED_PAID_WITHDRAWAL')
        exact(ROOT/'results'/f'external-terminal-{label}.json',base.encoded(dict(owner=owner,action=action,
            attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge,
            checked_delivery=delivered['checked_delivery'])))
        return submitted,queried

    def transfer(self,required):
        label = 'native-onward'
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s06-transfer-v1',label=label,owner=1,recipient=0,
            asset_hex=CEC,amount=39,fee=1,required_input=required)))
        self.step('transfer',release=True,CEC_SWAPS_S06_REQUEST=str(request))
        result = read(ROOT/'results'/f'{label}.json')
        inputs = read(ROOT/'results'/f'{label}-inputs.json')
        need(result['asset_hex'] == CEC and result['amount'] == 39 and result['fee'] == 1
             and inputs['transaction'] == result['transaction'] and inputs['inputs'] == [required],
             'S06_ORIGINAL_FORTY_PAYOUT_IS_SOLE_INPUT')
        self.included(result['transaction'])
        rows = self.snapshot('native-onward-received',(1,0))
        spent = [n for n in rows[0]['notes'] if n['nullifier'] == required]
        received = [n for n in rows[1]['notes'] if n['origin'] == result['transaction'] and n['asset'] == CEC and int(n['amount']) == 39]
        need(len(spent) == len(received) == 1 and spent[0]['spent'] and not spent[0]['eligible']
             and received[0]['eligible'],'S06_AUTHENTICATED_PAYOUT_SPEND_AND_ALICE_DELIVERY')
        return result['transaction'],rows

    def select_evm(self,chain,deployment):
        keys = read(ROOT/'evm/keys.json')
        decode = lambda v:list(bytes.fromhex(v.removeprefix('0x')))
        selected = dict(route='NativeEth',genesis=decode(deployment['genesis_hash']),token=[0]*20,
            token_code_hash=[0]*32,escrow=decode(deployment['escrow']),
            escrow_code_hash=decode(deployment['escrow_runtime_keccak']),maximum_head_age=30,maximum_ancestry=8192)
        # The helper's disposable EOA alias alice is explicitly Carol's key.
        # This is not the native fixture's Alice/onward recipient.
        for owner,actor in ((2,'alice'),(1,'bob')):
            key = ROOT/'w'/DEVICES[owner]/'swap-external-key'
            exact(key,bytes.fromhex(keys[actor]['private_key']))
            exact(key.parent/'swap-external-selection.json',base.encoded(dict(rpc=chain.endpoint.removeprefix('http://'),
                policy=selected,signer_key=dict(path=str(key),sha256_hex=sha(key)),emergency_reserve=10**16)))
        save(ROOT/'role-manifest.json',dict(schema='cec-swaps-s06-roles-v1',
            native_contributor=dict(name='carol',owner=2,device='r',evm_alias='alice',address=deployment['roles']['alice']),
            external_contributor=dict(name='bob',owner=1,device='q',evm_alias='bob',address=deployment['roles']['bob']),
            onward_recipient=dict(name='alice',owner=0,device='p'),operator=deployment['roles']['operator']))

    def check_external_accounting(self,evm,chain,deployment,external):
        receipts = [read(ROOT/'results'/f'external-terminal-{name}.json') for name in
                    ('external-fund','external-claim','external-withdraw')]
        need(len({r['transaction_id_hex'] for r in receipts}) == 3,'S06_THREE_DISTINCT_EXTERNAL_ORIGINALS')
        principal = int(self.plan['external_atoms'])
        for row in receipts:
            txid = '0x'+row['transaction_id_hex']
            receipt = chain.rpc.call('eth_getTransactionReceipt',[txid])
            tx = chain.rpc.call('eth_getTransactionByHash',[txid])
            charge = row['canonical_charge']
            alias = 'alice' if row['owner'] == 2 else 'bob'
            need(receipt is not None and tx is not None and receipt['status'] == '0x1'
                 and receipt['transactionHash'].lower() == txid and tx['hash'].lower() == txid
                 and tx['from'].lower() == deployment['roles'][alias].lower()
                 and tx['to'].lower() == deployment['escrow'].lower()
                 and int(tx['value'],16) == (principal if row['action'] == 'Fund' else 0)
                 and receipt['blockHash'] == tx['blockHash']
                 and int(receipt['blockNumber'],16) == charge['block']['number']
                 and list(bytes.fromhex(receipt['blockHash'][2:])) == charge['block']['hash']
                 and int(receipt['gasUsed'],16)*int(receipt['effectiveGasPrice'],16) == int(charge['paid']),
                 'S06_EXACT_EXTERNAL_TRANSACTION_AND_CANONICAL_RECEIPT')
            block = chain.rpc.call('eth_getBlockByNumber',[receipt['blockNumber'],False])
            need(block['hash'] == receipt['blockHash'],'S06_ORIGINAL_EXTERNAL_CANONICAL_BLOCK')
        actors = {}
        for owner,name,alias,principal_delta in ((2,'carol','alice',principal),(1,'bob','bob',-principal)):
            fees = external[name]['accounting']
            need(all(int(f['unresolved_reserved']) == 0 and int(f['actual_paid']) <= int(f['ceiling']) for f in fees),
                 'S06_EXTERNAL_NO_UNRESOLVED_GAS')
            charges = [r['canonical_charge'] for r in receipts if r['owner'] == owner]
            need(all(int(c['paid']) == int(c['gas_used'])*int(c['effective_gas_price']) for c in charges),'S06_LOCAL_GAS_ACTUAL_COST')
            paid = sum(int(c['paid']) for c in charges)
            balance = int(chain.rpc.call('eth_getBalance',[deployment['roles'][alias],'latest']),16)
            need(paid == sum(int(f['actual_paid']) for f in fees)
                 and balance-deployment['initial_actor_eth_wei'] == principal_delta-paid,'S06_EXACT_GAS_ADJUSTED_ETH_DELIVERY')
            need(all(int(chain.rpc.call('eth_getTransactionCount',[deployment['roles'][alias],tag]),16)
                     == (2 if owner == 2 else 1) for tag in ('latest','pending')),'S06_EXACT_ACTOR_NONCES_NO_PENDING')
            actors[name] = dict(address=deployment['roles'][alias],eth_before=deployment['initial_actor_eth_wei'],
                eth_after=balance,principal_delta_wei=principal_delta,gas_paid_wei=paid,accounting=fees)
        held = int(chain.rpc.call('eth_getBalance',[deployment['escrow'],'latest']),16)
        values = {name:int(chain.rpc.call('eth_call',[dict(to=deployment['escrow'],data=evm.data(signature,[])),'latest']),16)
            for name,signature in (('active_liabilities','activeLiabilities()'),('credits','totalCredits()'))}
        need(held == values['active_liabilities'] == values['credits'] == 0,'S06_ETH_ESCROW_FULLY_SETTLED')
        operator_paid = sum(tx['gas_paid_wei'] for tx in deployment['setup_transactions'])
        operator_after = int(chain.rpc.call('eth_getBalance',[deployment['roles']['operator'],'latest']),16)
        need(deployment['initial_actor_eth_wei']-operator_after == operator_paid,'S06_OPERATOR_SETUP_ACCOUNTED_SEPARATELY')
        head = evm.latest(chain.rpc)
        save(ROOT/'external-accounting.json',dict(status='PASS',chain_id=deployment['chain_id'],
            genesis_hash=deployment['genesis_hash'],escrow=deployment['escrow'],escrow_runtime_keccak=deployment['escrow_runtime_keccak'],
            actors=actors,escrow_wei=held,**values,local_l1_fee_wei=0,receipts=receipts,
            head={k:head[k] for k in ('number','hash','timestamp')},operator_setup_transactions=deployment['setup_transactions'],
            operator_setup_gas_paid_wei=operator_paid,operator_eth_after=operator_after))

    def complete_after_fund(self,evm,chain,deployment,trade,fund_tx):
        timing = read(ROOT/'trade.json')['terms']['timing']
        approval = read(ROOT/'results/approve-bob.json')['response']['swap']['approval_id_hex']
        self.snapshot('native-funded',(2,1))
        imported = self.command('native-import',1,dict(op='import_escrow',approval_id_hex=approval,
            funder_root_hex=self.root_id(2),funding_tx_hex=fund_tx,frame_b64=''))
        need(imported['trade_id_hex'] == trade,'S06_ORIGINAL_IMPORTED_TRADE')
        external_fund,_ = self.transact('external-fund',1,trade,'Fund')
        self.external('carol-track-original-funding',2,trade,dict(operation='track_funding',transaction_id_hex=external_fund['transaction_id_hex']))
        self.require_tail_budget(timing,disclosure=True)
        secret = (ROOT/'w/r/swap-secret').read_bytes().hex()
        self.transact('external-claim',2,trade,'Claim',secret)
        self.external('bob-observe-public-preimage',1,trade,dict(operation='observe'))
        # Protection follows valid observed exposure before withdrawal;
        # complete-pair delivery still requires the actual withdrawal.
        claimed = self.command('native-claim',1,dict(op='protective_claim',command_id=self.command_id('native-claim'),trade_id_hex=trade,fee=1))
        claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
        self.transact('external-withdraw',2,trade,'Withdraw',interrupt=True)
        payout = self.payout('native-payout',1,claim_tx,CEC,40)
        onward,rows = self.transfer(payout)
        carol = self.snapshot('final-carol',(2,),height=rows[0]['height'])[0]
        final = [rows[1],rows[0],carol]
        need([int(r['balances'].get(CEC,0)) for r in final] == [1039,29,29],'S06_FINAL_PRINCIPAL_AND_THREE_FEES')
        external = {actor:self.external('final-external-'+actor,owner,trade,dict(operation='status')) for owner,actor in ((2,'carol'),(1,'bob'))}
        self.check_external_accounting(evm,chain,deployment,external)
        cut = final[0]['height']; self.history(cut+1)
        save(ROOT/'journey-completion.json',dict(status='COMPLETE_PENDING_REPLAY',scope='S06 selected local CEC/native ETH implementation',asset_hex=CEC,
            checked_height=cut,signed_successor=cut+1,native_transactions=[fund_tx,claim_tx,onward],native_fees=3,
            original_payout=payout,external=external,final_snapshots=['s06-native-onward-received-reopened-owner-0-snapshot.json',
            's06-native-onward-received-reopened-owner-1-snapshot.json','s06-final-carol-reopened-owner-2-snapshot.json']))

    def execute(self):
        # Mandatory actual-profile/engine-genesis/observer-lock check before
        # clocks, EVM or native services, repeated after immutable selection.
        phase(self.capture,self.roles,'validate-profile')
        offline = read(ROOT/'offline-validation.json')
        need(offline['status'] == 'PASS' and offline['clocks_started'] is False
             and offline['native_services_started'] is False and offline['actual_epoch_blocks'] == 5,
             'S06_OFFLINE_GATE')
        self.enroll_parent()
        success = False
        evm = module('swaps_s06_evm',C/'scripts/cec-swap-base-local.py')
        try:
            with evm.LocalChain(ROOT/'evm',block_time_seconds=2) as chain:
                deployment = chain.deploy_eth()
                need(time.monotonic_ns() < self.capture.deadline_ns,'S06_PARENT_EXPIRED_BEFORE_NATIVE_START')
                self.clock()
                self.lifecycle('s06-native-start','start',deadline_ns=self.capture.deadline_ns)
                self.until(self.height,lambda h:h>=2,'S06_INITIAL_NATIVE_HISTORY',seconds=900)
                self.history(2); self.start_recovery_history(2)
                self.step('create',1); self.start_providers(); self.step('protect',1); self.step('contacts',1)
                self.select_evm(chain,deployment)
                initial = self.snapshot('original')
                need([int(r['balances'].get(CEC,0)) for r in initial] == [1000,30,70]
                     and [int(r['balances'].get(TOKEN,0)) for r in initial] == [700,0,0],'S06_ACTUAL_GENESIS_ALLOCATIONS')
                carol_notes = [n for n in initial[2]['notes'] if n['asset'] == CEC and n['eligible'] and not n['spent']]
                principal_notes = [n for n in carol_notes if int(n['amount']) == 40]
                fee_notes = [n for n in carol_notes if int(n['amount']) == 30]
                bob_fee = [n for n in initial[1]['notes'] if n['asset'] == CEC and int(n['amount']) == 30 and n['eligible'] and not n['spent']]
                need(len(principal_notes) == len(fee_notes) == len(bob_fee) == 1
                     and principal_notes[0]['nullifier'] != fee_notes[0]['nullifier'],'S06_DISTINCT_ORIGINAL_PRINCIPAL_AND_FEE_NOTES')
                save(ROOT/'original-note-selection.json',dict(carol_principal=principal_notes[0]['nullifier'],
                    carol_fee=fee_notes[0]['nullifier'],bob_fee=bob_fee[0]['nullifier']))
                now = int(time.time())
                timing = dict(quote_expiry=now+7200,last_new_exposure=now+7500,native_refund=now+14400,external_refund=now+10800,
                    native_clock_lag=300,external_clock_lag=30,clock_uncertainty=2,max_observation_age=300,
                    external_resolution=60,secret_observation=120,native_claim=1800,native_recovery=600,external_claim=300,safety_margin=300)
                exact(ROOT/'requests/terms.json',base.encoded(dict(asset_hex=CEC,principal_atoms=40,fee=1,
                    external_atoms=self.plan['external_atoms'],external_fee_ceiling=self.plan['external_fee_ceiling'],timing=timing)))
                self.step('trade-requests')
                approvals = {}
                for owner,actor in ((2,'carol'),(1,'bob')):
                    request = read(ROOT/'requests'/f'approve-{actor}.json')
                    approvals[actor] = self.command(request['label'],owner,request['operation'])['approval_id_hex']
                self.require_tail_budget(timing)
                funding = self.command('native-fund',2,dict(op='fund',command_id=self.command_id('native-fund'),
                    approval_id_hex=approvals['carol'],claimant_root_hex=self.root_id(1),fee=1))
                trade,fund_tx = funding['trade_id_hex'],funding['transaction_id_hex']
                self.included(fund_tx)
                self.complete_after_fund(evm,chain,deployment,trade,fund_tx)
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s06-pair')
        if success: self.verify_final()

    def shutdown(self,success,scope):
        self.stop_clock.set()
        if self.clock_thread: self.clock_thread.join(timeout=2)
        stopped = self.capture.stop()
        complete = False
        try:
            # Never interrupt signing-safe cleanup because the parent expired.
            self.lifecycle('s06-native-stop','stop')
            complete = True
        finally:
            save(ROOT/f'cleanup-{time.time_ns()}.json',dict(success=success and complete,scope=scope,owned_children=stopped,
                native_stop_complete=complete,
                original_parent_deadline_ns=self.total_deadline_ns,
                cleanup_finished_monotonic_ns=time.monotonic_ns(),
                cleanup_overrun_seconds=max(0,(time.monotonic_ns()-self.total_deadline_ns)/10**9)))

    def verify_final(self):
        journey = read(ROOT/'journey-completion.json')
        cut = journey['checked_height']
        capture = base.Capture(ROOT/'captures')
        capture.deadline_ns = self.total_deadline_ns
        try:
            folder = capture.call('s06-final-signed-replay',[self.run.binary('generator'),'__replay',ROOT/'native',ROOT/'history',str(cut)],
                {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=min(1800,max(1,(self.total_deadline_ns-time.monotonic_ns())/10**9)))
            replay = read(folder/'stdout')
            records = replay['monetary_records']; applied = replay['applied_transactions']
            expected = journey['native_transactions']
            need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
                 and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut+1,'S06_ACTUAL_SIGNED_FINAL_CUT')
            need(len(records) == len(applied) == len(expected) == len(set(expected)) == 3
                 and {r['transaction'] for r in records} == {r['transaction'] for r in applied} == set(expected),'S06_COMPLETE_MONETARY_AND_APPLIED_SETS')
            need(all(r['fee'] == 1 for r in records) and int(replay['staking']['funded_fee_atoms']) == 3
                 and int(replay['collected_fees_atomic']) == int(replay['outstanding_fee_holdings_atomic']) == 0,'S06_THREE_EXPLICIT_NATIVE_FEES')
            nullifiers = [n for r in records for n in r['nullifiers']]
            need(len(nullifiers) == len(set(nullifiers)) and nullifiers.count(journey['original_payout']) == 1,'S06_NO_DUPLICATE_CONSUMPTION')
            by_tx = {r['transaction']:r for r in records}
            need(by_tx[expected[2]]['nullifiers'] == [journey['original_payout']],'S06_EXACT_ONWARD_INPUT_IN_SIGNED_HISTORY')
            original_inputs = read(ROOT/'original-note-selection.json')
            claim_capture = read(ROOT/'results/native-claim-financial.json')
            need(set(by_tx[expected[0]]['nullifiers']) == {original_inputs['carol_principal'],original_inputs['carol_fee']}
                 and claim_capture['transaction'] == expected[1]
                 and claim_capture['inputs'] == [original_inputs['bob_fee']]
                 and len(by_tx[expected[1]]['nullifiers']) == 2
                 and original_inputs['bob_fee'] in by_tx[expected[1]]['nullifiers'],
                 'S06_ORIGINAL_DISTINCT_FUND_AND_CLAIM_FEE_INPUTS')
            final = [read(ROOT/p) for p in journey['final_snapshots']]
            need(all(r['height'] == cut and r['state_hash'] == replay['state_hash_hex'] for r in final),'S06_REOPENED_WALLETS_MATCH_SIGNED_REPLAY')
            funding_c = by_tx[expected[0]]['outputs'][0]
            need(all(n.get('commitment') != funding_c for r in final for n in r['notes']),'S06_PROTECTED_ESCROW_NOT_ORDINARY_BALANCE')
            original = [read(ROOT/f's06-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
            need(sum(int(r['balances'].get(CEC,0)) for r in original)
                 == sum(int(r['balances'].get(CEC,0)) for r in final)+3 == 1100,'S06_FULL_STOCK_CEC_ACCOUNTING')
            for before,after in zip(original,final):
                need(all(before['balances'].get(asset,0) == after['balances'].get(asset,0) for asset in ('01'*32,'02'*32)),'S06_UNRELATED_TOKEN_BALANCE')
                need(before['supplies']['tokens'] == after['supplies']['tokens'] and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex'],'S06_REGISTRY_UNCHANGED_AND_AUTHENTICATED')
                need({k:str(v) for k,v in after['supplies']['native'].items()} == {k:str(v) for k,v in replay['native_supply'].items()},'S06_SUBSIDY_SUPPLY_ACCOUNTED_SEPARATELY')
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
    parser.add_argument('action',choices=('plan','prepare','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    args = parser.parse_args()
    need(args.root == ROOT and not ROOT.is_symlink(),'S06_EXACT_ROOT')
    base.ROOT = ROOT
    if args.action == 'plan':
        need(args.plan is not None and not os.path.lexists(args.plan),'S06_NEW_PLAN_DESTINATION')
        private_dir(args.plan.parent)
        exact(args.plan,base.encoded(default_plan()))
        policy(args.plan)
    elif args.action == 'prepare':
        need(all(path is not None and path.is_file() and not path.is_symlink()
                 for path in (args.roles,args.plan,args.engine_guard_candidate)),'S06_REQUIRED_PREPARE_INPUTS')
        prepare(args)
    else:
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S06_RUN_USES_FROZEN_SELECTION')
        Journey().execute()


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
