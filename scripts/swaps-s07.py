#!/usr/bin/env python3
"""One fresh current-NAM CEC/Bitcoin Core regtest pair and exact original-payout onward spend."""
from __future__ import annotations
import argparse
import copy
import json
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

previous = module('swaps_s07_readiness', C/'scripts/swaps-s06.py')
native = module('swaps_s07_native_helpers', C/'scripts/swaps-s04.py')
base = native.base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
ROOT = C/'.local/CEC-SWAPS/S07/r1'
previous.ROOT = ROOT
SELECTOR = 'nam_payments_native::swaps_s07::native_swaps_s07_phase'
RUNTIME, WORKERS = native.RUNTIME, native.WORKERS
ROLES, DEVICES, CEC, TOKEN = native.ROLES, native.DEVICES, native.CEC, native.TOKEN


def default_plan():
    # Select finite prospective headroom from the completed S06 journey. These
    # limits do not renew a phase or promise cross-chain liveness.
    return dict(schema='cec-swaps-s07-reviewed-plan-v1',checkpoint_interval_ms=12000,
        epoch_blocks=5,maximum_height=4096,controller_seconds=14400,cleanup_reserve_seconds=480,
        offered_fee_atoms=1,principal_atoms=40,external_atoms='1000000',external_fee_ceiling='10000',branch_fee_coin_satoshis=100000,
        history_address='127.0.0.1:19437',clock=dict(trust_seconds=86400,evidence_seconds=103680,unbonding_seconds=120960),
        optional_selection=dict(max_public_bytes=131072,max_work='20000000'),
        resource_policy=dict(max_public_bytes=131072,max_work='40000000',weights=[1,63,884499,812,1349,84929,134442]),
        prospective_budget=dict(startup_owners_contacts_baseline=600,terms_approvals_external=900,
            fund_and_intakes=2100,claim_reconciliation_payout=2700,onward_and_intakes=3000,
            final_cut_accounting_replay=600,cleanup=480,contingency=4020),
        basis=dict(source='retained completed S06 r3 through cleanup 6755.11 seconds',
            epoch_selection='fresh S07/r1 authenticated 12-second/five-block epoch profile',
            native_start_seconds=74.316,setup_kit_check_seconds=426.154,
            fund_with_intakes_seconds=1489.292,claim_continue_payout_seconds=1580.257,
            onward_with_intakes_seconds=2101.066,final_replay_seconds=13.591,
            scope='prospective S07 allocation; prior whole journey is not proof-generation time',
            changes='three native monetary effects, BTC exact-principal Fund/Claim; no setup transfer or historical continuation ladder'))


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s07-reviewed-plan-v1','S07_REVIEWED_PLAN')
    need(plan['checkpoint_interval_ms'] == 12000 and plan['epoch_blocks'] == 5
         and plan['maximum_height'] == 4096 and type(plan['controller_seconds']) is int
         and 7200 <= plan['controller_seconds'] <= 21600
         and type(plan['cleanup_reserve_seconds']) is int
         and 300 <= plan['cleanup_reserve_seconds'] < plan['controller_seconds']//4
         and plan['offered_fee_atoms'] == 1 and plan['principal_atoms'] == 40,'S07_FINITE_SELECTED_POLICY')
    for field in ('external_atoms','external_fee_ceiling'):
        value = plan[field]
        need(isinstance(value,str) and value.isascii() and value.isdecimal()
             and str(int(value)) == value and 0 < int(value) < 2**128,'S07_EXACT_POSITIVE_U128')
    need(int(plan['external_atoms']) == 1000000 and int(plan['external_fee_ceiling']) == 10000
         and plan['branch_fee_coin_satoshis'] == 100000,'S07_EXACT_BTC_FIXTURE_CAPACITY')
    budget = plan['prospective_budget']
    need(isinstance(budget,dict) and all(type(v) is int and v > 0 for v in budget.values())
         and sum(budget.values()) == plan['controller_seconds']
         and budget['cleanup'] == plan['cleanup_reserve_seconds'],'S07_FINITE_PROSPECTIVE_BUDGET')
    need(set(plan['clock']) == {'trust_seconds','evidence_seconds','unbonding_seconds'}
         and all(type(n) is int and 0 < n <= 604800 for n in plan['clock'].values()),'S07_NATIVE_CLOCK_POLICY')
    host,port = plan['history_address'].rsplit(':',1)
    need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536,'S07_HISTORY_LOOPBACK')
    need(isinstance(plan['resource_policy'],dict) and isinstance(plan['optional_selection'],dict),'S07_RESOURCE_POLICY')
    return plan

def phase(capture,roles,name,height=1,native_ready=None,completed_without_ready=False,**extra):
    label = 's07-'+name
    deadline = min(capture.deadline_ns,time.monotonic_ns()+7200*10**9)
    if name in ('command','transfer'):
        request = read(extra['CEC_SWAPS_S07_REQUEST'])
        label += '-'+request['label']
        original = capture.retained_native_ready_parent(label)
        if original is not None: deadline = min(deadline,original)
    need(time.monotonic_ns() < deadline,'S07_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
        'CEC_SWAPS_S07_ROOT':str(ROOT),'CEC_SWAPS_S07_PHASE':name,'CEC_SWAPS_S07_HEIGHT':str(height),
        **extra,'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
    if native_ready is not None: env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    folder = capture.call(label,[roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1'],env,
        timeout=max(.001,(deadline-time.monotonic_ns())/10**9),native_ready=native_ready,
        native_ready_deadline_ns=deadline if native_ready else None,completed_without_ready=completed_without_ready)
    output = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in output and b'SWAPS_S07_PHASE_PASS' in output,'S07_NONEMPTY_PHASE')


def publish_selection(roles_path,correction=None):
    selection = read(roles_path)
    metadata = selection.pop('_build_metadata')
    need(set(selection) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata,'S07_MATCHING_ARTIFACT_ROLES')
    paths = {n:Path(v['path'] if isinstance(v,dict) else v).resolve(strict=True) for n,v in selection.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S07_CURRENT_LAUNCHERS')
    artifacts = module('swaps_s07_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'],['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(n.decode() for n in subprocess.check_output(command,cwd=C).split(b'\0') if n)
    sources = {n for n in changed if n.startswith(('crates/','experiments/','scripts/','tools/','artifacts/')) and (C/n).is_file()}
    sources.update(('scripts/swaps-s07.py','scripts/swaps-s04.py','scripts/nam-payments.py','scripts/dpos-s06.py',
                    'scripts/cec-swap-btc-local.py','scripts/swaps-s06.py','scripts/cec-lab','scripts/cec_artifacts.py',
                    'artifacts/abci-observer-swaps-s07-lock.json','artifacts/abci-engine-lock.json'))
    for name in sources:
        need((C/name).is_file() and not (C/name).is_symlink() and (C/name).resolve() == C/name,'S07_EXACT_SOURCE_INVENTORY')
    provenance = dict(scope='CEC-SWAPS S07 one current-NAM CEC/Bitcoin pair',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        source_files={n:dict(sha256=sha(C/n),bytes=(C/n).stat().st_size) for n in sorted(sources)},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in (C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock')},build_metadata=metadata)
    if correction is not None: provenance['offline_preparation_correction'] = correction
    runtime_id = store.publish_build({n:paths[n] for n in RUNTIME},provenance)
    worker_id = store.publish_build({n:paths[n] for n in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    return artifacts,store,runtime_id,worker_id,runtime,workers,roles


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and ROOT.is_dir() and not ROOT.is_symlink()
         and set(p.name for p in ROOT.iterdir()) == {'core'}
         and read(ROOT/'core/setup.json')['schema'] == 'cec-swaps-s07-core-preflight-v1','S07_FRESH_NATIVE_AFTER_CORE_PREFLIGHT')
    _,store,runtime_id,worker_id,runtime,workers,roles = publish_selection(args.roles)
    provenance = runtime['provenance']
    for path in (C/'.local/CEC-SWAPS',C/'.local/CEC-SWAPS/S07',ROOT): private_dir(path)
    for name in ('captures','history','requests','results','surfaces'): private_dir(ROOT/name)
    save(ROOT/'reviewed-plan.json',plan)
    save(ROOT/'artifact-bindings.json',dict(runtime=runtime,workers=workers,provenance=provenance))
    save(ROOT/'runtime.json',dict(schema='cec-swaps-s07-runtime-v1',native_directory=str(ROOT/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],proof_timeout_seconds=1800,
        native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'],
        history_address=plan['history_address'],token_hex=TOKEN,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(ROOT/'captures')
    capture.deadline_ns = time.monotonic_ns()+1800*10**9
    try:
        phase(capture,roles,'identity')
        lab = module('swaps_s07_initializer',C/'scripts/cec-lab')
        profile,_,_ = lab.reference_profile_identity(Path(store.object(runtime['roles']['generator']['sha256'])),runtime['roles']['generator']['sha256'])
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(ROOT/'owners.json'),
            nam_admission_key_hex=read(ROOT/'identities.json')['admission_key_hex'],pndr_local_authorization=True,resource_policy=plan['resource_policy'])
        value['swaps_s07'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['swaps_s07_local_profile_hex'],**plan['clock'])
        value['swaps_s07_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],restored_owner_root=str(ROOT/'restored/bob'),
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(ROOT/'w'/d),endpoint_root=str(ROOT/d)) for n,d in zip(ROLES,DEVICES)],
            workers={r:{**roles[r],'abi':abi} for r,abi in native.worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,collector_workers=1,engine_workers=1,
            aggregate_worker_budget=24,request_timeout_ms=30000)
        save(ROOT/'plan.json',value)
        capture.call('s07-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,'--input',ROOT/'plan.json',
            '--run',ROOT/'native','--engine-guard-candidate',args.engine_guard_candidate],{**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
        phase(capture,roles,'validate-profile')
        save(ROOT/'offline-validation.json',dict(status='PASS',clocks_started=False,native_services_started=False,
            actual_epoch_blocks=5,local_profile_hex=profile['swaps_s07_local_profile_hex']))
    finally: save(ROOT/'prepare-cleanup.json',capture.stop())


def correction_parent(correction,destination):
    need(correction == ROOT/'preparation-correction' and destination.is_absolute()
         and destination.parent.is_relative_to(correction),'S07_EXACT_PRIVATE_CORRECTION_DESTINATION')
    current = correction
    private_dir(current)
    for part in destination.parent.relative_to(correction).parts:
        need(part not in ('','.','..'),'S07_CORRECTION_PARENT_TRAVERSAL')
        current = current/part
        private_dir(current)


def preserve_preparation_file(correction,source,destination):
    correction_parent(correction,destination)
    need(source.is_file() and not source.is_symlink() and source.resolve().is_relative_to(ROOT),
         'S07_CORRECTION_ORIGINAL_FILE_ONLY')
    base.put(destination,source.read_bytes())
    destination.chmod(source.stat().st_mode & 0o777)
    with destination.open('rb') as stream: os.fsync(stream.fileno())
    descriptor = os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


def preparation_state_guard(root,manifest,states):
    """Admit only the original pre-service verifier-pin failure, never a rerun."""
    run = root/'native'
    need(root == ROOT and root.resolve() == root and not root.is_symlink()
         and manifest['canonical_path'] == str(run)
         and not (root/'preparation-correction').exists(),'S07_ORIGINAL_FAILED_PREPARATION_ONCE')
    need(read(run/'INIT-FAILED.json') == dict(status='FAIL',error_type='LabError',history_retained=True,never_reinitialize_this_run=True)
         and (run/'logs/native-writer-initialization.log').read_text().strip()
             == 'CEC_LAB_FAILURE: NATIVE_VERIFIER_BINARY_PIN_MISMATCH', 'S07_EXACT_OFFLINE_VERIFIER_FAILURE')
    need(read(run/'processes.json')['processes'] == []
         and not any((run/'native-signing-guards').iterdir()),'S07_PREPARATION_HAS_NO_SERVICE_OR_WRAPPER_HISTORY')
    for name in ('controller-parent.json','trade.json','clock','offline-validation.json','setup-result.json','contacts-result.json'):
        need(not (root/name).exists(),'S07_PREPARATION_NO_LIVE_OR_FINANCIAL_PHASE')
    need(not any((root/'requests').iterdir()) and not any((root/'results').iterdir()),'S07_PREPARATION_NO_COMMANDS')
    owner_files = {str(p.relative_to(root/'w')) for p in (root/'w').rglob('*') if p.is_file()}
    need(owner_files == {device+'/'+name for device in ('p','q','r','s','reserve') for name in ('setup-secrets','setup.lock')},
         'S07_ORIGINAL_IDENTITY_SECRETS_ONLY')
    nodes = manifest['validators']
    need(len(nodes) == len(states) == 4 and len({n['operator_id'] for n in nodes}) == 4,'S07_ORIGINAL_FOUR_IDENTITIES')
    for node,state in zip(nodes,states):
        need(not (run/'validators'/node['operator_id']/'cec-data').exists()
             and (state['height'],state['round'],state['step']) == (0,0,0), 'S07_PREPARATION_PRISTINE_WRITERS_AND_HRS')


def replace_s07_workers(binding,roles):
    updated = copy.deepcopy(binding)
    abis = native.worker_abis()
    need(isinstance(binding,dict) and set(binding['workers']) == set(abis),'S07_CORRECTION_ORIGINAL_WORKER_BINDING')
    for role,abi in abis.items():
        need(binding['workers'][role]['abi'] == abi,'S07_CORRECTION_ORIGINAL_WORKER_ABI')
        updated['workers'][role] = {**roles[role],'abi':abi}
    return updated


def preparation_role_guard(old_runtime,old_workers,new_runtime,new_workers):
    need(set(old_runtime['roles']) == set(new_runtime['roles']) == RUNTIME
         and set(old_workers['roles']) == set(new_workers['roles']) == WORKERS,'S07_CORRECTION_EXACT_ROLE_SETS')
    changed_runtime = {r for r in RUNTIME if old_runtime['roles'][r] != new_runtime['roles'][r]}
    changed_workers = {r for r in WORKERS if old_workers['roles'][r] != new_workers['roles'][r]}
    need(changed_runtime and changed_runtime <= {'generator','node','wallet'}
         and changed_workers <= {'wallet_test','verifier','history'},'S07_CORRECTION_ONLY_AFFECTED_IMAGES')
    return sorted(changed_runtime),sorted(changed_workers)


def unrelated_preparation_process(comm,command):
    # These observed workstation agents cannot be a managed CEC executable.
    # Their protected fd/maps inventories are irrelevant to moving an alias:
    # the original executable inode and bytes remain retained, never overwritten.
    known = {('systemd','/usr/lib/systemd/systemd'),('(sd-pam)','(sd-pam)'),
        ('ssh-agent','/usr/bin/ssh-agent'),('gpg-agent','/usr/bin/gpg-agent'),
        ('VirtualBoxVM','/usr/lib/virtualbox/VirtualBoxVM')}
    parts = command.split(b'\0')
    return bool(parts and (comm,os.fsdecode(parts[0])) in known
        and all(os.fsencode(str(ROOT)) not in value for value in parts))


def finish_preparation(args):
    # This correction finishes the original generated ledger. It cannot enter
    # fresh init, regenerate PoPs, rebind Go guards, or reopen a used writer.
    deadline = time.monotonic_ns()+300*10**9
    run = ROOT/'native'
    lab = module('swaps_s07_preparation_completion',C/'scripts/cec-lab')
    original = lab.Run(run)
    with original.lock():
        states = [original.native_state(node) for node in original.manifest['validators']]
        preparation_state_guard(ROOT,original.manifest,states)
        old_runtime = read(ROOT/'runtime.json')
        old_bindings = read(ROOT/'artifact-bindings.json')
        old_manifest = copy.deepcopy(original.manifest)
        old_artifact = read(run/'artifact-build.json')
        need(old_runtime['schema'] == 'cec-swaps-s07-runtime-v1'
             and old_artifact['build_id'] == old_runtime['runtime_build']
             and old_artifact['roles'] == old_bindings['runtime']['roles'], 'S07_ORIGINAL_PREPARATION_BUILD_JOINS')
        correction_context = dict(original_runtime_sha256=sha(ROOT/'runtime.json'),
            original_manifest_sha256=sha(run/'manifest.json'),original_runtime_build=old_runtime['runtime_build'],
            original_worker_build=old_runtime['worker_build'],
            original_failure_sha256=sha(run/'logs/native-writer-initialization.log'),
            reason='explicit S07 native verifier observer-pin correction; same generated chain')
        artifacts,store,runtime_id,worker_id,runtime,workers,roles = publish_selection(args.roles,correction_context)
        _,validated_old_runtime = base.validated_build_selection(store,old_runtime['runtime_build'])
        _,validated_old_workers = base.validated_build_selection(store,old_runtime['worker_build'])
        need(validated_old_runtime == old_bindings['runtime'] and validated_old_workers == old_bindings['workers']
             and old_artifact['store'] == str(store.root),'S07_ORIGINAL_IMMUTABLE_BUILD_BINDINGS')
        changed_runtime,changed_workers = preparation_role_guard(validated_old_runtime,validated_old_workers,runtime,workers)
        reference,_,_ = lab.reference_profile_identity(store.object(runtime['roles']['generator']['sha256']),runtime['roles']['generator']['sha256'])
        need(reference == read(run/'logs/profile-identity.log'),'S07_CORRECTION_PROFILE_AND_PROOF_CONTEXT_UNCHANGED')
        # Validate the unchanged original descriptor/config through the corrected
        # loader before rebinding even the worker-only plan fields.
        left = (deadline-time.monotonic_ns())/10**9
        need(left > 0,'S07_OFFLINE_CORRECTION_DEADLINE_EXPIRED')
        precall = subprocess.run([str(store.object(runtime['roles']['generator']['sha256'])),'__validate',str(run)],
            cwd=C,env={**os.environ,'RAYON_NUM_THREADS':'2'},capture_output=True,timeout=min(120,left),check=False)
        need(precall.returncode == 0,'S07_ORIGINAL_DESCRIPTOR_VALIDATION_BEFORE_REBIND')
        prevalidation = json.loads(precall.stdout)
        need(prevalidation['status'] == 'VALIDATED' and prevalidation['validators'] == 4
             and prevalidation['config_hash_hex'] == old_manifest['config_hash_hex'],'S07_CONFIG_HASH_INDEPENDENT_OF_WORKER_REBIND')
        inodes = [(p.stat().st_dev,p.stat().st_ino) for p in [run/old_manifest['binaries'][r]['file'] for r in changed_runtime]]
        refs = artifacts.process_references(ROOT,inodes)
        unreadable_owned = []
        unrelated_owned = []
        for pid in refs['unreadable_pids']:
            try:
                process = Path('/proc',str(pid))
                if process.stat().st_uid == os.getuid():
                    if unrelated_preparation_process((process/'comm').read_text().strip(),(process/'cmdline').read_bytes()):
                        unrelated_owned.append(pid)
                    else: unreadable_owned.append(pid)
            except FileNotFoundError: pass
        refs['unrelated_protected_agent_pids'] = unrelated_owned
        need(not refs['active_pids'] and not unreadable_owned,'S07_PREPARATION_OWNED_PROCESS_REFERENCES')
        replacements = {}
        for relative in ('plan.json','native/input-plan.json','native/normalized-plan.json','native/resolved-network-input.json'):
            value = read(ROOT/relative)
            value['swaps_s07_binding'] = replace_s07_workers(value['swaps_s07_binding'],roles)
            replacements[relative] = value
        request = read(run/'generation-request.json')
        request['plan']['swaps_s07_binding'] = replace_s07_workers(request['plan']['swaps_s07_binding'],roles)
        replacements['native/generation-request.json'] = request
        permit = read(run/'pndr-local-authorization.json')
        native_artifacts = copy.deepcopy(permit['native_artifacts'])
        permit['pndr_binding'] = replace_s07_workers(permit['pndr_binding'],roles)
        replacements['native/pndr-local-authorization.json'] = permit
        replacements['native/artifact-build.json'] = dict(schema='cec-run-artifact-build-v1',store=str(store.root),build_id=runtime_id,roles=runtime['roles'])
        replacement_runtime = copy.deepcopy(old_runtime)
        replacement_runtime.update(runtime_build=runtime_id,worker_build=worker_id,roles=roles,
            coordinator=roles['provider'],current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'])
        replacements['runtime.json'] = replacement_runtime
        replacements['artifact-bindings.json'] = dict(runtime=runtime,workers=workers,provenance=runtime['provenance'])
        mutable = set(replacements)|{'native/manifest.json','native/manifest.sha256','native/processes.json'}
        fixed = {str((run/name).relative_to(ROOT)) for name in old_manifest['immutable_files_sha256'] if 'native/'+name not in mutable}
        fixed.update(str(p.relative_to(ROOT)) for p in (ROOT/'w').rglob('*') if p.is_file())
        fixed.update(('identities.json','identity-input.json','owners.json','limits.json','reviewed-plan.json',
            'native/INIT-FAILED.json','native/FINANCIAL-INITIALIZATION-ENTERED.json','native/logs/native-writer-initialization.log'))
        continuity = []
        for node in old_manifest['validators']:
            directory = run/'validators'/node['operator_id']
            fixed.update(str(p.relative_to(ROOT)) for p in (directory/'native-guard').iterdir() if p.is_file())
            fixed.update(str(p.relative_to(ROOT)) for p in (directory/'comet-home/data').iterdir() if p.is_file())
            fixed.add(str((directory/'identity/cec-signing-key.bin').relative_to(ROOT)))
            continuity.append(str((directory/'identity/cec-continuity.bin').relative_to(ROOT)))
        def pin(relative):
            path = ROOT/relative; info = path.lstat()
            need(path.is_file() and not path.is_symlink(),'S07_PREPARATION_RETAINED_REGULAR_FILE')
            return dict(sha256=sha(path),device=info.st_dev,inode=info.st_ino,bytes=info.st_size)
        retained = {name:pin(name) for name in sorted(fixed)}
        continuity_before = {name:pin(name) for name in continuity}
        correction = ROOT/'preparation-correction'
        need(time.monotonic_ns() < deadline,'S07_OFFLINE_CORRECTION_DEADLINE_EXPIRED')
        private_dir(correction); private_dir(correction/'original')
        started = dict(schema='cec-swaps-s07-offline-preparation-correction-v1',**correction_context,
            corrected_runtime_build=runtime_id,corrected_worker_build=worker_id,
            changed_runtime_roles=changed_runtime,changed_worker_roles=changed_workers,
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            correction_deadline_monotonic_ns=deadline,original_offline_deadline_monotonic_ns=None,
            original_offline_deadline='not persisted; bounded pre-service correction only',
            native_controller_or_terms_clock_created=False,original_native_states=states,
            retained_files=retained,cec_continuity_before=continuity_before,process_census=refs,
            original_descriptor_prevalidation=prevalidation)
        exact(correction/'STARTED.json',base.encoded(started))
        exact(correction/'pre-rebind-validation.log',precall.stdout+precall.stderr)
        # Retain original metadata and all aliases before replacing any current
        # reference. Changed aliases are moved, preserving their exact inode.
        for relative in sorted(mutable|set(continuity)):
            destination = correction/'original'/relative
            preserve_preparation_file(correction,ROOT/relative,destination)
        for role,row in old_manifest['binaries'].items():
            destination = correction/'original/native'/row['file']
            correction_parent(correction,destination)
            if role in changed_runtime: (run/row['file']).rename(destination)
            else: store.materialize(row['sha256'],destination,runtime['roles'][role]['bytes'])
        for role in changed_runtime:
            row = runtime['roles'][role]
            store.materialize(row['sha256'],run/old_manifest['binaries'][role]['file'],row['bytes'])
        for relative,value in replacements.items():
            path = ROOT/relative
            if relative == 'native/pndr-local-authorization.json':
                temporary = path.with_name(path.name+'.s07-correction')
                exact(temporary,json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
                os.replace(temporary,path)
            else: lab.atomic_json(path,value)
        manifest = copy.deepcopy(old_manifest)
        for role in changed_runtime:
            row = runtime['roles'][role]
            manifest['binaries'][role].update(sha256=row['sha256'],source=str(store.object(row['sha256'])))
        for name in manifest['immutable_files_sha256']: manifest['immutable_files_sha256'][name] = sha(run/name)
        manifest['plan_source_sha256'] = sha(run/'input-plan.json')
        manifest['preparation_correction'] = dict(file=str(correction/'STARTED.json'),sha256=sha(correction/'STARTED.json'),
            original_manifest_sha256=correction_context['original_manifest_sha256'])
        lab.atomic_json(run/'manifest.json',manifest)
        temporary = run/'manifest.sha256.s07-correction'
        exact(temporary,(sha(run/'manifest.json')+'\n').encode()); os.replace(temporary,run/'manifest.sha256')
        lab.atomic_json(run/'processes.json',dict(run_id=manifest['run_id'],manifest_sha256=sha(run/'manifest.json'),processes=[]))
        need({name:pin(name) for name in retained} == retained
             and read(run/'pndr-local-authorization.json')['native_artifacts'] == native_artifacts,
             'S07_CORRECTION_RETAINED_IDENTITIES_AND_GO_BINDING_UNCHANGED')
        corrected = lab.Run(run)
        corrected.require_active_profile()
        def remaining():
            seconds = (deadline-time.monotonic_ns())/10**9
            need(seconds > 0,'S07_OFFLINE_CORRECTION_DEADLINE_EXPIRED')
            return seconds
        commands = []
        commands.append(lab.command([corrected.binary('generator'),'__initialize_swaps_s07_writers',str(run)],
            correction/'initialize-writers.log',remaining(),2))
        initialized = read(correction/'initialize-writers.log')
        need(initialized == dict(status='SWAPS_S07_WRITERS_INITIALIZED',validators=4,
             engine_genesis_sha256=old_manifest['engine_genesis_sha256']),'S07_ORIGINAL_FOUR_WRITERS_COMPLETED')
        for node,prior in zip(manifest['validators'],states):
            current = corrected.native_state(node)
            need(current == prior,'S07_NATIVE_SIGNING_HISTORY_STILL_ORIGINAL_HRS0')
            corrected.save_native_guard(node,current,False,'original_offline_initialization_completed',create_only=True)
        commands.append(lab.command([corrected.binary('generator'),'__validate',str(run)],correction/'validate.log',remaining(),2))
        validation = read(correction/'validate.log')
        need(validation['status'] == 'VALIDATED' and validation['validators'] == 4
             and validation == prevalidation,'S07_CORRECTION_ORIGINAL_CONFIG_VALIDATED')
        capture = base.Capture(ROOT/'captures'); capture.deadline_ns = deadline
        try: phase(capture,roles,'validate-profile')
        finally: exact(correction/'capture-cleanup.json',base.encoded(capture.stop()))
        need({name:pin(name) for name in retained} == retained,'S07_COMPLETION_PRESERVED_GENESIS_KEYS_POPS_AND_GO_JOURNALS')
        for name,before in continuity_before.items():
            after = pin(name)
            with (ROOT/name).open('rb') as stream: prefix = stream.read(before['bytes'])
            need((after['device'],after['inode']) == (before['device'],before['inode'])
                 and after['bytes'] > before['bytes']
                 and base.hashlib.sha256(prefix).hexdigest() == before['sha256'], 'S07_CEC_IDENTITY_BOUND_BY_APPEND_ONLY_INITIALIZATION')
        for name in manifest['immutable_files_sha256']:
            (run/name).chmod(lab.immutable_file_mode(name,manifest['validators']))
        (run/'manifest.json').chmod(0o400); (run/'manifest.sha256').chmod(0o400)
        exact(ROOT/'offline-validation.json',base.encoded(dict(status='PASS',clocks_started=False,native_services_started=False,
            actual_epoch_blocks=5,local_profile_hex=reference['swaps_s07_local_profile_hex'],same_genesis_preparation_correction_sha256=sha(correction/'STARTED.json'))))
        exact(correction/'COMPLETE.json',base.encoded(dict(schema='cec-swaps-s07-offline-preparation-completion-v1',status='PASS',
            started_sha256=sha(correction/'STARTED.json'),finished_monotonic_ns=time.monotonic_ns(),
            original_manifest_sha256=correction_context['original_manifest_sha256'],corrected_manifest_sha256=sha(run/'manifest.json'),
            commands=commands,rebound_files={name:sha(ROOT/name) for name in sorted(mutable)},
            cec_continuity_after={name:pin(name) for name in continuity},no_native_services_or_financial_commands=True)))


class Journey(native.Journey):
    def __init__(self):
        self.plan = policy(ROOT/'reviewed-plan.json')
        runtime = read(ROOT/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s07-runtime-v1','S07_RUNTIME')
        if (ROOT/'native/INIT-FAILED.json').exists():
            correction = ROOT/'preparation-correction'
            completed = read(correction/'COMPLETE.json')
            manifest = read(ROOT/'native/manifest.json')
            need(completed.get('status') == 'PASS' and completed.get('no_native_services_or_financial_commands') is True
                 and completed.get('corrected_manifest_sha256') == sha(ROOT/'native/manifest.json')
                 and completed.get('started_sha256') == sha(correction/'STARTED.json')
                 and manifest.get('preparation_correction',{}).get('sha256') == completed['started_sha256'],
                 'S07_RETAINED_FAILED_INITIALIZATION_REQUIRES_EXACT_COMPLETION')
        artifacts = module('swaps_s07_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and build['provenance'] == workers['provenance'],'S07_MATCHING_ROLE_PROVENANCE')
        for name,row in build['provenance']['source_files'].items():
            need(sha(C/name) == row['sha256'],'S07_FROZEN_SOURCE')
        for name,digest in build['provenance']['cargo_locks'].items():
            need(sha(C/name) == digest,'S07_FROZEN_CARGO_LOCK')
        expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == expected and runtime['escrow_worker'] == expected['escrow'],'S07_FROZEN_ROLE_BINDING')
        base.Journey.__init__(self)
        self.active_indices = [0,1,2,3]
        self.total_deadline_ns = None
        self.capture.deadline_ns = time.monotonic_ns()+1800*10**9

    def enroll_parent(self):
        # A second `run` cannot reset an old allowance or repeat a financial
        # command. Any uncertain failure needs explicit separate owner work.
        parent = ROOT/'controller-parent.json'
        need(not os.path.lexists(parent),'S07_FRESH_CONTROLLER_ONCE')
        started = time.monotonic_ns()
        self.total_deadline_ns = started+self.plan['controller_seconds']*10**9
        exact(parent,base.encoded(dict(schema='cec-swaps-s07-parent-v1',
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=started,deadline_monotonic_ns=self.total_deadline_ns,
            budget_seconds=self.plan['controller_seconds'],cleanup_reserve_seconds=self.plan['cleanup_reserve_seconds'])))
        self.capture.deadline_ns = self.total_deadline_ns-self.plan['cleanup_reserve_seconds']*10**9
        self.recovery_deadline_ns = self.capture.deadline_ns

    # Reuse the measured catch-up-first and fresh-authority-window ordering.
    financial_ready = previous.Journey.financial_ready

    def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
        target = max(1,self.height()-1) if height is None else height
        need(0 < target < 4095,'S07_FINITE_CUT')
        self.until(self.height,lambda h:h>target,'S07_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1); self.start_recovery_history(target+1)
        def ready(deadline):
            need(all(self.api(i,'get_health')['height'] >= target for i in self.active_indices),'S07_ORIGINAL_FOUR')
            self.financial_ready(deadline)
        phase(self.capture,self.roles,name,target,native_ready=ready if release else None,completed_without_ready=completed_without_ready,**extra)

    def snapshot(self,name,owners=(0,1,2),height=None):
        paths = [ROOT/f's07-{name}-reopened-owner-{n}-snapshot.json' for n in owners]
        audits = [ROOT/'results'/f'state-{name}-{n}.json' for n in owners]
        present = [p.exists() for p in (*paths,*audits)]
        need(not any(present) or all(present),'S07_PARTIAL_OBSERVATION_RETAIN_ORIGINAL')
        if not any(present):
            target = max(1,self.height()-1) if height is None else height
            for n in owners: self.step('snapshot',target,CEC_SWAPS_S07_OWNER=str(n),CEC_SWAPS_S07_LABEL=name)
        rows = [read(p) for p in paths]
        checks = [read(p) for p in audits]
        need(len({(r['height'],r['state_hash']) for r in rows}) == 1
             and all(c['height'] == r['height'] and c['disk_reopened'] and c['trade_closure_audited'] for r,c in zip(rows,checks))
             and len({base.encoded(c['native_context']) for c in checks}) == 1,'S07_EXACT_REOPENED_SHARED_CUT')
        need(height is None or rows[0]['height'] == height,'S07_SELECTED_CUT')
        return rows

    def command_id(self,label):
        return base.hashlib.sha256(b'CEC-SWAPS-S07-command-v1\0'+str(ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def command(self,label,owner,operation):
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s07-command-v1',label=label,owner=owner,
            operation=operation,drop_native_ack=False)))
        result = ROOT/'results'/f'{label}.json'
        need(not result.exists(),'S07_COMMAND_IS_SINGLE_USE')
        self.step('command',release=operation['op'] in ('fund','claim','protective_claim','refund','continue'),
            CEC_SWAPS_S07_REQUEST=str(request))
        value = read(result)
        need(value['request_sha256'] == sha(request)
             and value['response']['status'] not in ('refused','deferred','stopped','unknown'),
             'S07_ACTUAL_COMMAND_COMPLETION')
        return value['response']['swap']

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
                 'S07_QUOTE_HAS_FUND_INTAKES_IMPORT_AND_BTC_FUND_BUDGET')
        need(remaining > tail,'S07_REMAINING_COMPLETE_TAIL_AND_CLEANUP_BUDGET')


    def transfer(self,required):
        label = 'native-onward'
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s07-transfer-v1',label=label,owner=1,recipient=0,
            asset_hex=CEC,amount=39,fee=1,required_input=required)))
        self.step('transfer',release=True,CEC_SWAPS_S07_REQUEST=str(request))
        result = read(ROOT/'results'/f'{label}.json')
        inputs = read(ROOT/'results'/f'{label}-inputs.json')
        need(result['asset_hex'] == CEC and result['amount'] == 39 and result['fee'] == 1
             and inputs['transaction'] == result['transaction'] and inputs['inputs'] == [required],
             'S07_ORIGINAL_FORTY_PAYOUT_IS_SOLE_INPUT')
        self.included(result['transaction'])
        rows = self.snapshot('native-onward-received',(1,0))
        spent = [n for n in rows[0]['notes'] if n['nullifier'] == required]
        received = [n for n in rows[1]['notes'] if n['origin'] == result['transaction'] and n['asset'] == CEC and int(n['amount']) == 39]
        need(len(spent) == len(received) == 1 and spent[0]['spent'] and not spent[0]['eligible']
             and received[0]['eligible'],'S07_AUTHENTICATED_PAYOUT_SPEND_AND_ALICE_DELIVERY')
        return result['transaction'],rows

    def transact_bitcoin(self,label,owner,trade,action,secret=None):
        prepared = self.external(label+'-prepare',owner,trade,dict(operation='prepare_bitcoin',action=action))
        attempt = prepared['attempt_id_hex']
        signed = self.external(label+'-sign',owner,trade,dict(operation='sign_bitcoin',attempt_id_hex=attempt,preimage_hex=secret))
        submitted = self.external(label+'-submit',owner,trade,dict(operation='submit',attempt_id_hex=attempt))
        need(submitted['transaction_id_hex'] == signed['transaction_id_hex'],'S07_ORIGINAL_SIGNED_BITCOIN_TRANSACTION')
        # One original dispatch. Queries may observe the retained outcome; no
        # absence authorizes another candidate, input selection or signature.
        original_parent = self.capture.deadline_ns
        deadline = min(original_parent,time.monotonic_ns()+600*10**9)
        index = 0
        try:
            self.capture.deadline_ns = deadline
            while True:
                queried = self.external(label+f'-query-{index}',owner,trade,dict(operation='query',attempt_id_hex=attempt))
                charge = queried['canonical_charge']
                if charge is not None: break
                need(time.monotonic_ns() < deadline,'S07_ORIGINAL_BITCOIN_OUTCOME_UNKNOWN')
                self.core.mine(2)
                index += 1
        finally: self.capture.deadline_ns = original_parent
        delivered = self.external(label+'-delivery',owner,trade,dict(operation='verify_delivery',
            transaction_id_hex=submitted['transaction_id_hex'],action=action['kind']))
        exact(ROOT/'results'/f'external-terminal-{label}.json',base.encoded(dict(owner=owner,action=action['kind'],
            attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge,
            checked_delivery=delivered['checked_delivery'])))
        return submitted,queried

    def external(self,label,owner,trade,operation):
        # Advance only the owned regtest chain, using actual wall time. Holding
        # this tip stable during the owner call makes its fresh-edge checks
        # meaningful even while full ancestry is being authenticated.
        self.core.refresh()
        return self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation))

    def check_external_accounting(self,setup,external):
        receipts = [read(ROOT/'results'/f'external-terminal-{name}.json') for name in ('external-fund','external-claim')]
        need(len({r['transaction_id_hex'] for r in receipts}) == 2,'S07_TWO_EXTERNAL_ORIGINALS')
        transactions = {}
        for row in receipts:
            display_txid = bytes.fromhex(row['transaction_id_hex'])[::-1].hex()
            transaction = self.core.rpc('getrawtransaction',[display_txid,'true'])
            need(transaction['confirmations'] >= 2 and transaction['txid'] == display_txid
                 and self.core.rpc('getblockhash',[str(row['canonical_charge']['block']['height'])]) == transaction['blockhash'],
                 'S07_ACTUAL_CANONICAL_BITCOIN_TRANSACTION')
            inputs = transaction['vin']
            input_total = 0
            for coin in inputs:
                parent = self.core.rpc('getrawtransaction',[coin['txid'],'true'])
                input_total += self.btc.sats(parent['vout'][coin['vout']]['value'])
            outputs = transaction['vout']
            actual_fee = input_total-sum(self.btc.sats(o['value']) for o in outputs)
            need(actual_fee == row['canonical_charge']['paid'] == setup['fee_satoshis'][row['action']]
                 and actual_fee <= int(self.plan['external_fee_ceiling'])
                 and actual_fee >= transaction['vsize']*setup['policy']['minimum_sat_vbyte'],
                 'S07_ACTUAL_VSIZE_BASED_FEES')
            need(self.btc.sats(outputs[0]['value']) == int(self.plan['external_atoms']),
                 'S07_FULL_PRINCIPAL_OUTPUT_ZERO')
            if row['action'] == 'Claim':
                need(len(inputs) == 2 and len(outputs) == 2
                     and outputs[0]['scriptPubKey']['hex'] == setup['actors']['carol']['script']
                     and outputs[1]['scriptPubKey']['hex'] == setup['actors']['carol']['script']
                     and self.btc.sats(outputs[1]['value']) == self.plan['branch_fee_coin_satoshis']-actual_fee,
                     'S07_EXACT_PAYOUT_AND_SEPARATE_SAME_SCRIPT_FEE_CHANGE')
            transactions[row['action']] = dict(transaction_id=row['transaction_id_hex'],wtxid=transaction['hash'],
                principal_vout=0,principal_satoshis=self.btc.sats(outputs[0]['value']),actual_fee_satoshis=actual_fee,
                blockhash=transaction['blockhash'],confirmations=transaction['confirmations'],vsize=transaction['vsize'])
        refund = setup['policy']['refund_fee_reserve'].rsplit(':',1)
        reserve = self.core.rpc('gettxout',[refund[0],refund[1],'true'])
        need(reserve is not None and reserve['confirmations'] >= 2
             and self.btc.sats(reserve['value']) == self.plan['branch_fee_coin_satoshis']
             and reserve['scriptPubKey']['hex'] == setup['actors']['bob']['script'],
             'S07_UNTOUCHED_EXTERNAL_CONTRIBUTOR_REFUND_RESERVE')
        setup_rows = []
        for row in setup['setup_transactions']:
            raw = self.core.rpc('getrawtransaction',[row['transaction'],'true'])
            inputs = sum(self.btc.sats(self.core.rpc('getrawtransaction',[coin['txid'],'true'])['vout'][coin['vout']]['value'])
                for coin in raw['vin'])
            paid = inputs-sum(self.btc.sats(output['value']) for output in raw['vout'])
            need(paid > 0,'S07_SETUP_FEE_ACCOUNTED_SEPARATELY')
            setup_rows.append(dict(kind=row['kind'],transaction=row['transaction'],vout=row['vout'],
                fixture_satoshis=row['satoshis'],actual_fee_satoshis=paid))
        charges = {2:transactions['Claim']['actual_fee_satoshis'],1:transactions['Fund']['actual_fee_satoshis']}
        for actor,owner in [('carol',2),('bob',1)]:
            rows = external[actor]['accounting']
            need(sum(int(row['canonical_paid']) for row in rows) == charges[owner]
                 and all(row['unresolved_reserved'] == 0 for row in rows),'S07_CANONICAL_OWNER_CHARGED_ONCE')
        save(ROOT/'external-accounting.json',dict(status='PASS',scope='original Fund and exact-principal Claim',
            transactions=transactions,refund_reserve_satoshis=self.btc.sats(reserve['value']),
            setup_transactions=setup_rows,setup_fees_satoshis=sum(r['actual_fee_satoshis'] for r in setup_rows),
            external=external,mocktime_used=False))

    def abort_check(self,label,owner,trade,fund_tx,decision,backing=None,consumed_by=None):
        value = self.external(label,owner,trade,dict(operation='abort'))
        observed = value.get('abort_observation')
        need(isinstance(observed,dict) and observed.get('decision') == decision
             and observed.get('financial_effects') is False
             and value.get('trade_id_hex') == trade
             and observed.get('native_funding_transaction_id_hex') == fund_tx
             and observed.get('native_consumed_by_transaction_id_hex') == consumed_by
             and type(observed.get('native_verified_height')) is int
             and observed['native_verified_height'] > 0
             and type(observed.get('native_consensus_time')) is int
             and observed['native_consensus_time'] > 0,'S07_AUTHENTICATED_OWNER_ABORT_DECISION')
        current = {field:observed.get(field) for field in
            ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        need(all(isinstance(v,str) and len(v) == 64 and v != '00'*32
                 and all(c in '0123456789abcdef' for c in v) for v in current.values()),
             'S07_ABORT_NONEMPTY_ORIGINAL_NATIVE_BACKING')
        need(backing is None or current == backing,'S07_ABORT_STABLE_ORIGINAL_NATIVE_BACKING')
        return value,current

    def complete_after_fund(self,setup,trade,fund_tx):
        timing = read(ROOT/'trade.json')['terms']['timing']
        approval = read(ROOT/'results/approve-bob.json')['response']['swap']['approval_id_hex']
        self.snapshot('native-funded',(2,1))
        imported = self.command('native-import',1,dict(op='import_escrow',approval_id_hex=approval,
            funder_root_hex=self.root_id(2),funding_tx_hex=fund_tx,frame_b64=''))
        need(imported['trade_id_hex'] == trade,'S07_ORIGINAL_IMPORTED_TRADE')
        native_only,backing = self.abort_check('bob-abort-native-only',1,trade,fund_tx,'native_only_funded')
        external_fund,_ = self.transact_bitcoin('external-fund',1,trade,dict(kind='Fund',
            inputs=[setup['coins']['bob_funding']],change_script=setup['actors']['bob']['script'],fee_sats=setup['fee_satoshis']['Fund']))
        self.external('carol-track-original-funding',2,trade,dict(operation='track_funding',transaction_id_hex=external_fund['transaction_id_hex']))
        both = {}
        for owner,actor in ((1,'bob'),(2,'carol')):
            both[actor],_ = self.abort_check(actor+'-abort-both-funded',owner,trade,fund_tx,
                'both_funded_without_locally_known_exposure',backing)
        self.require_tail_budget(timing,disclosure=True)
        secret = (ROOT/'w/r/swap-secret').read_bytes().hex()
        self.transact_bitcoin('external-claim',2,trade,dict(kind='Claim',fee_coin=setup['coins']['carol_claim_fee'],
            fee_sats=setup['fee_satoshis']['Claim']),secret)
        self.external('bob-observe-public-preimage',1,trade,dict(operation='observe'))
        claimed = self.command('native-claim',1,dict(op='protective_claim',command_id=self.command_id('native-claim'),trade_id_hex=trade,fee=1))
        claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
        payout = self.payout('native-payout',1,claim_tx,CEC,40)
        onward,rows = self.transfer(payout)
        carol = self.snapshot('final-carol',(2,),height=rows[0]['height'])[0]
        final = [rows[1],rows[0],carol]
        need([int(r['balances'].get(CEC,0)) for r in final] == [1039,29,29],'S07_FINAL_PRINCIPAL_AND_THREE_FEES')
        external = {}
        for owner,actor in ((2,'carol'),(1,'bob')):
            external[actor],_ = self.abort_check('final-external-'+actor,owner,trade,fund_tx,
                'native_resolved',backing,consumed_by=claim_tx)
        self.check_external_accounting(setup,external)
        cut = final[0]['height']; self.history(cut+1)
        save(ROOT/'journey-completion.json',dict(status='COMPLETE_PENDING_REPLAY',scope='S07 selected local CEC/Bitcoin implementation',asset_hex=CEC,
            checked_height=cut,signed_successor=cut+1,native_transactions=[fund_tx,claim_tx,onward],native_fees=3,
            original_payout=payout,external=external,abort_observations=dict(native_only=native_only,both_funded=both),final_snapshots=['s07-native-onward-received-reopened-owner-0-snapshot.json',
            's07-native-onward-received-reopened-owner-1-snapshot.json','s07-final-carol-reopened-owner-2-snapshot.json']))

    def execute(self):
        phase(self.capture,self.roles,'validate-profile')
        offline = read(ROOT/'offline-validation.json')
        need(offline['status'] == 'PASS' and offline['clocks_started'] is False
             and offline['native_services_started'] is False and offline['actual_epoch_blocks'] == 5,'S07_OFFLINE_GATE')
        self.enroll_parent()
        self.btc = module('swaps_s07_core',C/'scripts/cec-swap-btc-local.py')
        success = False
        try:
            with self.btc.LocalCore() as self.core:
                setup = self.core.validate(); self.core.refresh()
                need(time.monotonic_ns() < self.capture.deadline_ns,'S07_PARENT_EXPIRED_BEFORE_NATIVE_START')
                self.clock()
                self.lifecycle('s07-native-start','start',deadline_ns=self.capture.deadline_ns)
                self.until(self.height,lambda h:h>=2,'S07_INITIAL_NATIVE_HISTORY',seconds=900)
                self.history(2); self.start_recovery_history(2)
                self.step('create',1); self.start_providers(); self.step('protect',1); self.step('contacts',1)
                initial = self.snapshot('original')
                need([int(r['balances'].get(CEC,0)) for r in initial] == [1000,30,70]
                     and [int(r['balances'].get(TOKEN,0)) for r in initial] == [700,0,0],'S07_ACTUAL_GENESIS_ALLOCATIONS')
                carol = [n for n in initial[2]['notes'] if n['asset'] == CEC and n['eligible'] and not n['spent']]
                principal = [n for n in carol if int(n['amount']) == 40]
                fee = [n for n in carol if int(n['amount']) == 30]
                bob = [n for n in initial[1]['notes'] if n['asset'] == CEC and int(n['amount']) == 30 and n['eligible'] and not n['spent']]
                need(len(principal) == len(fee) == len(bob) == 1 and principal[0]['nullifier'] != fee[0]['nullifier'],
                     'S07_DISTINCT_ORIGINAL_PRINCIPAL_AND_FEE_NOTES')
                save(ROOT/'original-note-selection.json',dict(carol_principal=principal[0]['nullifier'],carol_fee=fee[0]['nullifier'],bob_fee=bob[0]['nullifier']))
                now = int(time.time())
                timing = dict(quote_expiry=now+10800,last_new_exposure=now+11100,native_refund=now+21600,external_refund=now+14400,
                    native_clock_lag=300,external_clock_lag=300,clock_uncertainty=2,max_observation_age=300,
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
                self.complete_after_fund(setup,trade,fund_tx)
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s07-pair')
        if success: self.verify_final()

    def shutdown(self,success,scope):
        self.stop_clock.set()
        if self.clock_thread: self.clock_thread.join(timeout=2)
        stopped = self.capture.stop()
        complete = False
        try:
            # Never interrupt signing-safe cleanup because the parent expired.
            self.lifecycle('s07-native-stop','stop')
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
            folder = capture.call('s07-final-signed-replay',[self.run.binary('generator'),'__replay',ROOT/'native',ROOT/'history',str(cut)],
                {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=min(1800,max(1,(self.total_deadline_ns-time.monotonic_ns())/10**9)))
            replay = read(folder/'stdout')
            records = replay['monetary_records']; applied = replay['applied_transactions']
            expected = journey['native_transactions']
            need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
                 and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut+1,'S07_ACTUAL_SIGNED_FINAL_CUT')
            need(len(records) == len(applied) == len(expected) == len(set(expected)) == 3
                 and {r['transaction'] for r in records} == {r['transaction'] for r in applied} == set(expected),'S07_COMPLETE_MONETARY_AND_APPLIED_SETS')
            need(all(r['fee'] == 1 for r in records) and int(replay['staking']['funded_fee_atoms']) == 3
                 and int(replay['collected_fees_atomic']) == int(replay['outstanding_fee_holdings_atomic']) == 0,'S07_THREE_EXPLICIT_NATIVE_FEES')
            nullifiers = [n for r in records for n in r['nullifiers']]
            need(len(nullifiers) == len(set(nullifiers)) and nullifiers.count(journey['original_payout']) == 1,'S07_NO_DUPLICATE_CONSUMPTION')
            by_tx = {r['transaction']:r for r in records}
            need(by_tx[expected[2]]['nullifiers'] == [journey['original_payout']],'S07_EXACT_ONWARD_INPUT_IN_SIGNED_HISTORY')
            original_inputs = read(ROOT/'original-note-selection.json')
            claim_capture = read(ROOT/'results/native-claim-financial.json')
            need(set(by_tx[expected[0]]['nullifiers']) == {original_inputs['carol_principal'],original_inputs['carol_fee']}
                 and claim_capture['transaction'] == expected[1]
                 and claim_capture['inputs'] == [original_inputs['bob_fee']]
                 and len(by_tx[expected[1]]['nullifiers']) == 2
                 and original_inputs['bob_fee'] in by_tx[expected[1]]['nullifiers'],
                 'S07_ORIGINAL_DISTINCT_FUND_AND_CLAIM_FEE_INPUTS')
            final = [read(ROOT/p) for p in journey['final_snapshots']]
            need(all(r['height'] == cut and r['state_hash'] == replay['state_hash_hex'] for r in final),'S07_REOPENED_WALLETS_MATCH_SIGNED_REPLAY')
            funding_c = by_tx[expected[0]]['outputs'][0]
            need(all(n.get('commitment') != funding_c for r in final for n in r['notes']),'S07_PROTECTED_ESCROW_NOT_ORDINARY_BALANCE')
            original = [read(ROOT/f's07-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
            need(sum(int(r['balances'].get(CEC,0)) for r in original)
                 == sum(int(r['balances'].get(CEC,0)) for r in final)+3 == 1100,'S07_FULL_STOCK_CEC_ACCOUNTING')
            for before,after in zip(original,final):
                need(all(before['balances'].get(asset,0) == after['balances'].get(asset,0) for asset in ('01'*32,'02'*32)),'S07_UNRELATED_TOKEN_BALANCE')
                need(before['supplies']['tokens'] == after['supplies']['tokens'] and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex'],'S07_REGISTRY_UNCHANGED_AND_AUTHENTICATED')
                need({k:str(v) for k,v in after['supplies']['native'].items()} == {k:str(v) for k,v in replay['native_supply'].items()},'S07_SUBSIDY_SUPPLY_ACCOUNTED_SEPARATELY')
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
    parser.add_argument('action',choices=('plan','prepare','finish-preparation','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    args = parser.parse_args()
    need(args.root == ROOT and not ROOT.is_symlink(),'S07_EXACT_ROOT')
    base.ROOT = ROOT
    if args.action == 'plan':
        need(args.plan is not None and not os.path.lexists(args.plan),'S07_NEW_PLAN_DESTINATION')
        private_dir(args.plan.parent)
        exact(args.plan,base.encoded(default_plan()))
        policy(args.plan)
    elif args.action == 'prepare':
        need(all(path is not None and path.is_file() and not path.is_symlink()
                 for path in (args.roles,args.plan,args.engine_guard_candidate)),'S07_REQUIRED_PREPARE_INPUTS')
        prepare(args)
    elif args.action == 'finish-preparation':
        need(args.roles is not None and args.roles.is_file() and not args.roles.is_symlink()
             and args.plan is None and args.engine_guard_candidate is None,'S07_EXPLICIT_OFFLINE_CORRECTION_ROLES')
        finish_preparation(args)
    else:
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S07_RUN_USES_FROZEN_SELECTION')
        Journey().execute()


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
