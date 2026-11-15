#!/usr/bin/env python3
"""One protected BTC offer, explicit CEC fee advance and exact payout spend."""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import errno
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import threading
import time

C = Path(__file__).resolve().parents[1]
ROOT = C / '.local/CEC-SWAPS/S09-P2/r1'
SELECTOR = 'nam_payments_native::swaps_s09::native_swaps_s09_phase'


def module(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, str(path)))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def coordinator_identity(supervisor, executable):
    """Observe the selected direct child of the still-owned bwrap monitor."""
    if supervisor.poll() is not None:
        raise RuntimeError('S09_COORDINATOR_SUPERVISOR_TERMINAL')
    expected = Path(executable).stat()
    children = Path(f'/proc/{supervisor.pid}/task/{supervisor.pid}/children').read_text().split()
    selected = []
    for text in children:
        pid = int(text)
        try:
            actual = Path(f'/proc/{pid}/exe').stat()
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
            effective_uid = next(int(line.split()[2]) for line in Path(f'/proc/{pid}/status').read_text().splitlines()
                if line.startswith('Uid:'))
        except FileNotFoundError:
            continue
        if (actual.st_dev,actual.st_ino)==(expected.st_dev,expected.st_ino) and effective_uid==os.geteuid():
            selected.append(dict(pid=pid,start_ticks=fields[19],
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                supervisor_pid=supervisor.pid,executable=str(executable)))
    if len(selected)>1:
        raise RuntimeError('S09_AMBIGUOUS_COORDINATOR_CHILD')
    return selected[0] if selected else None


native = module('s09_native_helpers', C / 'scripts/swaps-s04.py')
readiness = module('s09_ready_helpers', C / 'scripts/swaps-s06.py')
base = native.base
readiness.base = base
base.ROOT = ROOT
native.history_helpers.base = base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
RUNTIME, WORKERS = native.RUNTIME, native.WORKERS
ROLES, DEVICES, CEC, TOKEN = native.ROLES, native.DEVICES, native.CEC, native.TOKEN


def remove_stopped_owner_endpoints():
    """After owned actors stop, remove only their refused, unchanged sockets."""
    removed=[]
    for device in DEVICES:
        directory=ROOT/'w'/device/'account'
        if not directory.exists(): continue
        need(directory.resolve()==directory,'S09_OWNER_ENDPOINT_PARENT')
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for name in ('owner.sock','owner.sock.control'):
                try: before=os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError: continue
                need(stat.S_ISSOCK(before.st_mode) and before.st_uid==os.geteuid()
                     and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1,
                     'S09_OWNER_ENDPOINT_NOT_OWNED_SOCKET')
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
                    probe.settimeout(.5)
                    result=probe.connect_ex(f'/proc/self/fd/{fd}/{name}')
                need(result==errno.ECONNREFUSED,'S09_LIVE_OWNER_ENDPOINT_PRESERVED')
                after=os.stat(name,dir_fd=fd,follow_symlinks=False)
                need((after.st_dev,after.st_ino,after.st_ctime_ns)==
                     (before.st_dev,before.st_ino,before.st_ctime_ns), 'S09_OWNER_ENDPOINT_CHANGED')
                os.unlink(name,dir_fd=fd)
                removed.append(dict(owner=device,name=name,device=before.st_dev,inode=before.st_ino,
                    mode=0o600,uid=before.st_uid,connection_errno=result))
        finally: os.close(fd)
    return removed


def default_plan():
    # Use the actual S07 4117.6-second complete pair and the older S04/S06
    # protection/intake bounds retained in that report, then separately allow
    # for this ordinary bootstrap and managed negotiation. These are prospective
    # allowances, never measured S09 or measured S07 per-stage performance.
    return dict(schema='cec-swaps-s09-p2-plan-v1', checkpoint_interval_ms=12000,
        epoch_blocks=5, maximum_height=4096, controller_seconds=21600,
        cleanup_reserve_seconds=900, offered_fee_atoms=1, principal_atoms=40,
        external_atoms='1000000', external_fee_ceiling='10000', branch_fee_coin_satoshis=100000,
        history_address='127.0.0.1:19489',
        clock=dict(trust_seconds=86400, evidence_seconds=103680, unbonding_seconds=120960),
        optional_selection=dict(max_public_bytes=131072, max_work='20000000'),
        resource_policy=dict(max_public_bytes=131072, max_work='40000000',
            weights=[1,63,884499,812,1349,84929,134442]),
        prospective_budget=dict(native_gates=600, provider_owner_contacts=1800,
            discovery_negotiation_approval=1800, bootstrap_and_intakes=2700,
            native_fund_and_intakes=2700, bitcoin_fund_claim_observation=1800,
            native_claim_and_intake=2700, onward_and_intakes=3000,
            final_accounting_replay=900, cleanup=900, contingency=2700),
        basis=dict(report='reports/CEC-SWAPS/S07/SUMMARY.md',
            actual_s07_complete_pair_seconds=4117.600,
            earlier_s04_s06_reference_bounds=dict(native_start_seconds=74.316,
                setup_seconds=426.154,fund_with_intakes_seconds=1489.292,
                claim_with_intakes_seconds=1580.257,onward_with_intakes_seconds=2101.066),
            scope='Historical matched wall boundaries retained by S07; S09 managed opens and bootstrap are additional work'))


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s09-p2-plan-v1'
         and plan['checkpoint_interval_ms'] == 12000 and plan['epoch_blocks'] == 5
         and plan['maximum_height'] == 4096 and plan['controller_seconds'] == 21600
         and plan['cleanup_reserve_seconds'] == 900 and plan['offered_fee_atoms'] == 1
         and plan['principal_atoms'] == 40 and plan['external_atoms'] == '1000000'
         and plan['external_fee_ceiling'] == '10000'
         and plan['branch_fee_coin_satoshis'] == 100000, 'S09_EXACT_SELECTED_JOURNEY')
    budget = plan['prospective_budget']
    need(all(type(v) is int and v > 0 for v in budget.values())
         and sum(budget.values()) == plan['controller_seconds']
         and budget['cleanup'] == plan['cleanup_reserve_seconds'], 'S09_PRICED_COMPLETE_TAIL')
    host, port = plan['history_address'].rsplit(':', 1)
    need(host == '127.0.0.1' and port.isdecimal() and 0 < int(port) < 65536,
         'S09_HISTORY_LOOPBACK')
    return plan


def phase(capture, roles, name, height=1, **extra):
    deadline = capture.deadline_ns
    need(time.monotonic_ns() < deadline, 'S09_ORIGINAL_PARENT_EXPIRED')
    env = {**os.environ, 'RAYON_NUM_THREADS':'2', 'RUST_TEST_THREADS':'1',
        'CEC_SWAPS_S09_ROOT':str(ROOT), 'CEC_SWAPS_S09_PHASE':name,
        'CEC_SWAPS_S09_HEIGHT':str(height), 'CEC_NAM_PHASE_DEADLINE_NS':str(deadline), **extra}
    folder = capture.call('s09-'+name,
        [roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact', '--nocapture', '--test-threads=1'],
        env, timeout=max(.001, (deadline-time.monotonic_ns())/1e9))
    output = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in output and b'SWAPS_S09_PHASE_PASS' in output,
         'S09_NONEMPTY_PHASE')
    return folder


def publish_selection(path):
    selection = read(path)
    metadata = selection.pop('_build_metadata')
    need(set(selection) == RUNTIME | WORKERS and isinstance(metadata,dict) and metadata,
         'S09_COMPLETE_ACTUAL_ROLES')
    paths = {n:Path(v['path'] if isinstance(v,dict) else v).resolve(strict=True) for n,v in selection.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py',
         'S09_MAINTAINED_LAUNCHERS')
    artifacts = module('s09_artifacts', C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'], ['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(n.decode() for n in subprocess.check_output(command,cwd=C).split(b'\0') if n)
    sources = {n for n in changed if n.startswith(('crates/','experiments/','scripts/','tools/','artifacts/')) and (C/n).is_file()}
    sources.update(('scripts/swaps-s09.py','scripts/swaps-s04.py','scripts/swaps-s06.py',
        'scripts/nam-payments.py','scripts/dpos-s06.py','scripts/cec-swap-btc-local.py',
        'scripts/cec-swap-btc-s09-local.py','scripts/swaps_s09_accounting.py',
        'experiments/pndr-mailbox/src/store.rs','experiments/pndr-mailbox/src/admission.rs',
        'experiments/pndr-mailbox/src/publication.rs','experiments/pndr-mailbox/src/bin/coordinator_common.rs',
        'experiments/pndr-private/src/payment_requests.rs',
        'artifacts/abci-observer-swaps-s07-lock.json','artifacts/abci-engine-lock.json'))
    for name in sources:
        need((C/name).is_file() and not (C/name).is_symlink() and (C/name).resolve() == C/name,
             'S09_EXACT_EXECUTING_SOURCE')
    provenance = dict(scope='CEC-SWAPS S09-P2 one protected offer/bootstrap/settlement',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        source_files={n:dict(sha256=sha(C/n),bytes=(C/n).stat().st_size) for n in sorted(sources)},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in (C/'Cargo.lock', C/'experiments/pndr-private/Cargo.lock', C/'experiments/pndr-mailbox/Cargo.lock')},
        build_metadata=metadata)
    runtime_id = store.publish_build({n:paths[n] for n in RUNTIME},provenance)
    worker_id = store.publish_build({n:paths[n] for n in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    return store,runtime_id,worker_id,runtime,workers,roles


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and not os.path.lexists(ROOT), 'S09_ABSENT_EXACT_ROOT')
    store,runtime_id,worker_id,runtime,workers,roles = publish_selection(args.roles)
    for directory in (ROOT.parent, ROOT, *(ROOT/n for n in ('captures','history','requests','results','surfaces'))):
        private_dir(directory)
    save(ROOT/'reviewed-plan.json',plan)
    save(ROOT/'artifact-bindings.json',dict(runtime=runtime,workers=workers))
    save(ROOT/'runtime.json',dict(schema='cec-swaps-s09-runtime-v1',native_directory=str(ROOT/'native'),
        roles=roles,runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],
        proof_timeout_seconds=1800,native_ready_parent_seconds=21600,current_discovery=roles['current_discovery'],
        escrow_worker=roles['escrow'],history_address=plan['history_address'],token_hex=TOKEN,
        token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(ROOT/'captures')
    capture.deadline_ns = time.monotonic_ns()+1800*10**9
    try:
        phase(capture,roles,'identity')
        lab = module('s09_initializer',C/'scripts/cec-lab')
        generator = runtime['roles']['generator']['sha256']
        profile,query,_ = lab.reference_profile_identity(store.object(generator),generator)
        save(ROOT/'profile-query.json',query)
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        identities = read(ROOT/'identities.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(ROOT/'owners.json'),
            nam_admission_key_hex=identities['admission_key_hex'],pndr_local_authorization=True,
            resource_policy=plan['resource_policy'])
        value['swaps_s09'] = dict(initial_height=1,protocol_minimum=1000000,
            local_profile_hex=profile['swaps_s09_local_profile_hex'],**plan['clock'])
        value['swaps_s09_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],
            validator_keys_hex=[value['nam_owners'][f'validator{n}'] for n in range(4)],
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(ROOT/'w'/d/'account'),
                endpoint_root=str(ROOT/d)) for n,d in zip(ROLES,DEVICES)],
            workers={r:{**roles[r],'abi':abi} for r,abi in native.worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,
            max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,
            collector_workers=1,engine_workers=1,aggregate_worker_budget=24,request_timeout_ms=30000)
        save(ROOT/'plan.json',value)
        capture.call('s09-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init',
            '--artifact-build',runtime_id,'--input',ROOT/'plan.json','--run',ROOT/'native',
            '--engine-guard-candidate',args.engine_guard_candidate],
            {**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
        phase(capture,roles,'validate-profile')
        save(ROOT/'offline-validation.json',dict(status='PASS',native_services_started=False,
            clocks_started=False,actual_epoch_blocks=5,block_interval_ms=12000,
            local_profile_hex=profile['swaps_s09_local_profile_hex']))
    finally:
        save(ROOT/'prepare-cleanup.json',capture.stop())


class Journey(native.Journey):
    financial_ready = readiness.Journey.financial_ready

    def __init__(self,resume=False,application_selection=None,application_selection_sha256=None,service_restore_id=None,resume_bootstrap=False,finalize=False,additional_runs_authority=None):
        self.resuming = resume
        self.finalizing = finalize
        self.resuming_bootstrap = resume_bootstrap
        self.service_restore_id = service_restore_id
        self.service_restore_completed = False
        self.additional_runs_authority = additional_runs_authority
        self.application_selection_sha256 = application_selection_sha256
        need(additional_runs_authority is None or (resume and finalize and not resume_bootstrap),
             'S09_ADDITIONAL_RUNS_FINAL_OBSERVATION_ONLY')
        self.plan = policy(ROOT/'reviewed-plan.json')
        artifacts = module('s09_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        runtime = read(ROOT/'runtime.json')
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and build['provenance'] == workers['provenance'], 'S09_ROLE_CLOSURE')
        selected_application = {}
        self.application_selection = None
        need((application_selection is None)==(application_selection_sha256 is None),
             'S09_EXPLICIT_APPLICATION_SELECTION_PAIR')
        if application_selection is not None:
            selection_path = Path(application_selection)
            need(sha(selection_path)==application_selection_sha256,
                 'S09_EXPLICIT_APPLICATION_SELECTION_DIGEST')
            selection = read(selection_path)
            need(selection['schema']=='cec-swaps-s09-application-correction-v1'
                 and selection['run']==str(ROOT/'native')
                 and selection['original_runtime_sha256']==sha(ROOT/'runtime.json')
                 and selection['original_artifact_bindings_sha256']==sha(ROOT/'artifact-bindings.json')
                 and set(build['provenance']['source_files']) <= set(selection['source_expected']),
                 'S09_ORIGINAL_APPLICATION_SELECTION_CONTEXT')
            for name,digest in selection['source_expected'].items():
                need(sha(C/name)==digest,'S09_CORRECTED_SOURCE_CHANGED')
            self.application_selection = selection
            selected_application = dict(swaps_s09_application_selection=selection_path,
                swaps_s09_application_selection_sha256=application_selection_sha256)
        else:
            for name,row in build['provenance']['source_files'].items():
                need(sha(C/name) == row['sha256'], 'S09_SELECTED_SOURCE_CHANGED')
        for name,digest in build['provenance']['cargo_locks'].items():
            need(sha(C/name) == digest, 'S09_SELECTED_LOCK_CHANGED')
        base.Journey.__init__(self,**selected_application)
        if service_restore_id is not None:
            need(resume and re.fullmatch(r'[1-9][0-9]{0,19}',service_restore_id) is not None
                 and self.application_selection is not None,
                 'S09_EXACT_SERVICE_RESTORE_SELECTION')
            receipt = ROOT/f'retained-services-{service_restore_id}.json'
            provenance = self.run._swaps_s09_application_selection['build']['provenance']
            need(receipt.is_file() and not receipt.is_symlink()
                 and provenance.get('service_restore_id')==service_restore_id
                 and provenance.get('service_restore_receipt_sha256')==sha(receipt)
                 and (resume_bootstrap or finalize or (not any(ROOT.glob('resident-*')) and not (ROOT/'trade.json').exists())),
                 'S09_ORIGINAL_SERVICE_RESTORE_CONTEXT')
        if (ROOT/'core/setup.json').exists():
            need(self.application_selection is not None
                 and not (ROOT/'core/setup.json').is_symlink()
                 and self.run._swaps_s09_application_selection['build']['provenance'].get(
                     'original_core_setup_sha256')==sha(ROOT/'core/setup.json'),
                 'S09_ORIGINAL_CORE_SETUP_SELECTION')
        if self.application_selection is not None:
            row = self.application_selection['roles']['wallet_test']
            self.roles['wallet_test'] = dict(path=row['path'],sha256_hex=row['sha256'])
            if 'coordinator' in self.application_selection['roles']:
                row = self.application_selection['roles']['coordinator']
                self.coordinator = dict(path=row['path'],sha256_hex=row['sha256'])
        if resume_bootstrap:
            need(resume and service_restore_id is not None, 'S09_BOOTSTRAP_RESTORE_REQUIRED')
            self.check_original_bootstrap()
        if finalize:
            need(resume and not resume_bootstrap and service_restore_id is not None,
                 'S09_FINALIZE_EXACT_RESTORE_REQUIRED')
            self.check_original_finalization()
        self.active_indices = [0,1,2,3]
        self.total_deadline_ns = None
        self.capture.deadline_ns = time.monotonic_ns()+1800*10**9
        self.residents = {}
        self.owner_captures = []
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=3)
        self.ready_lock = threading.Lock()
        self.timings = read(ROOT/'timings.json') if resume and (ROOT/'timings.json').exists() else []
        self.timing_events = ROOT/'timing-events'
        private_dir(self.timing_events)
        if resume:
            self.timings.extend(read(path) for path in sorted(self.timing_events.glob('*.json')))

    def record_timing(self,name,started,status):
        row = dict(name=name,seconds=time.monotonic()-started,status=status)
        save(self.timing_events/f'{time.monotonic_ns()}-{name}.json',row)
        self.timings.append(row)

    def timed(self,name,action):
        started = time.monotonic()
        try:
            value = action()
        except BaseException:
            self.record_timing(name,started,'FAIL')
            raise
        self.record_timing(name,started,'PASS')
        return value

    def enroll_parent(self):
        parent = ROOT/'controller-parent.json'
        if self.resuming:
            original = read(parent)
            need(self.application_selection is not None
                 and original['schema']=='cec-swaps-s09-parent-v1'
                 and original['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                 and original['budget_seconds']==self.plan['controller_seconds']
                 and original['cleanup_reserve_seconds']==self.plan['cleanup_reserve_seconds']
                 and original['deadline_monotonic_ns']==self.application_selection['original_parent_deadline_ns'],
                 'S09_ORIGINAL_PARENT_EXPIRED_OR_CHANGED')
            self.original_parent_deadline_ns = original['deadline_monotonic_ns']
            extra = getattr(self,'additional_runs_authority',None)
            need(extra is not None or time.monotonic_ns()<original['deadline_monotonic_ns'],
                 'S09_ORIGINAL_PARENT_EXPIRED_OR_CHANGED')
            if getattr(self,'resuming_bootstrap',False) or getattr(self,'finalizing',False):
                need(self.service_restore_id is not None, 'S09_BOOTSTRAP_RESTORE_REQUIRED')
            else:
                need(not (ROOT/'trade.json').exists()
                     and (not (ROOT/'service-bootstrap-result.json').exists()
                          or self.service_restore_id is not None or self.can_reexport_initial_bootstrap()),
                     'S09_APPLICATION_CORRECTION_PRE_SERVICE_BOOTSTRAP_ONLY')
            self.total_deadline_ns = original['deadline_monotonic_ns']
            if extra is not None:
                self.enroll_additional_observation(parent,original)
        else:
            need(not os.path.lexists(parent), 'S09_ORIGINAL_PARENT_ALREADY_ENROLLED')
            started = time.monotonic_ns()
            self.total_deadline_ns = started+self.plan['controller_seconds']*10**9
            exact(parent,base.encoded(dict(schema='cec-swaps-s09-parent-v1',
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                started_monotonic_ns=started,started_unix_seconds=int(time.time()),
                deadline_monotonic_ns=self.total_deadline_ns,budget_seconds=self.plan['controller_seconds'],
                cleanup_reserve_seconds=self.plan['cleanup_reserve_seconds'])))
        self.capture.deadline_ns = self.total_deadline_ns-self.plan['cleanup_reserve_seconds']*10**9
        self.recovery_deadline_ns = self.capture.deadline_ns
        if getattr(self,'resuming_bootstrap',False):
            remaining = (self.total_deadline_ns-time.monotonic_ns())/1e9
            bootstrap_seconds = 400 if getattr(self,'bootstrap_completed',False) else 1500
            selected_seconds = bootstrap_seconds+6400
            need(remaining > selected_seconds,'S09_ORIGINAL_BOOTSTRAP_FULL_REMAINDER_DOES_NOT_FIT')
            save(ROOT/f'bootstrap-resume-plan-{self.service_restore_id}.json',dict(
                schema='cec-swaps-s09-original-bootstrap-resume-plan-v1',
                selected_seconds=selected_seconds,bootstrap_remainder_seconds=bootstrap_seconds,later_tail_seconds=6400,
                bootstrap_already_checkpointed=getattr(self,'bootstrap_completed',False),
                original_command_id=self.original_bootstrap_command,
                original_transaction=self.original_bootstrap_transaction,
                original_deadline_monotonic_ns=self.total_deadline_ns,
                priced_monotonic_ns=time.monotonic_ns(),remaining_seconds=remaining,
                scope='ONE_ORIGINAL_BOOTSTRAP_NO_NEW_QUOTE_CONFIRM_OR_PROOF',
                basis='Retained candidate resumes without proof. Completed original uses only fresh canonical status, intake/eligibility and finite original-input checks (400s network/intake forecast; the17 opening units are already counted in the 6400s tail); unresolved retained protection uses1500s. Later6400s, proof/operation caps and original deadline unchanged'))

        if getattr(self,'finalizing',False):
            remaining=(self.total_deadline_ns-time.monotonic_ns())/1e9
            additional = getattr(self,'additional_runs_authority',None) is not None
            selected_seconds = 2700 if additional else 1800
            need(remaining>selected_seconds-1,'S09_FINALIZE_REMAINDER_DOES_NOT_FIT')
            save(ROOT/f'finalize-plan-{self.service_restore_id}.json',dict(
                schema='cec-swaps-s09-final-only-plan-v1',selected_seconds=selected_seconds,
                final_verification_seconds=selected_seconds-900,cleanup_seconds=900,
                original_deadline_monotonic_ns=getattr(self,'original_parent_deadline_ns',self.total_deadline_ns),
                observation_deadline_monotonic_ns=self.total_deadline_ns,
                priced_monotonic_ns=time.monotonic_ns(),remaining_seconds=remaining,
                native_transactions=self.finalize_transactions,scope='OBSERVATION_AND_ACCOUNTING_ONLY'))

    def enroll_additional_observation(self,parent,original):
        # These are the owner's separately bounded allowances, never a rewrite of
        # the expired original parent, Terms, clock origin or service grants.
        path=Path(self.additional_runs_authority)
        need(self.finalizing and self.service_restore_id is not None
             and path in (ROOT/'additional-finalization-authority.json',ROOT/'additional-finalization-extension-authority.json')
             and path.is_file() and not path.is_symlink(), 'S09_ADDITIONAL_RUNS_EXACT_AUTHORITY')
        provenance=self.run._swaps_s09_application_selection['build']['provenance']
        digest=sha(path); authority=read(path); now=time.monotonic_ns()
        extension=path.name=='additional-finalization-extension-authority.json'
        first,maximum,horizon=(3,3,10800) if extension else (1,2,7200)
        schema=('cec-swaps-s09-three-extension-runs-v1' if extension else 'cec-swaps-s09-two-additional-runs-v1')
        if extension:
            initial=ROOT/'additional-finalization-authority.json'
            need(authority.get('initial_authority_sha256')==sha(initial)
                 and authority.get('authorization_extension_sha256')==sha(ROOT/'additional-finalization-extension-authorization.json')
                 and authority.get('initial_attempts_sha256')=={
                     str(n):sha(ROOT/f'additional-finalization-attempt-{n}.json') for n in (1,2)}
                 and all(read(ROOT/f'additional-finalization-attempt-{n}.json').get('authority_sha256')==sha(initial)
                         for n in (1,2)), 'S09_EXTENSION_REQUIRES_INITIAL_TWO_ATTEMPTS')
        need(provenance.get('additional_finalization_authority_sha256')==digest
             and authority.get('schema')==schema
             and authority.get('root')==str(ROOT)
             and authority.get('boot_id')==original['boot_id']
             and authority.get('original_parent_sha256')==sha(parent)
             and authority.get('original_runtime_sha256')==sha(ROOT/'runtime.json')
             and authority.get('native_manifest_sha256')==sha(ROOT/'native/manifest.json')
             and authority.get('maximum_runs')==maximum
             and authority.get('run_seconds')==2700 and authority.get('cleanup_seconds')==900
             and authority.get('scope')=='FOUR_ORIGINAL_EFFECTS_OBSERVATION_ONLY'
             and type(authority.get('issued_monotonic_ns')) is int
             and type(authority.get('expires_monotonic_ns')) is int
             and authority['issued_monotonic_ns']<=now
             and authority['expires_monotonic_ns']-authority['issued_monotonic_ns']==horizon*10**9
             and now+2700*10**9<authority['expires_monotonic_ns'],
             'S09_ADDITIONAL_RUNS_AUTHORITY_BINDING')
        lock=os.open(ROOT/'additional-finalization.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock)
            raise RuntimeError('S09_ADDITIONAL_RUN_ALREADY_ACTIVE') from None
        self.additional_run_lock=lock
        used=[]
        for attempt in range(first,first+maximum):
            record=ROOT/f'additional-finalization-attempt-{attempt}.json'
            if record.exists():
                value=read(record)
                need(value.get('authority_sha256')==digest,'S09_ADDITIONAL_RUNS_PRIOR_AUTHORITY')
                used.append(attempt)
        need(used==list(range(first,first+len(used))) and len(used)<maximum,
             'S09_TWO_ADDITIONAL_RUNS_EXHAUSTED' if not extension else 'S09_THREE_EXTENSION_RUNS_EXHAUSTED')
        self.additional_attempt=first+len(used)
        self.total_deadline_ns=now+2700*10**9
        save(ROOT/f'additional-finalization-attempt-{self.additional_attempt}.json',dict(
            schema='cec-swaps-s09-additional-observation-parent-v1',authority_sha256=digest,
            attempt=self.additional_attempt,maximum_runs=first+maximum-1,tranche_maximum_runs=maximum,started_monotonic_ns=now,
            deadline_monotonic_ns=self.total_deadline_ns,budget_seconds=2700,
            cleanup_reserve_seconds=900,original_parent_sha256=sha(parent),
            original_deadline_monotonic_ns=original['deadline_monotonic_ns'],
            application_selection_sha256=getattr(self,'application_selection_sha256',None),
            service_restore_id=self.service_restore_id,scope=authority['scope']))

    def finalize_original_files(self,native_records,retained_captures=False):
        need(isinstance(native_records,dict) and set(native_records)=={'fund','claim'},
             'S09_FINALIZE_NATIVE_RECORD_SELECTION')
        files={'trade.json','negotiation.json','contacts-result.json','native-context.json',
            'create-result.json','service-bootstrap-result.json','core/setup.json',
            'results/bootstrap.json','results/onward.json','results/bootstrap-inputs.json',
            'results/external-terminal-external-fund.json','results/external-terminal-external-claim.json',
            *(f's09-original-reopened-owner-{n}-snapshot.json' for n in range(3))}
        for kind,label in (('fund','native-fund'),('claim','native-claim')):
            relative=native_records[kind]
            need(isinstance(relative,str) and re.fullmatch(r'results/'+label+r'(?:-query-[0-9]+)?\.json',relative),
                 'S09_FINALIZE_EXACT_NATIVE_RECORD_PATH')
            files.add(relative)
            files.add(f'results/{label}.json')
            if retained_captures:
                files.add(f'results/{label}-financial.json')
        for owner,label in ((2,'bootstrap-quote'),(2,'bootstrap-confirm'),(2,'native-fund'),
                            (1,'native-claim'),(1,'onward-quote'),(1,'onward-confirm')):
            relative=f'resident-{owner}/requests/{label}.retained'
            identity=(ROOT/relative).read_text()
            need(re.fullmatch(r'[0-9a-f]{32}',identity) is not None,'S09_FINALIZE_RETAINED_ORIGINAL_ID')
            files.add(relative)
            device=DEVICES[owner]
            files.update(f'w/{device}/account/client/{identity}.{kind}.json' for kind in ('request','receipt'))
        return files

    def check_original_finalization(self):
        provenance=self.run._swaps_s09_application_selection['build']['provenance']
        native_records=provenance.get('original_finalize_native_records')
        self.reuse_financial_captures=provenance.get('reuse_original_financial_captures') is True
        need(not self.reuse_financial_captures or getattr(self,'additional_runs_authority',None) is not None,
             'S09_RETAINED_FINANCIAL_CAPTURES_REQUIRE_SELECTED_CONTINUATION')
        files=self.finalize_original_files(native_records,self.reuse_financial_captures)
        expected=provenance.get('original_finalize_files_sha256')
        need(isinstance(expected,dict) and set(expected)==files,'S09_FINALIZE_EXACT_FILE_GRAPH')
        for relative in sorted(files):
            path=ROOT/relative
            need(path.is_file() and not path.is_symlink() and path.resolve()==path
                 and path.stat().st_size<=1048576 and sha(path)==expected[relative],
                 'S09_FINALIZE_ORIGINAL_FILE_CHANGED')
        transactions=provenance.get('original_finalize_transactions')
        trade=provenance.get('original_finalize_trade_id_hex')
        need(isinstance(transactions,dict) and set(transactions)=={'bootstrap','fund','claim','onward'}
             and len(set(transactions.values()))==4
             and all(isinstance(tx,str) and re.fullmatch(r'[0-9a-f]{64}',tx) and tx!='00'*32 for tx in transactions.values())
             and isinstance(trade,str) and re.fullmatch(r'[0-9a-f]{64}',trade),
             'S09_FINALIZE_EXACT_FOUR_ORIGINALS')
        for name,amount,owner in (('bootstrap',2,2),('onward',39,1)):
            result=read(ROOT/f'results/{name}.json')
            command=(ROOT/f'resident-{owner}/requests/{name}-confirm.retained').read_text()
            need(result['transaction']==transactions[name] and result['command']==command
                 and result['asset_hex']==CEC and int(result['amount'])==amount and int(result['fee'])==1,
                 'S09_FINALIZE_ORIGINAL_TRANSFER_RESULT')
        for kind,label,owner in (('fund','native-fund',2),('claim','native-claim',1)):
            response=read(ROOT/native_records[kind])['response']
            swap=response.get('swap') or {}
            operation=(response.get('contact_payment') or {}).get('operation') or {}
            command=(ROOT/f'resident-{owner}/requests/{label}.retained').read_text()
            need(command==self.command_id(label)
                 and (swap.get('transaction_id_hex') or operation.get('transaction_id_hex'))==transactions[kind]
                 and (response.get('command_id') or operation.get('command_id'))==command,
                 'S09_FINALIZE_ORIGINAL_NATIVE_OBSERVATION')
            original=read(ROOT/f'results/{label}.json')['response'].get('swap') or {}
            need((swap.get('trade_id_hex') or original.get('trade_id_hex'))==trade,
                 'S09_FINALIZE_ORIGINAL_TRADE')
            if self.reuse_financial_captures:
                capture=read(ROOT/f'results/{label}-financial.json')
                need(capture['transaction']==transactions[kind] and capture['command_id']==command
                     and capture['trade_id']==trade,'S09_RETAINED_EXACT_FINANCIAL_CAPTURE')
        ids=[int(p.name[len('retained-services-'):-5]) for p in ROOT.glob('retained-services-*.json')
             if re.fullmatch(r'retained-services-[1-9][0-9]{0,19}\.json',p.name)]
        need(ids and int(self.service_restore_id)==max(ids),'S09_FINALIZE_LATEST_SERVICE_ARCHIVE')
        for device in DEVICES:
            for path in (ROOT/'w'/device/'account').iterdir():
                match=re.match(r'service-retention-(?:key-|receipt-)?([1-9][0-9]{0,19})(?:\.|$)',path.name)
                need(match is None or int(match[1])<=int(self.service_restore_id),'S09_FINALIZE_LATER_RETENTION_ATTEMPT')
        need(not (ROOT/'journey-result.json').exists(),'S09_FINALIZE_RESULT_ALREADY_COMPLETED')
        self.finalize_transactions=dict(transactions)
        self.finalize_trade=trade

    def refresh_terminal_history(self):
        # Cover every currently committed head with its signed successor before
        # either private reader asks for the original terminal native backing.
        cached=[]
        for n in (1,2):
            if n in self.residents:
                serial=getattr(self,'terminal_history_serial',0)+1
                self.terminal_history_serial=serial
                result=self.resident(n,f'terminal-history-{serial}-'+str(self.service_restore_id or 'original'),'status')
                cached.append((result.get('response',{}).get('payload') or {}).get('verified_height',0))
        live=[self.api(n,'get_health')['height'] for n in self.active_indices]
        through=max([*live,*cached])+1
        self.until(self.height,lambda height:height>through,'S09_TERMINAL_SIGNED_SUCCESSOR',seconds=240)
        self.history(through)
        self.start_recovery_history(through)
        return through

    def finalize_original(self,setup):
        for transaction in self.finalize_transactions.values():
            need(self.api(1,'get_payment_status',tx_id_hex=transaction).get('status')=='CHECKPOINTED',
                 'S09_FINALIZE_FOUR_ORIGINALS_CHECKPOINTED')
        self.refresh_terminal_history()
        self.open_resident(1);self.open_resident(2)
        self.refresh_terminal_history()
        self.finish_original(setup,read(ROOT/'results/bootstrap.json'),self.finalize_trade,
            self.finalize_transactions['fund'],self.finalize_transactions['claim'],read(ROOT/'results/onward.json'))

    def bootstrap_original_files(self):
        """Small immutable graph only; SDK envelopes stay encrypted and opaque."""
        files = {'trade.json','negotiation.json','contacts-result.json','native-context.json',
            'create-result.json','service-bootstrap-result.json','core/setup.json',
            *(f's09-original-reopened-owner-{n}-snapshot.json' for n in range(3)),
            'resident-2/requests/bootstrap-confirm.retained','resident-2/requests/bootstrap-quote.retained',
            'resident-2/requests/bootstrap-quote-quote.json'}
        if (ROOT/'results/bootstrap.json').exists(): files.add('results/bootstrap.json')
        for label in ('bootstrap-confirm','bootstrap-quote'):
            identity = (ROOT/f'resident-2/requests/{label}.retained').read_text()
            need(re.fullmatch(r'[0-9a-f]{32}',identity) is not None,'S09_BOOTSTRAP_RETAINED_ID')
            files.update(f'w/r/account/client/{identity}.{kind}.json' for kind in ('request','receipt'))
        found = set()
        inboxes = sorted(ROOT.glob('resident-*/inbox/*.json'))
        need(0 < len(inboxes) <= 256,'S09_BOOTSTRAP_BOUNDED_ORIGINAL_QUEUE')
        for path in inboxes:
            need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 262144,
                 'S09_BOOTSTRAP_QUEUE_FILE')
            request = read(path)
            operation = request.get('operation') or {}
            label = request['label']
            need(not label.startswith(('native-fund','native-import','native-claim','external-','onward'))
                 and operation.get('op') not in ('fund','import_escrow','claim','protective_claim','refund','external'),
                 'S09_BOOTSTRAP_LATER_FINANCIAL_WORK_REFUSED')
            if request.get('action') == 'continue_transfer':
                need(path.parent.parent.name == 'resident-2'
                     and request.get('original_label') == 'bootstrap-confirm',
                     'S09_BOOTSTRAP_CONTINUE_ORIGINAL_ONLY')
            if request.get('action') == 'transfer_quote':
                need(path.parent.parent.name == 'resident-2' and label == 'bootstrap-quote'
                     and request.get('recipient') == 1 and request.get('amount') == 2
                     and request.get('fee') == 1,'S09_BOOTSTRAP_EXACT_ORIGINAL_QUOTE')
            if request.get('action') == 'transfer_confirm':
                need(path.parent.parent.name == 'resident-2' and label == 'bootstrap-confirm'
                     and request.get('original_label') == 'bootstrap-quote',
                     'S09_BOOTSTRAP_EXACT_ORIGINAL_CONFIRM')
            if label in ('bootstrap-quote','bootstrap-confirm'):
                need(label not in found,'S09_BOOTSTRAP_UNIQUE_ORIGINAL')
                found.add(label)
                files.add(str(path.relative_to(ROOT)))
                files.add(str((path.parent.parent/'results'/path.name).relative_to(ROOT)))
        need(found == {'bootstrap-quote','bootstrap-confirm'},'S09_BOOTSTRAP_ORIGINAL_PAIR')
        return files

    def check_original_bootstrap(self):
        provenance = self.run._swaps_s09_application_selection['build']['provenance']
        expected = provenance.get('original_bootstrap_files_sha256')
        files = self.bootstrap_original_files()
        need(isinstance(expected,dict) and set(expected) == files,'S09_BOOTSTRAP_EXACT_FILE_GRAPH')
        for relative in sorted(files):
            path = ROOT/relative
            need(path.is_file() and not path.is_symlink() and path.resolve() == path
                 and path.stat().st_size <= 1048576 and sha(path) == expected[relative],
                 'S09_BOOTSTRAP_ORIGINAL_FILE_CHANGED')
        command = provenance.get('original_bootstrap_command_id_hex')
        transaction = provenance.get('original_bootstrap_transaction_id_hex')
        need(re.fullmatch(r'[0-9a-f]{32}',command or '') is not None
             and re.fullmatch(r'[0-9a-f]{64}',transaction or '') is not None
             and transaction != '00'*32
             and (ROOT/'resident-2/requests/bootstrap-confirm.retained').read_text() == command,
             'S09_BOOTSTRAP_EXACT_ORIGINAL_IDENTITIES')
        need(not any((ROOT/'results').glob('native-fund*'))
             and not any((ROOT/'results').glob('external-*'))
             and not any((ROOT/'results').glob('onward*'))
             and not any((ROOT/name).exists() for name in ('journey-completion.json','journey-result.json',
                 'external-accounting.json','results/bootstrap-inputs.json')),
             'S09_BOOTSTRAP_ONLY_NO_LATER_FINANCIAL_RESULT')
        ids = [int(p.name[len('retained-services-'):-len('.json')])
               for p in ROOT.glob('retained-services-*.json')
               if re.fullmatch(r'retained-services-[1-9][0-9]{0,19}\.json',p.name)]
        need(ids and int(self.service_restore_id) == max(ids),'S09_BOOTSTRAP_LATEST_SERVICE_ARCHIVE')
        for device in DEVICES:
            for path in (ROOT/'w'/device/'account').iterdir():
                match = re.match(r'service-retention-(?:key-|receipt-)?([1-9][0-9]{0,19})(?:\.|$)',path.name)
                need(match is None or int(match[1]) <= int(self.service_restore_id),
                     'S09_BOOTSTRAP_LATER_RETENTION_ATTEMPT')
        initial = [read(ROOT/f's09-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
        need([int(row['balances'].get(CEC,0)) for row in initial] == [1000,0,70]
             and all(row['payment_count'] == 0 for row in initial) and initial[1]['notes'] == []
             and len({(row['height'],row['state_hash']) for row in initial}) == 1,
             'S09_BOOTSTRAP_AUTHENTICATED_ORIGINAL_ZERO_BUYER')
        quote = read(ROOT/'resident-2/requests/bootstrap-quote-quote.json')['response']['contact_payment']['quote']
        legs = [leg['payment'] for leg in quote['legs']]
        need(len(legs) == 1 and legs[0]['asset_hex'] == CEC and int(legs[0]['amount']) == 2
             and int(quote['fee']) == 1,'S09_BOOTSTRAP_ORIGINAL_QUOTE_SHAPE')
        self.original_bootstrap_legs = legs
        self.original_bootstrap_command = command
        self.original_bootstrap_transaction = transaction
        self.original_bootstrap_initial = initial
        self.bootstrap_completed = (ROOT/'results/bootstrap.json').exists()
        if self.bootstrap_completed:
            completed = read(ROOT/'results/bootstrap.json')
            need(completed == dict(schema='cec-swaps-s09-transfer-result-v1',
                transaction=transaction,command=command,asset_hex=CEC,amount=2,fee=1),
                'S09_COMPLETED_BOOTSTRAP_EXACT_ORIGINAL_RESULT')

    def can_reexport_initial_bootstrap(self):
        # The failed first domain never created a namespace. Only immutable
        # copies of protected originals and the archive executable pin existed;
        # their original encrypted retention remains untouched. Any provider
        # journal, domain, contact bundle, protection or offer forbids this path.
        if (any(ROOT.glob('resident-*')) or any((ROOT/'captures').glob('s09-protect*'))
                or any(ROOT.glob('retained-services-*.json'))
                or len(list((ROOT/'captures').glob('s09-providers*')))!=1):
            return False
        try:
            for device in DEVICES:
                if any(re.match(r'service-retention-(?:[0-9]|key-[0-9]|receipt-[0-9])',path.name)
                       for path in (ROOT/'w'/device/'account').iterdir()):
                    return False
            receipt = read(ROOT/'retained-services.json')
            if (receipt['schema']!='cec-swaps-s09-retained-services-v1'
                    or [row['owner'] for row in receipt['owners']]!=list(DEVICES)):
                return False
            for n,row in enumerate(receipt['owners']):
                device = DEVICES[n]
                directories = {device,f'service-inputs/w/{device}',f'public-contacts/{device}'}
                files = {f'{device}/archive-worker-pin',*(f'service-inputs/w/{device}/{name}' for name in
                    ('original','recovery-backend','receive-key.cipher','change-key.cipher')),
                    *(f'public-contacts/{device}/{name}' for name in ('receive-key.cipher','change-key.cipher'))}
                entries = row['inventory']['entries']
                if ({e['path'] for e in entries if e['kind']=='directory'}!=directories
                        or {e['path'] for e in entries if e['kind']=='file'}!=files
                        or len(entries)!=len(directories)+len(files)):
                    return False
                archive = ROOT/'w'/device/'account/service-retention.age'
                info = archive.stat()
                if (row['archive']!=str(archive) or archive.is_symlink() or not archive.is_file()
                        or info.st_uid!=os.getuid() or info.st_size!=row['archive_bytes']
                        or info.st_mode&0o777!=0o600 or info.st_nlink!=1):
                    return False
            return True
        except (OSError,ValueError,KeyError,TypeError):
            return False

    def step(self,name,height=None,**extra):
        target = self.current_cut() if height is None else height
        need(0 < target < 4095, 'S09_FINITE_SIGNED_CUT')
        self.until(self.height,lambda h:h>target,'S09_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1)
        self.start_recovery_history(target+1)
        if name=='snapshot' and getattr(self,'additional_runs_authority',None) is not None:
            extra['CEC_NAM_PAYMENTS_CONTACT_TRACE']='1'
        return phase(self.capture,self.roles,name,target,**extra)

    def current_cut(self):
        # Resident financial commands may have persisted the latest verified
        # head. A finite reopen must never request that head's predecessor.
        return max(1,*(self.api(i,'get_health')['height'] for i in self.active_indices))

    def command_id(self,label):
        return hashlib.sha256(b'CEC-SWAPS-S09-command-v1\0'+str(ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def start_recovery_history(self,through):
        # Each captured immutable block is read/hash-checked once by this
        # controller. New signed prefix manifests share those original files.
        if self.history_server is not None and self.history_server.poll() is None and getattr(self,'history_through',0) >= through:
            return
        if not hasattr(self,'history_entries'):
            self.history_entries, self.history_vectors, self.history_format = [], [], None
        private_dir(ROOT/'history-service')
        corpus = ROOT/'history-service/corpus'
        private_dir(corpus)
        for height in range(len(self.history_entries)+1,through+1):
            row = dict(height=height,replay=read(ROOT/'history'/f'replay-{height}.json'))
            for kind in ('block','commit'):
                raw = (ROOT/'history'/f'{kind}-{height}.json').read_bytes()
                value = json.loads(raw)
                form = 'cometbft_rpc_v1' if 'result' in value else 'cometbft_result_v1'
                need(self.history_format in (None,form),'S09_SINGLE_HISTORY_FORMAT')
                self.history_format = form
                row[kind+'_sha256'],row[kind+'_bytes'] = hashlib.sha256(raw).hexdigest(),len(raw)
                destination = corpus/f'{kind}-{height}.json'
                exact(destination,raw); destination.chmod(0o400)
                if kind == 'block': header = value.get('result',value)['block']['header']
            if header['validators_hash'] != header['next_validators_hash']:
                raw = (ROOT/'history'/f'validators-{height+1}.json').read_bytes()
                self.history_vectors.append(dict(height=height+1,sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
                destination = corpus/f'validators-{height+1}.json'
                exact(destination,raw); destination.chmod(0o400)
            self.history_entries.append(row)
        manifest = corpus/f'manifest-{through}.json'
        exact(manifest,base.encoded(dict(schema='cec-retained-checkpoint-history-v3',
            checkpoint_format=self.history_format,archived_height=through,
            checkpoints=self.history_entries[:through],native_validators=[r for r in self.history_vectors if r['height']<=through+1])))
        manifest.chmod(0o400)
        if self.history_server is not None:
            self.capture.stop_one(self.history_server)
        lifetime = min(21600,int((self.capture.deadline_ns-time.monotonic_ns())/1e9))
        need(lifetime>0,'S09_HISTORY_ORIGINAL_PARENT')
        self.history_server,_ = self.capture.spawn('s09-public-history',[self.roles['history']['path'],
            '--manifest',manifest,'--manifest-sha256',sha(manifest),'--address',self.runtime['history_address'],
            '--lifetime-seconds',str(lifetime)])
        def ready():
            need(self.history_server.poll() is None,'S09_PUBLIC_HISTORY_TERMINAL')
            return self.run.public_request(self.runtime['history_address'],dict(operation='get_checkpoint',height=through),timeout=5)
        self.until(ready,lambda cp:type(cp) is self.lab.checkpoints.Checkpoint and cp.height==through,
            'S09_PUBLIC_SIGNED_HISTORY',seconds=60)
        self.history_through = through

    def snapshot(self,name,owners=(0,1,2),height=None):
        need(not any(n in self.residents for n in owners),'S09_SNAPSHOT_REQUIRES_STOPPED_OWNERS')
        target = self.current_cut() if height is None else height
        for n in owners:
            self.step('snapshot',target,CEC_SWAPS_S09_OWNER=str(n),CEC_SWAPS_S09_LABEL=name)
        rows = [read(ROOT/f's09-{name}-reopened-owner-{n}-snapshot.json') for n in owners]
        audits = [read(ROOT/'results'/f'state-{name}-{n}.json') for n in owners]
        need(len({(r['height'],r['state_hash']) for r in rows})==1
            and all(r['height']==target and a['disk_reopened'] and a['trade_closure_audited']
                and a['height']==target for r,a in zip(rows,audits)), 'S09_AUTHENTICATED_REOPENED_CUT')
        return rows

    def start_providers(self):
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4,'big')+raw
        raw = b'PNDRCURRENTD\x01\x01'
        for path in (ROOT,ROOT/'clock',Path(self.roles['archive']['path'])): raw += blob(path)
        raw += bytes.fromhex(self.roles['archive']['sha256_hex'])
        for role in DEVICES:
            for name in ('original','recovery-backend','receive-key.cipher','change-key.cipher'):
                raw += blob(ROOT/'w'/role/name)
        exact(ROOT/'provider-plan',raw)
        # The coordinator sees only its existing service bootstrap. The mounted
        # overlay hides every protected account from this process and children.
        argv = ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc',
            '--bind',ROOT,ROOT,'--bind',ROOT/'service-inputs/w',ROOT/'w',
            '--tmpfs',ROOT/'fixture-inputs',
            self.coordinator['path'],'--local-current',ROOT/'provider-plan']
        self.provider,folder = self.capture.spawn('s09-providers',argv,
            {**os.environ,'RAYON_NUM_THREADS':'4'})
        record = self.until(lambda:coordinator_identity(self.provider,self.coordinator['path']),bool,
            'S09_SELECTED_COORDINATOR_CHILD',seconds=60)
        save(folder/'coordinator-process.json',record)
        self.until(lambda:base.coordinator_available(record),bool,'S09_PROVIDER_READINESS',seconds=1800)

    def open_resident(self,n,money=False):
        need(n not in self.residents,'S09_ONE_RESIDENT_PER_ACCOUNT')
        target = max(1,self.height()-1)
        self.until(self.height,lambda h:h>target,'S09_RESIDENT_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1); self.start_recovery_history(target+1)
        directory = ROOT/f'resident-{n}'
        sequence = 1
        while (directory/'results'/f'{sequence:06}.json').exists(): sequence += 1
        if getattr(self,'finalizing',False):
            need(not (directory/'inbox'/f'{sequence:06}.json').exists(),
                 'S09_PENDING_RESIDENT_INBOX_RECONCILIATION_REQUIRED')
        # Owners inherit the original total parent from the outset. The
        # controller ends new work at its earlier action boundary; the reserved
        # tail remains available for their normal Lock/drain and report.
        deadline = self.total_deadline_ns
        owner_capture = base.Capture(ROOT/'captures')
        owner_capture.deadline_ns = deadline
        self.owner_captures.append(owner_capture)
        env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
            'CEC_SWAPS_S09_ROOT':str(ROOT),'CEC_SWAPS_S09_PHASE':'resident-'+ROLES[n],
            'CEC_SWAPS_S09_HEIGHT':str(target),'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
        if money: env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
        def ready(parent):
            with self.ready_lock: self.financial_ready(parent)
        def run():
            folder = owner_capture.call('s09-resident-'+ROLES[n],
                [self.roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1'],
                env,timeout=max(.001,(deadline-time.monotonic_ns())/1e9),
                native_ready=ready if money else None,native_ready_deadline_ns=deadline if money else None,
                completed_without_ready=True)
            need(b'SWAPS_S09_PHASE_PASS' in (folder/'stdout').read_bytes(),'S09_RESIDENT_HEALTHY_COMPLETION')
            return folder
        future = self.pool.submit(run)
        self.residents[n] = dict(sequence=sequence,future=future)
        def available():
            if future.done(): future.result(); raise RuntimeError('S09_RESIDENT_STOPPED_BEFORE_READY')
            return (directory/f'ready-{sequence:06}.json').exists()
        self.until(available,bool,'S09_MANAGED_OWNER_READY',seconds=1800)
        ready_value = read(directory/f'ready-{sequence:06}.json')
        need(ready_value['managed_one_use_authority'] is True,'S09_ACTUAL_MANAGED_AUTHORITY')

    def resident(self,n,label,action,**fields):
        if getattr(self,'finalizing',False):
            operation=fields.get('operation') or {}
            need(action in ('stop','status','activity','spendability','sync','discover','query','swap')
                 and (action!='swap' or operation.get('op')=='status'
                      or operation.get('op')=='external' and (operation.get('operation') or {}).get('operation')=='abort'),
                 'S09_FINALIZE_FINANCIAL_COMMAND_FORBIDDEN')
        need(action=='stop' or time.monotonic_ns()<self.capture.deadline_ns,
             'S09_NEW_WORK_ACTION_BOUNDARY_EXPIRED')
        state = self.residents[n]
        sequence = state['sequence']
        directory = ROOT/f'resident-{n}'
        value = dict(schema='cec-swaps-s09-resident-request-v1',sequence=sequence,label=label,action=action,**fields)
        path = directory/'inbox'/f'{sequence:06}.json'
        temporary = path.with_suffix('.preparing')
        exact(temporary,base.encoded(value))
        os.link(temporary,path)
        temporary.unlink()
        result_path = directory/'results'/f'{sequence:06}.json'
        def finished():
            if result_path.exists(): return True
            if state['future'].done(): state['future'].result(); raise RuntimeError('S09_RESIDENT_TERMINAL_QUERY_ORIGINAL')
            return False
        if action=='stop':
            # Cleanup must still collect the original owner report after a
            # provider/clock failure. It does not require those services live.
            end = max(self.total_deadline_ns/1e9,time.monotonic()+300)
            while not finished():
                need(time.monotonic()<end,'S09_OWNER_STOP_REPORT_PENDING')
                time.sleep(.1)
        else:
            self.until(finished,bool,'S09_ORIGINAL_OWNER_REPLY_PENDING',seconds=1800)
        row = read(result_path)
        need(row['request_sha256']==sha(path) and row['sequence']==sequence and row['label']==label,
             'S09_EXACT_OWNER_REPLY')
        state['sequence'] += 1
        need(row['outcome']['ok'],'S09_OWNER_'+str(row['outcome'].get('error_class','REFUSAL')))
        return row['outcome']['result']

    def close_resident(self,n,label):
        state = self.residents[n]
        if state['future'].done():
            # A failed start has no live owner to stop. A completed queued Stop
            # already owns its response/report. Never enqueue another Stop.
            state['future'].result()
            del self.residents[n]
            return
        self.resident(n,label,'stop')
        state['future'].result(timeout=max(1,(self.total_deadline_ns-time.monotonic_ns())/1e9))
        del self.residents[n]

    def swap(self,n,label,operation,financial=False,secret=False):
        try:
            result = self.resident(n,label,'bitcoin_claim_sign' if secret else 'swap',operation=operation)
        except RuntimeError:
            self.observe_uncertain(n,label,operation)
            raise
        response = result['response']
        original = label
        serial = 0
        last_swap = {}
        continued = False
        while True:
            need(response['status'] not in ('refused','stopped'),'S09_ORIGINAL_SWAP_REFUSED')
            value = response.get('swap') or {}
            last_swap.update(value)
            if financial:
                operation = (response.get('contact_payment') or {}).get('operation') or {}
                tx = value.get('transaction_id_hex') or operation.get('transaction_id_hex') or last_swap.get('transaction_id_hex')
                if tx and self.api(n,'get_payment_status',tx_id_hex=tx).get('status')=='CHECKPOINTED':
                    last_swap['transaction_id_hex'] = tx
                    return last_swap
            elif response['status']=='observed':
                return value
            elif not financial:
                self.observe_uncertain(n,label,operation)
                raise RuntimeError('S09_RETAINED_NONFINANCIAL_RESULT_UNCERTAIN_'+label)
            if response['status']=='deferred' and not continued and (response.get('swap') or response.get('contact_payment')):
                need(financial and not continued and response.get('error_code')=='TRANSPORT_BUSY',
                     'S09_ORIGINAL_SWAP_DEFERRED')
                response = self.resident(n,label+'-continue','continue_swap',original_label=original)['response']
                continued = True
                continue
            need(response['status']!='deferred' or response.get('error_code')=='TRANSPORT_BUSY',
                 'S09_ORIGINAL_SWAP_DEFERRED')
            time.sleep(.25)
            serial += 1
            response = self.resident(n,f'{label}-query-{serial}','query',original_label=original)['response']

    def observe_uncertain(self,n,label,operation):
        # Commands without a native command ID cannot use CommandStatus. The
        # adapter's exact attempt Query/Status is observation only; never prepare
        # a replacement or retransmit a secret-bearing command here.
        record = dict(label=label,operation_kind=operation['op'],state='UNKNOWN_RETAIN_ORIGINAL')
        try:
            if operation['op']=='external':
                external = operation['operation']
                attempt = external.get('attempt_id_hex')
                lookup = dict(operation='query',attempt_id_hex=attempt) if attempt else dict(operation='status')
                record['trade_id_hex'] = operation['trade_id_hex']
                record['attempt_id_hex'] = attempt
                record['observation'] = self.resident(n,label+'-original-observation','swap',
                    operation=dict(op='external',trade_id_hex=operation['trade_id_hex'],operation=lookup))
            elif operation['op'] in ('approve','import_escrow'):
                record['observation'] = self.resident(n,label+'-original-observation','swap',
                    operation=dict(op='status',trade_id_hex=None))
            elif operation.get('command_id') or operation['op']=='offer':
                record['observation'] = self.resident(n,label+'-original-observation','query',original_label=label)
        except BaseException as problem:
            record['observation_error_class'] = type(problem).__name__
        save(ROOT/'results'/f'{label}-uncertainty.json',record)

    def offer(self,n,label,operation):
        value = self.swap(n,label,dict(op='offer',operation=operation))
        need(value.get('state')=='COMPLETED','S09_RETAINED_OFFER_MUTATION_PENDING')
        return value['result']

    def intake(self,n,label,transaction=None):
        if getattr(self,'resuming_bootstrap',False):
            label += '-resume-'+self.service_restore_id
        target = max(1,self.height()-1)
        self.until(self.height,lambda h:h>target,'S09_INTAKE_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1); self.start_recovery_history(target+1)
        self.resident(n,label+'-sync','sync')
        result = self.resident(n,label+'-discover','discover')['response']
        need(result['status'] in ('accepted','observed'),'S09_INTAKE_REFUSED')
        if transaction is not None:
            serial = 0
            def observed():
                nonlocal serial
                serial += 1
                return self.resident(n,f'{label}-spendability-{serial}','spendability',
                    transaction=transaction)['response'].get('received_spendability') or {}
            self.until(observed,lambda r:r.get('included') is True
                and r.get('owned_output_count',0)>0
                and r.get('witness_verified_output_count')==r['owned_output_count']
                and r.get('private_scan_height')==r.get('verified_height')
                and r.get('verified_height',0)>=target,'S09_RESIDENT_PROTECTED_INTAKE',seconds=1800)

    def transfer(self,n,name,recipient,amount):
        self.resident(n,name+'-quote','transfer_quote',recipient=recipient,amount=amount,fee=1)
        confirmation = self.resident(n,name+'-confirm','transfer_confirm',original_label=name+'-quote')
        return self.wait_transfer(n,name,confirmation['response'])

    def resume_bootstrap(self):
        # Query the immutable Confirm before any privileged continuation. No
        # Quote/Confirm/Prepare call exists on this selected path.
        need(self.original_bootstrap_legs[0]['root_hex'] == self.root_id(1),
             'S09_BOOTSTRAP_ORIGINAL_BOB_RECIPIENT')
        response = self.resident(2,'bootstrap-resume-query-'+self.service_restore_id,
            'query',original_label='bootstrap-confirm')['response']
        return self.wait_transfer(2,'bootstrap',response,resume=True)

    def wait_transfer(self,n,name,response,resume=False):
        serial = 0
        continued = False
        while True:
            need(response['status'] not in ('refused','stopped'),'S09_ORIGINAL_TRANSFER_REFUSED')
            payment = response.get('contact_payment') or {}
            operation = payment.get('operation') or {}
            transaction = operation.get('transaction_id_hex')
            if resume and transaction:
                need(transaction == self.original_bootstrap_transaction
                     and operation.get('command_id') == self.original_bootstrap_command
                     and operation.get('legs') == self.original_bootstrap_legs
                     and int(operation.get('fee',-1)) == 1
                     and operation.get('freshness') in ('cached','current'),
                     'S09_BOOTSTRAP_ORIGINAL_CANDIDATE_CHANGED')
            native_status = self.api(n,'get_payment_status',tx_id_hex=transaction) if transaction else {}
            if resume and getattr(self,'bootstrap_completed',False):
                need(transaction == self.original_bootstrap_transaction
                     and native_status.get('status')=='CHECKPOINTED',
                     'S09_COMPLETED_BOOTSTRAP_CANONICAL_BACKING_CHANGED')
            if transaction and native_status.get('status')=='CHECKPOINTED':
                break
            # An empty TRANSPORT_BUSY reply describes an in-flight owned job.
            # It never authorizes Continue. A resumed stopped original can use
            # one Continue only after Query has returned its actual typed state.
            resume_ready = (resume and not continued and response['status']=='observed'
                and operation.get('command_id') == self.original_bootstrap_command
                and transaction == self.original_bootstrap_transaction
                and operation.get('financial') == 'outcome_uncertain')
            typed_deferred = (not resume and response['status']=='deferred' and bool(operation))
            if resume_ready:
                self.require_tail('native_fund_and_intakes',record=False)
            if resume_ready or (typed_deferred and not continued):
                need(resume_ready or response.get('error_code')=='TRANSPORT_BUSY',
                     'S09_ORIGINAL_TRANSFER_DEFERRED')
                label = ('bootstrap-resume-continue-'+self.service_restore_id) if resume else name+'-continue'
                response = self.resident(n,label,'continue_transfer',original_label=name+'-confirm')['response']
                continued = True
                continue
            need(response['status']!='deferred' or response.get('error_code')=='TRANSPORT_BUSY',
                 'S09_ORIGINAL_TRANSFER_DEFERRED')
            time.sleep(.25); serial += 1
            label = (f'bootstrap-resume-query-{self.service_restore_id}-{serial}' if resume else f'{name}-query-{serial}')
            response = self.resident(n,label,'query',original_label=name+'-confirm')['response']
        self.included(transaction)
        return self.resident(n,name,'transfer_result',original_label=name+'-confirm')

    def capture_financial(self,n,label,command,transaction):
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s09-capture-v1',owner=n,label=label,
            command=command,native_observation=dict(transaction=transaction,status='CHECKPOINTED',last_error=None))))
        self.step('capture-command',CEC_SWAPS_S09_REQUEST=str(request))

    def closure_path(self,name):
        path=Path(name)
        if hasattr(self,'additional_attempt'):
            path=path.with_name(path.stem+'-additional-'+str(self.additional_attempt)+path.suffix)
        return ROOT/path

    def execute(self):
        offline = read(ROOT/'offline-validation.json')
        need(offline['status']=='PASS' and offline['actual_epoch_blocks']==5
             and offline['block_interval_ms']==12000,'S09_OFFLINE_PROFILE_REQUIRED')
        self.enroll_parent()
        success = False
        try:
            if self.service_restore_id is not None:
                private_dir(ROOT/'service-inputs/w')
                self.timed('original_stopped_service_restore',lambda:phase(self.capture,self.roles,'restore-services',
                    CEC_SWAPS_S09_RETENTION_ID=self.service_restore_id))
                self.service_restore_completed = True
            if self.resuming and all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                    for height in range(1,12) for kind in ('block','commit','replay')):
                self.timed('retained_public_history_preflight',lambda:self.start_recovery_history(11))
            self.clock()
            self.timed('native_startup',lambda:self.lifecycle('s09-native-start','start',deadline_ns=self.capture.deadline_ns))
            for name,height in [('one_block',1),('one_epoch',5),('two_epochs',10)]:
                self.timed('gate_'+name,lambda h=height:self.until(self.height,lambda at:at>=h,
                    'S09_NATIVE_'+name.upper(),seconds=240))
                print(json.dumps(dict(stage=name,status='PASS',height=self.height(),epoch_blocks=5)),flush=True)
            self.history(11); self.start_recovery_history(11)
            btc = module('s09_core',C/'scripts/cec-swap-btc-s09-local.py')
            core_started = time.monotonic()
            with btc.LocalCore() as self.core:
                if self.core.validated_setup is not None:
                    setup = self.core.validated_setup
                    self.record_timing('bitcoin_original_start_and_validate',core_started,'PASS')
                else:
                    need(not self.finalizing,'S09_FINALIZE_ORIGINAL_CORE_REQUIRED')
                    setup = self.timed('bitcoin_fresh_setup',self.core.preflight)
                    self.timings.append(dict(name='bitcoin_startup_to_setup',seconds=time.monotonic()-core_started,status='PASS',nested='bitcoin_fresh_setup'))
                if (ROOT/'create-result.json').exists():
                    need(read(ROOT/'create-result.json')==dict(status='PASS',owners=3,authenticated_genesis=True),
                         'S09_ORIGINAL_OWNER_INITIALIZATION_RECEIPT')
                else:
                    need(not self.finalizing,'S09_FINALIZE_ORIGINAL_OWNERS_REQUIRED')
                    self.timed('owner_financial_initialization',lambda:self.step('create',1))
                if not self.service_restore_completed:
                    need(not self.finalizing,'S09_FINALIZE_ORIGINAL_SERVICE_RESTORE_REQUIRED')
                    self.step('service-bootstrap',1)
                self.timed('provider_initialization',self.start_providers)
                if self.finalizing:
                    self.finalize_original(setup)
                else:
                    if self.resuming_bootstrap:
                        initial = self.original_bootstrap_initial
                        self.open_resident(2,money=True); self.open_resident(1,money=True)
                        bootstrap = self.timed('original_bootstrap_continuation',self.resume_bootstrap)
                    else:
                        self.timed('owner_protection_and_recovery_readback',lambda:self.step('protect',1))
                        contact_receipt = ROOT/'contacts-result.json'
                        if self.resuming and contact_receipt.exists():
                            need(read(contact_receipt)==dict(status='PASS',owners=3,
                                trusted_current_contacts_per_owner=4,managed_one_use_authority=True)
                                and self.run._swaps_s09_application_selection['build']['provenance'].get(
                                    'original_contacts_result_sha256')==sha(contact_receipt),
                                'S09_ORIGINAL_CONTACT_APPROVAL_RECEIPT')
                        else:
                            self.timed('independent_contact_approval',lambda:self.step('contacts',1))
                        initial = self.timed('authenticated_initial_wallets',lambda:self.snapshot('original'))
                        need([int(r['balances'].get(CEC,0)) for r in initial]==[1000,0,70]
                             and initial[1]['notes']==[] and all(r['payment_count']==0 for r in initial),
                             'S09_INITIAL_ZERO_BUYER_BEFORE_ANY_TRANSFER')
                        self.step('native-context')
                        self.timed('offer_negotiation_and_policy_approval',lambda:self.negotiate(setup))
                        self.require_tail('bootstrap_and_intakes')
                        bootstrap = self.timed('bootstrap_transfer',lambda:self.transfer(2,'bootstrap',1,2))
                    self.included(bootstrap['transaction'])
                    self.intake(1,'bootstrap-bob',bootstrap['transaction']); self.intake(2,'bootstrap-carol',bootstrap['transaction'])
                    self.close_resident(1,'bootstrap-bob-stop'); self.close_resident(2,'bootstrap-carol-stop')
                    self.timed('bootstrap_protected_intake_and_eligibility',lambda:self.snapshot('bootstrap',(2,1)))
                    self.step('bootstrap-inputs')
                    self.open_resident(2,money=True); self.open_resident(1,money=True)
                    self.require_tail('native_fund_and_intakes')
                    approvals = read(ROOT/'negotiation.json')['approvals']
                    funding = self.timed('native_fund',lambda:self.swap(2,'native-fund',dict(op='fund',
                        command_id=self.command_id('native-fund'),approval_id_hex=approvals['carol'],
                        claimant_root_hex=self.root_id(1),fee=1),financial=True))
                    trade,fund_tx = funding['trade_id_hex'],funding['transaction_id_hex']
                    self.included(fund_tx)
                    self.intake(1,'native-fund-bob'); self.intake(2,'native-fund-carol')
                    imported = self.timed('original_escrow_import',lambda:self.swap(1,'native-import',dict(op='import_escrow',
                        approval_id_hex=approvals['bob'],funder_root_hex=self.root_id(2),funding_tx_hex=fund_tx,frame_b64='')))
                    need(imported['trade_id_hex']==trade,'S09_ORIGINAL_BILATERAL_TRADE')
                    self.require_tail('bitcoin_fund_claim_observation')
                    funded = self.timed('bitcoin_fund',lambda:self.transact_bitcoin('external-fund',1,trade,
                        dict(kind='Fund',inputs=[setup['coins']['bob_funding']],
                             change_script=setup['actors']['bob']['script'],fee_sats=1000)))
                    self.external('carol-track-funding',2,trade,dict(operation='track_funding',
                        transaction_id_hex=funded['transaction_id_hex']))
                    self.timed('bitcoin_claim',lambda:self.transact_bitcoin('external-claim',2,trade,
                        dict(kind='Claim',fee_coin=setup['coins']['carol_claim_fee'],fee_sats=1000),secret=True))
                    self.timed('bob_verified_public_secret',lambda:self.external('bob-public-secret',1,trade,dict(operation='observe')))
                    self.require_tail('native_claim_and_intake')
                    claimed = self.timed('native_protective_claim',lambda:self.swap(1,'native-claim',dict(op='protective_claim',
                        command_id=self.command_id('native-claim'),trade_id_hex=trade,fee=1),financial=True))
                    claim_tx = claimed['transaction_id_hex']; self.included(claim_tx)
                    self.intake(1,'claim-bob',claim_tx)
                    self.require_tail('onward_and_intakes')
                    onward = self.timed('exact_payout_onward_transfer',lambda:self.transfer(1,'onward',0,39))
                    self.finish_original(setup,bootstrap,trade,fund_tx,claim_tx,onward)
                success = True
        finally:
            self.shutdown(success)
        if success:
            self.timed('independent_signed_H_H1_replay',self.verify_final)

    def finish_original(self,setup,bootstrap,trade,fund_tx,claim_tx,onward):
        observations = {}
        for n,actor in ((1,'bob'),(2,'carol')):
            self.refresh_terminal_history()
            observations[actor] = self.timed('final_'+actor+'_native_bitcoin_observation',
                lambda n=n,actor=actor:self.external('final-external-'+actor+('-finalize-'+self.service_restore_id if getattr(self,'finalizing',False) else ''),n,trade,dict(operation='abort')))
            observed = observations[actor].get('abort_observation') or {}
            need(observed.get('decision')=='native_resolved'
                 and observed.get('native_funding_transaction_id_hex')==fund_tx
                 and observed.get('native_consumed_by_transaction_id_hex')==claim_tx,
                 'S09_TERMINAL_ORIGINAL_NATIVE_RESOLUTION')
        self.close_resident(1,'final-bob-stop'); self.close_resident(2,'final-carol-stop')
        if not getattr(self,'reuse_financial_captures',False):
            self.capture_financial(2,'native-fund',self.command_id('native-fund'),fund_tx)
            self.capture_financial(1,'native-claim',self.command_id('native-claim'),claim_tx)
        snapshot_label=('final-additional-'+str(self.additional_attempt)
            if hasattr(self,'additional_attempt') else 'final')
        final = self.timed('final_shared_reopened_wallet_cut',lambda:self.snapshot(snapshot_label))
        # The authenticated snapshots advance the saved wallet views. Abort
        # observes a public suffix without changing those private views.
        self.step('onward-inputs',final[0]['height'])
        payout = [n for n in final[1]['notes'] if n['origin']==claim_tx and n['index']==0
                  and n['asset']==CEC and int(n['amount'])==40]
        need(len(payout)==1 and payout[0]['spent'] and not payout[0]['eligible'],
             'S09_EXACT_CLAIM_PAYOUT_SPENT')
        need([int(r['balances'].get(CEC,0)) for r in final]==[1039,1,26],
             'S09_FINAL_ORDINARY_BALANCES')
        cut = final[0]['height']; self.history(cut+1)
        backing = observations['bob']['abort_observation']
        journey = dict(status='COMPLETE_PENDING_REPLAY',checked_height=cut,signed_successor=cut+1,
            native_transactions=[bootstrap['transaction'],fund_tx,claim_tx,onward['transaction']],native_fees=4,
            trade_id_hex=trade,original_payout=payout[0]['nullifier'],
            native_escrow_commitment=backing['native_escrow_commitment_hex'],
            native_escrow_consumption=backing['native_consumption_hex'],
            final_snapshots=[f's09-{snapshot_label}-reopened-owner-{n}-snapshot.json' for n in range(3)])
        accountant = module('s09_accounting',C/'scripts/swaps_s09_accounting.py')
        receipts = [read(ROOT/'results'/f'external-terminal-{name}.json') for name in ('external-fund','external-claim')]
        accounting = self.timed('bitcoin_final_accounting',lambda:accountant.verify_bitcoin(
            self.core,setup,receipts,observations,10000))
        save(self.closure_path('external-accounting.json'),accounting)
        save(self.closure_path('journey-completion.json'),journey)

    def root_id(self,n):
        return (ROOT/'public-contacts'/DEVICES[n]/'receive-bundle').read_bytes()[11:43].hex()

    def require_tail(self,start,record=True):
        ordered = ['bootstrap_and_intakes','native_fund_and_intakes','bitcoin_fund_claim_observation',
            'native_claim_and_intake','onward_and_intakes','final_accounting_replay','cleanup']
        # The matched S07 complete pair took 4117.6s. Add a 2400s ordinary
        # bootstrap, 900s managed-owner overhead and a fresh 900s cleanup reserve:
        # 8317.6s, below this 8800s financial-tail allocation. The measured S07
        # baseline already includes signed replay and cleanup, so do not add a
        # second final-replay allowance. The local BTC
        # leg uses existing warm owners/Core, with 600s for its two transactions
        # and observations; native proving allowances remain separate. Forecasts
        # do not change the enrolled parent, proof timeout or service limits.
        # Necessary current protected opens measured16.997s Carol and15.596s
        # Bob, including current policy selection and full locked audits. Use
        # the slower measured boundary for17 remaining opening units plus four
        # measured76.61s readiness callbacks:595.389s. The900s managed allowance
        # retains304.611s beyond that reference; future stages remain forecasts,
        # with482.4s further aggregate contingency and no operation-cap change.
        budget = dict(self.plan['prospective_budget'],bootstrap_and_intakes=2400,
            native_fund_and_intakes=1250,native_claim_and_intake=1250,onward_and_intakes=1500,
            bitcoin_fund_claim_observation=600)
        if getattr(self,'resuming_bootstrap',False):
            budget['bootstrap_and_intakes'] = 400 if getattr(self,'bootstrap_completed',False) else 1500
        needed = sum(budget[name] for name in ordered[ordered.index(start):])
        remaining = (self.total_deadline_ns-time.monotonic_ns())/1e9
        need(remaining>needed,'S09_COMPLETE_REMAINING_TAIL_DOES_NOT_FIT')
        need(self.height()+int(needed/12)+2<4095,'S09_REMAINING_NATIVE_HEIGHT_CAPACITY')
        terms = read(ROOT/'trade.json')['terms']['timing']
        if start in ('bootstrap_and_intakes','native_fund_and_intakes'):
            funding = sum(budget[k] for k in
                ('bootstrap_and_intakes','native_fund_and_intakes','bitcoin_fund_claim_observation')
                if k in ordered[ordered.index(start):])
            need(min(terms['quote_expiry'],terms['last_new_exposure'])-time.time()>funding,
                 'S09_SIGNED_EXPOSURE_WINDOW_DOES_NOT_FIT')
        if not record: return
        forecast = (f'remaining-journey-bootstrap-resume-{self.service_restore_id}-{start}.json'
            if getattr(self,'resuming_bootstrap',False) else f'remaining-journey-{start}.json')
        save(ROOT/forecast,dict(stage=start,remaining_seconds=remaining,
            selected_tail_seconds=needed,height=self.height(),maximum_height=4096,
            stage_seconds={k:budget[k] for k in ordered[ordered.index(start):]},
            original_bootstrap_continuation=getattr(self,'resuming_bootstrap',False),
            basis='S07 complete pair THROUGH signed replay and cleanup4117.6s plus bootstrap2400s, managed-owner overhead900s (17 measured protected opens*16.997s+4 readiness*76.61s=595.389s reference), contingency482.4s and fresh cleanup900s; warm BTC600s; ordinary full tail8800s; selected partial-bootstrap remainder7900s (retained1500s+later6400s), or checkpointed-bootstrap intake6800s (400s+later6400s; managed openings already priced in later tail); no elapsed-time credit or operation timeout changed',
            original_deadline_monotonic_ns=self.total_deadline_ns))

    def negotiate(self,setup):
        self.open_resident(2)
        carol = self.offer(2,'carol-identity',dict(operation='identity',command_id=self.command_id('carol-identity')))['identity_hex']
        context = read(ROOT/'native-context.json')
        expires = int(time.time())+18000
        draft = dict(format='CEC-NAM-SWAP-ADVERTISEMENT-v2',offer_id=list(os.urandom(32)),
            issuer=list(bytes.fromhex(carol)),context=context,native_asset=[0]*32,
            external=dict(family='bitcoin',genesis=list(bytes.fromhex(setup['genesis'])[::-1]),
                protocol='p2wsh-sha256-timestamp-cltv-v1'),issuer_role='native-contributor',
            native_atoms='40',external_atoms='1000000',expires_at=expires)
        published = self.offer(2,'publish',dict(operation='publish',command_id=self.command_id('publish'),
            advertisement_b64=base64.b64encode(base.encoded(draft)).decode()))
        exported = self.resident(2,'market-ad','export_public',original_label='publish')
        public_path = Path(exported['public_advertisement_file'])
        public = base64.b64encode(public_path.read_bytes()).decode()
        need(not (ROOT/'trade.json').exists() and not (ROOT/'resident-1').exists(),
             'S09_AD_PUBLISHED_BEFORE_SELECTED_BUYER_IDENTITY')
        self.open_resident(1)
        preview = self.swap(1,'preview-public-ad',dict(op='offer',operation=dict(operation='preview',advertisement_b64=public)))
        need(preview['signature_verified'] and preview['context_matches'] and not preview['expired'],
             'S09_INDEPENDENT_PUBLIC_PREVIEW')
        bob = self.offer(1,'bob-identity',dict(operation='identity',command_id=self.command_id('bob-identity')))['identity_hex']
        self.close_resident(1,'bob-policy-handoff-stop'); self.close_resident(2,'carol-policy-handoff-stop')
        now = int(time.time())
        timing = dict(quote_expiry=expires,last_new_exposure=expires+300,
            native_refund=now+32400,external_refund=now+24000,native_clock_lag=300,
            external_clock_lag=300,clock_uncertainty=2,max_observation_age=300,
            external_resolution=60,secret_observation=120,native_claim=2700,
            native_recovery=900,external_claim=900,safety_margin=600)
        exact(ROOT/'requests/terms.json',base.encoded(dict(asset_hex=CEC,principal_atoms=40,fee=1,
            external_atoms='1000000',external_fee_ceiling='10000',timing=timing,
            native_identity_hex=carol,external_identity_hex=bob)))
        self.step('trade-requests')
        selected = read(ROOT/'trade.json')
        self.open_resident(2,money=True); self.open_resident(1,money=True)
        proposal = self.offer(2,'propose',dict(operation='propose',command_id=self.command_id('propose'),
            advertisement_b64=published['advertisement_b64'],request_id_hex=os.urandom(32).hex(),
            terms_b64=selected['terms_b64'],role='native-contributor'))
        acceptance = self.offer(1,'accept',dict(operation='accept',command_id=self.command_id('accept'),
            proposal_b64=proposal['proposal_b64'],terms_b64=selected['terms_b64'],role='external-contributor'))
        final = self.offer(2,'finalize',dict(operation='finalize',command_id=self.command_id('finalize'),
            acceptance_b64=acceptance['acceptance_b64']))
        need(final['signed_terms_b64']==acceptance['signed_terms_b64'],'S09_RECIPROCAL_BILATERAL_TERMS')
        approvals = {}
        for n,actor in ((2,'carol'),(1,'bob')):
            expected = read(ROOT/'requests'/f'expected-{actor}.json')
            approvals[actor] = self.swap(n,'approve-'+actor,dict(op='approve',
                agreement_b64=final['signed_terms_b64'],**expected))['approval_id_hex']
        save(ROOT/'negotiation.json',dict(schema='cec-swaps-s09-live-negotiation-v1',
            offer_id_hex=published['offer_id_hex'],terms_digest=selected['terms_digest'],
            identities=dict(carol=carol,bob=bob),approvals=approvals,
            public_advertisement=str(public_path.relative_to(ROOT)),
            ad_before_buyer_identity=True,managed_one_use_authority=True))

    def external(self,label,n,trade,operation,secret=False):
        self.core.refresh()
        return self.swap(n,label,dict(op='external',trade_id_hex=trade,operation=operation),secret=secret)

    def transact_bitcoin(self,label,n,trade,action,secret=False):
        prepared = self.external(label+'-prepare',n,trade,dict(operation='prepare_bitcoin',action=action))
        attempt = prepared['attempt_id_hex']
        signed = self.external(label+'-sign',n,trade,dict(operation='sign_bitcoin',attempt_id_hex=attempt,preimage_hex=None),secret=secret)
        submitted = self.external(label+'-submit',n,trade,dict(operation='submit',attempt_id_hex=attempt))
        need(submitted['transaction_id_hex']==signed['transaction_id_hex'],'S09_ORIGINAL_SIGNED_BITCOIN_BYTES')
        serial = 0
        while True:
            queried = self.external(f'{label}-query-{serial}',n,trade,dict(operation='query',attempt_id_hex=attempt))
            charge = queried.get('canonical_charge')
            if charge is not None: break
            self.core.mine(2); serial += 1
        delivered = self.external(label+'-delivery',n,trade,dict(operation='verify_delivery',
            transaction_id_hex=submitted['transaction_id_hex'],action=action['kind']))
        exact(ROOT/'results'/f'external-terminal-{label}.json',base.encoded(dict(owner=n,action=action['kind'],
            attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge,
            checked_delivery=delivered['checked_delivery'])))
        return submitted

    def shutdown(self,success):
        self.capture.deadline_ns = self.total_deadline_ns
        self.recovery_deadline_ns = self.total_deadline_ns
        errors = []
        for n in list(self.residents):
            try: self.close_resident(n,'orderly-cleanup-stop')
            except BaseException as problem: errors.append(type(problem).__name__)
        self.stop_clock.set()
        if self.clock_thread: self.clock_thread.join(timeout=2)
        stopped = self.capture.stop()
        for capture in self.owner_captures:
            stopped.extend(capture.stop())
        native_stopped = False
        try:
            self.lifecycle('s09-native-stop','stop')
            native_stopped = True
        finally:
            endpoints=[]
            if native_stopped:
                try: endpoints=remove_stopped_owner_endpoints()
                except BaseException as problem:
                    errors.append(str(problem) if isinstance(problem,RuntimeError) else type(problem).__name__)
            cleanup = self.closure_path('cleanup-final.json') if success else ROOT/f'cleanup-{time.monotonic_ns()}.json'
            if not (ROOT/'cleanup.json').exists(): cleanup = ROOT/'cleanup.json'
            self.cleanup_result_path=cleanup
            save(cleanup,dict(success=success and native_stopped and not errors,
                owned_children=stopped,native_stop_complete=native_stopped,owner_stop_errors=errors,
                stopped_owner_endpoints_removed=endpoints,
                original_parent_deadline_ns=getattr(self,'original_parent_deadline_ns',self.total_deadline_ns),
                observation_deadline_monotonic_ns=self.total_deadline_ns,
                cleanup_finished_monotonic_ns=time.monotonic_ns(),
                cleanup_overrun_seconds=max(0,(time.monotonic_ns()-self.total_deadline_ns)/1e9)))
            save(ROOT/f'timings-{time.monotonic_ns()}.json',self.timings)
            self.pool.shutdown(wait=True,cancel_futures=True)
        if ((ROOT/'service-bootstrap-result.json').exists()
                and (self.service_restore_id is None or self.service_restore_completed)):
            self.capture.deadline_ns = self.total_deadline_ns
            try:
                extra = dict(CEC_SWAPS_S09_RETENTION_ID=str(time.monotonic_ns())) if (ROOT/'retained-services.json').exists() else {}
                self.timed('stopped_service_encrypted_retention',lambda:phase(self.capture,self.roles,'retain-services',**extra))
            except BaseException as problem:
                save(ROOT/'retention-pending.json',dict(status='BLOCKED',error_class=type(problem).__name__,
                    namespace_holder_pid=os.getpid(),services_stopped=native_stopped,
                    private_tmpfs_sources_preserved=True))
                print('S09_RETENTION_PENDING_NAMESPACE_HELD',flush=True)
                # Destroying the namespace would discard unresolved retained
                # service data. Keep this exact stopped namespace for diagnosis.
                while True: time.sleep(5)

    def verify_final(self):
        journey = read(self.closure_path('journey-completion.json'))
        capture = base.Capture(ROOT/'captures')
        capture.deadline_ns = self.total_deadline_ns
        try:
            folder = capture.call('s09-final-signed-replay',[self.run.binary('generator'),'__replay',
                ROOT/'native',ROOT/'history',str(journey['checked_height'])],
                {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=max(1,(self.total_deadline_ns-time.monotonic_ns())/1e9))
            replay = read(folder/'stdout')
            initial = [read(ROOT/f's09-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
            final = [read(ROOT/p) for p in journey['final_snapshots']]
            selections = dict(genesis_inputs=read(ROOT/'trade.json')['genesis_inputs'],
                bootstrap=read(ROOT/'results/bootstrap-inputs.json'),
                fund=read(ROOT/'results/native-fund-financial.json'),
                claim=read(ROOT/'results/native-claim-financial.json'))
            accountant = module('s09_final_accountant',C/'scripts/swaps_s09_accounting.py')
            summary = accountant.verify_native(replay,initial,final,journey,selections)
            external = read(self.closure_path('external-accounting.json'))
            need(summary['trade_id_hex']==external['trade_id_hex']
                 and summary['native_backing']==external['native_backing'],
                 'S09_NATIVE_BITCOIN_SAME_ORIGINAL_JOURNEY')
            cleanup_path=getattr(self,'cleanup_result_path',self.closure_path('cleanup-final.json'))
            cleanup=read(cleanup_path)
            need(cleanup['success'] and cleanup['native_stop_complete']
                 and not cleanup['owner_stop_errors'] and cleanup['cleanup_overrun_seconds']==0,
                 'S09_FINAL_OWNED_CLEANUP_REQUIRED')
            summary['full_replay_sha256'] = sha(folder/'stdout')
            save(self.closure_path('final-replay.json'),summary)
            journey.update(status='S09_P2_LOCAL_BTC_OFFER_BOOTSTRAP_PASS',
                final_replay_sha256=sha(self.closure_path('final-replay.json')),
                external_accounting_sha256=sha(self.closure_path('external-accounting.json')),
                final_replay_file=self.closure_path('final-replay.json').name,
                external_accounting_file=self.closure_path('external-accounting.json').name,
                cleanup_file=cleanup_path.name)
            save(ROOT/'journey-result.json',journey)
        finally:
            save(self.closure_path('replay-cleanup.json'),capture.stop())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','prepare','run','resume','resume-bootstrap','finalize'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--application-selection',type=Path)
    parser.add_argument('--application-selection-sha256')
    parser.add_argument('--restore-services-id')
    parser.add_argument('--additional-runs-authority',type=Path)
    args = parser.parse_args()
    need(args.root == ROOT and not ROOT.is_symlink(), 'S09_EXACT_ROOT')
    need(args.additional_runs_authority is None or args.action=='finalize',
         'S09_ADDITIONAL_RUNS_FINAL_OBSERVATION_ONLY')
    if args.action == 'plan':
        need(args.restore_services_id is None,'S09_PLAN_HAS_NO_SERVICE_RESTORE')
        need(args.application_selection is None and args.application_selection_sha256 is None,
             'S09_PLAN_HAS_NO_APPLICATION_CORRECTION')
        need(args.plan is not None and not os.path.lexists(args.plan), 'S09_NEW_PLAN_DESTINATION')
        private_dir(args.plan.parent)
        exact(args.plan,base.encoded(default_plan()))
        policy(args.plan)
    elif args.action == 'prepare':
        need(args.restore_services_id is None,'S09_PREPARE_HAS_NO_SERVICE_RESTORE')
        need(args.application_selection is None and args.application_selection_sha256 is None,
             'S09_PREPARE_HAS_NO_APPLICATION_CORRECTION')
        need(all(p is not None and p.is_file() and not p.is_symlink()
             for p in (args.plan,args.roles,args.engine_guard_candidate)), 'S09_PREPARE_INPUTS')
        prepare(args)
    else:
        need(args.restore_services_id is None or args.action in ('resume','resume-bootstrap','finalize'),'S09_RESTORE_IS_ORIGINAL_RESUME_ONLY')
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,
             'S09_RUN_USES_ORIGINAL_SELECTION')
        need((args.action in ('resume','resume-bootstrap','finalize') and args.application_selection is not None
              and args.application_selection_sha256 is not None)
             or (args.action=='run' and args.application_selection is None
                 and args.application_selection_sha256 is None),
             'S09_RESUME_SELECTS_EXACT_APPLICATION_CORRECTION')
        if os.environ.get('CEC_SWAPS_S09_NAMESPACE') != '1':
            need((ROOT/'offline-validation.json').is_file(),'S09_PREPARED_BEFORE_NAMESPACE')
            mounted = [ROOT/name for name in ('p','q','r','service-inputs','public-contacts')]
            for directory in mounted:
                need(not directory.exists() or not any(directory.iterdir()),'S09_NEVER_HIDE_RETAINED_SERVICE_STATE')
                private_dir(directory)
            argv = ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc',
                '--unshare-user','--unshare-pid','--unshare-net','--die-with-parent',
                '--bind',str(ROOT),str(ROOT),'--tmpfs','/tmp']
            for directory in mounted: argv += ['--tmpfs',str(directory)]
            argv += [os.sys.executable,'-B',str(Path(__file__).resolve()),args.action,'--root',str(ROOT)]
            if args.application_selection is not None:
                argv += ['--application-selection',str(args.application_selection),
                    '--application-selection-sha256',args.application_selection_sha256]
            if args.restore_services_id is not None:
                argv += ['--restore-services-id',args.restore_services_id]
            if args.additional_runs_authority is not None:
                argv += ['--additional-runs-authority',str(args.additional_runs_authority)]
            os.execve(argv[0],argv,{**os.environ,'CEC_SWAPS_S09_NAMESPACE':'1','CEC_LAB_REPOSITORY':str(C)})
        for name in ('p','q','r','service-inputs','public-contacts'):
            (ROOT/name).chmod(0o700)
        journey=Journey(resume=args.action in ('resume','resume-bootstrap','finalize'),resume_bootstrap=args.action=='resume-bootstrap',finalize=args.action=='finalize',application_selection=args.application_selection,
            application_selection_sha256=args.application_selection_sha256,
            service_restore_id=args.restore_services_id,additional_runs_authority=args.additional_runs_authority)
        try:
            journey.execute()
        finally:
            if hasattr(journey,'additional_run_lock'):
                os.close(journey.additional_run_lock)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    main()
