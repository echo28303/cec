#!/usr/bin/env python3
"""Fresh S06 owner lifecycle on one continuously running isolated native chain."""
from __future__ import annotations
import argparse
import base64
import socket
import importlib.util
import json
import os
import re
import secrets
import signal
from pathlib import Path
import subprocess
import sys
import threading
import time
from datetime import datetime

C = Path(__file__).resolve().parents[1]
PARENT = C / '.local/CEC-DPoS/S06-FAST/v1'
ROOTS = (PARENT/'preflight-02', PARENT/'run-02')
EPOCH_BLOCKS = 5
SELECTOR = 'nam_payments_native::dpos_s06::native_s06_phase'
spec = importlib.util.spec_from_file_location('s06_maintained_lifecycle', C/'scripts/nam-payments.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
RUNTIME = {'engine','helper','node','wallet','generator','engine_guard','driver','artifact_helper'}
WORKERS = {'wallet_test','provider','archive','envelope','seal','contact','verifier','history','current_discovery'}
ROLES = ('alice','bob','carol')
DEVICE_NAMES = ('p','q','r')


class HandoverAssembler:
    """One preloaded public manifest/completion pair, within its original parent."""
    def __init__(self, journey):
        self.capture = journey.capture
        self.deadline_ns = min(self.capture.deadline_ns,time.monotonic_ns()+7200*10**9)
        self.bound = 4096
        self.requests = 0
        self.socket,child = socket.socketpair()
        self.process = None
        began = time.monotonic()
        try:
            timeout_ms = (self.deadline_ns-time.monotonic_ns())//10**6
            need(timeout_ms > 0,'S06_ASSEMBLER_PARENT_EXPIRED')
            self.process,self.folder = self.capture.spawn('s06-handover-assembler',[
                journey.handover_assembler_path,'__s06_handover_assemble',journey.native_directory,
                child.fileno(),timeout_ms],{**os.environ,'RAYON_NUM_THREADS':'4'},pass_fds=(child.fileno(),))
            child.close()
            ready = self.receive()
            need(ready.get('status') == 'S06_HANDOVER_ASSEMBLER_READY'
                 and type(ready.get('frame_bound')) is int and 0 < ready['frame_bound'] <= 128*1024*1024,
                 'S06_ASSEMBLER_READY')
            self.bound = ready['frame_bound']
            self.preload_seconds = time.monotonic()-began
        except BaseException:
            self.close()
            raise
        finally:child.close()

    def remaining(self):
        seconds = (self.deadline_ns-time.monotonic_ns())/10**9
        need(seconds > 0,'S06_ASSEMBLER_PARENT_EXPIRED')
        return seconds

    def receive(self):
        def take(length):
            chunks = bytearray()
            while len(chunks) < length:
                self.socket.settimeout(self.remaining())
                chunk = self.socket.recv(length-len(chunks))
                need(chunk,'S06_ASSEMBLER_EOF')
                chunks.extend(chunk)
            return bytes(chunks)
        length = int.from_bytes(take(4),'little')
        need(0 < length <= self.bound,'S06_ASSEMBLER_FRAME_BOUND')
        return json.loads(take(length))

    def assemble(self, request):
        expected = ('manifest','completion')
        need(self.requests < 2 and request.get('operation') == expected[self.requests],
             'S06_ASSEMBLER_PAIR_ORDER')
        raw = base.encoded(request)
        need(len(raw) <= self.bound,'S06_ASSEMBLER_FRAME_BOUND')
        self.socket.settimeout(self.remaining())
        self.socket.sendall(len(raw).to_bytes(4,'little')+raw)
        self.requests += 1
        if self.requests == 2:self.socket.shutdown(socket.SHUT_WR)
        result = self.receive()
        if self.requests == 2:
            need(self.process.wait(timeout=self.remaining()) == 0,'S06_ASSEMBLER_FAILED')
        return result

    def close(self):
        self.socket.close()
        if self.process is not None:
            try:self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:self.capture.stop_one(self.process)
            save(self.folder/'wait.json',dict(actual_exit=self.process.returncode,
                requests=self.requests,preload_seconds=getattr(self,'preload_seconds',None)))
            self.process = None


def policy(path):
    value = read(path)
    need(value.get('schema') == 'cec-dpos-s06-reviewed-plan-v2', 'S06_REVIEWED_PLAN')
    clock = value['clock']
    unit = clock['trust_seconds']//5
    need(type(unit) is int and 0 < unit <= 86400
         and [clock[name] for name in ('trust_seconds','evidence_seconds','unbonding_seconds')] == [5*unit,6*unit,7*unit], 'S06_PROSPECTIVE_5_6_7')
    need(value['checkpoint_interval_ms'] == 12000
         and value['maximum_height'] == 4096
         and value['controller_seconds'] > 7*unit
         and value['controller_seconds'] <= 50400
         and type(value['offered_fee_atoms']) is int and value['offered_fee_atoms'] > 0
         and isinstance(value['resource_policy'],dict) and isinstance(value['optional_selection'],dict), 'S06_FINITE_PLAN')
    address = value['history_address'].split(':')
    need(len(address) == 2 and address[0] == '127.0.0.1' and address[1].isdigit()
         and 0 < int(address[1]) < 65536,'S06_LOOPBACK_HISTORY_ROUTE')
    # A prospective bounded workflow estimate, not a cryptographic speed promise.
    budget = value['work_budget_seconds']
    need(type(budget) is int and budget > 0
         and 7*unit+budget < 4096*12
         and 7*unit+budget <= value['controller_seconds'],
         'S06_PROSPECTIVE_NATIVE_HEIGHT_HEADROOM')
    return value


def owner_sandbox(argv):
    root = base.ROOT
    args = ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc','--unshare-user','--die-with-parent',
            '--tmpfs','/tmp','--bind',str(root),str(root)]
    if (root/'original-owner-offline.json').exists() or (root/'q-financial-offline.json').exists():args += ['--perms','0700','--tmpfs',str(root/'w/q')]
    if (root/'operator-offline.json').exists():args += ['--perms','0700','--tmpfs',str(root/'w/p')]
    return args+list(map(str,argv))

def phase(capture, roles, name, height=1, native_ready=None, **extra):
    root = base.ROOT
    deadline = min(getattr(capture,'deadline_ns',time.monotonic_ns()+7200*10**9), time.monotonic_ns()+7200*10**9)
    if 'CEC_NAM_PHASE_DEADLINE_NS' in extra:
        original = int(extra['CEC_NAM_PHASE_DEADLINE_NS'])
        need(time.monotonic_ns() < original <= deadline, 'S06_UNCHANGED_ORIGINAL_PHASE_DEADLINE')
        deadline = original
    env = {**os.environ,'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1',
           'CEC_DPOS_S06_ROOT':str(root),'CEC_DPOS_S06_PHASE':name,
           'CEC_DPOS_S06_HEIGHT':str(height),'CEC_NAM_PHASE_DEADLINE_NS':str(deadline),**extra}
    if native_ready is not None:env['CEC_NAM_NATIVE_READY_NONCE'] = secrets.token_hex(32)
    argv = [roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']
    if (root/'original-owner-offline.json').exists() or (root/'operator-offline.json').exists() or (root/'q-financial-offline.json').exists():
        argv = owner_sandbox(argv)
    completed_without_ready = name == 'owner-session'
    if name == 'transfer' and 'CEC_DPOS_S06_REQUEST' in extra:
        label = read(Path(extra['CEC_DPOS_S06_REQUEST']))['label']
        completed_without_ready = (root/'results'/f'{label}.json').is_file()
    folder = capture.call('s06-'+name,argv,env,completed_without_ready=completed_without_ready,timeout=min(7200,max(.001,(deadline-time.monotonic_ns())/10**9)),
        native_ready=native_ready,native_ready_deadline_ns=deadline if native_ready is not None else None)
    stdout = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'DPOS_S06_PHASE_PASS' in stdout,'S06_EXACT_NONZERO_PHASE')


def prepare(args):
    root = args.root
    plan = policy(args.plan)
    wallet_w03 = bool(getattr(args, 'wallet_w03', False))
    w03_slice = 's08' if getattr(args, 'wallet_w03_s08', False) else 's07' if getattr(args, 'wallet_w03_s07', False) else 's05' if getattr(args, 'wallet_w03_s05', False) else 's03'
    if wallet_w03:
        need(plan['controller_seconds'] == (10800 if w03_slice == 's07' else 7200), 'W03_ORIGINAL_CONTROLLER_PLAN')
        plan = {**plan, 'history_address': args.w03_endpoints[-1]}
    need(root in ROOTS and not os.path.lexists(root),'S06_FRESH_ABSENT_ROOT')
    selected = read(args.roles)
    metadata = selected.pop('_build_metadata')
    need(set(selected) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata,'S06_EXACT_ROLES')
    paths = {name:Path(row['path'] if isinstance(row,dict) else row).resolve(strict=True) for name,row in selected.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S06_MAINTAINED_DRIVER')
    artifacts = base.module('s06_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    viewing_slice = 's07' if getattr(args,'view_s07',False) else 's03' if getattr(args,'view_s03',False) else None
    provenance = dict(scope=f'fresh CEC-VIEW {viewing_slice.upper()} protected owner journey' if viewing_slice else 'fresh S06 continuously running native journey',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        controller_sha256=sha(Path(__file__)), shared_controller_sha256=sha(C/'scripts/nam-payments.py'),
        current_source_files={name:dict(sha256=sha(C/name),bytes=(C/name).stat().st_size) for name in ('scripts/dpos-s06.py','crates/cec-wallet/src/dpos_s06_native.rs','crates/cec-core/src/pndr_dpos_s06_binding.rs')},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in [C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock']},build_metadata=metadata)
    if wallet_w03:
        provenance['scope'] = f'finite W03 {w03_slice.upper()} derived-account protected native integration'
        names = (f'scripts/wallet-w03-{w03_slice}.py', 'crates/cec-wallet/src/wallet_accounts.rs',
                 'crates/cec-wallet/src/wallet_w03_fixture.rs', 'crates/cec-wallet/src/wallet_w03_s03_native.rs',
                 'crates/cec-wallet/src/pndr_owner_setup.rs', 'crates/cec-wallet/src/pndr_owner_runtime.rs',
                 'crates/cec-wallet/src/dpos_genesis.rs', 'crates/cec-wallet/src/nam_payments_native.rs',
                 'crates/cec-wallet/src/pndr_recovery.rs', 'crates/cec-wallet/src/pndr_send_protection.rs',
                 'crates/cec-wallet/src/wallet_store.rs', 'crates/cec-wallet/src/lib.rs', 'crates/cec-wallet/Cargo.toml',
                 'crates/cec-wallet/src/wallet_accounts/tests.rs', 'crates/cec-wallet/src/pndr_owner_setup_derived_tests.rs',
                 'crates/cec-wallet-keys/src/lib.rs',
                 'crates/cec-wallet-catalog/src/lib.rs', 'crates/cec-wallet-catalog/src/store.rs',
                 'crates/cec-wallet-catalog/src/model.rs',
                 'crates/cec-core/src/pndr_s28_grant.rs', 'experiments/pndr-mailbox/src/laboratory.rs',
                 'experiments/pndr-private/src/bin/s17-archive-owner.rs', 'scripts/cec-lab')
        if w03_slice == 's05':
            names += ('crates/cec-wallet/src/wallet_w03_s05_native.rs', 'scripts/wallet-w03-s03.py',
                      'scripts/wallet-w03-s05-observer.py', 'scripts/wallet-w03-observer-sandbox.py')
            provenance['observer_boundary'] = args.w03_observer_boundary
        if w03_slice in ('s07', 's08'):
            names += ('crates/cec-wallet/src/wallet_w03_s07_native.rs',
                      'crates/cec-wallet/src/wallet_w03_s07_adapter.rs',
                      'crates/cec-wallet/src/wallet_w03_staged.rs',
                      'crates/cec-wallet/src/wallet_recovery_package.rs',
                      'crates/cec-wallet/src/wallet_recovery_package/restore.rs',
                      'crates/cec-wallet/src/wallet_recovery_package/records.rs',
                      'crates/cec-wallet/src/pndr_owner_restore.rs',
                      'crates/cec-wallet/src/pndr_owner_services.rs',
                      'crates/cec-wallet/src/pndr_sender_restore.rs',
                      'crates/cec-wallet/src/dpos_i5_native.rs',
                      'crates/cec-wallet/src/nam_recovery_native.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs',
                      'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
                      'experiments/pndr-mailbox/src/lib.rs',
                      'experiments/pndr-mailbox/src/protocol.rs',
                      'experiments/pndr-mailbox/src/publication.rs',
                      'experiments/pndr-mailbox/src/store.rs')
        if w03_slice == 's08':
            names += ('crates/cec-wallet/src/wallet_replacement.rs',
                      'crates/cec-wallet/src/wallet_w03_s08_native.rs',
                      'crates/cec-wallet/src/runtime_client.rs',
                      'scripts/wallet-w03-s03.py')
        provenance['current_source_files'].update({name: dict(sha256=sha(C/name), bytes=(C/name).stat().st_size) for name in names})
        need(metadata[f'wallet_w03_{w03_slice}_driver_sha256'] == sha(C/f'scripts/wallet-w03-{w03_slice}.py'), 'W03_SOURCE_BOUND_DRIVER')
    runtime_id = store.publish_build({name:paths[name] for name in RUNTIME},provenance)
    worker_id = store.publish_build({name:paths[name] for name in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {name:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256']) for name,row in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    # Freeze all public source/role/timing selections before the identity phase.
    # The workspace/build cache is shared. Only the private fixture ancestry
    # owns this permission contract; never change unrelated ancestor modes.
    parents = (C/f'.local/w03-{w03_slice}',) if wallet_w03 else (C/f'.local/view-{viewing_slice}',) if viewing_slice else (PARENT.parent.parent, PARENT.parent, PARENT)
    for parent in parents:
        private_dir(parent)
    private_dir(root)
    for name in ('captures','history','requests','results','surfaces'): private_dir(root/name)
    if wallet_w03:
        raw = args.fixture_input.read_bytes()
        need(len(raw) == 160, 'W03_PRIVATE_FIXTURE_INPUT_LENGTH')
        exact(root/('fixture-input-p' if w03_slice == 's08' else 'fixture-input'),raw)
        del raw
        save(root/'endpoint-selection.json',dict(schema=f'cec-wallet-w03-{w03_slice}-endpoints-v1',native=args.w03_endpoints[:20],history=args.w03_endpoints[-1]))
    bindings = dict(runtime=runtime,workers=workers,provenance=provenance)
    runtime_config = dict(schema='cec-dpos-s06-runtime-v1',native_directory=str(root/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],
        proof_timeout_seconds=1800,native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],
        history_address=plan['history_address'],token_hex='01'*32,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32)
    # Check the compiled launcher binding before creating owner identities.
    lab = base.module('s06_initializer',C/'scripts/cec-lab')
    generator = Path(store.object(runtime['roles']['generator']['sha256']))
    profile,_,_ = lab.reference_profile_identity(generator,runtime['roles']['generator']['sha256'])
    save(root/'reviewed-plan.json',plan)
    save(root/'artifact-bindings.json',bindings)
    save(root/'runtime.json',runtime_config)
    capture = base.Capture(root/'captures')
    if wallet_w03:
        capture.deadline_ns = args.w03_deadline_ns
    try:
        phase(capture,roles,'identity')
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(root/'owners.json'),
            nam_admission_key_hex=read(root/'identities.json')['admission_key_hex'],pndr_local_authorization=True,
            resource_policy=plan['resource_policy'])
        value['dpos_s06'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['dpos_s06_local_profile_hex'],**plan['clock'])
        value['dpos_s06_binding'] = dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],restored_owner_root=str(root/'restored/bob'),
            owners=[dict(owner=name,owner_key_hex=value['nam_owners'][name],owner_root=str(root/'w'/role),endpoint_root=str(root/role)) for name,role in zip(ROLES,('p','q','r'))],
            workers={role:{**roles[role],'abi':abi} for role,abi in base.fee_worker_abis().items()})
        if wallet_w03 and w03_slice == 's07':
            value['dpos_s06_binding'].pop('restored_owner_root')
            value['dpos_s06_binding']['restored_owner_roots'] = {
                'alice': str(root/'restored/p'), 'bob': str(root/'restored/q')}
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=plan['checkpoint_interval_ms'],
            initializer_proof_threads=4 if viewing_slice or wallet_w03 else 8,node_proof_threads=4,proof_workers=4,verification_workers=1,collector_workers=1,engine_workers=1,aggregate_worker_budget=32,request_timeout_ms=30000)
        save(root/'plan.json',value)
        capture.call('s06-initialize',[sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,
            '--input',root/'plan.json','--run',root/'native','--engine-guard-candidate',args.engine_guard_candidate],
            {**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=min(1800,max(.001,(capture.deadline_ns-time.monotonic_ns())/10**9)) if wallet_w03 else 1800)
    finally:
        stopped = capture.stop()
        save(root/'prepare-cleanup.json',stopped)


def controller_deadline(seconds, original_deadline_ns=None, now=None):
    now = time.monotonic_ns() if now is None else now
    if original_deadline_ns is not None:
        need(type(original_deadline_ns) is int and now < original_deadline_ns <= now+seconds*10**9,
             'S06_ORIGINAL_CONTROLLER_EXPIRED')
        return original_deadline_ns
    return now+seconds*10**9


def fee_component_budget(root, digest, original_deadline, owner_build, provider_build):
    """One explicit fee-only allowance; the original lifetime stays historical."""
    selection = root/'results/fee-transfer-batch-continuation.json'
    authorization = root/'results/fee-transfer-batch-authorization.json'
    need(root == ROOTS[1] and selection.is_file() and authorization.is_file()
         and sha(selection) == digest, 'S06_EXPLICIT_FEE_COMPONENT_SELECTION')
    value, approval = read(selection), read(authorization)
    bindings = ('runtime.json','native/manifest.json','provider-plan',
        'requests/retain-exact-redemption-fee.json',
        'requests/retain-exact-redemption-fee-approval.json',
        'results/readiness-gate-transfer-retain-exact-redemption-fee.json')
    previous = ('results/fee-transfer-continuation.json',
        'results/fee-transfer-continuation-started.json',
        'results/fee-transfer-measured-continuation.json',
        'results/fee-transfer-measured-continuation-started.json',
        'original-owner-offline.json','operator-offline.json','reviewed-plan.json','clock-origin.json')
    need(value.get('schema') == 'cec-dpos-s06-fee-batch-continuation-v1'
         and value.get('root') == str(root) and value.get('label') == 'retain-exact-redemption-fee'
         and set(value.get('bindings',{})) == set(bindings)
         and set(value.get('previous_records',{})) == set(previous)
         and all(value['bindings'][name] == sha(root/name) for name in bindings)
         and all(value['previous_records'][name] == sha(root/name) for name in previous),
         'S06_FEE_COMPONENT_RETAINED_BINDINGS')
    # A fee-only allowance cannot reopen an earlier recovery, settlement or
    # snapshot if its retained completion/export disappears.
    completed = ['restored/bob/restore-complete','restored/recovery-stale-writer-refusal.json']
    for label in ('restored-realize-exit','restored-close-exit'):
        completed += [f'results/{label}-{suffix}.json' for suffix in
                      ('confirmed','prove-candidate','session-finished')]
    for label in ('initial','removed-operator','protected-original-exit-unrealized','recovered-unrealized-move','maturing'):
        completed += [f'results/snapshot-{label}-1.json',f's06-{label}-owner-1-snapshot.json']
    imports = sorted(root.glob('recovery-import-checks-s06-at-*.json'))
    completed += [path.name for path in imports]
    need(bool(imports) and set(value.get('completed',{})) == set(completed)
         and all((root/name).is_file() and value['completed'][name] == sha(root/name) for name in completed)
         and (root/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n'
         and all(read(root/f'results/{label}-session-finished.json').get('operation_complete') is True
                 for label in ('restored-realize-exit','restored-close-exit')),
         'S06_FEE_COMPONENT_PRIOR_COMPLETION_REQUIRED')
    need(approval.get('schema') == 'cec-dpos-s06-fee-component-authorization-v1'
         and approval.get('scope') == 'original fee and paired intakes; stop before Redeem'
         and approval.get('allow_after_original_global_expiry') is True
         and approval.get('work_seconds') == 840 and approval.get('cleanup_seconds') == 60
         and approval.get('root') == str(root)
         and approval.get('controller_sha256') == sha(Path(__file__))
         and approval.get('owner_build_id') == value.get('owner_build_id') == owner_build
         and approval.get('provider_daemon_build_id') == value.get('provider_daemon_build_id') == provider_build
         and owner_build is not None and provider_build is not None
         and value.get('authorization_sha256') == sha(authorization),
         'S06_FEE_COMPONENT_EXPLICIT_AUTHORIZATION')
    issued, deadline = value.get('issued_ns'), value.get('deadline_ns')
    prior = read(root/'results/fee-transfer-measured-continuation.json')
    started = read(root/'results/fee-transfer-measured-continuation-started.json')
    first = read(root/'results/fee-transfer-continuation.json')
    need(prior.get('schema') == 'cec-dpos-s06-fee-measured-continuation-v1'
         and all(prior.get(key) == value.get(key) for key in ('root','label','bindings','original_global_deadline_ns'))
         and first.get('schema') == 'cec-dpos-s06-fee-continuation-v1'
         and all(first.get(key) == value.get(key) for key in ('root','label','bindings','original_global_deadline_ns'))
         and prior.get('previous_selection_sha256') == sha(root/'results/fee-transfer-continuation.json')
         and prior.get('previous_started_sha256') == sha(root/'results/fee-transfer-continuation-started.json')
         and read(root/'results/fee-transfer-continuation-started.json') == dict(
             schema='cec-dpos-s06-fee-continuation-started-v1',
             selection_sha256=sha(root/'results/fee-transfer-continuation.json'),
             gate_label='transfer-retain-exact-redemption-fee-provider-correction',deadline_ns=first['deadline_ns'])
         and started == dict(schema='cec-dpos-s06-fee-continuation-started-v1',
             selection_sha256=sha(root/'results/fee-transfer-measured-continuation.json'),
             gate_label='transfer-retain-exact-redemption-fee-measured-continuation',deadline_ns=prior['deadline_ns'])
         and type(issued) is int and type(deadline) is int
         and first['issued_ns'] < first['deadline_ns'] <= prior['issued_ns'] < prior['deadline_ns']
         and first['deadline_ns']-first['issued_ns'] <= 3600*10**9
         and prior['deadline_ns']-prior['issued_ns'] <= 900*10**9
         and prior['deadline_ns'] <= original_deadline <= issued <= time.monotonic_ns() < deadline
         and value.get('original_global_deadline_ns') == original_deadline
         and deadline-issued == 840*10**9 and value.get('cleanup_seconds') == 60,
         'S06_FEE_COMPONENT_FIXED_ALLOWANCE')
    need(not os.path.lexists(root/'results/fee-transfer-batch-controller-started.json')
         and not (root/'results/fee-transfer-continuation-complete.json').exists(),
         'S06_FEE_COMPONENT_ALREADY_USED')
    return value


def require_final_reopen(root, snapshot):
    """The final snapshot's fresh restored owner also owns the recovery checks."""
    height = snapshot.get('height')
    reference = snapshot.get('recovery_reopen')
    need(type(height) is int and height > 0 and isinstance(reference,dict)
         and set(reference) == {'path','sha256'} and isinstance(reference.get('path'),str)
         and re.fullmatch(rf'recovery-reopen-s06-at-{height}-[0-9]+\.json',reference['path']) is not None
         and sha(root/reference['path']) == reference['sha256'], 'S06_FINAL_REOPEN_WITNESS')
    value = read(root/reference['path'])
    need(value.get('status') == 'PASS' and value.get('height') == height
         and all(value.get(key) is True for key in ('original_kit_only','healthy_original_pair','disk_reopened'))
         and value.get('new_financial_approval_or_proof') is False
         and value.get('scope') == 'authenticated-mixed-liquid-funded-entry-move-exit-history',
         'S06_FINAL_REOPEN_CHECKS')
    return reference


def move_confirmation_continuation(root, deadline):
    """Bind the one original failed resident Confirm; never authorize another plan."""
    label = 'restored-realize-move'
    path = root/'results'/f'{label}-confirmation-continuation.json'
    value = read(path)
    names = (f'requests/{label}-session.json',f'results/{label}-session.json',
             f's06-{label}-session-actor.json',f'results/{label}-session-finished.json',
             f'requests/{label}-prepare.json',f'results/{label}-prepare.json',
             f'requests/{label}-prove.json',f'results/{label}-prove.json',
             f'requests/{label}-submit.json',f'results/{label}-submit.json',
             f'requests/{label}-confirmed.json',f'requests/{label}-confirmed.retained')
    need(value.get('schema') == 'cec-dpos-s06-confirmation-continuation-v1'
         and value.get('root') == str(root) and value.get('label') == label
         and value.get('owner') == 1 and value.get('deadline_ns') == deadline
         and value.get('actor_label') == f's06-{label}-confirmed'
         and value.get('bindings') == {name:sha(root/name) for name in names},
         'S06_CONFIRMATION_CONTINUATION_BINDINGS')
    plan = read(root/'results'/f'{label}-prepare.json')['response']['staking']['plan']
    admission = read(root/'results'/f'{label}-session.json')
    need(value.get('plan') == plan
         and all(re.fullmatch('[0-9a-f]{64}',value.get(key,'')) for key in ('plan','transaction','candidate_sha256'))
         and value.get('original_deadline_ns') == int(admission['identity']['original_deadline_monotonic_ns'])
         and read(root/'requests'/f'{label}-confirmed.json') == dict(
             schema='cec-dpos-s06-command-v1',label=label+'-confirmed',owner=1,operation=dict(op='confirm',plan=plan)),
         'S06_CONFIRMATION_CONTINUATION_ORIGINAL_REQUEST')
    return value


def completion_component_budget(root, digest, original_deadline, owner_build, provider_build, stage):
    """Explicit remaining-goal component; older windows never change."""
    need(root == ROOTS[1] and stage in ('fee-intakes','tail','tail-continuation','tail-read-admission','tail-publication','tail-sealed-parent'), 'S06_COMPLETION_STAGE')
    path = root/'results'/f'completion-{stage}.json'
    authorization = root/'results'/f'completion-{stage}-authorization.json'
    need(path.is_file() and sha(path) == digest and authorization.is_file(),
         'S06_COMPLETION_EXPLICIT_SELECTION')
    value,approval = read(path),read(authorization)
    prior_path = root/'results/fee-transfer-batch-continuation.json'
    prior = read(prior_path)
    need(prior.get('schema') == 'cec-dpos-s06-fee-batch-continuation-v1'
         and prior.get('root') == str(root)
         and prior.get('authorization_sha256') == sha(root/'results/fee-transfer-batch-authorization.json'),
         'S06_COMPLETION_PRIOR_SELECTION')
    # Preserve every historical pin and already completed recovery/Close fact.
    bindings = dict(prior['bindings'],**prior['previous_records'],**prior['completed'])
    for name in ('results/fee-transfer-batch-continuation.json',
                 'results/fee-transfer-batch-authorization.json',
                 'results/fee-transfer-batch-controller-started.json',
                 'results/fee-transfer-batch-continuation-started.json',
                 'results/retain-exact-redemption-fee.json'):
        bindings[name] = sha(root/name)
    if stage in ('tail','tail-continuation','tail-read-admission','tail-publication','tail-sealed-parent'):
        for name in ('results/fee-transfer-continuation-complete.json',
                     'results/retain-exact-redemption-fee-inputs.json',
                     'results/snapshot-retain-exact-redemption-fee-received-1.json',
                     'results/snapshot-retain-exact-redemption-fee-received-2.json',
                     's06-retain-exact-redemption-fee-received-owner-1-snapshot.json',
                     's06-retain-exact-redemption-fee-received-owner-2-snapshot.json'):
            bindings[name] = sha(root/name)
    if stage in ('tail-continuation','tail-read-admission','tail-publication','tail-sealed-parent'):
        for name in ('results/completion-tail.json','results/completion-tail-authorization.json',
                     'results/completion-tail-started.json','results/restored-redeem-prepare.json',
                     'results/restored-redeem-prove.json','results/restored-redeem-prove-candidate.json',
                     'results/restored-redeem-submit.json','results/restored-redeem-confirmed.json',
                     'results/restored-redeem-session.json','results/restored-redeem-session-finished.json',
                     'requests/exact-redeemed-note-onward.json','requests/exact-redeemed-note-onward-approval.json',
                     'results/readiness-gate-transfer-exact-redeemed-note-onward.json',
                     's06-exact-redeemed-note-onward-actor.json'):
            bindings[name] = sha(root/name)
        original_gate = 'transfer-exact-redeemed-note-onward'
        cuts = [p for p in (root/'results').glob('handover-*.json')
                if re.fullmatch(r'handover-[0-9]+',p.stem) and read(p).get('gate_label') == original_gate]
        need(len(cuts) == 2,'S06_PAYOUT_ORIGINAL_CUTS_RETAINED')
        bindings.update({str(p.relative_to(root)):sha(p) for p in cuts})
        old = read(root/'results/completion-tail.json')
        need(old.get('original_global_deadline_ns') == original_deadline
             and all(bindings.get(name) == digest for name,digest in old.get('bindings',{}).items())
             and read(root/'results/completion-tail-started.json').get('selection_sha256') == sha(root/'results/completion-tail.json'),
             'S06_PAYOUT_PRIOR_TAIL_RETAINED')
    if stage in ('tail-read-admission','tail-publication','tail-sealed-parent'):
        # The failed write-guard attempt is retained, including its completed
        # handover. This correction grants no replacement approval or proof.
        previous_path = root/'results/completion-tail-continuation.json'
        previous = read(previous_path)
        need(previous.get('original_global_deadline_ns') == original_deadline
             and previous.get('bindings') == bindings
             and read(root/'results/completion-tail-continuation-started.json').get('selection_sha256') == sha(previous_path),
             'S06_PAYOUT_READ_PRIOR_ATTEMPT')
        for name in ('results/completion-tail-continuation.json',
                     'results/completion-tail-continuation-authorization.json',
                     'results/completion-tail-continuation-started.json',
                     'results/payout-tail-continuation-started.json',
                     'results/readiness-gate-transfer-exact-redeemed-note-onward-tail-continuation.json',
                     's06-exact-redeemed-note-onward-attempt-1-actor.json'):
            bindings[name] = sha(root/name)
        prior_gate = 'transfer-exact-redeemed-note-onward-tail-continuation'
        cuts = [p for p in (root/'results').glob('handover-*.json')
                if re.fullmatch(r'handover-[0-9]+',p.stem) and read(p).get('gate_label') == prior_gate]
        need(0 < len(cuts) <= 2, 'S06_PAYOUT_READ_PRIOR_CUTS')
        bindings.update({str(p.relative_to(root)):sha(p) for p in cuts})
    if stage in ('tail-publication','tail-sealed-parent'):
        previous_path = root/'results/completion-tail-read-admission.json'
        previous = read(previous_path)
        need(previous.get('original_global_deadline_ns') == original_deadline
             and previous.get('bindings') == bindings
             and read(root/'results/completion-tail-read-admission-started.json').get('selection_sha256') == sha(previous_path),
             'S06_CONFIRMATION_PRIOR_ATTEMPT')
        # Completed exact payout/intakes and the failed Move remain immutable.
        # This stage has no new payout gate or financial handover allowance.
        for name in ('results/completion-fee-intakes.json','results/completion-fee-intakes-authorization.json',
                     'results/completion-fee-intakes-started.json','results/completion-tail-read-admission.json',
                     'results/completion-tail-read-admission-authorization.json','results/completion-tail-read-admission-started.json',
                     'results/payout-tail-read-admission-started.json',
                     'results/readiness-gate-transfer-exact-redeemed-note-onward-tail-read-admission.json',
                     's06-exact-redeemed-note-onward-attempt-2-actor.json',
                     'results/exact-redeemed-note-onward.json','results/exact-redeemed-note-onward-inputs.json',
                     'results/snapshot-exact-redeemed-note-onward-received-1.json',
                     'results/snapshot-exact-redeemed-note-onward-received-2.json',
                     's06-exact-redeemed-note-onward-received-owner-1-snapshot.json',
                     's06-exact-redeemed-note-onward-received-owner-2-snapshot.json',
                     'results/readiness-gate-restored-realize-move-submit.json',
                     'results/restored-realize-move-confirmation-continuation.json'):
            bindings[name] = sha(root/name)
        for gate in ('transfer-exact-redeemed-note-onward-tail-read-admission','restored-realize-move-submit'):
            cuts = [p for p in (root/'results').glob('handover-*.json')
                    if re.fullmatch(r'handover-[0-9]+',p.stem) and read(p).get('gate_label') == gate]
            need(len(cuts) == 1, 'S06_CONFIRMATION_COMPLETED_CUTS')
            bindings.update({str(p.relative_to(root)):sha(p) for p in cuts})
        confirmation_deadline = (value.get('confirmation_deadline_ns')
            if stage == 'tail-sealed-parent' else value.get('deadline_ns'))
        continuation = move_confirmation_continuation(root,confirmation_deadline)
        bindings.update(continuation['bindings'])
        need(not os.path.lexists(root/'results/restored-realize-move-confirmation-continuation-started.json')
             and not os.path.lexists(root/'results/restored-realize-move-confirmation-continuation-finished.json'),
             'S06_CONFIRMATION_CONTINUATION_ALREADY_USED')
    if stage == 'tail-sealed-parent':
        # Provider startup failed before the one-use Confirm actor started.
        # Keep that original permit and its deadline, not a replacement permit.
        previous_path = root/'results/completion-tail-publication.json'
        previous = read(previous_path)
        need(previous.get('original_global_deadline_ns') == original_deadline
             and previous.get('bindings') == bindings
             and read(root/'results/completion-tail-publication-started.json').get('selection_sha256') == sha(previous_path)
             and type(confirmation_deadline) is int
             and confirmation_deadline == previous.get('deadline_ns') == approval.get('confirmation_deadline_ns')
             and time.monotonic_ns() < confirmation_deadline <= value.get('deadline_ns',0),
             'S06_CONFIRMATION_UNCHANGED_UNUSED_PARENT')
        for name in ('results/completion-tail-publication.json',
                     'results/completion-tail-publication-authorization.json',
                     'results/completion-tail-publication-started.json'):
            bindings[name] = sha(root/name)
        stops = value.get('previous_stops')
        need(isinstance(stops,dict) and set(stops) == {'native','controller'}
             and all(isinstance(stops[k],str) and re.fullmatch(pattern,stops[k]) for k,pattern in (
                 ('native',r'stopped-highwater-[0-9]+\.json'),('controller',r'controller-stop-[0-9]+\.json'))),
             'S06_PROVIDER_STARTUP_STOP_BINDINGS')
        native,controller = read(root/stops['native']),read(root/stops['controller'])
        need(native.get('observed_before_stop') == 3658
             and native.get('actual_guarded_stop',{}).get('status') == 'STOPPED'
             and native.get('actual_guarded_stop',{}).get('history_preserved') is True
             and controller.get('success') is False and controller.get('clock_error') is None,
             'S06_PROVIDER_STARTUP_STOP_REQUIRED')
        bindings.update({name:sha(root/name) for name in stops.values()})
    need(value.get('schema') == 'cec-dpos-s06-completion-component-v1'
         and value.get('root') == str(root) and value.get('stage') == stage
         and value.get('bindings') == bindings
         and all(digest == sha(root/name) for name,digest in bindings.items())
         and value.get('original_global_deadline_ns') == prior.get('original_global_deadline_ns') == original_deadline,
         'S06_COMPLETION_RETAINED_BINDINGS')
    need(approval.get('schema') == 'cec-dpos-s06-completion-authorization-v1'
         and approval.get('owner_authorization') == 'I approve for you to continue until this goal is complete.'
         and approval.get('root') == str(root) and approval.get('stage') == stage
         and approval.get('controller_sha256') == sha(Path(__file__))
         and approval.get('owner_build_id') == value.get('owner_build_id') == owner_build
         and approval.get('provider_daemon_build_id') == value.get('provider_daemon_build_id') == provider_build
         and owner_build is not None and provider_build is not None
         and value.get('authorization_sha256') == sha(authorization),
         'S06_COMPLETION_BOUND_AUTHORIZATION')
    if stage in ('tail-continuation','tail-read-admission'):
        need(approval.get('handover_assembler_build_id') == value.get('handover_assembler_build_id')
             and re.fullmatch('[0-9a-f]{64}',value.get('handover_assembler_build_id','')) is not None
             and approval.get('payout_continuation_seconds') == (1400 if stage == 'tail-read-admission' else 1200)
             and approval.get('maximum_new_payout_cuts') == 2,
             'S06_PAYOUT_EXPLICIT_CORRECTION')
    issued,deadline,seconds = value.get('issued_ns'),value.get('deadline_ns'),approval.get('work_seconds')
    need(type(issued) is int and type(deadline) is int and type(seconds) is int
         and 0 < seconds <= {'fee-intakes':2400,'tail':14400,'tail-continuation':10000,'tail-read-admission':9000,'tail-publication':5244,'tail-sealed-parent':5172}[stage]
         and prior['deadline_ns'] <= issued <= time.monotonic_ns() < deadline
         and deadline-issued == seconds*10**9 and approval.get('cleanup_seconds') == 60
         and not os.path.lexists(root/'results'/f'completion-{stage}-started.json')
         and not (root/'result.json').exists(), 'S06_COMPLETION_BOUNDED_UNUSED_WINDOW')
    return value


class Journey(base.Journey):
    def __init__(self, controller_build=None, owner_build=None, provider_daemon_build=None, fee_continuation=False,
                 completion_stage=None, original_deadline_ns=None):
        root = base.ROOT
        runtime = read(root/'runtime.json')
        need(runtime.get('schema') == 'cec-dpos-s06-runtime-v1','S06_RUNTIME')
        artifacts = base.module('s06_runtime_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        self.original_controller_sha256 = build['provenance']['controller_sha256']
        shared_sha = sha(C/'scripts/nam-payments.py')
        need(build['provenance']['shared_controller_sha256'] == shared_sha,'S06_SHARED_EXECUTING_SOURCE')
        need(owner_build is None or root == ROOTS[1], 'S06_PRIMARY_OWNER_ADAPTER')
        need(provider_daemon_build is None or (root == ROOTS[1] and controller_build is not None),
             'S06_EXPLICIT_PRIMARY_DAEMON_ADAPTER')
        self.controller_correction = None
        self.controller_selection = None
        self.fee_component_budget = None
        self.fee_continuation = fee_continuation
        self.completion_stage = completion_stage
        self.completion_component_budget = None
        retained_deadline = None
        self.owner_build = owner_build
        self.handover_assembler_path = None
        self.handover_pair = None
        if controller_build is None:
            need(build['provenance']['controller_sha256'] == sha(Path(__file__)),'S06_EXECUTING_SOURCE')
        else:
            need(root in ROOTS, 'S06_CONTROLLER_ROOT')
            _,supplement = base.validated_build_selection(store,controller_build)
            expected = dict(scope='S06 same-state controller correction',root=str(root),runtime_sha256=sha(root/'runtime.json'),
                native_manifest_sha256=sha(root/'native/manifest.json'),
                original_controller_sha256=build['provenance']['controller_sha256'],shared_controller_sha256=shared_sha)
            need(set(supplement['roles']) == {'s06_controller'}
                 and all(supplement['provenance'].get(key) == value for key,value in expected.items())
                 and supplement['roles']['s06_controller']['sha256'] == sha(Path(__file__)), 'S06_EXACT_CONTROLLER_BUILD')
            assembler = supplement['provenance'].get('handover_assembler_build_id')
            if assembler is not None:
                _,helper = base.validated_build_selection(store,assembler)
                need(set(helper['roles']) == {'s06_handover_assembler'}
                     and helper['provenance'].get('scope') == 'S06 bounded public handover assembly'
                     and helper['provenance'].get('root') == str(root)
                     and helper['provenance'].get('runtime_sha256') == sha(root/'runtime.json')
                     and helper['provenance'].get('native_manifest_sha256') == sha(root/'native/manifest.json'),
                     'S06_EXACT_HANDOVER_ASSEMBLER_BUILD')
                self.handover_assembler_path = store.object(helper['roles']['s06_handover_assembler']['sha256'])
            prior = supplement['provenance'].get('retained_controller')
            need(root != ROOTS[1] or prior is not None,'S06_PRIMARY_REQUIRES_ORIGINAL_CONTROLLER_DEADLINE')
            if prior is not None:
                need(prior.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                     and type(prior.get('pid')) is int and type(prior.get('start_ticks')) is int
                     and type(prior.get('deadline_ns')) is int, 'S06_RETAINED_CONTROLLER_IDENTITY')
                previous = Path('/proc')/str(prior['pid'])/'stat'
                if previous.exists():
                    fields = previous.read_text().rsplit(')',1)[1].split()
                    need(fields[19] != str(prior['start_ticks']) or fields[0] == 'Z',
                         'S06_PREVIOUS_CONTROLLER_STILL_LIVE')
                # The original deadline remains birth-bound even when a separate,
                # explicitly selected fee-only allowance starts after its expiry.
                ticks_ns = prior['start_ticks']*10**9//os.sysconf('SC_CLK_TCK')
                limit_ns = policy(root/'reviewed-plan.json')['controller_seconds']*10**9
                allowance = supplement['provenance'].get('fee_component_budget_sha256')
                completion = supplement['provenance'].get('completion_component_budget_sha256')
                need(prior['deadline_ns'] <= ticks_ns+limit_ns
                     and (time.monotonic_ns() < prior['deadline_ns'] or allowance is not None or completion is not None),
                     'S06_ORIGINAL_CONTROLLER_DEADLINE_BOUND')
                need(allowance is None or completion is None, 'S06_ONE_SELECTED_ALLOWANCE')
                retained_deadline = prior['deadline_ns']
                if allowance is not None:
                    need(fee_continuation, 'S06_FEE_COMPONENT_REQUIRES_FEE_MODE')
                    self.fee_component_budget = fee_component_budget(root,allowance,prior['deadline_ns'],
                        owner_build,provider_daemon_build)
                    retained_deadline = self.fee_component_budget['deadline_ns']
                if completion is not None:
                    need(not fee_continuation, 'S06_COMPLETION_SEPARATE_FROM_FEE_ATTEMPT')
                    self.completion_component_budget = completion_component_budget(root,completion,prior['deadline_ns'],
                        owner_build,provider_daemon_build,completion_stage)
                    if completion_stage in ('tail-continuation','tail-read-admission'):
                        need(assembler == self.completion_component_budget['handover_assembler_build_id'],
                             'S06_PAYOUT_SELECTED_ASSEMBLER')
                    retained_deadline = self.completion_component_budget['deadline_ns']
            self.controller_correction = dict(schema='cec-dpos-s06-controller-selection-v1',
                build_id=controller_build,build=supplement,controller_sha256=sha(Path(__file__)),
                owner_build_id=owner_build,
                supplement_sha256=base.hashlib.sha256(base.encoded(supplement)).hexdigest())
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(workers['roles']) == WORKERS,'S06_ORIGINAL_WORKER_ROLE_SET')
        original_roles = {name:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256'])
                          for name,row in workers['roles'].items()}
        original_roles['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),
                                        sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == original_roles,'S06_ORIGINAL_ROLE_PINS')
        for name in ('driver','artifact_helper'):
            expected = C/('scripts/cec-lab' if name == 'driver' else 'scripts/cec_artifacts.py')
            need(sha(expected) == build['roles'][name]['sha256'],'S06_FROZEN_LIFECYCLE')
        super().__init__(owner_build=owner_build,provider_daemon_build=provider_daemon_build)
        need({key:value for key,value in self.roles.items() if key != 'wallet_test'}
             == {key:value for key,value in original_roles.items() if key != 'wallet_test'}
             and (owner_build is not None or self.roles == original_roles), 'S06_EFFECTIVE_SERVICE_ROLE_PINS')
        if self.controller_correction is not None:
            if owner_build is not None:
                self.controller_correction['owner_selection_sha256'] = sha(root/f'owner-selection-{owner_build}.json')
            if provider_daemon_build is not None:
                self.controller_correction['provider_daemon_build_id'] = provider_daemon_build
                self.controller_correction['provider_daemon_selection_sha256'] = sha(
                    root/f'provider-daemon-selection-{provider_daemon_build}.json')
            self.controller_selection = root/f'controller-selection-{controller_build}.json'
            exact(self.controller_selection,base.encoded(self.controller_correction))
        self.plan = policy(root/'reviewed-plan.json')
        if retained_deadline is not None and original_deadline_ns is not None:
            need(retained_deadline == original_deadline_ns,'S06_UNCHANGED_ORIGINAL_CONTROLLER_DEADLINE')
        self.capture.deadline_ns = controller_deadline(self.plan['controller_seconds'], retained_deadline if retained_deadline is not None else original_deadline_ns)
        self.original_global_deadline_ns = (self.fee_component_budget['original_global_deadline_ns']
            if self.fee_component_budget is not None else self.capture.deadline_ns)
        if self.fee_component_budget is not None:
            base.stopped_owned_handles(self.run)
            save(root/'results/fee-transfer-batch-controller-started.json',dict(
                schema='cec-dpos-s06-fee-component-started-v1',controller_build_id=controller_build,
                selection_sha256=sha(root/'results/fee-transfer-batch-continuation.json'),
                deadline_ns=self.capture.deadline_ns,original_global_deadline_ns=self.original_global_deadline_ns))
        need(completion_stage is None or self.completion_component_budget is not None,
             'S06_COMPLETION_REQUIRES_EXPLICIT_ALLOWANCE')
        if self.completion_component_budget is not None:
            base.stopped_owned_handles(self.run)
            self.original_global_deadline_ns = self.completion_component_budget['original_global_deadline_ns']
            save(root/'results'/f'completion-{completion_stage}-started.json',dict(
                schema='cec-dpos-s06-completion-started-v1',controller_build_id=controller_build,
                selection_sha256=sha(root/'results'/f'completion-{completion_stage}.json'),
                deadline_ns=self.capture.deadline_ns,original_global_deadline_ns=self.original_global_deadline_ns))
        self.active_indices = [1,2,3] if (root/'operator-offline.json').exists() else [0,1,2,3]
        self.ordinal = time.time_ns()
        self.fee_height = 1
        public = {row['operator_id']:row for row in read(self.native_directory/'generated-public.json')['validators']}
        self.nodes = [{**row,**public[row['operator_id']]} for row in self.run.manifest['validators']]
        self.financial_members = {row['cec_public_key_hex'] for row in self.nodes}
        completed = [p for p in (root/'results').glob('handover-*.json') if re.fullmatch(r'handover-[0-9]+',p.stem)]
        if completed:
            last = max(completed,key=lambda p:int(p.stem.split('-')[-1]))
            self.financial_members = {r['cec_key_hex'] for r in read(last)['manifest']['target_members'] if r['power'] > 0}

    def clock(self,resume=False):
        root = base.ROOT
        if not (root/'clock-origin.json').exists(): save(root/'clock-origin.json',dict(unix_seconds=int(time.time())))
        origin = read(root/'clock-origin.json')['unix_seconds']
        previous = int.from_bytes((root/'clock').read_bytes(),'big') if (root/'clock').exists() else origin
        def tick():
            nonlocal previous
            while not self.stop_clock.is_set():
                now = int(time.time())
                need(now >= previous and now < origin+604800,'S06_CLOCK_REWIND_OR_EXPIRY')
                with (root/'clock').open('r+b',buffering=0) as output:
                    need(os.pwrite(output.fileno(),now.to_bytes(8,'big'),0) == 8,'S06_CLOCK_WRITE'); os.fsync(output.fileno())
                previous = now
                if self.stop_clock.wait(.25): break
        tick_once = int(time.time()); need(tick_once >= previous,'S06_CLOCK_REWIND')
        exact(root/'clock',tick_once.to_bytes(8,'big')) if not (root/'clock').exists() else None
        def guarded():
            try: tick()
            except BaseException as problem: self.clock_error = str(problem)
        self.clock_thread = threading.Thread(target=guarded,daemon=True); self.clock_thread.start()

    def height(self): return min(self.api(i,'get_health')['height'] for i in self.active_indices)

    def history(self,through):
        root = base.ROOT
        maximum = self.native_height_bounds()[0] if hasattr(self,'native_height_bounds') else 4096
        need(0 < through <= maximum,'S06_FINITE_HISTORY')
        stable = False
        for height in range(1,through+1):
            paths = [root/'history'/f'{stem}-{height}.json' for stem in ('block','commit','replay')]
            if all(path.exists() for path in paths): continue
            need(not any(path.exists() for path in paths),'S06_PARTIAL_CAPTURE_RECONCILE_REQUIRED')
            if not stable:
                # A head's seen certificate can differ from its historical
                # certificate. Keep old captures, but obtain every new file
                # from this source only after the selected prefix's successor.
                self.until(lambda:self.api(1,'get_health')['height'],lambda h:h>through,
                           'S06_STABLE_HISTORY_FOLLOW_ON',seconds=120)
                stable = True
            checkpoint = self.api(1,'get_checkpoint',height=height)
            need(type(checkpoint) is self.lab.checkpoints.Checkpoint and checkpoint.height == height,'S06_CHECKPOINT')
            exact(paths[0],checkpoint.block); exact(paths[1],checkpoint.commit)
            replay = checkpoint.replay
            exact(paths[2],base.encoded(dict(state_hash_hex=replay.state_hash.hex(),root_hex=replay.root.hex(),tree_size=replay.tree_size,engine_block_hash_hex=replay.engine_block_hash.hex())))
            header = json.loads(checkpoint.block); header = header.get('result',header)['block']['header']
            if header['next_validators_hash'] != header['validators_hash']:
                vector = self.api(1,'get_native_validators',height=height+1)
                vector = vector.get('result',vector)
                need(int(vector['block_height']) == height+1 and int(vector['count']) == int(vector['total']) == len(vector['validators']) and len(vector['validators']) in (3,4),'S06_EXACT_NATIVE_VECTOR')
                exact(root/'history'/f'validators-{height+1}.json',base.encoded(dict(result=vector)))

    def start_recovery_history(self,through):
        if self.history_server is not None and self.history_server.poll() is None and getattr(self,'history_through',0) >= through:return
        root = base.ROOT
        private_dir(root/'history-service')
        extension=getattr(self,'history_manifest_extension',lambda:{})()
        need(type(extension) is dict and set(extension)<={'operational_extension_hex'},'S06_HISTORY_EXTENSION_FIELDS')
        suffix=''
        if extension:
            raw=bytes.fromhex(extension['operational_extension_hex'])
            need(raw and len(raw)<=16384,'S06_HISTORY_EXTENSION_BOUND')
            suffix='-operational-'+base.hashlib.sha256(raw).hexdigest()
        corpus = root/'history-service'/f'prefix-{through}{suffix}'
        private_dir(corpus)
        entries, vectors, formats = [], [], set()
        for height in range(1,through+1):
            entry = dict(height=height,replay=read(root/'history'/f'replay-{height}.json'))
            for kind in ('block','commit'):
                source = root/'history'/f'{kind}-{height}.json'
                raw = source.read_bytes(); value = json.loads(raw)
                formats.add('cometbft_rpc_v1' if 'result' in value else 'cometbft_result_v1')
                exact(corpus/source.name,raw); (corpus/source.name).chmod(0o400)
                entry[kind+'_sha256'] = base.hashlib.sha256(raw).hexdigest(); entry[kind+'_bytes'] = len(raw)
            block = read(root/'history'/f'block-{height}.json'); header = block.get('result',block)['block']['header']
            if header['validators_hash'] != header['next_validators_hash']:
                source = root/'history'/f'validators-{height+1}.json'
                raw = source.read_bytes(); exact(corpus/source.name,raw); (corpus/source.name).chmod(0o400)
                vectors.append(dict(height=height+1,sha256=base.hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
            entries.append(entry)
        need(len(formats) == 1,'S06_ONE_NATIVE_HISTORY_FORMAT')
        manifest = corpus/'manifest.json'
        value=dict(schema='cec-retained-checkpoint-history-v3',checkpoint_format=next(iter(formats)),
            archived_height=through,checkpoints=entries,native_validators=vectors)
        value.update(extension)
        exact(manifest,base.encoded(value))
        manifest.chmod(0o400)
        # This immutable DATA server has a six-hour operational cap. Each
        # refreshed prefix also stays within the original controller parent.
        lifetime = min(21600,(self.capture.deadline_ns-time.monotonic_ns())//10**9)
        need(lifetime > 0,'S06_HISTORY_PARENT_EXPIRED')
        if self.history_server is not None:self.capture.stop_one(self.history_server)
        worker = self.roles['history']; need(sha(Path(worker['path'])) == worker['sha256_hex'],'S06_PUBLIC_HISTORY_WORKER')
        self.history_server,_ = self.capture.spawn('s06-public-history',[worker['path'],'--manifest',manifest,'--manifest-sha256',sha(manifest),
            '--address',self.runtime['history_address'],'--lifetime-seconds',str(lifetime)])
        def ready():
            need(self.history_server.poll() is None,'S06_PUBLIC_HISTORY_TERMINAL')
            return self.run.public_request(self.runtime['history_address'],dict(operation='get_checkpoint',height=through),timeout=5)
        self.until(ready,lambda cp:type(cp) is self.lab.checkpoints.Checkpoint and cp.block == (corpus/f'block-{through}.json').read_bytes()
            and cp.commit == (corpus/f'commit-{through}.json').read_bytes(),'S06_INDEPENDENT_PUBLIC_HISTORY',seconds=60)
        self.history_through = through

    def start_native(self):
        if not (base.ROOT/'operator-offline.json').exists():return self.lifecycle('s06-native-start','start')
        # Resume only the three retained target slots. Whole Run.start would
        # restart the explicitly retired source signer.
        with self.run.lock():
            self.run.require_reference_signing(); self.run.enforce_workload_envelope()
            processes = self.run.processes()
            for i in self.active_indices:self.run.spawn(self.nodes[i],'node',processes)
            for i in self.active_indices:
                host,port = self.nodes[i]['abci_address'].rsplit(':',1)
                deadline = time.monotonic()+300
                while True:
                    try:
                        with socket.create_connection((host,int(port)),timeout=.2):break
                    except OSError:
                        need(time.monotonic()<deadline,'S06_RETAINED_TARGET_ABCI_STARTUP'); time.sleep(.1)
            for i in self.active_indices:self.run.spawn(self.nodes[i],'engine',processes)
            self.run.save_processes(processes)
        self.until(self.height,lambda h:h>0,'S06_RETAINED_THREE_READY',seconds=300)

    def stop_operator(self):
        root = base.ROOT
        if (root/'operator-offline.json').exists():self.active_indices=[1,2,3];return
        node = self.nodes[0]
        current = self.api(1,'get_native_validators',height=self.height()); current = current.get('result',current)
        active = {base64.b64decode(r['pub_key']['value'],validate=True).hex() for r in current['validators']}
        need(len(active) == 3 and node['comet_public_key_hex'] not in active,'S06_OPERATOR_ACTUALLY_REMOVED')
        with self.run.lock():
            processes = self.run.processes(); engine = self.run.latest(processes,node['operator_id'],'engine'); stopped=[]
            before = self.run.native_preflight(node)
            for kind in ('engine','node'):
                record = self.run.latest(processes,node['operator_id'],kind)
                need(record is not None and self.run.check_process(record),'S06_EXACT_RETIRED_PROCESS_OWNERSHIP')
                stopped.append(dict(kind=kind,pid=record['pid'],start_ticks=record['start_ticks']))
                self.run.terminate(record);self.run.save_processes(processes)
            self.run.guard_stopped(engine);self.run.save_processes(processes)
            after = self.run.native_preflight(node)
            need(before['key_sha256'] == after['key_sha256'],'S06_RETIRED_HISTORY_RETAINED')
        exact(root/'operator-offline.json',base.encoded(dict(schema='cec-dpos-s06-retired-operator-v1',operator=node['operator_id'],
            stopped=stopped,native_before=before,native_after=after,wallet='w/p',never_restart=True)))
        self.active_indices=[1,2,3]
        probes = [root/'w/p'/name for name in ('wallet','keyring','recovery-backend','setup-secrets','original','public-pages')]
        aliases = [Path('/proc')/str(pid)/'root'/str(path).lstrip('/') for pid in (os.getpid(),self.provider.pid) for path in probes]
        script = 'import os,sys\nfor p in sys.argv[1:]:\n try:f=os.open(p,os.O_RDONLY)\n except (PermissionError,FileNotFoundError):continue\n os.close(f);raise AssertionError(p)\n'
        subprocess.run(owner_sandbox(['/usr/bin/python3','-c',script,*probes,*aliases]),check=True,capture_output=True,timeout=30)
        save(root/'s06-operator-wallet-denial.json',dict(status='PASS',denied=list(map(str,probes)),process_root_aliases_denied=True))

    def refund_entry_residuals(self,owner):
        status = self.status(owner)
        spent = {c for plan in status['plans'] if plan['confirmed'] for c in plan['inputs']}
        for residual in status['claims']:
            if residual['class'] == 13 and residual['claim'] not in spent and not residual['locked']:
                self.settle(f"entry-residual-refund-{owner}-{residual['claim'][:32]}",owner,
                    dict(op='refund_entry',fee=self.plan['offered_fee_atoms'],claim=residual['claim']))

    def step(self,name,height=None,native_ready_gate=None,**extra):
        height = max(1,self.height()-1) if height is None else height
        # A new stable capture of signed F+1 also needs its actual successor.
        need(type(height) is int and 0 < height <= 4094,'S06_STABLE_HISTORY_HEADROOM')
        self.until(self.height,lambda h:h>height,'S06_AUTHENTICATED_F_PLUS_ONE',seconds=120)
        self.history(height+1)
        self.start_recovery_history(height+1)
        callback = None
        if native_ready_gate is not None:
            gate = self.readiness_gate(native_ready_gate)
            extra['CEC_NAM_PHASE_DEADLINE_NS'] = str(gate['deadline_ns'])
            callback = lambda deadline:self.handover(native_ready_gate,deadline)
        phase(self.capture,self.roles,name,height,native_ready=callback,**extra)

    def snapshot(self,label,height=None,owners=(1,)):
        root = base.ROOT
        need(isinstance(owners,tuple) and owners and len(set(owners)) == len(owners)
             and all(type(owner) is int and owner in range(3) for owner in owners), 'S06_EXACT_SNAPSHOT_OWNERS')
        paths = [(root/'results'/f'snapshot-{label}-{owner}.json',root/f's06-{label}-owner-{owner}-snapshot.json') for owner in owners]
        existing = [path.exists() for pair in paths for path in pair]
        if any(existing):
            need(all(existing),'S06_PARTIAL_SNAPSHOT_RECONCILE_REQUIRED')
        else:
            self.step('snapshot',height,CEC_DPOS_S06_LABEL=label,CEC_DPOS_S06_SNAPSHOT_OWNERS=','.join(map(str,owners)))
        rows = [read(pair[0]) for pair in paths]
        need(len({row['height'] for row in rows}) == 1
             and all(read(pair[1])['height'] == row['height'] and read(pair[1])['owner'] == DEVICE_NAMES[owner]
                     for owner,pair,row in zip(owners,paths,rows))
             and (height is None or rows[0]['height'] == height), 'S06_EXACT_RETAINED_SNAPSHOT_HEIGHT')
        return rows[0]

    def command(self,label,owner,operation):
        root = base.ROOT
        path = root/'requests'/f'{label}.json'
        exact(path,base.encoded(dict(schema='cec-dpos-s06-command-v1',label=label,owner=owner,operation=operation)))
        result = root/'results'/f'{label}.json'
        preparation = label.endswith('-prepare')
        def plan_result(value):
            response = value.get('response',{})
            staking = response.get('staking') or {}
            plan = staking.get('plan')
            return (response.get('status') == 'observed' and isinstance(plan,str)
                    and len(plan) == 64 and all(c in '0123456789abcdef' for c in plan))
        if result.exists():
            previous = read(result)
            need(not preparation or plan_result(previous),'S06_PREPARE_UNKNOWN_RECONCILE_ORIGINAL')
            return previous
        self.step('command',native_ready_gate=label if operation.get('op') == 'submit' else None,
                  CEC_DPOS_S06_REQUEST=str(path))
        value = read(result)
        need(not preparation or plan_result(value),'S06_PREPARE_UNKNOWN_RECONCILE_ORIGINAL')
        return value

    def status(self,owner):
        self.ordinal += 1
        return self.command(f'status-{owner}-{self.ordinal}-{self.height()}',owner,dict(op='status'))['response']['staking']

    def prepare_staking(self,label,owner,operation):
        root = base.ROOT
        retained = root/'requests'/f'{label}-prepare.json'
        operation = read(retained)['operation'] if retained.exists() else operation() if callable(operation) else operation
        prepared = self.command(label+'-prepare',owner,operation)['response']['staking']
        need(isinstance(prepared.get('plan'),str),'S06_PREPARE_UNKNOWN_RECONCILE_ORIGINAL')
        plan = prepared['plan']
        proved = self.command(label+'-prove',owner,dict(op='prove',plan=plan))
        tx = next(row['tx'] for row in proved['status']['plans'] if row['plan'] == plan)
        return plan,tx

    def resident_fresh(self,label,owner):
        # Only newly requested Bob plans. Any original namespace retains its
        # exact established continuation, including the pre-held operator exit.
        need(re.fullmatch(r'[a-z0-9-]+',label) is not None,'S06_RESIDENT_LABEL')
        restored = base.ROOT/'restored/bob/restore-complete'
        if owner != 1 or not (base.ROOT/'original-owner-offline.json').is_file() or not restored.is_file():return False
        need(restored.read_bytes() == b'CEC-S26-RESTORED-REOPENED\n','S06_EXACT_RESTORED_OWNER_MARKER')
        return not any(
            (base.ROOT/folder/f'{label}.json').exists()
            or next((base.ROOT/folder).glob(label+'-*'),None) is not None
            for folder in ('requests','results'))

    def settle_resident(self,label,owner,operation):
        root = base.ROOT
        need(self.resident_fresh(label,owner),'S06_RESIDENT_REQUIRES_FRESH_PLAN')
        operation = operation() if callable(operation) else operation
        prepare = root/'requests'/f'{label}-prepare.json'
        exact(prepare,base.encoded(dict(schema='cec-dpos-s06-command-v1',label=label+'-prepare',owner=owner,operation=operation)))
        session = root/'requests'/f'{label}-session.json'
        save(session,dict(schema='cec-dpos-s06-owner-session-v1',label=label,owner=owner,prepare_request_sha256=sha(prepare)))
        target = max(1,self.height()-1)
        need(target <= 4094,'S06_STABLE_HISTORY_HEADROOM')
        self.history(target+1); self.start_recovery_history(target+1)
        gate_label = label+'-submit'
        gate = self.readiness_gate(gate_label)
        deadline = gate['deadline_ns']
        capture = self.capture
        original_parent,original_spawn = capture.deadline_ns,capture.spawn
        boundary = threading.RLock()
        owned = []
        outcome = {}
        finished = threading.Event()
        worker = None
        ready_path = root/'results'/f'{label}-session.json'
        closed_path = root/'results'/f'{label}-session-finished.json'
        common = dict(CEC_DPOS_S06_SESSION=str(session),CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
        def remaining():
            left = (deadline-time.monotonic_ns())/10**9
            need(left > 0,'S06_ORIGINAL_RESIDENT_PARENT_EXPIRED')
            return left
        def serialized_spawn(name,argv,env=None,*args,**kwargs):
            with boundary:
                process,folder = original_spawn(name,argv,env,*args,**kwargs)
                if env is not None and env.get('CEC_DPOS_S06_PHASE') == 'owner-session':owned.append(process)
                return process,folder
        def native_ready(parent):
            with boundary:self.handover(gate_label,parent)
        def owner_worker():
            try:phase(capture,self.roles,'owner-session',target,native_ready=native_ready,**common)
            except BaseException as problem:outcome['error'] = problem
            finally:finished.set()
        def client(name,operation,height):
            remaining()
            need(not finished.is_set(),'S06_RESIDENT_OWNER_TERMINAL')
            request = root/'requests'/f'{name}.json'
            exact(request,base.encoded(dict(schema='cec-dpos-s06-command-v1',label=name,owner=owner,operation=operation)))
            phase(capture,self.roles,'command',height,CEC_DPOS_S06_REQUEST=str(request),**common)
            return read(root/'results'/f'{name}.json')
        capture.deadline_ns = deadline
        capture.spawn = serialized_spawn
        try:
            remaining()
            worker = threading.Thread(target=owner_worker,name='s06-owner-'+label)
            worker.start()
            while True:
                remaining()
                if finished.is_set():
                    if 'error' in outcome:raise outcome['error']
                    raise RuntimeError('S06_RESIDENT_OWNER_TERMINAL')
                try:ready = read(ready_path)
                except (OSError,ValueError):ready = None
                if ready is not None:
                    identity = ready.get('identity',{})
                    need(identity.get('schema') == 'cec-dpos-s06-owner-session-admission-v1'
                         and identity.get('label') == label and identity.get('owner') == owner
                         and identity.get('root') == str(root)
                         and identity.get('session_input_sha256') == sha(session)
                         and identity.get('original_deadline_monotonic_ns') == str(deadline),
                         'S06_EXACT_RESIDENT_ADMISSION')
                    break
                time.sleep(.1)
            prepared = client(label+'-prepare',operation,target)['response']
            plan = prepared.get('staking',{}).get('plan')
            need(prepared.get('status') == 'observed' and isinstance(plan,str)
                 and re.fullmatch(r'[0-9a-f]{64}',plan) is not None,'S06_PREPARE_UNKNOWN_RECONCILE_ORIGINAL')
            proved = client(label+'-prove',dict(op='prove',plan=plan),target)
            tx = next(row['tx'] for row in proved['status']['plans'] if row['plan'] == plan)
            need(isinstance(tx,str) and re.fullmatch(r'[0-9a-f]{64}',tx) is not None,'S06_EXACT_RESIDENT_PROOF')
            client(label+'-submit',dict(op='submit',plan=plan),target)
            def included():
                rows = [self.api(i,'get_payment_status',tx_id_hex=tx) for i in (1,2,3)]
                heights = {row.get('checkpoint_height') for row in rows if row.get('status') == 'CHECKPOINTED'}
                return next(iter(heights)) if len(heights) == 1 and all(row.get('status') == 'CHECKPOINTED' for row in rows) else None
            at = self.until(included,lambda h:h is not None,'S06_GENUINE_INCLUSION',seconds=min(240,remaining()))
            self.until(self.height,lambda h:h >= at+1,'S06_SIGNED_FOLLOW_ON',seconds=min(240,remaining()))
            with boundary:
                self.history(at+1); self.start_recovery_history(at+1)
            confirmed = client(label+'-confirmed',dict(op='confirm',plan=plan),at+1)['response']['staking']
            need(confirmed['transaction'] == tx and confirmed['height'] == at,'S06_AUTHENTICATED_EXACT_CONFIRM')
        finally:
            try:
                if worker is not None and worker.ident is not None:
                    if not finished.is_set() and ready_path.exists() and time.monotonic_ns() < deadline:
                        # Existing retained SDK Stop. This client never opens a wallet.
                        try:phase(capture,self.roles,'owner-session-stop',target,**common)
                        except BaseException as problem:outcome.setdefault('stop_error',problem)
                    worker.join(timeout=max(0,(deadline-time.monotonic_ns())/10**9))
                    if worker.is_alive():
                        # Only the captured resident group, never global cleanup.
                        # Serialize against the last real Ready callback first.
                        with boundary:
                            for process in owned:capture.stop_one(process)
                        worker.join()
            finally:
                capture.spawn = original_spawn
                capture.deadline_ns = original_parent
        if 'error' in outcome:raise outcome['error']
        if 'stop_error' in outcome:raise outcome['stop_error']
        closed = read(closed_path)
        need(closed.get('schema') == 'cec-dpos-s06-owner-session-finished-v1'
             and closed.get('label') == label and closed.get('owner') == owner
             and closed.get('healthy') is True and closed.get('candidate_exported') is True
             and closed.get('operation_complete') is True,'S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL')
        candidate = read(root/'results'/f'{label}-prove-candidate.json')
        need(candidate['transaction'] == tx and base.hashlib.sha256(base64.b64decode(
            candidate['candidate_b64'],validate=True)).hexdigest() == candidate['candidate_sha256'],
            'S06_EXACT_RESIDENT_CANDIDATE_EXPORT')
        return confirmed

    def settle_confirmation_continuation(self,label,owner):
        root = base.ROOT
        need(label == 'restored-realize-move' and owner == 1
             and self.completion_stage in ('tail-publication','tail-sealed-parent'), 'S06_CONFIRMATION_CONTINUATION_SCOPE')
        selection = root/'results'/f'completion-{self.completion_stage}.json'
        value = self.completion_component_budget
        need(value == read(selection)
             and all(sha(root/name) == digest for name,digest in value['bindings'].items()),
             'S06_CONFIRMATION_SELECTION_CHANGED')
        permit = root/'results'/f'{label}-confirmation-continuation.json'
        deadline = value.get('confirmation_deadline_ns',self.capture.deadline_ns)
        continuation = move_confirmation_continuation(root,deadline)
        finished = root/'results'/f'{label}-confirmation-continuation-finished.json'
        if not finished.exists():
            need(not os.path.lexists(root/'results'/f'{label}-confirmation-continuation-started.json'),
                 'S06_CONFIRMATION_CONTINUATION_ALREADY_USED')
            need(time.monotonic_ns() < deadline <= self.capture.deadline_ns,
                 'S06_CONFIRMATION_UNCHANGED_UNUSED_PARENT')
            self.step('owner-session-confirmation',
                CEC_DPOS_S06_CONFIRMATION_CONTINUATION=str(permit),
                CEC_DPOS_S06_REQUEST=str(root/'requests'/f'{label}-confirmed.json'),
                CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
        witness = read(finished)
        confirmed_path = root/'results'/f'{label}-confirmed.json'
        candidate_path = root/'results'/f'{label}-prove-candidate.json'
        actor = f's06-{label}-confirmed-actor.json'
        response = read(confirmed_path)['response']
        confirmed = response['staking']
        candidate = read(candidate_path)
        normal = {'plan','transaction','height','action','outputs','payout_atoms','payout_nullifier','reserve_result'}
        complete_shape = set(confirmed) == normal or (
            set(confirmed) == normal | {'schema','completed','freshness'}
            and confirmed.get('schema') == 'cec-dpos-confirmation-observation-v1'
            and confirmed.get('completed') is True and confirmed.get('freshness') in ('current','cached'))
        need(witness.get('schema') == 'cec-dpos-s06-confirmation-continuation-finished-v1'
             and response.get('status') == 'observed' and response.get('error_code') is None
             and complete_shape and confirmed.get('action') == 17
             and witness.get('label') == label and witness.get('owner') == owner
             and witness.get('plan') == continuation['plan'] == confirmed.get('plan')
             and witness.get('transaction') == continuation['transaction'] == confirmed.get('transaction') == candidate.get('transaction')
             and witness.get('height') == confirmed.get('height') and type(confirmed.get('height')) is int and confirmed['height'] > 0
             and witness.get('operation_complete') is True and witness.get('continuation_sha256') == sha(permit)
             and witness.get('actor_report') == actor and witness.get('actor_report_sha256') == sha(root/actor)
             and witness.get('confirmed_sha256') == sha(confirmed_path)
             and witness.get('candidate_export_sha256') == sha(candidate_path)
             and candidate.get('candidate_sha256') == continuation['candidate_sha256']
             and base.hashlib.sha256(base64.b64decode(candidate['candidate_b64'],validate=True)).hexdigest() == continuation['candidate_sha256'],
             'S06_CONFIRMATION_CONTINUATION_COMPLETED_WITNESS')
        report = read(root/actor)
        need(report.get('outcome') == 'stopped'
             and all(report.get(key) is None for key in ('terminal_error','terminal_stage','terminal_wallet_error'))
             and all(report.get(key) == 0 for key in ('proof_jobs_started','network_jobs_started','worker_failures')),
             'S06_CONFIRMATION_CONTINUATION_HEALTHY_STOP')
        return confirmed

    def settle(self,label,owner,operation):
        root = base.ROOT
        if label == 'restored-realize-move' and getattr(self,'completion_stage',None) in ('tail-publication','tail-sealed-parent'):
            return self.settle_confirmation_continuation(label,owner)
        if (root/'results'/f'{label}-confirmed.json').exists():
            if (root/'requests'/f'{label}-session.json').exists():
                closed = root/'results'/f'{label}-session-finished.json'
                if not closed.exists():
                    need((root/'results'/f'{label}-session.json').is_file(),
                         'S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL')
                    admission = read(root/'results'/f'{label}-session.json')
                    deadline = int(admission['identity']['original_deadline_monotonic_ns'])
                    need(time.monotonic_ns() < deadline <= self.capture.deadline_ns,
                         'S06_ORIGINAL_EXPORT_PARENT_EXPIRED')
                    confirmed = read(root/'results'/f'{label}-confirmed.json')['response']['staking']
                    phase(self.capture,self.roles,'owner-session-export',confirmed['height']+1,
                          CEC_DPOS_S06_SESSION=str(root/'requests'/f'{label}-session.json'),
                          CEC_NAM_PHASE_DEADLINE_NS=str(deadline))
                need(closed.is_file() and read(closed).get('operation_complete') is True
                     and (root/'results'/f'{label}-prove-candidate.json').is_file(),
                     'S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL')
            return read(root/'results'/f'{label}-confirmed.json')['response']['staking']
        need(not (root/'requests'/f'{label}-session.json').exists(),'S06_RESIDENT_INCOMPLETE_QUERY_ORIGINAL')
        original_confirm = root/'requests'/f'{label}-confirmed.json'
        if original_confirm.exists():
            # A prior invocation may have committed before its reply was lost.
            # Observe it without renewing that invocation or replaying effects.
            request = read(original_confirm)
            plan = read(root/'results'/f'{label}-prepare.json')['response']['staking']['plan']
            candidate = read(root/'results'/f'{label}-prove-candidate.json')
            need(request == dict(schema='cec-dpos-s06-command-v1',label=label+'-confirmed',owner=owner,
                                 operation=dict(op='confirm',plan=plan))
                 and (root/'requests'/f'{label}-confirmed.retained').is_file(),
                 'S06_EXACT_ORIGINAL_CONFIRMATION_REQUEST')
            observed = self.command(label+'-confirmation-observation',owner,
                                    dict(op='lookup_confirmation',plan=plan))['response']
            confirmation = observed.get('staking') or {}
            need(observed.get('status') == 'observed' and observed.get('error_code') is None
                 and confirmation.get('schema') == 'cec-dpos-confirmation-observation-v1'
                 and confirmation.get('freshness') in ('current','cached')
                 and confirmation.get('completed') is True and confirmation.get('plan') == plan
                 and confirmation.get('transaction') == candidate['transaction']
                 and type(confirmation.get('height')) is int and confirmation['height'] > 0,
                 'S06_ORIGINAL_CONFIRMATION_UNRESOLVED_QUERY_ONLY')
            return confirmation
        if self.resident_fresh(label,owner):return self.settle_resident(label,owner,operation)
        plan,tx = self.prepare_staking(label,owner,operation)
        self.command(label+'-submit',owner,dict(op='submit',plan=plan))
        def included():
            rows = [self.api(i,'get_payment_status',tx_id_hex=tx) for i in (1,2,3)]
            heights = {row.get('checkpoint_height') for row in rows if row.get('status') == 'CHECKPOINTED'}
            return next(iter(heights)) if len(heights) == 1 and all(row.get('status') == 'CHECKPOINTED' for row in rows) else None
        at = self.until(included,lambda value:value is not None,'S06_GENUINE_INCLUSION',seconds=240)
        self.until(self.height,lambda value:value >= at+1,'S06_SIGNED_FOLLOW_ON',seconds=240)
        self.history(at+1)
        confirmed = self.command(label+'-confirmed',owner,dict(op='confirm',plan=plan))['response']['staking']
        need(confirmed['transaction'] == tx and confirmed['height'] == at,'S06_AUTHENTICATED_EXACT_CONFIRM')
        return confirmed

    def claim(self,owner,classes,pool=None):
        status = self.status(owner)
        consumed = {claim for plan in status['plans'] if plan['confirmed'] for claim in plan['inputs']}
        rows = status['claims']
        rows = [row for row in rows if row['claim'] not in consumed and row['class'] in classes and not row['locked'] and (pool is None or row['pool'] == pool)]
        need(rows,'S06_OWNED_CLAIM_REQUIRED')
        return rows[-1]

    def claim_operation(self,owner,classes,pool,op,**fields):
        claim = self.claim(owner,classes,pool)
        operation = dict(op=op,fee=self.plan['offered_fee_atoms'],claim=claim['claim'],**fields)
        if op == 'request':operation['units'] = claim['units']
        if op == 'move':operation['units'] = max(1,claim['units']//2)
        return operation

    def lineage_claim(self,producer,consumer,claim_class,pool,op,claims,allow_multiple=False):
        root = base.ROOT
        outputs = read(root/'results'/f'{producer}-prepare.json')['response']['staking']['outputs']
        if allow_multiple:
            need(isinstance(outputs,list) and outputs
                 and all(isinstance(value,str) and re.fullmatch(r'[0-9a-f]{64}',value) for value in outputs)
                 and len(outputs) == len(set(outputs)), 'S06_EXACT_ORIGINAL_EXIT_LINEAGE_OUTPUT')
            claims = [row for row in claims if row['claim'] in outputs
                      and row['class'] == claim_class and row['pool'] == pool]
        else:
            need(len(outputs) == 1 and isinstance(outputs[0],str), 'S06_EXACT_ORIGINAL_EXIT_LINEAGE_OUTPUT')
            claims = [row for row in claims if row['claim'] == outputs[0]]
        need(len(claims) == 1 and claims[0]['class'] == claim_class and claims[0]['pool'] == pool,
             'S06_EXACT_ORIGINAL_EXIT_LINEAGE_METADATA')
        retained = root/'requests'/f'{consumer}-prepare.json'
        if retained.exists():
            need(read(retained)['operation'] == dict(op=op,fee=self.plan['offered_fee_atoms'],claim=claims[0]['claim']),
                 'S06_RETAINED_ORIGINAL_EXIT_LINEAGE')
        return claims[0]

    def check_effective_entry(self,snapshot,source,pool):
        entry = next(e for e in snapshot['entries'] if e['source'] == source)
        quote = entry['result']['quote']; amount = entry['principal']
        need(quote is not None,'S06_POSITIVE_EFFECTIVE_ENTRY_REQUIRED')
        units = amount*quote['supply']//quote['backing']
        cost = (quote['backing']*units+quote['supply']-1)//quote['supply']
        need(units > 0 and quote['shares'] == units and quote['cost'] == cost
             and quote['residual'] == amount-cost,'S06_ACTUAL_E_PRINCIPAL_SHARES_COST_RESIDUAL')
        h = next(r for r in snapshot['epoch_funding'] if r['height'] == entry['result']['height']-2)
        old_quote = next(a for a in h['allocations'] if a['pool'] == pool)
        need(quote['backing']*old_quote['quote_supply'] > old_quote['quote_backing']*quote['supply'],
             'S06_ACTUAL_H_TO_E_PRICE_DRIFT_NOT_H_QUOTE')
        return entry

    def boundary(self,after):
        height = after
        need(type(height) is int and 0 < height <= 4095,'S06_FINITE_FINANCIAL_CUT')
        effective = ((height+EPOCH_BLOCKS-1)//EPOCH_BLOCKS)*EPOCH_BLOCKS+2
        need(effective+1 <= 4096,'S06_EPOCH_HEADROOM')
        self.until(self.height,lambda value:value >= effective+1,'S06_ACTUAL_E_BOUNDARY',seconds=self.plan['controller_seconds'])
        self.history(effective+1)
        return effective

    def readiness_gate(self,label,deadline=None):
        need(isinstance(label,str) and re.fullmatch(r'[a-z0-9-]+',label) is not None,'S06_READINESS_GATE_LABEL')
        path = base.ROOT/'results'/f'readiness-gate-{label}.json'
        if not path.exists():
            limit = min(self.capture.deadline_ns,time.monotonic_ns()+7200*10**9)
            save(path,dict(schema='cec-dpos-s06-readiness-gate-v1',label=label,deadline_ns=limit))
        gate = read(path)
        need(gate.get('schema') == 'cec-dpos-s06-readiness-gate-v1' and gate.get('label') == label
             and type(gate.get('deadline_ns')) is int,'S06_READINESS_GATE_RECORD')
        need(time.monotonic_ns() < gate['deadline_ns'] <= self.capture.deadline_ns,'S06_ORIGINAL_READINESS_PARENT_EXPIRED')
        if deadline is not None:
            need(abs(deadline-gate['deadline_ns']/10**9) < .000001,'S06_UNCHANGED_NATIVE_READY_DEADLINE')
        # Completion records carry the gate as well as the cut, so a crash
        # between release and callback return cannot reset the two-cut budget.
        completed = [read(p)['pin']['transition_id_hex'] for p in (base.ROOT/'results').glob('handover-*.json')
                     if re.fullmatch(r'handover-[0-9]+',p.stem) and read(p).get('gate_label') == label]
        need(len(set(completed)) == len(completed) <= 2,'S06_READINESS_GATE_RECORD')
        return {**gate,'completed':completed}

    def pinned_transition(self,value):
        # This view is authenticated by the local control endpoint; every live
        # signer independently verifies its bytes against committed history.
        raw = base64.b64decode(value['transition_b64'],validate=True)
        prefix = b'CEC-HANDOVER-TRANSITION-v2\0'
        need(len(raw) == len(prefix)+96+2*(40+4*40)+32 and raw.startswith(prefix),'S06_CANONICAL_PIN')
        digest = base.hashlib.sha256(b'CEC-HANDOVER-ID-v2\0'+len(raw).to_bytes(8,'little')+raw).hexdigest()
        need(digest == value['transition_id_hex'],'S06_PIN_ID')
        offset = len(prefix)+96
        for side in ('old','target'):
            tag = raw[offset:offset+40]; offset += 40
            need(tag.hex() == value[side+'_authority_hex'],'S06_PIN_AUTHORITY')
            members = []
            for signer in range(4):
                key = raw[offset:offset+32].hex(); power = int.from_bytes(raw[offset+32:offset+40],'little'); offset += 40
                need(self.nodes[signer]['cec_public_key_hex'] == key,'S06_PIN_STABLE_SIGNER_SLOT')
                members.append(dict(signer=signer,key_hex=key,power=power))
            need(value[side+'_members'] == members
                 and value[side+'_signers'] == [row['signer'] for row in members if row['power'] > 0],
                 'S06_PIN_ALL_MATCHING_MEMBERS')
        target_height = int.from_bytes(bytes.fromhex(value['target_authority_hex'])[:8],'little')
        need(2 < target_height <= 4095 and (target_height-2)%EPOCH_BLOCKS == 0,'S06_PIN_TARGET_EPOCH')
        # writer::financial_reference uses target effective_height - 1.
        return {key:value[key] for key in ('transition_b64','transition_id_hex','old_authority_hex',
            'target_authority_hex','old_members','target_members','old_signers','target_signers')} | dict(
                reference_height=target_height-1,target_epoch=(target_height-2)//EPOCH_BLOCKS)

    def handover(self,gate_label,deadline=None):
        gate = self.readiness_gate(gate_label,deadline)
        # Bound all control/history/assembly work by the ORIGINAL gate parent.
        controller_parent = self.capture.deadline_ns
        self.capture.deadline_ns = min(controller_parent,gate['deadline_ns'])
        try:
            while True:
                gate = self.readiness_gate(gate_label,deadline)
                available = [n for n in self.nodes if n['cec_public_key_hex'] in self.financial_members]
                states = [(n,self.fee_control(n,'status')) for n in available]
                pins = {(row['pending_transition_b64'],row['pending_transition_id_hex'])
                        for _,row in states if row.get('pending_transition_b64') is not None}
                need(len(pins) <= 1,'S06_CONFLICTING_PENDING_TRANSITIONS')
                local = []
                for path in (base.ROOT/'results').glob('handover-pending-*.json'):
                    pin = self.pinned_transition(read(path))
                    if not (base.ROOT/'results'/f"handover-{pin['target_epoch']}.json").exists():local.append(pin)
                need(len(local) <= 1,'S06_CONFLICTING_LOCAL_PENDING_TRANSITIONS')
                known = [row for n,row in states if n['cec_public_key_hex'] in self.financial_members]
                authorities = {row['effective_authority_hex'] for row in known}
                ready = bool(known) and len(authorities) == 1 and all(
                    row['financial_ready'] and row['financial_authority_hex'] == row['effective_authority_hex'] for row in known)
                window = deadline is None or self.dispatch_window(states)
                if ready and not pins and not local and window:return
                # Preload before a new cut, then resample live state. After a
                # completed cut, return immediately without another preload.
                if getattr(self,'handover_assembler_path',None) is not None and self.handover_pair is None:
                    self.handover_pair = HandoverAssembler(self)
                    continue
                # Scheduling only, never a lease or replacement for the SDK's
                # fresh post-hook authorization and every live writer check.
                # Finish a pending cut unchanged before waiting for a window.
                if deadline is not None and not pins and not local and not window:
                    time.sleep(.1)
                    continue
                need(len(gate['completed']) < 2,'S06_READINESS_TWO_CUTS_EXHAUSTED')
                if pins:
                    encoded,identifier = next(iter(pins))
                    views = [self.fee_control(n,'transition') for n,row in states
                             if row.get('pending_transition_b64') == encoded]
                    need(views and all(v['transition_b64'] == encoded and v['transition_id_hex'] == identifier for v in views),
                         'S06_PENDING_PIN_CHANGED')
                    pin = self.pinned_transition(views[0])
                    need(not local or local[0] == pin,'S06_PENDING_PIN_CHANGED')
                elif local:pin = local[0]
                else:
                    # Select once only after reconciling every old participant.
                    pin = self.pinned_transition(self.fee_control(self.nodes[1],'transition'))
                old = [self.nodes[i] for i in pin['old_signers']]
                target = [self.nodes[i] for i in pin['target_signers']]
                need({n['cec_public_key_hex'] for n in old} == self.financial_members,'S06_PIN_OLD_FINANCIAL_MEMBERS')
                need(all(self.nodes.index(n) in self.active_indices for n in old+target),'S06_NEVER_RESTART_RETIRED_OPERATOR')
                # Freeze the exact selection durably before the first seal.
                exact(base.ROOT/'results'/f"handover-pending-{pin['target_epoch']}.json",base.encoded(pin))
                try:record = {**self.complete_handover(pin,old,target),'gate_label':gate_label}
                finally:
                    if getattr(self,'handover_pair',None) is not None:
                        self.handover_pair.close(); self.handover_pair = None
                result = base.ROOT/'results'/f"handover-{pin['target_epoch']}.json"
                exact(result,base.encoded(record))
                self.financial_members = {n['cec_public_key_hex'] for n in target}
                # Release success is distinct from readiness at a newer target.
                # Reconcile an overtaken cut unchanged, then select catch-up.
        finally:
            if getattr(self,'handover_pair',None) is not None:
                self.handover_pair.close(); self.handover_pair = None
            self.capture.deadline_ns = controller_parent

    def dispatch_window(self,states):
        tags = {row['effective_authority_hex'] for _,row in states}
        if len(tags) != 1:return False
        tag = bytes.fromhex(next(iter(tags)))
        need(len(tag) == 40,'S06_DISPATCH_AUTHORITY_TAG')
        effective = int.from_bytes(tag[:8],'little')
        need(0 < effective <= 4095 and tag[8:] != bytes(32),'S06_DISPATCH_AUTHORITY_TAG')
        heights = [self.api(self.nodes.index(node),'get_health')['height'] for node,_ in states]
        need(heights and all(type(h) is int and 0 < h <= 4096 for h in heights),
             'S06_DISPATCH_NATIVE_HEIGHT')
        # Financial authority is selected for the next native height. With the
        # preloaded helper, observe a fresh E-1 transition rather than entering
        # near that block's end. These local samples schedule work only; they
        # never certify readiness or replace any live authorization check.
        height = max(heights)
        if getattr(self,'handover_assembler_path',None) is None:return height <= effective
        now = time.monotonic_ns()
        previous = getattr(self,'dispatch_height_observation',None)
        self.dispatch_height_observation = (height,now)
        if previous is not None and previous[0]+1 == height and 0 <= now-previous[1] <= 10**9:
            self.dispatch_window_observation = (height,now+10**9)
        opened = getattr(self,'dispatch_window_observation',None)
        return height == effective-1 and opened is not None and opened[0] == height and now <= opened[1]

    def fee_assemble(self,request):
        pair = getattr(self,'handover_pair',None)
        if pair is None:return super().fee_assemble(request)
        serial = 0
        while (base.ROOT/f'fee-assemble-{serial}-input.json').exists():serial += 1
        source = base.ROOT/f'fee-assemble-{serial}-input.json'
        target = base.ROOT/f'fee-assemble-{serial}-output.json'
        save(source,request)
        began = time.monotonic()
        result = pair.assemble(request)
        save(target,result)
        save(pair.folder/f"{request['operation']}-timing.json",dict(seconds=time.monotonic()-began,
            input=source.name,output=target.name))
        return result

    def complete_handover(self,pin,old,target):
        exercise_subset = len(old) == 4 and len(target) == 3
        # Use the least-powered target for the retained-state reopen check.
        target = sorted(target,key=lambda n:pin['target_members'][self.nodes.index(n)]['power'],reverse=True)
        if exercise_subset:
            powers = [pin['target_members'][self.nodes.index(n)]['power'] for n in target]
            need(powers[-1]*3 < sum(powers),'S06_LOW_POWER_REOPEN_KEEPS_NATIVE_QUORUM')
        stage = base.ROOT/'results'/f"handover-stage-{pin['target_epoch']}"
        self.fee_height = pin['reference_height']
        # Manifest/completion assembly consumes signed reports and ACKs, not
        # checkpoint history. Live writers authenticate the committed reference.
        # Keep canonical capture in normal owner/snapshot steps and final audit.
        manifest_path = stage.with_name(stage.name+'-manifest.json')
        if manifest_path.exists():
            # Reconcile a retained partial cut through its original one-shot
            # path. Never replace its already signed manifest to fill a pair.
            if getattr(self,'handover_pair',None) is not None:
                self.handover_pair.close(); self.handover_pair = None
            saved = read(manifest_path); manifest,before = saved['manifest'],saved['before']
        else:
            reports = [self.fee_control(node,'seal_transition',transition_b64=pin['transition_b64'])['report_b64'] for node in old[:-1]]
            before = self.height() if exercise_subset else None
            if exercise_subset:
                self.until(self.height,lambda h:h>before,'S06_NATIVE_PROGRESS_WITHHELD_OLD_REPORT',seconds=120)
                need(all(not self.fee_control(node,'status')['financial_ready'] for node in target),'S06_FINANCIAL_CLOSED_WITHOUT_ALL_OLD')
            reports.append(self.fee_control(old[-1],'seal_transition',transition_b64=pin['transition_b64'])['report_b64'])
            manifest = self.fee_assemble(dict(operation='manifest',reports_hex=[base64.b64decode(raw,validate=True).hex() for raw in reports]))
            save(manifest_path,dict(manifest=manifest,before=before))
        for side in ('old','target'):
            need(manifest[side+'_members'] == [dict(cec_key_hex=r['key_hex'],power=r['power']) for r in pin[side+'_members']],
                 'S06_EXACT_PINNED_MANIFEST')
            tag = manifest[side+'_authority']
            expected = bytes.fromhex(pin[side+'_authority_hex'])
            need(tag['effective_height'] == int.from_bytes(expected[:8],'little')
                 and bytes(tag['identity']).hex() == expected[8:].hex(),'S06_EXACT_PINNED_AUTHORITY')
        acks_path = stage.with_name(stage.name+'-acks.json')
        if acks_path.exists():
            saved = read(acks_path); acks,before_ack = saved['acks'],saved['before_ack']
        else:
            acks = []
            for node in target:
                digest = self.fee_upload(node,'manifest',bytes.fromhex(manifest['manifest_hex']))
                acks.append(self.fee_control(node,'install',sha256_hex=digest)['ack_b64'])
            before_ack = self.height() if exercise_subset else None
            save(acks_path,dict(acks=acks,before_ack=before_ack))
        completion_path = stage.with_name(stage.name+'-completion.json')
        if exercise_subset and not completion_path.exists():
            withheld = acks[-1]
            self.until(self.height,lambda h:h>before_ack,'S06_NATIVE_PROGRESS_WITHHELD_TARGET_ACK',seconds=120)
            need(all(not self.fee_control(node,'status')['financial_ready'] for node in target),'S06_FINANCIAL_CLOSED_WITHOUT_ALL_TARGET_ACKS')
            participant = target[-1]
            # Reopen exactly this retained low-power participant, never slot 0.
            need(self.nodes.index(participant) != 0,'S06_NEVER_RESTART_RETIRED_OPERATOR')
            with self.run.lock():
                processes = self.run.processes()
                engine = self.run.latest(processes,participant['operator_id'],'engine')
                before_key = self.run.native_preflight(participant)
                for kind in ('engine','node'):
                    record = self.run.latest(processes,participant['operator_id'],kind)
                    need(record is not None and self.run.check_process(record),'S06_OWNED_ACK_PARTICIPANT')
                    self.run.terminate(record); self.run.save_processes(processes)
                self.run.guard_stopped(engine); self.run.save_processes(processes)
                need(before_key['key_sha256'] == self.run.native_preflight(participant)['key_sha256'],'S06_ORIGINAL_ACK_SIGNING_HISTORY')
            self.start_native()
            digest = self.fee_upload(participant,'manifest',bytes.fromhex(manifest['manifest_hex']))
            need(self.fee_control(participant,'install',sha256_hex=digest)['ack_b64'] == withheld,'S06_EXACT_DURABLE_TARGET_ACK')
        if completion_path.exists():complete = read(completion_path)
        else:
            complete = self.fee_assemble(dict(operation='completion',manifest_hex=manifest['manifest_hex'],acks_hex=[base64.b64decode(raw,validate=True).hex() for raw in acks]))
            save(completion_path,complete)
        for node in target:
            digest = self.fee_upload(node,'completion',bytes.fromhex(complete['completion_hex']))
            self.fee_control(node,'release',sha256_hex=digest)
        # Overtaking does not invalidate this exact cut's successful release.
        released = [self.fee_control(node,'status') for node in target]
        need(all(row['financial_authority_hex'] == pin['target_authority_hex'] for row in released),'S06_PINNED_TARGET_RELEASED')
        return dict(pin=pin,manifest=manifest,completion=complete,target_epoch=pin['target_epoch'],
            withheld_old_report_native_before=before,withheld_target_ack_native_before=before_ack,
            exact_reopened_ack=exercise_subset,after=self.height(),target_members=len(target),
            pinned_release_success=True,current_ready=all(row['financial_ready'] and
                row['effective_authority_hex'] == pin['target_authority_hex'] for row in released))

    def subset_witness(self,removal,held):
        root = base.ROOT
        path = root/'results/subset-handover-witness.json'
        def records():
            rows = [(p,read(p)) for p in (root/'results').glob('handover-*.json')
                    if re.fullmatch(r'handover-[0-9]+',p.stem) and read(p).get('gate_label') == 'post-removal']
            return sorted(rows,key=lambda pair:pair[1]['pin']['target_epoch'])
        rows = records()
        if not path.exists():
            if rows and rows[-1][1].get('current_ready') is True:
                # The earlier controller could reach this actual dispatch only
                # AFTER its post-removal call returned successfully.
                need((root/'results/readiness-gate-transfer-held-before-removal.json').is_file(),
                     'S06_RETAINED_SUBSET_CALL_RETURNED')
            else:
                self.handover('post-removal')
                rows = records()
        need(0 < len(rows) <= 2 and rows[-1][1].get('current_ready') is True
             and all(row.get('pinned_release_success') is True for _,row in rows),
             'S06_COMPLETED_SUBSET_WITNESS')
        subset = [row for _,row in rows if len(row['pin']['old_signers']) == 4
                  and row['pin']['target_signers'] == [1,2,3]]
        need(len(subset) == 1 and subset[0]['exact_reopened_ack'] is True
             and 0 < subset[0]['withheld_old_report_native_before']
                 < subset[0]['withheld_target_ack_native_before'] < subset[0]['after'],
             'S06_NATIVE_PROGRESS_EXACT_SUBSET_ACK')
        need(all(self.pinned_transition(row['pin']) == row['pin'] for _,row in rows),
             'S06_CANONICAL_SUBSET_WITNESS_PINS')
        value = dict(schema='cec-dpos-s06-subset-witness-v1',effective_height=removal,
            candidate_sha256=held['candidate']['candidate_sha256'],
            reservation_sha256=sha(root/'results/outstanding-financial-before-subset.json'),
            operator_exit_confirmation_sha256=sha(root/'results/alice-full-self-exit-confirmed.json'),
            cuts=[dict(path=p.name,sha256=sha(p)) for p,_ in rows],
            scope='Completed historical subset witness; actual dispatch still requires fresh readiness')
        exact(path,base.encoded(value))

    def transfer_gate(self,label):
        root = base.ROOT
        original = 'transfer-'+label
        if label == 'exact-redeemed-note-onward' and getattr(self,'completion_stage',None) in ('tail-continuation','tail-read-admission'):
            value = self.completion_component_budget
            stage = self.completion_stage
            selection = root/'results'/f'completion-{stage}.json'
            need(value == read(selection)
                 and all(sha(root/name) == digest for name,digest in value['bindings'].items()),
                 'S06_PAYOUT_ORIGINAL_BINDINGS')
            # The consumed original two-cut gate remains immutable. This is one
            # explicitly selected continuation of that approval and outbox;
            # the owner must query it before scheduling ContinueOriginal.
            gate = original+'-'+stage
            seconds = 1400 if stage == 'tail-read-admission' else 1200
            deadline = min(self.capture.deadline_ns,value['issued_ns']+seconds*10**9)
            need(time.monotonic_ns() < deadline,'S06_PAYOUT_CONTINUATION_EXPIRED')
            marker = root/'results'/f'payout-{stage}-started.json'
            need(not os.path.lexists(marker),'S06_PAYOUT_CONTINUATION_ALREADY_USED')
            exact(root/'results'/f'readiness-gate-{gate}.json',base.encoded(dict(
                schema='cec-dpos-s06-readiness-gate-v1',label=gate,deadline_ns=deadline)))
            save(marker,dict(schema='cec-dpos-s06-payout-continuation-started-v1',
                selection_sha256=sha(selection),gate_label=gate,deadline_ns=deadline,
                original_gate_sha256=sha(root/'results'/f'readiness-gate-{original}.json')))
            return gate
        if label == 'retain-exact-redemption-fee' and getattr(self,'fee_continuation',False):
            # A separately approved prospective window never edits the expired
            # original gate or the retained approval. It covers startup as well
            # as this exact continuation. Post-expiry work requires the separate
            # one-use controller allowance; old windows are never rewritten.
            component = getattr(self,'fee_component_budget',None)
            prior_selection = root/'results/fee-transfer-continuation.json'
            selection = root/'results/fee-transfer-measured-continuation.json'
            measured = selection.exists()
            if not measured:selection = prior_selection
            if component is not None:
                selection = root/'results/fee-transfer-batch-continuation.json'
                measured = False
            value = read(selection)
            need(component is None or value == component,'S06_FEE_COMPONENT_SELECTION_CHANGED')
            bindings = ('runtime.json','native/manifest.json','provider-plan',
                'requests/retain-exact-redemption-fee.json',
                'requests/retain-exact-redemption-fee-approval.json',
                'results/readiness-gate-transfer-retain-exact-redemption-fee.json')
            schema = 'cec-dpos-s06-fee-measured-continuation-v1' if measured else 'cec-dpos-s06-fee-continuation-v1'
            if component is not None:schema = 'cec-dpos-s06-fee-batch-continuation-v1'
            need(value.get('schema') == schema
                 and value.get('root') == str(root) and value.get('label') == label
                 and set(value.get('bindings',{})) == set(bindings)
                 and all(value['bindings'][name] == sha(root/name) for name in bindings),
                 'S06_EXACT_FEE_CONTINUATION_BINDINGS')
            correction = self.controller_correction or {}
            need(value.get('provider_daemon_build_id') is not None
                 and value['provider_daemon_build_id'] == correction.get('provider_daemon_build_id')
                 and value.get('owner_build_id') is not None
                 and value.get('owner_build_id') == self.owner_build
                 and value.get('provider_daemon_selection_sha256') is not None
                 and value.get('provider_daemon_selection_sha256') == correction.get('provider_daemon_selection_sha256'),
                 'S06_EXACT_FEE_CONTINUATION_ROLES')
            old = read(root/bindings[-1])
            issued,deadline = value.get('issued_ns'),value.get('deadline_ns')
            if measured:
                # One separately authorized component window keeps both earlier
                # decisions intact. It is not a refill or a new payment attempt.
                prior_started = root/'results/fee-transfer-continuation-started.json'
                need(prior_selection.is_file() and prior_started.is_file()
                     and value.get('previous_selection_sha256') == sha(prior_selection)
                     and value.get('previous_started_sha256') == sha(prior_started),
                     'S06_MEASURED_FEE_PRIOR_RECORDS')
                prior = read(prior_selection)
                need(prior.get('schema') == 'cec-dpos-s06-fee-continuation-v1'
                     and all(prior.get(key) == value.get(key) for key in
                         ('root','label','bindings','original_global_deadline_ns'))
                     and type(issued) is int and type(prior.get('issued_ns')) is int
                     and type(prior.get('deadline_ns')) is int
                     and type(old.get('deadline_ns')) is int
                     and old['deadline_ns'] <= prior['issued_ns'] < prior['deadline_ns'] <= issued
                     and prior['deadline_ns']-prior['issued_ns'] <= 3600*10**9
                     and read(prior_started) == dict(schema='cec-dpos-s06-fee-continuation-started-v1',
                         selection_sha256=sha(prior_selection),gate_label=original+'-provider-correction',
                         deadline_ns=prior['deadline_ns']),
                     'S06_MEASURED_FEE_PRIOR_WINDOW')
            need(old.get('schema') == 'cec-dpos-s06-readiness-gate-v1' and old.get('label') == original
                 and type(issued) is int and type(deadline) is int
                 and type(old.get('deadline_ns')) is int
                 and old['deadline_ns'] <= issued <= time.monotonic_ns() < deadline
                 and 0 < deadline-issued <= (840 if component is not None else 900 if measured else 3600)*10**9
                 and value.get('original_global_deadline_ns') == self.original_global_deadline_ns
                 and deadline <= (self.capture.deadline_ns if component is not None else self.original_global_deadline_ns),
                 'S06_FEE_CONTINUATION_BOUNDED_WINDOW')
            continued = original+('-measured-continuation' if measured else '-provider-correction')
            started = 'fee-transfer-measured-continuation-started.json' if measured else 'fee-transfer-continuation-started.json'
            if component is not None:
                continued = original+'-batch-continuation'
                started = 'fee-transfer-batch-continuation-started.json'
            exact(root/'results'/started,base.encoded(dict(
                schema='cec-dpos-s06-fee-continuation-started-v1',
                selection_sha256=sha(selection),gate_label=continued,deadline_ns=deadline)))
            exact(root/'results'/f'readiness-gate-{continued}.json',base.encoded(dict(
                schema='cec-dpos-s06-readiness-gate-v1',label=continued,deadline_ns=deadline)))
            self.readiness_gate(continued,deadline/10**9)
            return continued
        if label != 'held-before-removal':return original
        first_selection = root/'results/original-transfer-continuation.json'
        first_started = root/'results/original-transfer-continuation-started.json'
        final_selection = root/'results/original-transfer-final-continuation.json'
        final_started = root/'results/original-transfer-final-continuation-started.json'
        need((not first_started.exists() or first_selection.is_file())
             and (not final_started.exists() or final_selection.is_file()),
             'S06_ORIGINAL_CONTINUATION_SELECTION_MISSING')
        final = final_selection.exists()
        selection = final_selection if final else first_selection
        if not selection.exists():return original
        value = read(selection)
        schema = 'cec-dpos-s06-original-transfer-final-continuation-v1' if final else 'cec-dpos-s06-original-transfer-continuation-v1'
        need(value.get('schema') == schema and value.get('label') == label
             and value.get('root') == str(root)
             and value.get('runtime_sha256') == sha(root/'runtime.json')
             and value.get('native_manifest_sha256') == sha(root/'native/manifest.json'),
             'S06_EXACT_ORIGINAL_CONTINUATION_SELECTION')
        bindings = ('requests/held-before-removal.json','requests/held-before-removal-approval.json',
            'results/held-before-removal-prepared.json','results/outstanding-financial-before-subset.json',
            'results/held-before-exit-submit.json','results/readiness-gate-transfer-held-before-removal.json')
        need(set(value['bindings']) == set(bindings)
             and all(value['bindings'][name] == sha(root/name) for name in bindings),
             'S06_UNCHANGED_ORIGINAL_CONTINUATION_BYTES')
        gate = self.readiness_gate(original)
        need(type(value['deadline_ns']) is int and value['deadline_ns'] == gate['deadline_ns'],
             'S06_ORIGINAL_CONTINUATION_DEADLINE')
        if final:
            # SECOND and FINAL explicit selection. Retain the first attempt's
            # UNKNOWN history and all old cuts; this never replenishes a gate.
            need(first_selection.is_file() and first_started.is_file()
                 and value.get('first_selection_sha256') == sha(first_selection)
                 and value.get('first_started_sha256') == sha(first_started),
                 'S06_FINAL_CONTINUATION_PRIOR_ATTEMPT')
            prior = read(first_selection)
            need(prior.get('schema') == 'cec-dpos-s06-original-transfer-continuation-v1'
                 and all(prior.get(key) == value.get(key) for key in
                     ('label','root','runtime_sha256','native_manifest_sha256','bindings','deadline_ns'))
                 and read(first_started) == dict(schema='cec-dpos-s06-original-transfer-continuation-started-v1',
                     selection_sha256=sha(first_selection),gate_label=original+'-continuation',deadline_ns=gate['deadline_ns']),
                 'S06_FINAL_CONTINUATION_PRIOR_ATTEMPT')
        continued = original+('-final-continuation' if final else '-continuation')
        exact(root/'results'/f'readiness-gate-{continued}.json',base.encoded(dict(
            schema='cec-dpos-s06-readiness-gate-v1',label=continued,deadline_ns=gate['deadline_ns'])))
        started = root/'results'/('original-transfer-final-continuation-started.json' if final
                               else 'original-transfer-continuation-started.json')
        need(not started.exists(),'S06_ORIGINAL_CONTINUATION_ALREADY_STARTED_QUERY_ORIGINAL')
        save(started,dict(schema=('cec-dpos-s06-original-transfer-final-continuation-started-v1' if final
                                else 'cec-dpos-s06-original-transfer-continuation-started-v1'),
            selection_sha256=sha(selection),gate_label=continued,deadline_ns=gate['deadline_ns']))
        return continued

    def prepare_held_transfer(self):
        root = base.ROOT
        label = 'held-before-removal'
        path = root/'requests'/f'{label}.json'
        reservation = root/'results/outstanding-financial-before-subset.json'
        need(reservation.exists() or not (root/'requests/alice-full-self-exit-submit.json').exists(),
             'S06_RESERVE_BEFORE_FIRST_EXIT_SUBMIT')
        need(self.plan['offered_fee_atoms'] == 1,'S06_HELD_ORDINARY_FEE_ONE')
        exact(path,base.encoded(dict(schema='cec-dpos-s06-transfer-v1',label=label,owner=1,recipient=2,
            amount=1,fee=1,required_input=None)))
        prepared = root/'results'/f'{label}-prepared.json'
        if not prepared.exists():self.step('transfer-prepare',CEC_DPOS_S06_REQUEST=str(path))
        candidate = read(prepared)
        need(candidate.get('schema') == 'cec-dpos-s06-prepared-ordinary-v1'
             and candidate.get('dispatch') == 'WITHHELD_BEFORE_TCP'
             and candidate['amount'] == candidate['fee'] == 1,'S06_EXACT_PREPARED_ORDINARY')
        raw = base64.b64decode(candidate['candidate_b64'],validate=True)
        need(base.hashlib.sha256(raw).hexdigest() == candidate['candidate_sha256'],'S06_HELD_EXACT_CANDIDATE')
        if reservation.exists():
            retained = read(reservation)
            need(retained['candidate'] == candidate and retained['height'] <= self.height(),
                 'S06_RETAINED_OUTSTANDING_EXACT_CANDIDATE')
            return retained
        snapshot = self.snapshot('held-reserve-before-removal')
        need(len(snapshot['power']) == 4,'S06_OLD_RESERVATION_BEFORE_REMOVAL')
        # Keep expensive historical/private inspection before the live gate.
        self.handover('reserve-'+label)
        reserved = self.api(1,'reserve_payment',payment_b64=candidate['candidate_b64'])
        need(reserved.get('status') == 'RESERVED_NOT_PUBLISHED' and reserved.get('reserve_b64'),
             'S06_REAL_OUTSTANDING_OLD_RESERVATION')
        retained = dict(candidate=candidate,reservation=reserved,height=self.height(),
                        prepared_sha256=sha(prepared),label=label)
        save(reservation,retained)
        return retained

    def transfer(self,label,owner,recipient,amount,required_input=None):
        root = base.ROOT
        path = root/'requests'/f'{label}.json'
        exact(path,base.encoded(dict(schema='cec-dpos-s06-transfer-v1',label=label,owner=owner,recipient=recipient,
            amount=amount,fee=self.plan['offered_fee_atoms'],required_input=required_input)))
        prior = root/'results'/f'{label}.json'
        intake = root/f's06-{label}-received-owner-{recipient}-snapshot.json'
        if prior.exists() and intake.exists() and (root/'results'/f'{label}-inputs.json').exists():
            record = read(prior)
            need(record['amount'] == amount and record['fee'] == self.plan['offered_fee_atoms']
                 and read(intake)['owner'] == DEVICE_NAMES[recipient]
                 and (required_input is None or read(root/'results'/f'{label}-inputs.json')['inputs'] == [required_input])
                 and any(row['origin'] == record['transaction'] and row['asset'] == '00'*32
                     and int(row['amount']) == amount for row in read(intake)['notes']),'S06_RETAINED_TRANSFER_INTAKE')
            return record['transaction']
        if prior.exists() and not (root/'results'/f'{label}-inputs.json').exists():
            # The original transaction already reached the checkpoint query.
            # Recover its public input export without an owner actor, readiness
            # handover or any financial continuation.
            self.step('transfer-export-completed',CEC_DPOS_S06_REQUEST=str(path))
        elif not prior.exists():
            self.step('transfer',native_ready_gate=self.transfer_gate(label),CEC_DPOS_S06_REQUEST=str(path))
        tx = read(root/'results'/f'{label}.json')['transaction']
        def included():
            row = self.api(1,'get_payment_status',tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        at = self.until(included,lambda h:h is not None,'S06_TRANSFER_NATIVE_INCLUSION',seconds=240)
        self.until(self.height,lambda h:h>at,'S06_TRANSFER_SIGNED_FOLLOW_ON',seconds=240)
        self.snapshot(label+'-received',owners=(owner,recipient))
        inputs = read(root/'results'/f'{label}-inputs.json')
        need(required_input is None or inputs['inputs'] == [required_input],'S06_EXACT_PAYOUT_INPUT')
        return tx

    def restore_sandbox(self,argv):
        root = base.ROOT
        args = ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc','--unshare-user','--die-with-parent',
                '--tmpfs','/tmp','--perms','0700','--tmpfs',str(base.MAIN/'.local'),
                '--perms','0700','--tmpfs',str(C/'.local')]
        directories = {base.MAIN/'.local',C/'.local'}
        def directory(path):
            if path in directories or path == Path('/'):return
            directory(path.parent); args.extend(['--perms','0700','--dir',str(path)]); directories.add(path)
        def mount(path,writable=False):
            need(path.is_absolute() and path.exists() and not path.is_symlink() and path.resolve() == path,'S06_RESTORE_EXACT_INPUT')
            directory(path.parent); args.extend(['--bind' if writable else '--ro-bind',str(path),str(path)])
            if path.is_dir():directories.add(path)
        for role in self.roles.values():mount(Path(role['path']))
        for name in ('runtime.json','clock','original-owner-offline.json','saved-recovery/bob-original-kit','saved-recovery/bob-original-card.json',
                     'native/manifest.json','native/engine-genesis.json','native/pndr-local-authorization.json','native/profile'):
            mount(root/name)
        mount(root/'restored',True)
        for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config'):
            mount(root/'q'/name,name == 'c.sock')
        for name in ('sa','sb','ra','rb'):mount(root/'q'/name/'m.sock',True)
        return args+list(map(str,argv))

    def finish_restore_checks(self):
        root = base.ROOT
        need((root/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n',
             'S06_ORIGINAL_KIT_REOPENED')
        routing = read(root/'original-owner-offline.json')
        owner = read(root/'restored/bob/owner-paths.json')
        need(routing['kit_sha256'] == sha(root/'saved-recovery/bob-original-kit')
             and routing['card_sha256'] == sha(root/'saved-recovery/bob-original-card.json')
             and owner['status'] == 'ORIGINAL_KIT_RESTORED' and owner['disk_reopened'] is True,
             'S06_ORIGINAL_RESTORED_CONTEXT')
        refusal = root/'restored/recovery-stale-writer-refusal.json'
        if not refusal.exists():self.step('recovery-stale-writer-check')
        value = read(refusal)
        need(value['status'] == 'PASS'
             and value['saved_original_header_sha256'] == read(root/'saved-recovery/bob-original-writer-header.saved.json')['sha256']
             and value['saved_original_header_sha256'] == sha(root/'saved-recovery/bob-original-writer-header')
             and value['selected_original_survivor_denied_stale_header'] is True
             and value['request_body_dispatched'] is False and value['new_signature_or_old_wallet_start'] is False,
             'S06_ORIGINAL_STALE_WRITER_REFUSAL')
        checks = list(root.glob('recovery-import-checks-s06-at-*.json'))
        if not checks:
            self.step('recovery-import-checks')
            checks = list(root.glob('recovery-import-checks-s06-at-*.json'))
        need(bool(checks),'S06_RESTORED_IMPORT_CHECK_REQUIRED')
        for path in checks:
            value = read(path)
            height = value['height']
            need(type(height) is int and height >= owner['verified_height']
                 and path.name.startswith(f'recovery-import-checks-s06-at-{height}-')
                 and value['status'] == 'PASS' and value['original_kit_only'] is True
                 and value['healthy_original_pair'] is True and value['disk_reopened'] is True
                 and value['new_financial_approval_or_proof'] is False
                 and value['scope'] == 'authenticated-mixed-liquid-funded-entry-move-exit-history'
                 and isinstance(value['inventory'],dict)
                 and all((root/'history'/f'{kind}-{height+1}.json').is_file() for kind in ('block','commit','replay')),
                 'S06_RESTORED_IMPORT_CHECK')

    def restore(self):
        root = base.ROOT
        if (root/'restored/bob/restore-complete').exists():
            self.finish_restore_checks()
            return
        private_dir(root/'restored')
        probes = [root/name for name in ('w/q','w/q/wallet','w/q/keyring','w/q/recovery-backend','w/q/setup-secrets','w/q/public-pages','history','history-service','results','requests','s06-protected-active-pending-unrealized-move-owner-1-snapshot.json')]
        aliases = [Path('/proc')/str(pid)/'root'/str(path).lstrip('/') for pid in (os.getpid(),self.provider.pid) for path in probes]
        marker = root/'original-owner-offline.json'
        exact(marker,base.encoded(dict(schema='cec-dpos-s06-imported-provider-routing-v1',source='restored/bob/original-inputs',
            kit_sha256=sha(root/'saved-recovery/bob-original-kit'),card_sha256=sha(root/'saved-recovery/bob-original-card.json'))))
        script = 'import os,sys\nfor p in sys.argv[1:]:\n try:f=os.open(p,os.O_RDONLY)\n except (PermissionError,FileNotFoundError):continue\n os.close(f);raise AssertionError(p)\n'
        subprocess.run(self.restore_sandbox(['/usr/bin/python3','-c',script,*probes,*aliases]),check=True,capture_output=True,timeout=30)
        exact(root/'s06-device-denial.json',base.encoded(dict(status='PASS',denied_paths=list(map(str,probes)),process_root_aliases_denied=True)))
        through = self.height(); self.history(through); self.start_recovery_history(through)
        def recover(name):
            deadline = min(self.capture.deadline_ns,time.monotonic_ns()+7200*10**9)
            env = {**os.environ,'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1','CEC_DPOS_S06_ROOT':str(root),
                'CEC_DPOS_S06_PHASE':name,'CEC_DPOS_S06_HEIGHT':str(through),'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
            folder = self.capture.call('s06-'+name,self.restore_sandbox([self.roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']),env,timeout=7200)
            need(b'DPOS_S06_PHASE_PASS' in (folder/'stdout').read_bytes(),'S06_RESTORE_PHASE')
        if not (root/'restored/bob/writer-context').exists():
            recover('recovery-resume-to-fence' if (root/'restored/bob').exists() else 'recovery-restore-to-fence')
        need((root/'restored/bob/writer-context').is_file(),'S06_ACTUAL_RETAINED_FENCE_REQUIRED')
        if not (root/'restored/recovery-guard-refusal.json').exists():recover('recovery-guard-refusal')
        recover('recovery-resume')
        need((root/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n','S06_ORIGINAL_KIT_REOPENED')
        self.capture.stop_one(self.provider); self.provider = None
        self.start_providers()
        self.finish_restore_checks()

    def native_prefix(self):
        root = base.ROOT
        fee = self.plan['offered_fee_atoms']
        if (root/'original-owner-offline.json').exists():
            labels = ('initial','removed-operator','protected-original-exit-unrealized')
            need(all((root/'results'/f'snapshot-{label}-1.json').is_file()
                     and (root/f's06-{label}-owner-1-snapshot.json').is_file() for label in labels),
                 'S06_RETAINED_PRELOSS_SNAPSHOTS_REQUIRED')
            completed = ('alice-topup','bob-deposit','bob-realize-entry','bob-move','alice-adopt',
                         'alice-full-self-exit','alice-realize-entry','independent-inactive-exit')
            if any(next((root/folder).glob('bob-pending-topup*'),None) is not None for folder in ('requests','results')):completed += ('bob-pending-topup',)
            confirmed = {}
            for label in completed:
                result = read(root/'results'/f'{label}-confirmed.json')['response']
                candidate = read(root/'results'/f'{label}-prove-candidate.json')
                need(result.get('status') == 'observed' and result['staking']['height'] > 0
                     and result['staking']['transaction'] == candidate['transaction'],
                     'S06_RETAINED_EXACT_CONFIRMED_OPERATION')
                confirmed[label] = result['staking']
            need((root/'operator-offline.json').is_file()
                 and read(root/'operator-offline.json')['never_restart'] is True
                 and (root/'results/alice-liquid-funding.json').is_file()
                 and (root/'results/held-before-removal.json').is_file(),
                 'S06_RETAINED_NATIVE_PREFIX_COMPLETE')
            initial = self.snapshot('initial')
            alice = read(root/'owners.json')['alice']
            own = next(e for e in initial['entitlements'] if e['owner'] == alice and e['role'] == 0)
            source_pool = own['pool']
            target_pool = next(row['pool_id_hex'] for row in read(self.native_directory/'generated-public.json')['native_genesis_pools'] if row['commission'] == 250000)
            need(target_pool != source_pool,'S06_DISTINCT_REWARD_BEARING_MOVE_DESTINATION')
            removed = self.snapshot('removed-operator')
            need(len(removed['power']) == 3,'S06_GENUINE_FOUR_TO_THREE')
            preloss = self.snapshot('protected-original-exit-unrealized')
            return source_pool,target_pool,removed,preloss,confirmed.get('bob-pending-topup'),confirmed['independent-inactive-exit']
        initial = self.snapshot('initial')
        self.transfer('alice-liquid-funding',0,1,100)
        alice = read(root/'owners.json')['alice']
        # Snapshot role values are Rust enum discriminants (SelfBond=0).
        own = next(e for e in initial['entitlements'] if e['owner'] == alice and e['role'] == 0)
        source_pool = own['pool']
        target_pool = next(row['pool_id_hex'] for row in read(self.native_directory/'generated-public.json')['native_genesis_pools'] if row['commission'] == 250000)
        need(target_pool != source_pool,'S06_DISTINCT_REWARD_BEARING_MOVE_DESTINATION')
        alice_topup = self.settle('alice-topup',0,dict(op='deposit',fee=fee,pool=source_pool,role='self_bond',principal_atoms=5,source='42'*32))
        pending = self.snapshot('selfbond-pending',height=alice_topup['height'])
        before = next(row for row in initial['pools'] if row['pool'] == source_pool)
        waiting = next(row for row in pending['pools'] if row['pool'] == source_pool)
        need(waiting['pending'] == 5*4096 and int(waiting['effective_deposits']) == 0
             and waiting['operator'] == before['operator'] and waiting['delegation'] == before['delegation'],
             'S06_PENDING_SELF_BOND_HAS_NO_SHARES_OR_POWER')
        self.boundary(alice_topup['height'])
        active_selfbond = self.snapshot('selfbond-effective')
        self.check_effective_entry(active_selfbond,'42'*32,source_pool)
        bob_deposit = self.settle('bob-deposit',1,dict(op='deposit',fee=fee,pool=source_pool,role='delegation',principal_atoms=20,source='41'*32))
        pending = self.snapshot('delegation-pending',height=bob_deposit['height'],owners=(0,))
        before = next(row for row in active_selfbond['pools'] if row['pool'] == source_pool)
        waiting = next(row for row in pending['pools'] if row['pool'] == source_pool)
        need(waiting['pending'] == 20*4096 and waiting['effective_deposits'] == before['effective_deposits']
             and waiting['operator'] == before['operator'] and waiting['delegation'] == before['delegation'],
             'S06_PENDING_DELEGATION_HAS_NO_SHARES_OR_REWARDS')
        self.boundary(bob_deposit['height'])
        effective_entry = self.snapshot('delegation-effective')
        bob_entry = self.check_effective_entry(effective_entry,'41'*32,source_pool)
        q = bob_entry['result']['quote']
        self.settle('bob-realize-entry',1,lambda:self.claim_operation(1,[12],source_pool,'realize_entry'))
        realized_id = read(root/'results/bob-realize-entry-prepare.json')['response']['staking']['outputs'][0]
        realized = next(c for c in self.status(1)['claims'] if c['claim'] == realized_id)
        need(realized['units'] == q['shares'],'S06_REALIZATION_RETAINS_IMMUTABLE_E_SHARES')
        bob_move = self.settle('bob-move',1,lambda:self.claim_operation(1,[3],source_pool,'move',destination=target_pool))
        self.settle('alice-realize-entry',0,lambda:self.claim_operation(0,[12],source_pool,'realize_entry'))
        self.settle('alice-adopt',0,dict(op='adopt',fee=fee,entitlement=own['identity']))
        def original_operator_exit():
            adopted = read(root/'results/alice-adopt-prepare.json')['response']['staking']['outputs'][0]
            operator = next(row for row in self.status(0)['claims'] if row['claim'] == adopted)
            return dict(op='request',fee=fee,claim=operator['claim'],units=operator['units'])
        # Authenticate the original Move before the full operator exit,
        # retaining its private result for the original-kit recovery.
        move_effective = self.boundary(bob_move['height'])
        moved = self.snapshot('move-effective-before-removal',owners=(1,))
        need(len(moved['moves']) == 1 and moved['moves'][0]['quote'] is not None
             and moved['moves'][0]['effective_height'] == move_effective
             and moved['moves'][0]['destination'] == target_pool,
             'S06_ORIGINAL_MOVE_EFFECTIVE_BEFORE_OPERATOR_EXIT')
        # All earlier claim operations precede this final proof anchor.
        self.prepare_staking('alice-full-self-exit',0,original_operator_exit)
        held = self.prepare_held_transfer()
        exact(root/'results/held-before-exit-submit.json',base.encoded(dict(
            reservation_sha256=sha(root/'results/outstanding-financial-before-subset.json'),
            candidate_sha256=held['candidate']['candidate_sha256'],reserved_height=held['height'])))
        operator_exit = self.settle('alice-full-self-exit',0,original_operator_exit)
        self.snapshot('protected-active-pending-unrealized-move')
        removal = self.boundary(operator_exit['height'])
        need(held['height'] < removal,'S06_RESERVATION_PREDATES_ACTUAL_REMOVAL')
        self.subset_witness(removal,held)
        transaction = self.transfer('held-before-removal',1,2,1)
        need(transaction == held['candidate']['transaction'],'S06_SAME_HELD_ORDINARY_COMPLETED')
        for owner in (1,2):
            notes = read(root/f's06-held-before-removal-received-owner-{owner}-snapshot.json')['notes']
            need(any(row['origin'] == transaction and row['eligible'] and int(row['amount']) > 0 for row in notes),
                 'S06_HELD_RECIPIENT_AND_CHANGE_SPENDABLE')
        if not (root/'operator-offline.json').exists():self.refund_entry_residuals(0)
        removed = self.snapshot('removed-operator')
        need(len(removed['power']) == 3,'S06_GENUINE_FOUR_TO_THREE')
        self.stop_operator()
        def partial_inactive_exit():
            active = self.claim(1,[3],source_pool)
            need(active['units'] > 1, 'S06_PROPER_PARTIAL_EXIT')
            return dict(op='request',fee=fee,claim=active['claim'],units=active['units']//2)
        independent_exit = self.settle('independent-inactive-exit',1,partial_inactive_exit)
        # Existing accepted or uncertain work retains its original continuation.
        # A new late entry adds no required recovery fact to the already mixed inventory.
        late_deposit = self.settle('bob-pending-topup',1,dict(op='deposit',fee=fee,pool=target_pool,role='delegation',principal_atoms=1,source='43'*32)) if any(next((root/folder).glob('bob-pending-topup*'),None) is not None for folder in ('requests','results')) else None
        preloss = self.snapshot('protected-original-exit-unrealized')
        return source_pool,target_pool,removed,preloss,late_deposit,independent_exit

    def execute_s06(self,cold=False):
        root = base.ROOT
        need(getattr(self,'fee_component_budget',None) is None
             or (getattr(self,'fee_continuation',False) and not cold), 'S06_FEE_COMPONENT_REQUIRES_FEE_MODE')
        success = False
        began = time.monotonic()
        try:
            if (root/'original-owner-offline.json').exists():
                need(all((root/name).is_file() for name in ('create-result.json','setup-result.json',
                     'contacts-result.json','saved-recovery/bob-original-writer-header.saved.json','recovery-kit-check.json')),
                     'S06_LOST_OWNER_SETUP_ALREADY_COMPLETE')
            self.clock(resume=(root/'clock').exists())
            self.start_native()
            self.until(self.height,lambda h:h>=2,'S06_INITIAL_SIGNED_HISTORY',seconds=900)
            self.history(2)
            self.start_recovery_history(2)
            if not (root/'create-result.json').exists(): self.step('create',1)
            self.start_providers()
            if not (root/'setup-result.json').exists():
                self.step('protect',1)
                self.step('recovery-authority-preflight',1)
                self.step('recovery-save-kit',1)
            if not (root/'contacts-result.json').exists(): self.step('contacts',1)
            if not (root/'saved-recovery/bob-original-writer-header.saved.json').exists(): self.step('recovery-save-stale-header',1)
            if not (root/'recovery-kit-check.json').exists(): self.step('recovery-kit-check',1)
            if cold:
                self.snapshot('cold-original')
                self.restore()
                self.step('recovery-reopen')
                save(root/'cold-preflight.json',dict(status='PASS',clock=self.plan['clock'],roles=self.roles,
                    original_kit_checked=True,financial_operations=0,elapsed_seconds=time.monotonic()-began,
                    controller_sha256=sha(Path(__file__)),controller_selection=(dict(path=self.controller_selection.name,sha256=sha(self.controller_selection)) if self.controller_selection else None)))
                success = True
                return
            fee = self.plan['offered_fee_atoms']
            source_pool,target_pool,removed,preloss,late_deposit,independent_exit = self.native_prefix()
            need(len(preloss['exits']) == 1 and preloss['exits'][0]['effective_height'] == independent_exit['height'],'S06_PRELOSS_ACCEPTED_IMMUTABLE_INACTIVE_EXIT')
            if late_deposit is not None:
                late_entry = next(e for e in preloss['entries'] if e['source'] == '43'*32)
                need(late_entry['accepted_height'] == late_deposit['height']
                     and late_entry['pool'] == target_pool and late_entry['principal'] == 4096
                     and late_entry['realized_height'] is None,
                     'S06_ORIGINAL_UNREALIZED_FUNDED_ENTRY_AT_LOSS')
            else:
                need(any(e['source'] == '41'*32 and e['principal'] == 20*4096
                         and e['realized_height'] is not None for e in preloss['entries'])
                     and any(c['class'] == 11 and c['pool'] == source_pool for c in preloss['claims'])
                     and any(c['class'] == 7 and c['pool'] == source_pool for c in preloss['claims']),
                     'S06_EXISTING_DEPOSIT_MOVE_EXIT_MIXED_INVENTORY')
            self.restore()
            recovered_move = self.snapshot('recovered-unrealized-move')
            need(len(removed['moves']) == len(recovered_move['moves']) == 1 and removed['moves'][0] == recovered_move['moves'][0],
                 'S06_RECOVERY_RETAINS_ORIGINAL_MOVE_QUOTE_AND_MATURITY')
            need(recovered_move['exits'] == preloss['exits'],'S06_ORIGINAL_EXIT_ID_QUOTE_TIME_MATURITY_RECOVERED_UNCHANGED')
            move_result = recovered_move['moves'][0]; move_quote = move_result['quote']
            destination = next(p for p in recovered_move['pools'] if p['pool'] == target_pool)
            need(recovered_move['height'] > move_result['effective_height']
                 and destination['backing']*move_quote['destination_supply'] > move_quote['destination_backing']*destination['supply'],
                 'S06_DESTINATION_EARNS_REAL_REWARDS_BEFORE_PRIVATE_REALIZATION')
            # Keep the recovered exit and exact payout-note spend on their original lineage.
            realized_exit = self.settle('restored-realize-exit',1,lambda:dict(op='realize',fee=fee,claim=self.lineage_claim('independent-inactive-exit','restored-realize-exit',7,source_pool,'realize',claims=recovered_move['claims'],allow_multiple=True)['claim']))
            cut = self.snapshot('maturing')
            need(cut['height'] >= realized_exit['height'],'S06_MATURING_SNAPSHOT_AFTER_REALIZATION')
            exit_claim = self.lineage_claim('restored-realize-exit','restored-close-exit',4,source_pool,'close',claims=cut['claims'])
            maturity = int(exit_claim['maturity_seconds'])
            need(maturity == int(recovered_move['exits'][0]['maturity_seconds']),
                 'S06_REALIZATION_RETAINS_ORIGINAL_MATURITY')
            def mature():
                checkpoint = self.api(1,'get_checkpoint',height=self.height()-1)
                block = json.loads(checkpoint.block); header = block.get('result',block)['block']['header']
                return int(datetime.fromisoformat(header['time'].replace('Z','+00:00')).timestamp()) >= maturity
            self.until(mature,bool,'S06_ACTUAL_FINALIZED_MATURITY',seconds=self.plan['controller_seconds'])
            closed_exit = self.settle('restored-close-exit',1,dict(op='close',fee=fee,claim=exit_claim['claim']))
            # The completed zero-payout Close only consumed its exact fee.
            # Reuse the authenticated maturing balance; the transfer's paired
            # snapshot below still verifies actual funds and retained fees.
            close_request = read(root/'requests/restored-close-exit-prepare.json')
            close_plan = read(root/'results/restored-close-exit-prepare.json')['response']['staking']['plan']
            close_candidate = read(root/'results/restored-close-exit-prove-candidate.json')
            liquid_before_close = read(root/'s06-maturing-owner-1-snapshot.json')
            need(close_request == dict(schema='cec-dpos-s06-command-v1',label='restored-close-exit-prepare',owner=1,
                                       operation=dict(op='close',fee=fee,claim=exit_claim['claim']))
                 and closed_exit['plan'] == close_plan and closed_exit['transaction'] == close_candidate['transaction']
                 and closed_exit['action'] == 7 and closed_exit['payout_atoms'] == 0
                 and closed_exit['height'] >= cut['height'] == liquid_before_close['height'],
                 'S06_EXACT_ZERO_PAYOUT_CLOSE_FOR_FEE_REUSE')
            available = int(liquid_before_close['balances']['00'*32])-fee
            retained_fees = 4*fee-1
            after_redeem_fees = retained_fees-fee
            need(available > fee+retained_fees,'S06_EXACT_REDEMPTION_FEE_HEADROOM')
            # Retain the owner's existing funding for Redeem, Move, Entry and
            # its possible residual refund. The verified onward change supplies
            # the last atom; no replacement funding is needed.
            self.transfer('retain-exact-redemption-fee',1,2,available-fee-retained_fees)
            selected = self.snapshot('retain-exact-redemption-fee-received',owners=(1,2))
            need(selected['height'] >= closed_exit['height'],'S06_FEE_SELECTION_AFTER_CLOSE')
            need(int(read(root/'s06-retain-exact-redemption-fee-received-owner-1-snapshot.json')['balances']['00'*32]) == retained_fees,'S06_EXACT_FEE_BEFORE_REDEMPTION')
            if getattr(self,'fee_continuation',False) or getattr(self,'completion_stage',None) == 'fee-intakes':
                save(root/'results/fee-transfer-continuation-complete.json',dict(
                    status='FEE_SELECTION_COMPLETE_MAIN_NOT_COMPLETE',
                    transaction=read(root/'results/retain-exact-redemption-fee.json')['transaction'],
                    snapshot_height=selected['height'],retained_fee_atoms=retained_fees))
                # Existing finally guards stop services before budget review;
                # no Redeem, main PASS or stopped financial audit is implied.
                return
            mature_claim = self.lineage_claim('restored-close-exit','restored-redeem',6,source_pool,'redeem',claims=selected['claims'])
            redemption = self.settle('restored-redeem',1,dict(op='redeem',fee=fee,claim=mature_claim['claim']))
            need(redemption['payout_atoms'] > fee+1 and redemption['payout_atoms']-1 > after_redeem_fees
                 and redemption['payout_nullifier'],'S06_USABLE_REDEEMED_NOTE')
            # A genuine exact-input spend establishes payout spendability.
            # The native adapter asserts the selected input after execution;
            # the paired recipient/change snapshots retain the result checks.
            onward = self.transfer('exact-redeemed-note-onward',1,2,redemption['payout_atoms']-fee-1,redemption['payout_nullifier'])
            received = read(root/'s06-exact-redeemed-note-onward-received-owner-2-snapshot.json')
            need(any(row['origin'] == onward and row['eligible'] and row['asset'] == '00'*32
                     and int(row['amount']) == redemption['payout_atoms']-fee-1 for row in received['notes']),'S06_EXACT_PAYOUT_RECIPIENT_SPENDABLE')
            change = read(root/'s06-exact-redeemed-note-onward-received-owner-1-snapshot.json')
            need(any(row['origin'] == onward and row['eligible'] and row['asset'] == '00'*32 and int(row['amount']) == 1 for row in change['notes']),'S06_EXACT_OWNER_CHANGE_SPENDABLE')
            spent_payout = [row for row in change['notes'] if row['nullifier'] == redemption['payout_nullifier']]
            need(len(spent_payout) == 1 and spent_payout[0]['origin'] == redemption['transaction']
                 and spent_payout[0]['asset'] == '00'*32 and spent_payout[0]['spent'] is True
                 and int(spent_payout[0]['amount']) == redemption['payout_atoms'],
                 'S06_EXACT_REDEEMED_NOTE_SPENT')
            need(int(change['balances']['00'*32]) == after_redeem_fees+1,
                 'S06_EXACT_RETAINED_FEES_AFTER_PAYOUT_SPEND')
            self.settle('restored-realize-move',1,lambda:dict(op='realize_move',fee=fee,claim=self.lineage_claim('bob-move','restored-realize-move',11,source_pool,'realize_move',claims=recovered_move['claims'],allow_multiple=True)['claim']))
            moved_ids = read(root/'results/restored-realize-move-prepare.json')['response']['staking']['outputs']
            if late_deposit is not None:
                self.boundary(late_deposit['height'])
                # The following original Submit has its own fresh dispatch gate.
                self.settle('restored-realize-pending',1,lambda:self.claim_operation(1,[12],target_pool,'realize_entry'))
            self.refund_entry_residuals(1)
            final = self.snapshot('final')
            require_final_reopen(root,final)
            destination_claim = next(c for c in final['claims'] if c['claim'] in moved_ids and c['class'] == 3 and c['pool'] == target_pool)
            need(destination_claim['units'] == move_quote['destination_units'],'S06_MOVE_REALIZATION_DOES_NOT_REPRICE')
            need(len(final['power']) == 3 and final['latest_reward_atoms'] == 4000000
                 and int(final['funded_subsidy_atoms']) == final['height']*4000000,'S06_ONE_SUBSIDY_PER_SIGNED_BLOCK')
            monetary = read(root/'s06-final-owner-1-snapshot.json')
            transfers = [read(root/'results'/f'{label}.json') for label in ('alice-liquid-funding','held-before-removal','retain-exact-redemption-fee','exact-redeemed-note-onward')]
            proved_count = len(list((root/'results').glob('*-prove-candidate.json')))
            exact_fees = proved_count*fee + sum(row['fee'] for row in transfers)
            need(int(monetary['fee_holding']) == 0 and int(final['funded_fee_atoms']) == exact_fees,'S06_ALL_ACTUAL_FEES_RECONCILED')
            need(all(int(row['current_stock']) == int(row['current_flow']) for row in final['pools']),'S06_ALL_POOL_F_CONSERVATION')
            save(root/'result.json',dict(status='PASS',scope='genuine funded entry, actual epoch conversion, direct move, subset handover, independent inactive exit, original-kit restore and exact redeemed-note spend',
                verified_height=final['height'],authenticated_follow_on_height=final['height']+1,fee_atoms=exact_fees,whole_system=final['whole_system'],
                final_stock_quanta=str(sum(int(row['current_stock']) for row in final['pools'])),final_current_flow_quanta=str(sum(int(row['current_flow']) for row in final['pools'])),original_kit_predates_deposits=True,donor_denied=True,native_members=3,
                controller_selection=dict(path=self.controller_selection.name,sha256=sha(self.controller_selection)) if self.controller_selection is not None else None,
                owner_selection=dict(path=f'owner-selection-{self.owner_build}.json',sha256=sha(root/f'owner-selection-{self.owner_build}.json')) if self.owner_build is not None else None,
                redeemed_payout_nullifier=redemption['payout_nullifier'],clock=self.plan['clock']))
            success = True
        finally:
            if getattr(self,'fee_continuation_timer',False):
                signal.setitimer(signal.ITIMER_REAL,0)
            try:
                try: highwater = self.height()
                except (OSError,self.lab.LabError): highwater = None
                stop = self.lifecycle('s06-native-stop','stop')
                save(root/f'stopped-highwater-{time.time_ns()}.json',dict(observed_before_stop=highwater,actual_guarded_stop=stop,scope='terminal native highwater separate from authenticated final financial cut'))
            finally:
                stopped = self.capture.stop()
                self.stop_clock.set()
                if self.clock_thread is not None:self.clock_thread.join(3)
                save(root/f'controller-stop-{time.time_ns()}.json',dict(success=success,owned_stop=stopped,clock_error=self.clock_error))


def require_unbound_owner_ipc(root):
    # Fail before native/provider startup. Actual actor bind still owns the
    # race check; stopped endpoint reconciliation must be explicit and guarded.
    owners = (1,2) if (root/'operator-offline.json').is_file() else (0,1,2)
    for owner in owners:
        for suffix in ('sock','sock.control'):
            need(not os.path.lexists(root/f'owner-{owner}.{suffix}'),
                 'S06_OWNER_IPC_RECONCILIATION_REQUIRED')


def execute_fee_continuation(journey):
    # Capture bounds wallet phases; this owning timer also bounds plain polling
    # and startup. SystemExit unwinds execute_s06's existing guarded cleanup.
    remaining = (journey.capture.deadline_ns-time.monotonic_ns())/10**9
    need(remaining > 0,'S06_FEE_CONTINUATION_BOUNDED_WINDOW')
    need(signal.getitimer(signal.ITIMER_REAL) == (0.0,0.0),'S06_CONTROLLER_TIMER_IN_USE')
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum,frame):
        raise SystemExit('S06_FEE_CONTINUATION_WINDOW_EXPIRED')
    signal.signal(signal.SIGALRM,expired)
    try:
        journey.fee_continuation_timer = True
        signal.setitimer(signal.ITIMER_REAL,remaining)
        journey.execute_s06(cold=False)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        journey.fee_continuation_timer = False
        signal.signal(signal.SIGALRM,previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','cold-preflight','run','resume','phase'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--phase')
    parser.add_argument('--height',type=int,default=1)
    parser.add_argument('--owner-build')
    parser.add_argument('--controller-build')
    parser.add_argument('--provider-daemon-build',help='explicit server-only supplemental artifact; original enrolled worker pins stay unchanged')
    parser.add_argument('--fee-continuation',action='store_true',help='separately approved bounded original fee transfer and intakes only; stop before Redeem')
    parser.add_argument('--completion-stage',choices=('fee-intakes','tail','tail-continuation','tail-read-admission','tail-publication','tail-sealed-parent'),help='explicitly selected bounded remaining-goal component')
    args = parser.parse_args()
    need(args.root in ROOTS and args.root.is_absolute() and not args.root.is_symlink(),'S06_EXACT_ROOT')
    base.ROOT = args.root
    need(args.controller_build is None
         or (args.root == ROOTS[0] and args.action == 'cold-preflight')
         or (args.root == ROOTS[1] and args.action in ('run','resume','phase')),
         'S06_CONTROLLER_ACTION')
    need(args.owner_build is None or (args.root == ROOTS[1] and args.action in ('run','resume','phase')),
         'S06_PRIMARY_OWNER_ACTION')
    need(args.provider_daemon_build is None or (args.root == ROOTS[1] and args.action == 'resume'),
         'S06_PROVIDER_DAEMON_REQUIRES_EXPLICIT_RESUME')
    need(not args.fee_continuation or (args.root == ROOTS[1] and args.action == 'resume'
         and args.provider_daemon_build is not None and args.controller_build is not None),
         'S06_FEE_CONTINUATION_REQUIRES_EXPLICIT_SUPPLEMENTS')
    need(not args.fee_continuation or not (args.root/'results/fee-transfer-continuation-complete.json').exists(),
         'S06_FEE_CONTINUATION_ALREADY_COMPLETE')
    need(args.completion_stage is None or (args.root == ROOTS[1] and args.action == 'resume'
         and args.controller_build is not None and args.owner_build is not None
         and args.provider_daemon_build is not None and not args.fee_continuation),
         'S06_COMPLETION_REQUIRES_EXPLICIT_RESUME')
    if args.action == 'prepare':
        need(args.roles and args.plan and args.engine_guard_candidate,'S06_PREPARE_INPUTS')
        prepare(args)
    else:
        if args.root == ROOTS[1] and args.action in ('run','resume'):
            require_unbound_owner_ipc(args.root)
        journey = Journey(controller_build=args.controller_build,owner_build=args.owner_build,
                          provider_daemon_build=args.provider_daemon_build,fee_continuation=args.fee_continuation,
                          completion_stage=args.completion_stage)
        journey.fee_continuation = args.fee_continuation
        if args.fee_continuation:
            gate = journey.transfer_gate('retain-exact-redemption-fee')
            journey.capture.deadline_ns = min(journey.capture.deadline_ns,journey.readiness_gate(gate)['deadline_ns'])
        if args.action == 'phase':
            need(args.phase is not None,'S06_EXACT_PHASE')
            phase(journey.capture,journey.roles,args.phase,args.height)
        else:
            need((args.action == 'cold-preflight') == (args.root == ROOTS[0]),'S06_COLD_OR_PRIMARY_ROOT')
            if args.root == ROOTS[1]:
                frozen = read(ROOTS[0]/'cold-preflight.json')
                need(frozen['status'] == 'PASS' and frozen['controller_sha256'] == journey.original_controller_sha256
                     and frozen['clock'] == journey.plan['clock']
                     and frozen['roles'] == journey.runtime['roles'],'S06_COLD_PREFLIGHT_FIRST')
            if args.fee_continuation or args.completion_stage is not None:execute_fee_continuation(journey)
            else:journey.execute_s06(cold=args.action == 'cold-preflight')

if __name__ == '__main__':
    def terminate_owned(signum, frame):
        raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,terminate_owned)
    main()
