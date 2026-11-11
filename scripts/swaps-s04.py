#!/usr/bin/env python3
"""Bounded S04 fixed-four native owner claim and original-kit refund journey."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import signal
import subprocess
import time

C = Path(__file__).resolve().parents[1]
# Reuse the maintained immutable artifact, process, real-time clock and signed
# history helpers. No DPoS lifecycle, selector or recovery mode is invoked.
import importlib.machinery
import importlib.util

def module(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, str(path)))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

base = module('swaps_s04_maintained', C/'scripts/nam-payments.py')
history_helpers = module('swaps_s04_history_helpers', C/'scripts/dpos-s06.py')
history_helpers.base = base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
ROOTS = tuple(C/'.local/CEC-SWAPS/S04'/name for name in ('r1','p1','r2','r3','r4','r5','r6','r7','r8','r9','r10','r11','r12','r13','r14','r15','r16'))
RUN_ROOTS = tuple(root for root in ROOTS if root.name != 'p1')
SELECTOR = 'nam_payments_native::swaps_s04::native_swaps_s04_phase'
RUNTIME = {'engine','helper','node','wallet','generator','engine_guard','driver','artifact_helper'}
WORKERS = {'wallet_test','provider','archive','envelope','seal','contact','verifier','history','current_discovery','escrow'}
ROLES, DEVICES = ('alice','bob','carol'), ('p','q','r')
CEC, TOKEN = '00'*32, '01'*32


def worker_abis():
    # S04 alone binds a dedicated typed escrow signer/opener. Keep ordinary
    # payment-request mailboxes and historical seven-role selections separate.
    return {**base.fee_worker_abis(), 'escrow':'pndr-s04-escrow-stdio-v1'}


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s04-reviewed-plan-v1', 'S04_REVIEWED_PLAN')
    need(plan['checkpoint_interval_ms'] == 12000 and plan['maximum_height'] == 4096
         and type(plan['controller_seconds']) is int and 7200 <= plan['controller_seconds'] <= 21600
         and type(plan['offered_fee_atoms']) is int and 0 < plan['offered_fee_atoms'] <= 30
         and type(plan['refund_delay_seconds']) is int and 600 <= plan['refund_delay_seconds'] <= 7200,
         'S04_FINITE_POLICY')
    need(set(plan['clock']) == {'trust_seconds','evidence_seconds','unbonding_seconds'}
         and all(type(n) is int and 0 < n <= 604800 for n in plan['clock'].values()), 'S04_NATIVE_CLOCK_POLICY')
    host, port = plan['history_address'].rsplit(':', 1)
    need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536, 'S04_LOOPBACK_HISTORY')
    need(isinstance(plan['resource_policy'],dict) and isinstance(plan['optional_selection'],dict), 'S04_RESOURCE_POLICY')
    return plan


def owner_sandbox(argv):
    root = base.ROOT
    if not (root/'original-owner-offline.json').exists():return list(map(str,argv))
    return ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc','--unshare-user','--die-with-parent',
            '--tmpfs','/tmp','--bind',str(root),str(root),'--perms','0700','--tmpfs',str(root/'w/q'),*map(str,argv)]


def phase(capture, roles, name, height=1, native_ready=None, restore_wrapper=None, completed_without_ready=False, **extra):
    root = base.ROOT
    capture_label = 's04-'+name
    deadline = min(capture.deadline_ns, time.monotonic_ns()+7200*10**9)
    if native_ready is not None and name in ('command','transfer'):
        request_path = Path(extra['CEC_SWAPS_S04_REQUEST'])
        request = read(request_path)
        original = request.get('original_label',request['label'])
        need(isinstance(original,str) and original and len(original)<=80
             and all(c in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in original), 'S04_ORIGINAL_PHASE_LABEL')
        capture_label += '-'+original
        retained = capture.retained_native_ready_parent(capture_label)
        if retained is not None:deadline = min(deadline,retained)
    if 'CEC_NAM_PHASE_DEADLINE_NS' in extra:
        deadline = min(deadline,int(extra['CEC_NAM_PHASE_DEADLINE_NS']))
    need(time.monotonic_ns() < deadline, 'S04_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
           'CEC_SWAPS_S04_ROOT':str(root),'CEC_SWAPS_S04_PHASE':name,'CEC_SWAPS_S04_HEIGHT':str(height),
           **extra,'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
    if native_ready is not None:env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    argv = [roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']
    argv = restore_wrapper(argv) if restore_wrapper else owner_sandbox(argv)
    folder = capture.call(capture_label,argv,env,timeout=max(.001,(deadline-time.monotonic_ns())/10**9),
                          native_ready=native_ready,native_ready_deadline_ns=deadline if native_ready else None,
                          completed_without_ready=completed_without_ready)
    stdout = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'SWAPS_S04_PHASE_PASS' in stdout, 'S04_EXACT_NONZERO_PHASE')


def prepare(args):
    root, plan = args.root, policy(args.plan)
    need(root in ROOTS and not os.path.lexists(root), 'S04_ABSENT_NONSYMLINK_ROOT')
    selected = read(args.roles)
    metadata = selected.pop('_build_metadata')
    need(set(selected) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata, 'S04_EXACT_ARTIFACT_ROLES')
    paths = {name:Path(row['path'] if isinstance(row,dict) else row).resolve(strict=True) for name,row in selected.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py', 'S04_MAINTAINED_LAUNCHER')
    artifacts = base.module('swaps_s04_artifacts', C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    sources = ('scripts/swaps-s04.py','scripts/nam-payments.py','scripts/dpos-s06.py','crates/cec-wallet/src/swaps_s04_native.rs',
               'crates/cec-core/src/pndr_swaps_s04_binding.rs','crates/cec-crypto/src/pndr_escrow.rs',
               'crates/cec-wallet/src/pndr_escrow.rs','crates/cec-wallet/src/swap_owner.rs',
               'crates/cec-wallet/src/swap_owner_store.rs','crates/cec-wallet/src/swap_owner_store_tests.rs',
               'crates/cec-wallet/src/pndr_owner_runtime.rs','crates/cec-wallet/src/pndr_owner_services.rs',
               'experiments/pndr-private/src/bin/pndr-payment-request-worker.rs',
               'experiments/pndr-private/src/payment_requests.rs','artifacts/abci-observer-swaps-s04-lock.json',
               'artifacts/abci-engine-lock.json')
    # Bind the actual complete changed/new implementation, including shared
    # integration code. Hash contents without exporting private fixture state.
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'], ['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(name.decode() for name in subprocess.check_output(command,cwd=C).split(b'\0') if name)
    changed = {name for name in changed if name.startswith(('crates/','experiments/','scripts/','tools/')) and (C/name).is_file()}
    sources = sorted(set(sources)|changed)
    for name in sources:
        need((C/name).is_file() and not (C/name).is_symlink() and (C/name).resolve() == C/name, 'S04_EXACT_SOURCE_INVENTORY')
    preflight = None
    if getattr(args,'reuse_preflight',False):
        need(root == ROOTS[0], 'S04_EXPLICIT_REUSE_ONLY_FOR_R1')
        preflight = read(ROOTS[1]/'preflight-result.json')
        need(preflight.get('status') == 'PASS' and preflight.get('owner_monetary_commands') == 0
             and preflight.get('scope') == 'S04 original setup and read-only owner wiring'
             and preflight.get('owned_process_cleanup_complete') is True, 'S04_P1_SETUP_PREFLIGHT_REQUIRED')
    provenance = dict(scope='CEC-SWAPS S04 fixed-four native owner and original-kit recovery',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        source_files={name:dict(sha256=sha(C/name),bytes=(C/name).stat().st_size) for name in sources},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in (C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock')},
        build_metadata=metadata)
    if preflight is None:
        runtime_id = store.publish_build({n:paths[n] for n in RUNTIME}, provenance)
        worker_id = store.publish_build({n:paths[n] for n in WORKERS}, provenance)
        _,runtime = base.validated_build_selection(store,runtime_id)
        _,workers = base.validated_build_selection(store,worker_id)
    else:
        runtime_id,worker_id = preflight['runtime_build'],preflight['worker_build']
        _,runtime = base.validated_build_selection(store,runtime_id)
        _,workers = base.validated_build_selection(store,worker_id)
        original = runtime['provenance']
        need(original == workers['provenance'] and original['source_files'] == provenance['source_files']
             and original['cargo_locks'] == provenance['cargo_locks']
             and set(runtime['roles']) == RUNTIME and set(workers['roles']) == WORKERS,
             'S04_PREFLIGHT_REUSE_REQUIRES_ACTUAL_UNCHANGED_CODE_AND_ROLES')
        role_hashes = {path:sha(path) for path in set(paths.values())}
        for name in RUNTIME|WORKERS:
            row = (runtime if name in RUNTIME else workers)['roles'][name]
            need(role_hashes[paths[name]] == row['sha256'], 'S04_PREFLIGHT_REUSE_EXACT_EXECUTABLE')
        # Reuse the original immutable provenance honestly; current HEAD/docs
        # metadata does not rewrite the already selected build's identity.
        provenance = original
    roles = {n:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256']) for n,row in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    for parent in (C/'.local/CEC-SWAPS',C/'.local/CEC-SWAPS/S04'):private_dir(parent)
    private_dir(root)
    for name in ('captures','history','requests','results','surfaces'):private_dir(root/name)
    save(root/'reviewed-plan.json',plan)
    save(root/'artifact-bindings.json',dict(runtime=runtime,workers=workers,provenance=provenance))
    save(root/'runtime.json',dict(schema='cec-swaps-s04-runtime-v1',native_directory=str(root/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],proof_timeout_seconds=1800,
        native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'],history_address=plan['history_address'],
        token_hex=TOKEN,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(root/'captures')
    capture.deadline_ns = time.monotonic_ns()+plan['controller_seconds']*10**9
    try:
        phase(capture,roles,'identity')
        lab = base.module('swaps_s04_initializer',C/'scripts/cec-lab')
        profile,_,_ = lab.reference_profile_identity(Path(store.object(runtime['roles']['generator']['sha256'])),runtime['roles']['generator']['sha256'])
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(root/'owners.json'),
            nam_admission_key_hex=read(root/'identities.json')['admission_key_hex'],pndr_local_authorization=True,resource_policy=plan['resource_policy'])
        value['swaps_s04'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['swaps_s04_local_profile_hex'],**plan['clock'])
        value['swaps_s04_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],restored_owner_root=str(root/'restored/bob'),
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(root/'w'/d),endpoint_root=str(root/d)) for n,d in zip(ROLES,DEVICES)],
            workers={role:{**roles[role],'abi':abi} for role,abi in worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,collector_workers=1,engine_workers=1,
            aggregate_worker_budget=24,request_timeout_ms=30000)
        save(root/'plan.json',value)
        capture.call('s04-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,
            '--input',root/'plan.json','--run',root/'native','--engine-guard-candidate',args.engine_guard_candidate],
            {**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
    finally:save(root/'prepare-cleanup.json',capture.stop())


class Journey(base.Journey):
    # These helpers only read and serve authentic native block/commit/replay
    # bytes. The S04 lifecycle below keeps all four validators and never rotates.
    history = history_helpers.Journey.history
    start_recovery_history = history_helpers.Journey.start_recovery_history
    clock = history_helpers.Journey.clock

    def restore_sandbox(self,argv):
        checks = base.ROOT/'recovery-checks'
        private_dir(checks)
        # Retain the existing input and lost-device boundary. Only the S04
        # checking captures get this additional private writable mount.
        args = history_helpers.Journey.restore_sandbox(self,[])
        return args+['--bind',str(checks),str(checks),*map(str,argv)]

    def __init__(self):
        root = base.ROOT
        runtime = read(root/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s04-runtime-v1', 'S04_RUNTIME')
        selection = root/'s04-application-selection.json'
        selection_digest = root/'s04-application-selection.sha256'
        self.application_correction = None
        selected_application = {}
        if selection.exists() or selection_digest.exists():
            need(root == ROOTS[0] and selection.is_file() and selection_digest.is_file()
                 and not selection.is_symlink() and not selection_digest.is_symlink(),
                 'S04_EXACT_APPLICATION_SELECTION')
            expected = selection_digest.read_text().strip()
            need(len(expected) == 64 and all(c in '0123456789abcdef' for c in expected)
                 and sha(selection) == expected, 'S04_APPLICATION_SELECTION_DIGEST')
            self.application_correction = read(selection)
            selected_application = dict(s04_application_selection=selection,
                                        s04_application_selection_sha256=expected)
        artifacts = base.module('swaps_s04_runtime_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        _,workers = base.validated_build_selection(store,runtime['worker_build'])
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS, 'S04_FROZEN_ROLE_SETS')
        if self.application_correction is None:
            for name,row in build['provenance']['source_files'].items():need(sha(C/name) == row['sha256'], 'S04_FROZEN_EXECUTING_SOURCE')
        else:
            corrected = self.application_correction
            need(corrected.get('original_runtime_sha256') == sha(root/'runtime.json')
                 and set(build['provenance']['source_files']) <= set(corrected['source_expected']),
                 'S04_CORRECTION_ORIGINAL_SOURCE_CLOSURE')
        expected = {n:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256']) for n,row in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        need(runtime['roles'] == expected and runtime['escrow_worker'] == expected['escrow'], 'S04_ORIGINAL_WORKER_PINS')
        for name in ('driver','artifact_helper'):
            original = build['roles'][name]['sha256']
            selected = original if self.application_correction is None or name != 'driver' else self.application_correction['roles']['driver']['sha256']
            need(sha(C/('scripts/cec-lab' if name == 'driver' else 'scripts/cec_artifacts.py')) == selected, 'S04_SELECTED_LAUNCHER')
        super().__init__(**selected_application)
        if self.application_correction is not None:
            row = self.application_correction['roles']['wallet_test']
            self.roles['wallet_test'] = dict(path=row['path'],sha256_hex=row['sha256'])
        self.plan = policy(root/'reviewed-plan.json')
        parent = root/'controller-parent.json'
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if not parent.exists():
            save(parent,dict(schema='cec-swaps-s04-controller-parent-v1',boot_id=boot,
                budget_seconds=self.plan['controller_seconds'],deadline_monotonic_ns=time.monotonic_ns()+self.plan['controller_seconds']*10**9))
        original = read(parent)
        need(original['schema'] == 'cec-swaps-s04-controller-parent-v1' and original['boot_id'] == boot
             and original['budget_seconds'] == self.plan['controller_seconds']
             and type(original['deadline_monotonic_ns']) is int
             and 0 < original['deadline_monotonic_ns']-time.monotonic_ns() <= self.plan['controller_seconds']*10**9,
             'S04_ORIGINAL_CONTROLLER_PARENT_EXPIRED_OR_CHANGED')
        self.capture.deadline_ns = original['deadline_monotonic_ns']
        self.recovery_deadline_ns = self.capture.deadline_ns
        self.active_indices = [0,1,2,3]
        need(len(self.run.manifest['validators']) == 4, 'S04_FIXED_FOUR')
        self.ordinal = time.time_ns()

    def finish_initialization(self):
        """Complete only the retained pre-writer failure; never rerun genesis."""
        root, run = base.ROOT, self.run
        need(root == ROOTS[0] and self.application_correction is not None,
             'S04_EXPLICIT_AUTHORIZED_APPLICATION_CORRECTION')
        result = root/'s04-initialization-continuation.json'
        need(not result.exists() and not (root/'s04-initialization-continuation-started.json').exists(),
             'S04_INITIALIZATION_CONTINUATION_ALREADY_ENTERED')
        need(read(run.path/'INIT-FAILED.json') == dict(status='FAIL',error_type='LabError',
             history_retained=True,never_reinitialize_this_run=True)
             and (run.path/'logs/native-writer-initialization.log').is_file(),
             'S04_RETAINED_INITIALIZATION_FAILURE_REQUIRED')
        need((run.path/'logs/native-writer-initialization.log').read_text().strip()
             == 'CEC_LAB_FAILURE: ENGINE_GENESIS_CONTRACT_MISMATCH', 'S04_EXACT_PRE_WRITER_FAILURE')
        need(run.processes() == [] and not any((root/name).exists() for name in
             ('create-result.json','setup-result.json','provider-plan','original-owner-offline.json'))
             and not (root/'restored/bob').exists(), 'S04_PRE_ENROLLMENT_CONTINUATION_ONLY')
        keys, native_journals = [], {}
        for operator in run.manifest['validators']:
            folder = run.path/'validators'/operator['operator_id']
            need(not os.path.lexists(folder/'cec-data') and not os.path.lexists(run.guard_path(operator)),
                 'S04_ORIGINAL_PRISTINE_WRITERS_ONLY')
            state = run.native_state(operator)
            need((state['height'],state['round'],state['step']) == (0,0,0), 'S04_ORIGINAL_NATIVE_H0')
            native_journals[operator['operator_id']] = state['private_journal']
            for path in (folder/'identity/cec-signing-key.bin',folder/'comet-home/config/priv_validator_key.json',
                         folder/'comet-home/config/node_key.json'):
                keys.append((path,sha(path)))
        originals = {name:sha(run.path/name) for name in
            ('manifest.json','manifest.sha256','engine-genesis.json','pndr-local-authorization.json','artifact-build.json','INIT-FAILED.json')}
        run.require_active_profile()
        save(root/'s04-initialization-continuation-started.json',dict(
            schema='cec-swaps-s04-initialization-continuation-v1',selection_sha256=sha(root/'s04-application-selection.json'),
            original_files=originals,deadline_monotonic_ns=self.capture.deadline_ns,
            original_keys_retained=True,genesis_regenerated=False))
        with run.lock():
            self.capture.call('s04-initialize-original-writers',
                [run.binary('generator'),'__initialize_swaps_s04_writers',run.path],
                {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=300)
            private_dir(run.path/'native-signing-guards')
            for operator in run.manifest['validators']:
                run.save_native_guard(operator,run.native_state(operator),False,
                                      'authorized_original_h0_initialization_continuation',create_only=True)
            self.capture.call('s04-validate-original-writers',[run.binary('generator'),'__validate',run.path],
                              {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=120)
        need(all(sha(path) == digest for path,digest in keys)
             and all(sha(run.path/name) == digest for name,digest in originals.items()),
             'S04_ORIGINAL_KEYS_AND_CONTEXT_CHANGED')
        need(all(run.native_state(operator)['private_journal'] == native_journals[operator['operator_id']]
                 for operator in run.manifest['validators']), 'S04_ORIGINAL_NATIVE_JOURNAL_CHANGED')
        save(result,dict(status='PASS',schema='cec-swaps-s04-initialization-continuation-v1',
            original_manifest_sha256=originals['manifest.json'],original_engine_genesis_sha256=originals['engine-genesis.json'],
            selection_sha256=sha(root/'s04-application-selection.json'),original_keys_retained=True,
            original_failure_retained=True,initialized_original_writers=4))

    def height(self):return min(self.api(i,'get_health')['height'] for i in self.active_indices)

    def financial_member_keys(self):
        nodes = self.run.manifest['validators']
        public = read(self.native_directory/'generated-public.json')['validators']
        operators = {row['operator_id'] for row in nodes}
        by_operator = {row['operator_id']:row['cec_public_key_hex'] for row in public}
        need(len(nodes) == len(public) == len(operators) == len(by_operator) == 4
             and operators == set(by_operator), 'S04_ORIGINAL_PUBLIC_OPERATOR_JOIN')
        keys = set(by_operator.values())
        need(len(keys) == 4 and all(isinstance(key,str) and len(key) == 64
             and all(c in '0123456789abcdef' for c in key) for key in keys),
             'S04_ORIGINAL_PUBLIC_MEMBER_KEYS')
        return keys

    def native_height_bounds(self):
        return 4096,4095

    def fee_assemble(self,request):
        keys = self.financial_member_keys() if request['operation'] == 'manifest' else None
        value = super().fee_assemble(request)
        if request['operation'] == 'manifest':
            for side in ('old','target'):
                members = value[side+'_members']
                need(len(members) == 4 and {row['cec_key_hex'] for row in members} == keys,
                     'S04_HANDOVER_EXACT_ORIGINAL_FOUR')
            reference = value['target_authority']['effective_height']-1
            need(type(reference) is int and 0 < reference < self.native_height_bounds()[0], 'S04_HANDOVER_REFERENCE')
            # Signed handover DATA uses no checkpoint history. Normal steps and
            # finality capture it outside the current financial-authority window.
            self.fee_height = reference
        return value

    def financial_ready(self,deadline):
        controller, recovery = self.capture.deadline_ns, self.recovery_deadline_ns
        self.capture.deadline_ns = min(controller,int(deadline*10**9))
        self.recovery_deadline_ns = min(recovery,self.capture.deadline_ns)
        try:
            need(time.monotonic_ns() < self.capture.deadline_ns, 'S04_ORIGINAL_READY_PARENT_EXPIRED')
            nodes = self.run.manifest['validators']
            states = [self.fee_control(node,'status') for node in nodes]
            if all(row['financial_ready'] for row in states):return
            self.fee_height = max(1,self.height()-1)
            self.history(self.fee_height+1)
            self.fee_ready()
            need(time.monotonic_ns() < self.capture.deadline_ns, 'S04_ORIGINAL_READY_PARENT_EXPIRED')
        finally:
            self.capture.deadline_ns, self.recovery_deadline_ns = controller, recovery

    def step(self,name,height=None,release=False,restore=False,completed_without_ready=False,**extra):
        target = max(1,self.height()-1) if height is None else height
        need(0 < target < self.native_height_bounds()[1], 'S04_FINITE_NATIVE_CUT')
        self.until(self.height,lambda h:h>target,'S04_SIGNED_SUCCESSOR',seconds=240)
        self.history(target+1)
        self.start_recovery_history(target+1)
        def native_ready(deadline):
            need(all(self.api(i,'get_health')['height'] >= target for i in self.active_indices), 'S04_FIXED_COMMITTEE_AVAILABLE')
            self.financial_ready(deadline)
        phase(self.capture,self.roles,name,target,native_ready=native_ready if release else None,
              restore_wrapper=self.restore_sandbox if restore else None,completed_without_ready=completed_without_ready,**extra)

    def snapshot(self,name,owners=(0,1,2),height=None):
        root = base.ROOT
        need(height is None or type(height) is int and 0 < height < self.native_height_bounds()[1], 'S04_FINITE_NATIVE_CUT')
        retained = [root/f's04-{name}-reopened-owner-{owner}-snapshot.json' for owner in owners]
        audits = [root/'results'/f'state-{name}-{owner}.json' for owner in owners]
        present = [os.path.lexists(p) for p in (*retained,*audits)]
        # The note snapshot is written before the separate swap closure audit.
        # A partial pair is retained uncertainty, never authority to skip that
        # audit or run another observation at a newer cut.
        need(not any(present) or all(present), 'S04_PARTIAL_SNAPSHOT_CONTINUE_ORIGINAL_CUT')
        if not any(present):
            target = max(1,self.height()-1) if height is None else height
            for owner in owners:
                self.step('snapshot',target,CEC_SWAPS_S04_LABEL=name,CEC_SWAPS_S04_OWNER=str(owner))
        need(all(p.is_file() and not p.is_symlink() for p in (*retained,*audits)), 'S04_COMPLETE_SNAPSHOT_AUDIT_PAIR')
        rows, contexts = [], []
        for owner,path,audit in zip(owners,retained,audits):
            row,state = read(path),read(audit)
            need(isinstance(row,dict) and isinstance(state,dict)
                 and state.get('disk_reopened') is True and state.get('trade_closure_audited') is True,
                 'S04_COMPLETED_SNAPSHOT_AUDIT')
            need(type(row.get('height')) is int and 0 < row['height'] < self.native_height_bounds()[1]
                 and type(state.get('height')) is int and state['height'] == row['height']
                 and row.get('owner') == DEVICES[owner], 'S04_SNAPSHOT_AUDIT_OWNER_AND_CUT')
            need(height is None or row['height'] == height, 'S04_SNAPSHOT_EXPLICIT_CUT')
            need(isinstance(row.get('state_hash'),str) and len(row['state_hash']) == 64
                 and all(c in '0123456789abcdef' for c in row['state_hash']), 'S04_SNAPSHOT_STATE_HASH')
            context = state.get('native_context')
            need(isinstance(context,dict) and context, 'S04_SNAPSHOT_NATIVE_CONTEXT')
            contexts.append(base.encoded(context))
            rows.append(row)
        need(len({(row['height'],row['state_hash']) for row in rows}) == 1, 'S04_SNAPSHOT_SHARED_CUT')
        need(len(set(contexts)) == 1, 'S04_SNAPSHOT_SHARED_NATIVE_CONTEXT')
        return rows

    def final_snapshots(self):
        # The last transfer already reopened and audited Bob and Carol. Keep
        # those actual captures and bring Alice to their cut, never a newer one.
        root = base.ROOT
        evidence = {actor:dict(snapshot=f's04-{name}-reopened-owner-{owner}-snapshot.json',
                               audit=f'results/state-{name}-{owner}.json')
                    for owner,actor,name in ((0,'alice','final'),(1,'bob','refund-onward-received'),
                                             (2,'carol','refund-onward-received'))}
        need(all(os.path.lexists(root/path) for actor in ('bob','carol')
                 for path in evidence[actor].values()), 'S04_FINAL_RETAINED_ONWARD_PAIRS')
        onward = self.snapshot('refund-onward-received',(1,2))
        final = self.snapshot('final',(0,),height=onward[0]['height'])+onward
        need(len({(row['height'],row['state_hash']) for row in final}) == 1,
             'S04_FINAL_AUTHENTICATED_SHARED_CUT')
        states = [read(root/evidence[actor]['audit']) for actor in ROLES]
        need(len({base.encoded(state['native_context']) for state in states}) == 1,
             'S04_FINAL_AUTHENTICATED_SHARED_CONTEXT')
        need(all(state.get('restored') is (owner == 1) for owner,state in enumerate(states)),
             'S04_FINAL_ORIGINAL_AND_RESTORED_OWNERS')
        return final, evidence

    def command(self,label,owner,operation,drop=False,original_label=None):
        root = base.ROOT
        request = root/'requests'/f'{label}.json'
        content = dict(schema='cec-swaps-s04-command-v1',label=label,owner=owner,operation=operation,drop_native_ack=drop)
        if original_label is not None:content['original_label'] = original_label
        exact(request,base.encoded(content))
        result = root/'results'/f'{label}.json'
        if not result.exists():
            retained_parent = {}
            if root == ROOTS[0] and original_label == 'claim-fund':
                parent = read(root/'captures/s04-command-03/native-ready-parent.json')
                need(parent['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                     and parent['label'] == 's04-command' and parent['capture'] == 's04-command-03'
                     and parent['captures_directory'] == str(root/'captures'), 'S04_ORIGINAL_FUND_PARENT')
                retained_parent['CEC_NAM_PHASE_DEADLINE_NS'] = str(parent['deadline_monotonic_ns'])
            self.step('command',release=operation['op'] in ('fund','claim','refund','continue'),
                completed_without_ready=(root/'requests'/f'{original_label or label}.retained').is_file(),
                CEC_SWAPS_S04_REQUEST=str(request),**retained_parent)
        value = read(result)
        need(value['request_sha256'] == sha(request), 'S04_ORIGINAL_COMMAND_REQUEST')
        if not drop:need(value['response']['status'] not in ('refused','deferred','stopped','unknown'), 'S04_COMMAND_ACTUAL_SUCCESS')
        return value

    def transfer(self,name,owner,recipient,asset,amount,required=None):
        root = base.ROOT
        request = root/'requests'/f'{name}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s04-transfer-v1',label=name,owner=owner,recipient=recipient,
            asset_hex=asset,amount=amount,fee=self.plan['offered_fee_atoms'],required_input=required)))
        if not (root/'results'/f'{name}-inputs.json').exists():self.step('transfer',release=True,
            completed_without_ready=(root/'requests'/f'{name}-approval.json').is_file(),CEC_SWAPS_S04_REQUEST=str(request))
        row = read(root/'results'/f'{name}.json')
        need(row['asset_hex'] == asset and row['amount'] == amount and row['fee'] == self.plan['offered_fee_atoms'], 'S04_EXACT_ORDINARY_TERMS')
        at = self.included(row['transaction'])
        snapshots = self.snapshot(name+'-received',(owner,recipient))
        evidence = read(root/'results'/f'{name}-inputs.json')
        inputs = evidence['inputs']
        need(required is None or inputs.count(required) == 1, 'S04_ORIGINAL_PAYOUT_CONSUMED_ONCE')
        need(evidence['transaction'] == row['transaction'], 'S04_COMMITTED_CANDIDATE_EXACT_INPUTS')
        if required is not None:
            spent = [r for r in snapshots[0]['notes'] if r['nullifier'] == required]
            need(len(spent) == 1 and spent[0]['spent'] and not spent[0]['eligible'], 'S04_AUTHENTICATED_ORIGINAL_PAYOUT_SPENT')
        received = [r for r in snapshots[1]['notes'] if r['origin'] == row['transaction'] and r['asset'] == asset and int(r['amount']) == amount]
        need(len(received) == 1 and received[0]['eligible'], 'S04_ORDINARY_RECIPIENT_ACTUAL_OUTPUT')
        return row['transaction'], at

    def included(self,tx):
        def observe():
            row = self.api(1,'get_payment_status',tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        at = self.until(observe,lambda h:type(h) is int,'S04_ACTUAL_NATIVE_INCLUSION',seconds=240)
        self.until(self.height,lambda h:h>at,'S04_NATIVE_SIGNED_FOLLOW_ON',seconds=240)
        return at

    def approve(self,case,asset,principal):
        root = base.ROOT
        if not (root/f'trade-{case}.json').exists():
            exact(root/'requests'/f'{case}-terms.json',base.encoded(dict(principal_atoms=principal,asset_hex=asset,
                fee=self.plan['offered_fee_atoms'],refund_delay_seconds=self.plan['refund_delay_seconds'])))
            self.step('trade-requests',CEC_SWAPS_S04_LABEL=case)
        approvals = {}
        for owner,actor in ((0,'alice'),(1,'bob')):
            path = root/'requests'/f'{case}-approve-{actor}.json'
            row = read(path)
            approvals[actor] = self.command(row['label'],owner,row['operation'])['response']['swap']['approval_id_hex']
        return approvals

    def root_id(self,owner):
        root = base.ROOT
        folder = root/'public-contacts'/DEVICES[owner] if (root/'original-owner-offline.json').exists() else root/'w'/DEVICES[owner]
        return (folder/'receive-bundle').read_bytes()[11:43].hex()

    def fund(self,case,approvals):
        operation = dict(op='fund',command_id=self.command_id(case+'-fund'),approval_id_hex=approvals['bob'],
                         claimant_root_hex=self.root_id(0),fee=self.plan['offered_fee_atoms'])
        name = case+'-fund'
        previous = base.ROOT/'results'/f'{name}.json'
        if previous.exists() and read(previous)['response'].get('error_code') == 'TRANSPORT_BUSY':
            # Preserve the failed observation and original accepted request.
            # Continue authenticates history and permits only an unprotected
            # retained stage; it cannot replace a dispatched proof or outbox.
            capture = base.ROOT/'results'/f'{name}-financial.json'
            if not capture.exists():
                self.step('command-capture',CEC_SWAPS_S04_REQUEST=str(base.ROOT/'requests'/f'{name}.json'))
            before = read(capture)
            value = self.command(name+'-continue',1,dict(op='continue',command_id=operation['command_id']),original_label=name)['response']['swap']
            after = read(base.ROOT/'results'/f'{name}-continue-financial.json')
            for field in ('command_id','native_command','trade_id','branch','fee','transaction','candidate_sha256','proof_sha256','frames','inputs'):
                need(before[field] == after[field], 'S04_PRE_PROTECTION_EXACT_ORIGINAL_'+field.upper())
            need(before['proof_dispatched'] and all(row['locked'] for row in before['locks']), 'S04_PRE_PROTECTION_RETAINED_PROOF_AND_LOCKS')
        else:
            value = self.command(name,1,operation)['response']['swap']
        tx, trade = value['transaction_id_hex'], value['trade_id_hex']
        self.included(tx)
        # Import does not advance history itself. Observe the committed Fund
        # first, including the funder's spent inputs and ordinary changes.
        self.snapshot(case+'-funded-history',(1,0))
        imported = self.command(case+'-import',0,dict(op='import_escrow',approval_id_hex=approvals['alice'],
            funder_root_hex=self.root_id(1),funding_tx_hex=tx,frame_b64=''))['response']['swap']
        need(imported['trade_id_hex'] == trade, 'S04_SAME_ORIGINAL_PARTICIPANT_ESCROW')
        return tx, trade

    def command_id(self,label):
        # Deterministic fixture command IDs, within a fresh authenticated root.
        # Reopen cannot create another economic command for this step.
        return base.hashlib.sha256(b'CEC-SWAPS-S04-command-v1\0'+str(base.ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def payout(self,name,owner,tx,asset,amount):
        rows = self.snapshot(name,(owner,))[0]['notes']
        selected = [r for r in rows if r['origin'] == tx and r['asset'] == asset and int(r['amount']) == amount and r['index'] == 0]
        need(len(selected) == 1 and selected[0]['eligible'] and not selected[0]['spent'], 'S04_ORIGINAL_PAYOUT_IMPORTED_REOPENED')
        return selected[0]['nullifier']

    def restore(self):
        root = base.ROOT
        if (root/'restored/bob/restore-complete').exists():return
        private_dir(root/'restored')
        marker = root/'original-owner-offline.json'
        exact(marker,base.encoded(dict(schema='cec-swaps-s04-imported-provider-routing-v1',source='restored/bob/original-inputs',
            kit_sha256=sha(root/'saved-recovery/bob-original-kit'),card_sha256=sha(root/'saved-recovery/bob-original-card.json'))))
        probes = [root/name for name in ('w/q','w/q/wallet','w/q/keyring','w/q/recovery-backend','w/q/setup-secrets','history','history-service','requests','results','trade-refund.json')]
        aliases = [Path('/proc')/str(pid)/'root'/str(p).lstrip('/') for pid in (os.getpid(),self.provider.pid) for p in probes]
        script = 'import os,sys\nfor p in sys.argv[1:]:\n try:f=os.open(p,os.O_RDONLY)\n except (PermissionError,FileNotFoundError):continue\n os.close(f);raise AssertionError(p)\n'
        subprocess.run(self.restore_sandbox(['/usr/bin/python3','-c',script,*probes,*aliases]),check=True,capture_output=True,timeout=30)
        exact(root/'s04-device-denial.json',base.encoded(dict(status='PASS',denied_paths=list(map(str,probes)),process_root_aliases_denied=True)))
        if not (root/'restored/bob/writer-context').exists():
            self.step('recovery-resume-to-fence' if (root/'restored/bob').exists() else 'recovery-restore-to-fence',restore=True)
        need((root/'restored/bob/writer-context').is_file(), 'S04_GENUINE_SUCCESSOR_FENCE')
        if not (root/'restored/recovery-guard-refusal.json').exists():self.step('recovery-guard-refusal',restore=True)
        self.step('recovery-resume',restore=True)
        need((root/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n', 'S04_RESTORED_STORE_REOPENED')
        self.capture.stop_one(self.provider)
        self.provider = None
        self.start_providers()
        self.step('recovery-stale-writer-check')

    def setup_original_owners(self):
        root = base.ROOT
        # Validate the initialized fixture through the selected frozen wallet
        # before starting its clock or native services; do not poll a height.
        phase(self.capture,self.roles,'validate-profile')
        self.clock(resume=(root/'clock').exists())
        self.lifecycle('s04-native-start','start')
        self.until(self.height,lambda h:h>=2,'S04_INITIAL_NATIVE_HISTORY',seconds=900)
        self.history(2)
        self.start_recovery_history(2)
        if not (root/'create-result.json').exists():self.step('create',1)
        self.start_providers()
        if not (root/'setup-result.json').exists():
            self.step('protect',1)
            self.step('recovery-authority-preflight',1)
            self.step('recovery-save-kit',1)
        if not (root/'contacts-result.json').exists():self.step('contacts',1)
        if not (root/'saved-recovery/bob-original-writer-header.saved.json').exists():self.step('recovery-save-stale-header',1)
        if not (root/'recovery-kit-check.json').exists():self.step('recovery-kit-check',1)
        need(not (root/'trade-claim.json').exists() or (root/'recovery-kit-check.json').exists(), 'S04_ORIGINAL_KIT_EVENT_ORDER')

    def shutdown(self,success,scope):
        root = base.ROOT
        self.stop_clock.set()
        if self.clock_thread:self.clock_thread.join(timeout=2)
        stopped = self.capture.stop()
        try:self.lifecycle('s04-native-stop','stop')
        finally:save(root/f'cleanup-{time.time_ns()}.json',dict(success=success,scope=scope,owned_children=stopped))

    def preflight(self):
        root = base.ROOT
        need(root == ROOTS[1], 'S04_PREFLIGHT_ONLY_P1')
        result = root/'preflight-result.json'
        need(not result.exists(), 'S04_RETAINED_PREFLIGHT_RESULT_NO_REROLL')
        success = False
        outcome = None
        try:
            need(not any(root.glob('trade-*.json')) and not (root/'original-owner-offline.json').exists()
                 and not (root/'restored/bob').exists() and not any((root/'requests').glob('*-terms.json')),
                 'S04_PREFLIGHT_NO_TRADE_OR_LOSS_STATE')
            self.setup_original_owners()
            binding = read(root/'native/pndr-local-authorization.json')['pndr_binding']
            need(set(binding['workers']) == set(worker_abis()), 'S04_PREFLIGHT_EXACT_EIGHT_WORKER_BINDING')
            for name,abi in worker_abis().items():
                need(binding['workers'][name] == {**self.roles[name],'abi':abi}, 'S04_PREFLIGHT_ORIGINAL_WORKER_PIN')
            for owner,actor in enumerate(ROLES):
                response = self.command('preflight-status-'+actor,owner,dict(op='status',trade_id_hex=None))['response']
                need(response['status'] == 'observed' and response['swap']['verified_height'] >= 1
                     and response['swap']['paused'] is False, 'S04_PREFLIGHT_READONLY_STATUS')
            rows = self.snapshot('preflight')
            states = [read(root/'results'/f'state-preflight-{owner}.json') for owner in range(3)]
            need(len({r['height'] for r in rows}) == 1 and len({r['state_hash'] for r in rows}) == 1
                 and len({base.encoded(r['native_context']) for r in states}) == 1
                 and all(r['trade_ids'] == [] and r['trade_closure_audited'] and not r['restored'] for r in states),
                 'S04_PREFLIGHT_REOPENED_CONTEXT_AND_EMPTY_TRADE_CLOSURE')
            for path in (root/'requests').glob('*.json'):
                row = read(path)
                need(row.get('schema') == 'cec-swaps-s04-command-v1' and row.get('operation',{}).get('op') == 'status',
                     'S04_PREFLIGHT_STATUS_COMMANDS_ONLY')
            need(not any(root.glob('trade-*.json')) and not (root/'claim-secret').exists(), 'S04_PREFLIGHT_STOP_BEFORE_TERMS')
            outcome = dict(status='PASS',scope='S04 original setup and read-only owner wiring',owner_monetary_commands=0,
                runtime_build=self.runtime['runtime_build'],worker_build=self.runtime['worker_build'],reviewed_plan=self.plan,
                checked_height=rows[0]['height'],signed_successor=rows[0]['height']+1,
                original_kit_sha256=sha(root/'saved-recovery/bob-original-kit'),
                independent_card_sha256=sha(root/'saved-recovery/bob-original-card.json'),
                actual_original_services=True,worker_roles=sorted(worker_abis()),disk_reopened_owners=3,
                swap_terms='NOT_RUN',swap_approvals='NOT_RUN',swap_money='NOT_RUN',loss_restore='NOT_RUN')
            success = True
        except BaseException as problem:
            if not result.exists():save(result,dict(status='FAIL',scope='S04 original setup and read-only owner wiring',
                owner_monetary_commands=0,error_class=type(problem).__name__,original_state_retained=True,automatic_replacement=False))
            raise
        finally:
            try:self.shutdown(success,'preflight')
            except BaseException as problem:
                if not result.exists():save(result,dict(status='FAIL',scope='S04 original setup and read-only owner wiring',
                    owner_monetary_commands=0,error_class=type(problem).__name__,cleanup_complete=False,original_state_retained=True,automatic_replacement=False))
                raise
        need(outcome is not None, 'S04_PREFLIGHT_OBSERVATIONS_REQUIRED')
        outcome['owned_process_cleanup_complete'] = True
        save(result,outcome)

    def execute(self):
        root = base.ROOT
        success = False
        try:
            self.setup_original_owners()
            self.snapshot('original')
            self.transfer('setup-cec',0,1,CEC,800)
            self.transfer('setup-token',0,1,TOKEN,300)
            approved = self.approve('claim',CEC,600)
            _, claim_trade = self.fund('claim',approved)
            claim_id = self.command_id('claim-resolution')
            if not (root/'claim-lost-ack.json').exists():
                self.command('claim-resolution',0,dict(op='claim',command_id=claim_id,trade_id_hex=claim_trade,
                    fee=self.plan['offered_fee_atoms'],preimage_hex=(root/'claim-secret').read_bytes().hex(),native_only_test=True),drop=True)
            before = read(root/'results/claim-resolution-financial.json')
            # Losing the real acknowledgement can precede native commitment.
            # Observe the exact retained transaction and its signed successor
            # before the one explicit continuation authenticates its outcome.
            self.included(before['transaction'])
            continued = self.command('claim-continue',0,dict(op='continue',command_id=claim_id),original_label='claim-resolution')['response']['swap']
            claim_tx = continued['transaction_id_hex']
            after = read(root/'results/claim-continue-financial.json')
            for field in ('command_id','native_command','trade_id','branch','fee','transaction','candidate_sha256','proof_sha256','frames','inputs'):
                need(before[field] == after[field], 'S04_LOST_ACK_EXACT_ORIGINAL_'+field.upper())
            need(before['possibly_exposed'] and after['possibly_exposed'] and before['proof_dispatched']
                 and after['proof_dispatched'] and all(row['locked'] for row in before['locks']), 'S04_MONOTONIC_EXPOSURE_AND_RETAINED_LOCKS')
            self.included(claim_tx)
            payout = self.payout('claim-payout',0,claim_tx,CEC,600)
            claim_onward,_ = self.transfer('claim-onward',0,2,CEC,600-self.plan['offered_fee_atoms'],payout)
            approved = self.approve('refund',TOKEN,250)
            fund_tx, refund_trade = self.fund('refund',approved)
            self.snapshot('before-loss')
            self.restore()
            self.snapshot('restored-original',(1,))
            terms = read(root/'trade-refund.json')
            # Wall time only schedules observation. Native admission alone checks
            # authenticated prior committed time; no clock is changed to mature.
            def authenticated_time():
                self.ordinal += 1
                name = f'maturity-{self.ordinal}'
                self.snapshot(name,(1,))
                row = read(root/'results'/f'state-{name}-1.json')
                need(row['trade_closure_audited'] and refund_trade in row['trade_ids'], 'S04_RESTORED_ORIGINAL_TRADE_CLOSURE')
                return row['consensus_time']['seconds']
            self.until(lambda:int(time.time()),lambda seconds:seconds >= terms['refund_after'],
                       'S04_WAIT_FOR_NATIVE_MATURITY_OBSERVATION',seconds=self.plan['refund_delay_seconds']+240)
            self.until(authenticated_time,lambda seconds:seconds >= terms['refund_after'],
                       'S04_AUTHENTICATED_REFUND_MATURITY',seconds=self.plan['refund_delay_seconds']+240)
            refund = self.command('refund-resolution',1,dict(op='refund',command_id=self.command_id('refund-resolution'),
                trade_id_hex=refund_trade,fee=self.plan['offered_fee_atoms']))['response']['swap']
            refund_tx = refund['transaction_id_hex']
            self.included(refund_tx)
            payout = self.payout('refund-payout',1,refund_tx,TOKEN,250)
            refund_onward,_ = self.transfer('refund-onward',1,2,TOKEN,250,payout)
            final, final_evidence = self.final_snapshots()
            at = final[0]['height']
            fees = self.plan['offered_fee_atoms']
            expected = {'alice':{CEC:1000-800-3*fees,TOKEN:400},
                        'bob':{CEC:30+800-600-4*fees,TOKEN:50},
                        'carol':{CEC:70+600-fees,TOKEN:250}}
            for actor,row in zip(ROLES,final):
                need(all(int(row['balances'].get(asset,0)) == atoms for asset,atoms in expected[actor].items()), 'S04_EXACT_OWNER_PRINCIPAL_AND_FEES')
            effects = [read(root/'results'/f'{name}.json')['transaction'] for name in ('setup-cec','setup-token','claim-onward','refund-onward')]
            effects += [read(root/'results'/f'{name}-financial.json')['transaction'] for name in ('claim-fund','claim-resolution','refund-fund','refund-resolution')]
            need(len(set(effects)) == 8, 'S04_EIGHT_DISTINCT_APPROVED_EFFECTS')
            need(sum(int(row['balances'].get(CEC,0)) for row in final) == 1100-8*fees, 'S04_ALL_EXPLICIT_CEC_FEES_ACCOUNTED')
            self.history(at+1)
            save(root/'journey-result.json',dict(status='PASS',checked_height=at,signed_successor=at+1,final_evidence=final_evidence,
                claim_transaction=claim_tx,claim_onward=claim_onward,refund_funding=fund_tx,refund_transaction=refund_tx,
                refund_onward=refund_onward,original_kit_sha256=sha(root/'saved-recovery/bob-original-kit'),
                original_card_sha256=sha(root/'saved-recovery/bob-original-card.json'),lost_ack_sha256=sha(root/'claim-lost-ack.json'),
                device_denial_sha256=sha(root/'s04-device-denial.json'),external_execution='NOT_RUN',activation='UNAUTHORIZED'))
            success = True
        finally:self.shutdown(success,'journey')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','complete-initialization','preflight','run','resume','phase'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--reuse-preflight',action='store_true',help='r1 prepare only: explicitly select successful p1 original builds after actual source/role rechecks')
    parser.add_argument('--phase')
    parser.add_argument('--height',type=int,default=1)
    args = parser.parse_args()
    need(args.root in ROOTS and not args.root.is_symlink(), 'S04_EXACT_SELECTED_ROOT')
    base.ROOT = args.root
    need(not args.reuse_preflight or args.action == 'prepare' and args.root == ROOTS[0], 'S04_EXPLICIT_PREFLIGHT_REUSE_SELECTION')
    if args.action == 'prepare':
        need(args.roles and args.plan and args.engine_guard_candidate, 'S04_PREPARE_INPUTS')
        prepare(args)
    else:
        journey = Journey()
        if args.action == 'complete-initialization':
            journey.finish_initialization()
        elif args.action == 'phase':
            need(args.phase, 'S04_EXACT_PHASE')
            phase(journey.capture,journey.roles,args.phase,args.height)
        elif args.action == 'preflight':
            need(args.root == ROOTS[1], 'S04_PREFLIGHT_ONLY_P1')
            journey.preflight()
        else:
            need(args.root in RUN_ROOTS, 'S04_EXACT_GENUINE_RUN_ROOT')
            journey.execute()

if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda signum,frame:(_ for _ in ()).throw(SystemExit(128+signum)))
    main()
