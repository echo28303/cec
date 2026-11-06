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
from pathlib import Path
import subprocess
import sys
import threading
import time
from datetime import datetime

C = Path(__file__).resolve().parents[1]
PARENT = C / '.local/CEC-DPoS/S06-FINISH/v1'
ROOTS = (PARENT/'preflight-06', PARENT/'run-04')
SELECTOR = 'nam_payments_native::dpos_s06::native_s06_phase'
spec = importlib.util.spec_from_file_location('s06_maintained_lifecycle', C/'scripts/nam-payments.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
RUNTIME = {'engine','helper','node','wallet','generator','engine_guard','driver','artifact_helper'}
WORKERS = {'wallet_test','provider','archive','envelope','seal','contact','verifier','history','current_discovery'}
ROLES = ('alice','bob','carol')
DEVICE_NAMES = ('p','q','r')


def exit_reservation_boundary(height,runway=120):
    """Local journey scheduling; no native rule or authority changes here."""
    need(type(height) is int and 0 < height < 4096,'S06_RESERVATION_RUNWAY_HEIGHT')
    need(type(runway) is int and 0 < runway < 240,'S06_RESERVATION_RUNWAY')
    base,offset = divmod(height,240)
    base *= 240
    if base and offset < 3:return base+3
    # Measured Submit/Confirm and held-entry Prepare/Prove/Reserve need about
    # 100 blocks. Leave 120 before the removal snapshot in this local fixture.
    return base+243 if 240-offset < runway else None


def policy(path):
    value = read(path)
    need(value.get('schema') == 'cec-dpos-s06-reviewed-plan-v1', 'S06_REVIEWED_PLAN')
    clock = value['clock']
    unit = clock['trust_seconds']//5
    need(type(unit) is int and 0 < unit <= 86400
         and [clock[name] for name in ('trust_seconds','evidence_seconds','unbonding_seconds')] == [5*unit,6*unit,7*unit], 'S06_PROSPECTIVE_5_6_7')
    need(1 <= value['checkpoint_interval_ms'] <= 60000
         and value['maximum_height'] == 4096
         and value['controller_seconds'] > 7*unit
         and value['controller_seconds'] <= 21600
         and type(value['offered_fee_atoms']) is int and value['offered_fee_atoms'] > 0
         and isinstance(value['resource_policy'],dict) and isinstance(value['optional_selection'],dict), 'S06_FINITE_PLAN')
    address = value['history_address'].split(':')
    need(len(address) == 2 and address[0] == '127.0.0.1' and address[1].isdigit()
         and 0 < int(address[1]) < 65536,'S06_LOOPBACK_HISTORY_ROUTE')
    need(7*unit + 960*value['checkpoint_interval_ms']/1000 < 4096*value['checkpoint_interval_ms']/1000,
         'S06_PROSPECTIVE_NATIVE_HEIGHT_HEADROOM')
    return value


def owner_sandbox(argv):
    root = base.ROOT
    args = ['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--proc','/proc','--unshare-user','--die-with-parent',
            '--tmpfs','/tmp','--bind',str(root),str(root)]
    if (root/'original-owner-offline.json').exists():args += ['--perms','0700','--tmpfs',str(root/'w/q')]
    if (root/'operator-offline.json').exists():args += ['--perms','0700','--tmpfs',str(root/'w/p')]
    return args+list(map(str,argv))

def phase(capture, roles, name, height=1, **extra):
    root = base.ROOT
    deadline = min(getattr(capture,'deadline_ns',time.monotonic_ns()+7200*10**9), time.monotonic_ns()+7200*10**9)
    if 'CEC_NAM_PHASE_DEADLINE_NS' in extra:
        original = int(extra['CEC_NAM_PHASE_DEADLINE_NS'])
        need(time.monotonic_ns() < original <= deadline, 'S06_UNCHANGED_ORIGINAL_PHASE_DEADLINE')
        deadline = original
    env = {**os.environ,'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1',
           'CEC_DPOS_S06_ROOT':str(root),'CEC_DPOS_S06_PHASE':name,
           'CEC_DPOS_S06_HEIGHT':str(height),'CEC_NAM_PHASE_DEADLINE_NS':str(deadline),**extra}
    argv = [roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']
    if (root/'original-owner-offline.json').exists() or (root/'operator-offline.json').exists():
        argv = owner_sandbox(argv)
    folder = capture.call('s06-'+name,argv,env,timeout=min(7200,max(1,(deadline-time.monotonic_ns())/10**9)))
    stdout = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'DPOS_S06_PHASE_PASS' in stdout,'S06_EXACT_NONZERO_PHASE')


def identity_only(root, plan):
    """The diagnosed failed initializer has not admitted any native or owner state."""
    need(root == ROOTS[0] and not os.path.lexists(root/'native'), 'S06_IDENTITY_ONLY_PREFLIGHT')
    private_dir(root)
    base.require_pre_provider_enrollment(root)
    allowed = {'captures','history','requests','results','surfaces','w','reviewed-plan.json',
               'runtime.json','artifact-bindings.json','plan.json','prepare-cleanup.json',
               'identity-input.json','identities.json','owners.json','limits.json'}
    corrections = [p for p in root.iterdir() if re.fullmatch(
        r'finish-prepare-(?:correction|cleanup)(?:-[1-9][0-9]*)?\.json', p.name)]
    allowed.update(p.name for p in corrections)
    need({p.name for p in root.iterdir()} <= allowed, 'S06_IDENTITY_ONLY_FILES')
    for name in ('history','requests','results','surfaces'):
        private_dir(root/name)
        need(not any((root/name).iterdir()), 'S06_IDENTITY_ONLY_NO_HISTORY')
    for path in (root/'captures').glob('*/process.json'):
        need(not base.retained_handle_live(read(path)), 'S06_PREPARE_PROCESS_STILL_LIVE')
    need(read(root/'reviewed-plan.json') == plan, 'S06_SAME_REVIEWED_PLAN')
    need(read(root/'identity-input.json') == {'schema':'cec-dpos-s06-identity-v1','root':str(root)},
         'S06_SAME_IDENTITY_INPUT')
    identities = read(root/'identities.json')
    owners = read(root/'owners.json')
    old = read(root/'plan.json')
    need(identities['owners'] == owners == old['nam_owners']
         and old['nam_admission_key_hex'] == identities['admission_key_hex']
         and all(old['dpos_s06'][key] == value for key,value in plan['clock'].items())
         and old['local']['checkpoint_interval_ms'] == plan['checkpoint_interval_ms']
         and old['resource_policy'] == plan['resource_policy']
         and old['local']['optional_selection'] == plan['optional_selection']
         and read(root/'runtime.json')['native_directory'] == str(root/'native'), 'S06_SAME_PROSPECTIVE_INPUTS')
    private_dir(root/'w')
    need({p.name for p in (root/'w').iterdir()} == {'p','q','r','s','reserve'}, 'S06_ORIGINAL_IDENTITIES')
    paths = [root/name for name in ('identity-input.json','identities.json','owners.json','limits.json','reviewed-plan.json')]
    for folder in (root/'w').iterdir():
        private_dir(folder)
        need({p.name for p in folder.iterdir()} == {'setup-secrets','setup.lock'}, 'S06_IDENTITY_NOT_ENROLLED')
        need((folder/'setup-secrets').stat().st_size == 224, 'S06_ORIGINAL_IDENTITY_SECRETS')
        paths.extend(folder.iterdir())
    for path in paths:
        need(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
             and path.stat().st_mode & 0o777 == 0o600, 'S06_ORIGINAL_PRIVATE_IDENTITY_FILE')
    identities = {str(path.relative_to(root)):dict(sha256=sha(path),bytes=path.stat().st_size) for path in paths}
    for path in corrections:
        need(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
             and path.stat().st_mode & 0o777 == 0o600, 'S06_PRIVATE_PREPARE_RECORD')
        if path.name.startswith('finish-prepare-correction'):
            record = read(path)
            need(record.get('schema') == 'cec-dpos-s06-identity-only-correction-v1'
                 and record.get('root') == str(root)
                 and record.get('reviewed_plan_sha256') == sha(root/'reviewed-plan.json')
                 and record.get('identity_files') == identities, 'S06_ORIGINAL_CORRECTION_IDENTITIES')
    return identities


def replace_prospective(path, value):
    temporary = path.with_name(path.name+'.finish-prepare')
    base.put(temporary,base.encoded(value))
    os.replace(temporary,path)
    descriptor = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


def prepare(args, finish=False):
    root = args.root
    plan = policy(args.plan)
    if finish:
        identity_files = identity_only(root,plan)
        need(sha(args.plan) == sha(root/'reviewed-plan.json'), 'S06_SAME_REVIEWED_PLAN_BYTES')
        ordinal = 1
        while True:
            suffix = '' if ordinal == 1 else f'-{ordinal}'
            correction_path = root/f'finish-prepare-correction{suffix}.json'
            cleanup_path = root/f'finish-prepare-cleanup{suffix}.json'
            if not any(os.path.lexists(p) for p in (correction_path,cleanup_path)):break
            ordinal += 1
    else:
        need(root in ROOTS and not os.path.lexists(root),'S06_FRESH_ABSENT_ROOT')
        cleanup_path = root/'prepare-cleanup.json'
    selected = read(args.roles)
    metadata = selected.pop('_build_metadata')
    need(set(selected) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata,'S06_EXACT_ROLES')
    paths = {name:Path(row['path'] if isinstance(row,dict) else row).resolve(strict=True) for name,row in selected.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S06_MAINTAINED_DRIVER')
    artifacts = base.module('s06_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    provenance = dict(scope='fresh S06 continuously running native journey',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        controller_sha256=sha(Path(__file__)), shared_controller_sha256=sha(C/'scripts/nam-payments.py'),
        current_source_files={name:dict(sha256=sha(C/name),bytes=(C/name).stat().st_size) for name in ('scripts/dpos-s06.py','crates/cec-wallet/src/dpos_s06_native.rs','crates/cec-core/src/pndr_dpos_s06_binding.rs')},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in [C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock']},build_metadata=metadata)
    runtime_id = store.publish_build({name:paths[name] for name in RUNTIME},provenance)
    worker_id = store.publish_build({name:paths[name] for name in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {name:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256']) for name,row in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    # Freeze all public source/role/timing selections before the identity phase.
    # The workspace/build cache is shared. Only the private fixture ancestry
    # owns this permission contract; never change unrelated ancestor modes.
    for parent in (PARENT.parent.parent, PARENT.parent, PARENT):
        private_dir(parent)
    private_dir(root)
    for name in ('captures','history','requests','results','surfaces'): private_dir(root/name)
    bindings = dict(runtime=runtime,workers=workers,provenance=provenance)
    runtime_config = dict(schema='cec-dpos-s06-runtime-v1',native_directory=str(root/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],
        proof_timeout_seconds=1800,native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],
        history_address=plan['history_address'],token_hex='01'*32,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32)
    # Check the compiled launcher binding before changing prospective selections.
    lab = base.module('s06_initializer',C/'scripts/cec-lab')
    generator = Path(store.object(runtime['roles']['generator']['sha256']))
    profile,_,_ = lab.reference_profile_identity(generator,runtime['roles']['generator']['sha256'])
    if finish:
        need(identity_only(root,plan) == identity_files, 'S06_ORIGINAL_IDENTITIES_CHANGED')
        save(correction_path,dict(schema='cec-dpos-s06-identity-only-correction-v1',root=str(root),
            reviewed_plan_sha256=sha(root/'reviewed-plan.json'),identity_files=identity_files,
            originals={name:dict(sha256=sha(root/name),bytes_base64=base64.b64encode((root/name).read_bytes()).decode())
                       for name in ('runtime.json','artifact-bindings.json','plan.json','prepare-cleanup.json')},
            replacement_runtime_build=runtime_id,replacement_worker_build=worker_id,provenance=provenance))
        descriptor = os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
        replace_prospective(root/'artifact-bindings.json',bindings)
        replace_prospective(root/'runtime.json',runtime_config)
    else:
        save(root/'reviewed-plan.json',plan)
        save(root/'artifact-bindings.json',bindings)
        save(root/'runtime.json',runtime_config)
    capture = base.Capture(root/'captures')
    try:
        if not finish: phase(capture,roles,'identity')
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(root/'owners.json'),
            nam_admission_key_hex=read(root/'identities.json')['admission_key_hex'],pndr_local_authorization=True,
            resource_policy=plan['resource_policy'])
        value['dpos_s06'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['dpos_s06_local_profile_hex'],**plan['clock'])
        value['dpos_s06_binding'] = dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],restored_owner_root=str(root/'restored/bob'),
            owners=[dict(owner=name,owner_key_hex=value['nam_owners'][name],owner_root=str(root/'w'/role),endpoint_root=str(root/role)) for name,role in zip(ROLES,('p','q','r'))],
            workers={role:{**roles[role],'abi':abi} for role,abi in base.fee_worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=plan['checkpoint_interval_ms'],
            initializer_proof_threads=8,node_proof_threads=4,proof_workers=4,verification_workers=1,collector_workers=1,engine_workers=1,aggregate_worker_budget=32,request_timeout_ms=30000)
        if finish:
            need(value['nam_owners'] == read(root/'plan.json')['nam_owners']
                 and value['dpos_s06'] == read(root/'plan.json')['dpos_s06'], 'S06_SAME_GENESIS_INPUTS')
            replace_prospective(root/'plan.json',value)
            need(all(sha(root/name) == row['sha256'] and (root/name).stat().st_size == row['bytes']
                     for name,row in identity_files.items()), 'S06_ORIGINAL_IDENTITIES_CHANGED')
            base.require_pre_provider_enrollment(root)
            need(not os.path.lexists(root/'native'), 'S06_NATIVE_ABSENT_BEFORE_INIT')
        else: save(root/'plan.json',value)
        capture.call('s06-initialize',[sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,
            '--input',root/'plan.json','--run',root/'native','--engine-guard-candidate',args.engine_guard_candidate],
            {**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
    finally:
        stopped = capture.stop()
        save(cleanup_path,stopped)
        if finish:
            need(all(sha(root/name) == row['sha256'] and (root/name).stat().st_size == row['bytes']
                     for name,row in identity_files.items()), 'S06_ORIGINAL_IDENTITIES_CHANGED')


class Journey(base.Journey):
    def __init__(self, continuation_build=None, controller_build=None, owner_build=None, native_build=None):
        root = base.ROOT
        runtime = read(root/'runtime.json')
        need(runtime.get('schema') == 'cec-dpos-s06-runtime-v1','S06_RUNTIME')
        artifacts = base.module('s06_runtime_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        _,build = base.validated_build_selection(store,runtime['runtime_build'])
        shared_sha = sha(C/'scripts/nam-payments.py')
        need(build['provenance']['shared_controller_sha256'] == shared_sha,'S06_SHARED_EXECUTING_SOURCE')
        need(continuation_build is None or controller_build is None, 'S06_ONE_CONTROLLER_SUPPLEMENT')
        need(owner_build is None or (root == ROOTS[1] and continuation_build is None), 'S06_PRIMARY_OWNER_ADAPTER')
        need(native_build is None or (root == ROOTS[1] and continuation_build is None), 'S06_PRIMARY_NATIVE_ADAPTER')
        self.continuation = None
        self.primary_controller = None
        self.primary_controller_selection = None
        self.owner_build = owner_build
        self.native_build_id = native_build
        self.native_correction_scope = None
        if continuation_build is None and controller_build is None:
            need(build['provenance']['controller_sha256'] == sha(Path(__file__)),'S06_EXECUTING_SOURCE')
        elif continuation_build is not None:
            need(root == ROOTS[0],'S06_COLD_CONTINUATION_ROOT')
            _,supplement = base.validated_build_selection(store,continuation_build)
            expected = dict(scope='S06 cold same-state completion',root=str(root),runtime_sha256=sha(root/'runtime.json'),
                native_manifest_sha256=sha(root/'native/manifest.json'),
                original_controller_sha256=build['provenance']['controller_sha256'],shared_controller_sha256=shared_sha)
            need(set(supplement['roles']) == {'wallet_test','s06_controller'}
                 and all(supplement['provenance'].get(key) == value for key,value in expected.items())
                 and supplement['roles']['s06_controller']['sha256'] == sha(Path(__file__)), 'S06_EXACT_COLD_CONTINUATION_BUILD')
            self.continuation = dict(build_id=continuation_build,build=supplement)
        else:
            need(root == ROOTS[1], 'S06_PRIMARY_CONTROLLER_ROOT')
            _,supplement = base.validated_build_selection(store,controller_build)
            expected = dict(scope='S06 primary same-state controller correction',root=str(root),runtime_sha256=sha(root/'runtime.json'),
                native_manifest_sha256=sha(root/'native/manifest.json'),
                original_controller_sha256=build['provenance']['controller_sha256'],shared_controller_sha256=shared_sha)
            need(set(supplement['roles']) == {'s06_controller'}
                 and all(supplement['provenance'].get(key) == value for key,value in expected.items())
                 and supplement['roles']['s06_controller']['sha256'] == sha(Path(__file__)), 'S06_EXACT_PRIMARY_CONTROLLER_BUILD')
            self.primary_controller = dict(schema='cec-dpos-s06-primary-controller-selection-v1',
                build_id=controller_build,build=supplement,controller_sha256=sha(Path(__file__)),
                owner_build_id=owner_build,
                native_build_id=native_build,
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
            if name != 'driver' or native_build is None:
                need(sha(expected) == build['roles'][name]['sha256'],'S06_FROZEN_LIFECYCLE')
        if native_build is None:
            super().__init__(owner_build=owner_build)
        else:
            need(store.root == base.MAIN/'.local/artifact-store', 'S06_NATIVE_CANONICAL_STORE')
            need(isinstance(native_build,str) and len(native_build) == 64
                 and all(char in '0123456789abcdef' for char in native_build), 'S06_EXACT_NATIVE_BUILD_ID')
            # Authenticate metadata/controller before loading it. The new Run
            # owns the one Store.select that hashes both native role objects.
            native = artifacts.read_json(store.root/'builds'/f'{native_build}.json')
            need(isinstance(native,dict) and set(native) == {'schema','roles','provenance'}
                 and native['schema'] == 'cec-artifact-build-v1'
                 and base.hashlib.sha256(artifacts.encoded(native)).hexdigest() == native_build, 'S06_NATIVE_BUILD_METADATA')
            directory = Path(runtime['native_directory'])
            need(directory == root/'native' and directory.is_dir() and not directory.is_symlink()
                 and directory.resolve() == directory, 'S06_NATIVE_RETAINED_DIRECTORY')
            manifest = read(directory/'manifest.json')
            if root == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S06-FINISH/v1/run-02'):
                need(C == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'), 'S06_NATIVE_CAPACITY_SOURCE_ROOT')
                candidate = root/'results/bob-move-prove-candidate.json'
                retained = read(candidate)
                scope = native['provenance'].get('scope')
                need(scope in ('S06 run-02 financial completion capacity correction',
                               'S06 run-02 retained publication receipt completion',
                               'S06 run-02 prepaid completion admission correction',
                               'S06 run-02 claim reservation API correction',
                               'S06 run-02 durable held reservation certificate correction'),
                     'S06_NATIVE_CORRECTION_SCOPE')
                expected = dict(scope=scope,root=str(root),
                    native_manifest_sha256=sha(directory/'manifest.json'),run_id=manifest['run_id'],
                    original_runtime_sha256=sha(root/'runtime.json'),
                    original_generator_sha256=manifest['binaries']['generator']['sha256'],
                    original_driver_sha256=manifest['binaries']['driver']['sha256'],
                    original_node_sha256=manifest['binaries']['node']['sha256'],
                    engine_genesis_sha256=sha(directory/'engine-genesis.json'),
                    local_authorization_sha256=sha(directory/'pndr-local-authorization.json'),
                    retained_candidate_file_sha256=sha(candidate),retained_candidate_sha256=retained['candidate_sha256'],
                    retained_transaction=retained['transaction'])
                if scope in ('S06 run-02 retained publication receipt completion',
                             'S06 run-02 prepaid completion admission correction',
                             'S06 run-02 claim reservation API correction',
                             'S06 run-02 durable held reservation certificate correction'):
                    witness = root/'retained-publication-witness.json'
                    value = read(witness)
                    need(value.get('schema') == 'cec-dpos-s06-retained-publication-v1'
                         and value.get('candidate_file_sha256') == sha(candidate)
                         and value.get('candidate_sha256') == retained['candidate_sha256']
                         and value.get('transaction') == retained['transaction'],
                         'S06_RETAINED_PUBLICATION_BINDING')
                    expected['retained_publication_witness_sha256'] = sha(witness)
                if scope in ('S06 run-02 prepaid completion admission correction',
                             'S06 run-02 claim reservation API correction',
                             'S06 run-02 durable held reservation certificate correction'):
                    witness = root/'prepaid-completion-witness.json'
                    need(witness.is_file() and not witness.is_symlink()
                         and witness.stat().st_mode & 0o777 == 0o600,
                         'S06_PREPAID_COMPLETION_WITNESS_MODE')
                    expected['prepaid_completion_witness_sha256'] = sha(witness)
                if scope in ('S06 run-02 claim reservation API correction',
                             'S06 run-02 durable held reservation certificate correction'):
                    witness = root/'retained-claim-reservation-witness.json'
                    need(witness.is_file() and not witness.is_symlink()
                         and witness.stat().st_mode & 0o777 == 0o600,
                         'S06_CLAIM_RESERVATION_WITNESS_MODE')
                    expected['retained_claim_reservation_witness_sha256'] = sha(witness)
                if scope == 'S06 run-02 durable held reservation certificate correction':
                    witness = root/'retained-reservation-certificate-witness.json'
                    need(witness.is_file() and not witness.is_symlink()
                         and witness.stat().st_mode & 0o777 == 0o600,
                         'S06_RESERVATION_CERTIFICATE_WITNESS_MODE')
                    expected['retained_reservation_certificate_witness_sha256'] = sha(witness)
            else:
                candidate = root/'results/alice-topup-prove-candidate.json'
                retained = read(candidate)
                expected = dict(scope='S06 run-01 native proposal preview correction',
                    native_manifest_sha256=sha(directory/'manifest.json'),run_id=manifest['run_id'],
                    original_runtime_sha256=sha(root/'runtime.json'),
                    original_generator_sha256=manifest['binaries']['generator']['sha256'],
                    original_driver_sha256=manifest['binaries']['driver']['sha256'],
                    original_node_sha256=manifest['binaries']['node']['sha256'],
                    engine_genesis_sha256=sha(directory/'engine-genesis.json'),
                    local_authorization_sha256=sha(directory/'pndr-local-authorization.json'),
                    retained_candidate_file_sha256=sha(candidate),retained_candidate_sha256=retained['candidate_sha256'],
                    retained_transaction=retained['transaction'])
            need(set(native['roles']) == {'node','controller'}
                 and all(native['provenance'].get(key) == value for key,value in expected.items())
                 and build['roles']['driver']['sha256'] == manifest['binaries']['driver']['sha256']
                 and native['roles']['controller']['sha256'] == sha(C/'scripts/cec-lab'), 'S06_EXACT_NATIVE_BUILD')
            self.native_correction_scope = native['provenance']['scope']
            self.recovery_attempt = None
            self.owner_recovery_artifact_correction = None
            self.recovery_deadline_ns = None
            self.runtime = runtime
            self.roles = base.select_owner(runtime,owner_build)
            self.current_discovery_selection = base.select_current_discovery(runtime,self.roles)
            self.coordinator = base.select_provider_daemon(runtime)
            need(self.coordinator == runtime['coordinator'] == original_roles['provider'], 'S06_ORIGINAL_PROVIDER_PIN')
            self.controller_sha256 = native['roles']['controller']['sha256']
            previous_repository = os.environ.get('CEC_LAB_REPOSITORY')
            os.environ['CEC_LAB_REPOSITORY'] = str(C)
            try:
                self.lab = base.module('s06_native_lab',C/'scripts/cec-lab',immutable=store.object(self.controller_sha256))
            finally:
                if previous_repository is None:os.environ.pop('CEC_LAB_REPOSITORY',None)
                else:os.environ['CEC_LAB_REPOSITORY'] = previous_repository
            self.native_directory = directory
            self.run = self.lab.Run(directory,s06_node_build_id=native_build,s06_node_build=native)
            self.run.enforce_workload_envelope()
            self.capture = base.Capture(root/'captures')
            self.provider = None
            self.history_server = None
            self.stop_clock = threading.Event()
            self.clock_thread = None
            self.clock_error = None
        need({key:value for key,value in self.roles.items() if key != 'wallet_test'}
             == {key:value for key,value in original_roles.items() if key != 'wallet_test'}
             and (owner_build is not None or self.roles == original_roles), 'S06_EFFECTIVE_SERVICE_ROLE_PINS')
        if self.primary_controller is not None:
            if owner_build is not None:
                self.primary_controller['owner_selection_sha256'] = sha(root/f'owner-selection-{owner_build}.json')
            self.primary_controller_selection = root/f'primary-controller-selection-{controller_build}.json'
            exact(self.primary_controller_selection,base.encoded(self.primary_controller))
        if self.continuation is not None:
            row = self.continuation['build']['roles']['wallet_test']
            self.roles = {**self.roles,'wallet_test':dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256'])}
        self.plan = policy(root/'reviewed-plan.json')
        self.readiness_correction = None
        witness_path = root/'alice-topup-readiness-correction.json'
        if witness_path.exists():
            need(root == ROOTS[1] and owner_build is not None and controller_build is not None,
                 'S06_READINESS_EXACT_CORRECTION_ARTIFACTS')
            witness = read(witness_path)
            _,corrected_owner = base.validated_build_selection(store,owner_build)
            need(corrected_owner['provenance'].get('readiness_correction_sha256') == sha(witness_path)
                 and witness.get('schema') == 'cec-dpos-s06-observed-readiness-correction-v1'
                 and witness.get('root') == str(root)
                 and witness.get('original_runtime_sha256') == sha(root/'runtime.json')
                 and witness.get('native_manifest_sha256') == sha(root/'native/manifest.json')
                 and witness.get('native_refusal') == 'NOT_READY'
                 and witness.get('native_stage') == 'ADMISSION'
                 and witness.get('native_origin') == 'READINESS_FLAG'
                 and witness.get('native_node') == 1 and witness.get('native_sequence') == 48,
                 'S06_READINESS_ORIGINAL_REFUSAL_BINDING')
            self.readiness_correction = witness
        self.capture.deadline_ns = time.monotonic_ns()+self.plan['controller_seconds']*10**9
        self.active_indices = [1,2,3] if (root/'operator-offline.json').exists() else [0,1,2,3]
        self.ordinal = time.time_ns()
        self.fee_height = 1
        public = {row['operator_id']:row for row in read(self.native_directory/'generated-public.json')['validators']}
        self.nodes = [{**row,**public[row['operator_id']]} for row in self.run.manifest['validators']]
        self.financial_members = {row['cec_public_key_hex'] for row in self.nodes}
        completed = list((root/'results').glob('handover-*.json'))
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
        need(0 < through <= 4096,'S06_FINITE_HISTORY')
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
        corpus = root/'history-service'/f'prefix-{through}'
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
        exact(manifest,base.encoded(dict(schema='cec-retained-checkpoint-history-v3',checkpoint_format=next(iter(formats)),
            archived_height=through,checkpoints=entries,native_validators=vectors)))
        manifest.chmod(0o400)
        if self.history_server is not None:self.capture.stop_one(self.history_server)
        worker = self.roles['history']; need(sha(Path(worker['path'])) == worker['sha256_hex'],'S06_PUBLIC_HISTORY_WORKER')
        self.history_server,_ = self.capture.spawn('s06-public-history',[worker['path'],'--manifest',manifest,'--manifest-sha256',sha(manifest),
            '--address',self.runtime['history_address'],'--lifetime-seconds',str(self.plan['controller_seconds'])])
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

    def step(self,name,height=None,**extra):
        height = max(1,self.height()-1) if height is None else height
        self.until(self.height,lambda h:h>height,'S06_AUTHENTICATED_F_PLUS_ONE',seconds=120)
        self.history(height+1)
        self.start_recovery_history(height+1)
        phase(self.capture,self.roles,name,height,**extra)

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
        extra = {}
        if label == 'alice-topup-submit' and self.readiness_correction is not None:
            witness = self.readiness_correction
            need(owner == 0 and operation == dict(op='submit',plan=witness['plan']),
                 'S06_READINESS_EXACT_ORIGINAL_SUBMIT')
            extra = dict(CEC_DPOS_S06_READINESS_CORRECTION_ID=self.owner_build,
                CEC_DPOS_S06_READINESS_CORRECTION_SHA256=sha(root/'alice-topup-readiness-correction.json'),
                CEC_NAM_PHASE_DEADLINE_NS=str(witness['original_deadline_monotonic_ns']))
        self.step('command',CEC_DPOS_S06_REQUEST=str(path),**extra)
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
        self.command(label+'-check',owner,dict(op='check',plan=plan))
        return plan,tx

    def settle(self,label,owner,operation):
        root = base.ROOT
        if (root/'results'/f'{label}-confirmed.json').exists(): return read(root/'results'/f'{label}-confirmed.json')['response']['staking']
        plan,tx = self.prepare_staking(label,owner,operation)
        retained = (root/'requests'/f'{label}-submit.retained').exists()
        runway = {'alice-full-self-exit':120,'bob-pending-topup':100}.get(label)
        if runway is not None and not retained:
            # Recheck after handover work, immediately before first Submit.
            # Every attempted Submit retains its original continuation path.
            while True:
                self.reserve_before_removal(runway)
                self.handover()
                if exit_reservation_boundary(self.height(),runway) is None:break
        else:self.handover(retained_continuation=retained)
        self.command(label+'-submit',owner,dict(op='submit',plan=plan))
        if label == 'bob-move' and self.native_correction_scope == 'S06 run-02 financial completion capacity correction':
            self.continue_original_move_submission(label,owner,plan)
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

    def reserve_before_removal(self,runway=120):
        while True:
            through = exit_reservation_boundary(self.height(),runway)
            if through is None:return
            # Reconcile an original sealed cut before considering any wait.
            # The probe never starts a new cut just to check.
            self.handover(sealed_only=True)
            through = exit_reservation_boundary(self.height(),runway)
            if through is None:return
            need(through+240 < 4096,'S06_EPOCH_HEADROOM')
            self.until(self.height,lambda h:h>=through,'S06_OLD_AUTHORITY_RESERVATION_RUNWAY',
                       seconds=self.plan['controller_seconds'])
            self.history(through)

    def continue_original_move_submission(self,label,owner,plan):
        root = base.ROOT
        need(root == ROOTS[1] and owner == 1 and label == 'bob-move'
             and self.owner_build is not None and self.native_build_id is not None
             and self.native_correction_scope == 'S06 run-02 financial completion capacity correction',
             'S06_EXACT_ORIGINAL_MOVE_CONTINUATION')
        original = root/'requests'/f'{label}-submit.json'
        need(read(original) == dict(schema='cec-dpos-s06-command-v1',label=label+'-submit',owner=owner,
                                    operation=dict(op='submit',plan=plan)), 'S06_ORIGINAL_MOVE_APPROVAL_CHANGED')
        result = root/'results'/f'{label}-submit-continuation-{self.native_build_id}.json'
        if not result.exists():
            self.step('command',CEC_DPOS_S06_REQUEST=str(original),
                      CEC_DPOS_S06_CONTINUE_ORIGINAL_SUBMIT=self.native_build_id)
        need(read(result)['transaction'] == read(root/'results'/f'{label}-prove-candidate.json')['transaction'],
             'S06_CONTINUED_EXACT_MOVE_CANDIDATE')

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

    def lineage_claim(self,owner,producer,consumer,claim_class,pool,op):
        root = base.ROOT
        outputs = read(root/'results'/f'{producer}-prepare.json')['response']['staking']['outputs']
        need(len(outputs) == 1 and isinstance(outputs[0],str), 'S06_EXACT_ORIGINAL_EXIT_LINEAGE_OUTPUT')
        claims = [row for row in self.status(owner)['claims'] if row['claim'] == outputs[0]]
        need(len(claims) == 1 and claims[0]['class'] == claim_class and claims[0]['pool'] == pool,
             'S06_EXACT_ORIGINAL_EXIT_LINEAGE_METADATA')
        retained = root/'requests'/f'{consumer}-prepare.json'
        if retained.exists():
            need(read(retained)['operation'] == dict(op=op,fee=self.plan['offered_fee_atoms'],claim=outputs[0]),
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
        effective = ((height+239)//240)*240+2
        need(effective+240 < 4096,'S06_EPOCH_HEADROOM')
        self.until(self.height,lambda value:value >= effective+1,'S06_ACTUAL_E_BOUNDARY',seconds=self.plan['controller_seconds'])
        self.history(effective+1)
        return effective

    def handover(self,retained_continuation=False,sealed_only=False):
        # The native chain chooses its target first; financial readiness never
        # gates rewards or scheduled membership changes.
        vector = self.api(1,'get_native_validators',height=self.height())
        vector = vector.get('result',vector)
        native = {base64.b64decode(row['pub_key']['value'],validate=True).hex() for row in vector['validators']}
        powers = {base64.b64decode(row['pub_key']['value'],validate=True).hex():int(row['voting_power']) for row in vector['validators']}
        target = sorted([node for node in self.nodes if node['comet_public_key_hex'] in native],key=lambda n:powers[n['comet_public_key_hex']],reverse=True)
        need(powers[target[-1]['comet_public_key_hex']]*3 < sum(powers.values()),'S06_LOW_POWER_REOPEN_KEEPS_NATIVE_QUORUM')
        need(len(target) == len(native) and len(target) in (3,4),'S06_KNOWN_NATIVE_SUBSET')
        states = [self.fee_control(node,'status') for node in target]
        if all(row['financial_ready'] for row in states): return
        # Core admission owns the selected finite capacity and known facts.
        # An already sealed cut must finish unchanged, including after restart.
        sealed = any(row.get('sealed') is True for row in states)
        if sealed_only and not sealed:return
        old = [node for node in self.nodes if node['cec_public_key_hex'] in self.financial_members]
        exercise_subset = len(old) == 4 and len(target) == 3
        reports = [self.fee_control(node,'seal')['report_b64'] for node in old[:-1]]
        before = self.height() if exercise_subset else None
        if exercise_subset:
            self.until(self.height,lambda h:h>before,'S06_NATIVE_PROGRESS_WITHHELD_OLD_REPORT',seconds=120)
            need(all(not self.fee_control(node,'status')['financial_ready'] for node in target),'S06_FINANCIAL_CLOSED_WITHOUT_ALL_OLD')
        reports.append(self.fee_control(old[-1],'seal')['report_b64'])
        self.fee_height = self.height()
        self.history(self.fee_height)
        manifest = self.fee_assemble(dict(operation='manifest',reports_hex=[base64.b64decode(raw,validate=True).hex() for raw in reports]))
        need({row['cec_key_hex'] for row in manifest['old_members'] if row['power'] > 0} == self.financial_members
             and {row['cec_key_hex'] for row in manifest['target_members'] if row['power'] > 0} == {row['cec_public_key_hex'] for row in target},'S06_EXACT_OLD_TARGET_MANIFEST')
        acks = []
        for node in target:
            digest = self.fee_upload(node,'manifest',bytes.fromhex(manifest['manifest_hex']))
            acks.append(self.fee_control(node,'install',sha256_hex=digest)['ack_b64'])
        before_ack = None
        if exercise_subset:
            withheld = acks[-1]
            before_ack = self.height()
            self.until(self.height,lambda h:h>before_ack,'S06_NATIVE_PROGRESS_WITHHELD_TARGET_ACK',seconds=120)
            self.history(self.height())
            need(all(not self.fee_control(node,'status')['financial_ready'] for node in target),'S06_FINANCIAL_CLOSED_WITHOUT_ALL_TARGET_ACKS')
            participant = target[-1]
            # Reopen only the same low-power participant's retained signing stores.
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
            self.lifecycle('s06-reopen-ack-participant','start')
            digest = self.fee_upload(participant,'manifest',bytes.fromhex(manifest['manifest_hex']))
            need(self.fee_control(participant,'install',sha256_hex=digest)['ack_b64'] == withheld,'S06_EXACT_DURABLE_TARGET_ACK')
        complete = self.fee_assemble(dict(operation='completion',manifest_hex=manifest['manifest_hex'],acks_hex=[base64.b64decode(raw,validate=True).hex() for raw in acks]))
        for node in target:
            digest = self.fee_upload(node,'completion',bytes.fromhex(complete['completion_hex']))
            self.fee_control(node,'release',sha256_hex=digest)
        need(all(self.fee_control(node,'status')['financial_ready'] for node in target),'S06_ALL_TARGET_RELEASED')
        self.financial_members = {row['cec_public_key_hex'] for row in target}
        save(base.ROOT/'results'/f'handover-{self.fee_height}.json',dict(manifest=manifest,completion=complete,
            withheld_old_report_native_before=before,withheld_target_ack_native_before=before_ack,exact_reopened_ack=exercise_subset,after=self.height(),target_members=len(target)))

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
        retained = (root/'requests'/f'{label}-approval.json').exists()
        fresh_payout = label in ('retain-exact-redemption-fee','exact-redeemed-note-onward') and not retained
        if fresh_payout:
            need(exit_reservation_boundary(self.height(),100) is None,'S06_FRESH_PAYOUT_TRANSFER_HEADROOM')
        self.handover(retained_continuation=retained)
        if fresh_payout:
            need(exit_reservation_boundary(self.height(),100) is None,'S06_FRESH_PAYOUT_TRANSFER_HEADROOM')
        self.step('transfer',CEC_DPOS_S06_REQUEST=str(path))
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

    def cold_complete(self):
        root = base.ROOT
        need(root == ROOTS[0] and self.continuation is not None
             and not os.path.lexists(root/'cold-preflight.json'), 'S06_INCOMPLETE_COLD_ONLY')
        need((root/'restored/bob/restore-complete').read_bytes() == b'CEC-S26-RESTORED-REOPENED\n'
             and (root/'original-owner-offline.json').is_file(), 'S06_COLD_ALREADY_RESTORED')
        refusal = read(root/'restored/recovery-stale-writer-refusal.json')
        checked = read(root/'recovery-kit-check.json')
        need(refusal.get('status') == checked.get('status') == 'PASS'
             and refusal.get('selected_original_survivor_denied_stale_header') is True
             and refusal.get('request_body_dispatched') is False
             and checked['kit']['sha256_hex'] == sha(root/'saved-recovery/bob-original-kit')
             and checked['card']['sha256_hex'] == sha(root/'saved-recovery/bob-original-card.json'), 'S06_COLD_ORIGINAL_CHECKS_REQUIRED')
        stops = list(root.glob('controller-stop-*.json'))
        need(stops, 'S06_PRIOR_FAILED_CONTROLLER_STOP')
        prior_stop = max(stops,key=lambda p:int(p.stem.rsplit('-',1)[1]))
        stopped = read(prior_stop)
        need(stopped.get('success') is False and stopped.get('clock_error') is None
             and isinstance(stopped.get('owned_stop'),list), 'S06_PRIOR_FAILED_CONTROLLER_STOP')
        base.stopped_owned_handles(self.run)
        through = 0
        for height in range(1,4097):
            paths = [root/'history'/f'{stem}-{height}.json' for stem in ('block','commit','replay')]
            if not all(path.is_file() and not path.is_symlink() for path in paths):break
            through = height
        need(through >= 2, 'S06_RETAINED_SIGNED_F_PLUS_ONE')
        final = through-1
        self.fee_height = final
        originals = ('runtime.json','artifact-bindings.json','reviewed-plan.json','plan.json','owners.json',
                     'identities.json','identity-input.json','native/manifest.json','clock-origin.json',
                     'saved-recovery/bob-original-kit','saved-recovery/bob-original-card.json',
                     'recovery-kit-check.json','original-owner-offline.json','restored/bob/restore-complete',
                     'restored/recovery-stale-writer-refusal.json')
        original_hashes = {name:sha(root/name) for name in originals}
        clock_before = int.from_bytes((root/'clock').read_bytes(),'big')
        need(len((root/'clock').read_bytes()) == 8 and clock_before >= read(root/'clock-origin.json')['unix_seconds'],
             'S06_ORIGINAL_CLOCK_REQUIRED')
        results = {}
        began = time.monotonic()
        completed = False
        try:
            self.clock(resume=True)
            self.start_providers()
            self.start_recovery_history(through)
            for name in ('recovery-import-checks','recovery-reopen'):
                prior = set(root.glob(f'{name}-s06-at-{final}-*.json'))
                phase(self.capture,self.roles,name,final)
                added = set(root.glob(f'{name}-s06-at-{final}-*.json'))-prior
                need(len(added) == 1, 'S06_COLD_EXACT_CHECK_RESULT')
                result = added.pop(); value = read(result)
                need(value.get('status') == 'PASS' and value.get('height') == final
                     and value.get('original_kit_only') is True and value.get('disk_reopened') is True
                     and value.get('new_financial_approval_or_proof') is False, 'S06_COLD_AUTHENTICATED_CHECK')
                results[name] = dict(path=str(result.relative_to(root)),sha256=sha(result))
            completed = True
        finally:
            errors, owned_stop = [], []
            try: owned_stop = self.capture.stop()
            except BaseException as problem: errors.append(str(problem))
            finally:
                self.stop_clock.set()
                if self.clock_thread is not None:self.clock_thread.join(3)
            if self.clock_thread is not None and self.clock_thread.is_alive():errors.append('S06_CLOCK_NOT_STOPPED')
            if self.clock_error is not None:errors.append(self.clock_error)
            try: base.stopped_owned_handles(self.run)
            except BaseException as problem: errors.append(str(problem))
            cleanup = root/f'cold-complete-stop-{time.time_ns()}.json'
            save(cleanup,dict(status='PASS' if not errors else 'FAIL',checks_completed=completed,
                owned_stop=owned_stop,errors=errors,clock_error=self.clock_error,native_restarted=False))
            need(not errors,'S06_COLD_COMPLETION_CLEANUP')
        need({name:sha(root/name) for name in originals} == original_hashes, 'S06_COLD_ORIGINAL_INPUTS_UNCHANGED')
        clock_after = int.from_bytes((root/'clock').read_bytes(),'big')
        need(clock_after >= clock_before, 'S06_COLD_ORIGINAL_CLOCK_MONOTONIC')
        save(root/'cold-preflight.json',dict(status='PASS',clock=self.plan['clock'],roles=self.roles,
            original_kit_checked=True,financial_operations=0,native_restarted=False,
            verified_height=final,authenticated_follow_on_height=through,retained_history_through=through,
            original_inputs_sha256=original_hashes,prior_failed_stop_sha256=sha(prior_stop),
            continuation=self.continuation,results=results,cleanup=dict(path=cleanup.name,sha256=sha(cleanup)),
            clock_before=clock_before,clock_after=clock_after,elapsed_seconds=time.monotonic()-began))

    def native_prefix(self):
        root = base.ROOT
        fee = self.plan['offered_fee_atoms']
        if (root/'original-owner-offline.json').exists():
            labels = ('initial','removed-operator','protected-original-exit-unrealized')
            need(all((root/'results'/f'snapshot-{label}-1.json').is_file()
                     and (root/f's06-{label}-owner-1-snapshot.json').is_file() for label in labels),
                 'S06_RETAINED_PRELOSS_SNAPSHOTS_REQUIRED')
            completed = ('alice-topup','bob-deposit','bob-realize-entry','bob-move','alice-adopt',
                         'alice-full-self-exit','alice-realize-entry','independent-inactive-exit','bob-pending-topup')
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
                 and (root/'results/alice-liquid-funding.json').is_file(),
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
            return source_pool,target_pool,removed,preloss,confirmed['bob-pending-topup'],confirmed['independent-inactive-exit']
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
        self.settle('alice-adopt',0,dict(op='adopt',fee=fee,entitlement=own['identity']))
        def original_operator_exit():
            adopted = read(root/'results/alice-adopt-prepare.json')['response']['staking']['outputs'][0]
            operator = next(row for row in self.status(0)['claims'] if row['claim'] == adopted)
            return dict(op='request',fee=fee,claim=operator['claim'],units=operator['units'])
        # Preparing locks the original claim but cannot enter the epoch
        # scheduler. Overlap this work with Move's wait; no intervening
        # claim operation may change its proof anchor before submission.
        self.prepare_staking('alice-full-self-exit',0,original_operator_exit)
        # A same-snapshot full operator exit makes this source ineligible
        # for moving. Authenticate the original Move first, keeping its
        # private result unrealized for the later earlier-kit recovery.
        move_effective = self.boundary(bob_move['height'])
        moved = self.snapshot('move-effective-before-removal',owners=(1,))
        need(len(moved['moves']) == 1 and moved['moves'][0]['quote'] is not None
             and moved['moves'][0]['effective_height'] == move_effective
             and moved['moves'][0]['destination'] == target_pool,
             'S06_ORIGINAL_MOVE_EFFECTIVE_BEFORE_OPERATOR_EXIT')
        operator_exit = self.settle('alice-full-self-exit',0,original_operator_exit)
        if not (root/'results/alice-realize-entry-confirmed.json').exists():
            original = root/'requests/alice-realize-entry-prepare.json'
            action = read(original)['operation'] if original.exists() else self.claim_operation(0,[12],source_pool,'realize_entry')
            held = self.command('alice-realize-entry-prepare',0,action)['response']['staking']
            self.command('alice-realize-entry-prove',0,dict(op='prove',plan=held['plan']))
            if not (root/'results/outstanding-financial-before-subset.json').exists():
                candidate = read(root/'results/alice-realize-entry-prove-candidate.json')
                self.handover()
                reserved = self.api(1,'reserve_payment',payment_b64=candidate['candidate_b64'])
                need(reserved.get('status') == 'RESERVED_NOT_PUBLISHED' and reserved.get('reserve_b64'),'S06_REAL_OUTSTANDING_OLD_RESERVATION')
                save(root/'results/outstanding-financial-before-subset.json',dict(plan=held['plan'],candidate=candidate,reservation=reserved,height=self.height()))
        self.snapshot('protected-active-pending-unrealized-move')
        self.boundary(max(bob_move['height'],operator_exit['height']))
        self.handover()
        self.settle('alice-realize-entry',0,dict(op='realize_entry',fee=fee,claim=read(root/'requests/alice-realize-entry-prepare.json')['operation']['claim']))
        if not (root/'operator-offline.json').exists():self.refund_entry_residuals(0)
        removed = self.snapshot('removed-operator')
        need(len(removed['power']) == 3,'S06_GENUINE_FOUR_TO_THREE')
        self.stop_operator()
        def partial_inactive_exit():
            active = self.claim(1,[3],source_pool)
            need(active['units'] > 1, 'S06_PROPER_PARTIAL_EXIT')
            return dict(op='request',fee=fee,claim=active['claim'],units=active['units']//2)
        independent_exit = self.settle('independent-inactive-exit',1,partial_inactive_exit)
        late_deposit = self.settle('bob-pending-topup',1,dict(op='deposit',fee=fee,pool=target_pool,role='delegation',principal_atoms=1,source='43'*32))
        preloss = self.snapshot('protected-original-exit-unrealized')
        return source_pool,target_pool,removed,preloss,late_deposit,independent_exit

    def execute_s06(self,cold=False):
        root = base.ROOT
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
                    original_kit_checked=True,financial_operations=0,elapsed_seconds=time.monotonic()-began))
                success = True
                return
            fee = self.plan['offered_fee_atoms']
            source_pool,target_pool,removed,preloss,late_deposit,independent_exit = self.native_prefix()
            need(len(preloss['exits']) == 1 and preloss['exits'][0]['effective_height'] == independent_exit['height'],'S06_PRELOSS_ACCEPTED_IMMUTABLE_INACTIVE_EXIT')
            late_entry = next(e for e in preloss['entries'] if e['source'] == '43'*32)
            need(late_entry['accepted_height'] == late_deposit['height']
                 and late_entry['pool'] == target_pool and late_entry['principal'] == 4096
                 and late_entry['realized_height'] is None,
                 'S06_ORIGINAL_UNREALIZED_FUNDED_ENTRY_AT_LOSS')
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
            # Finish the recovered exit and exact payout spend before waiting
            # for the late entry. Fresh ordinary admission ends at MAX8;
            # authenticated prepaid claim completions retain their own route.
            self.settle('restored-realize-exit',1,lambda:self.claim_operation(1,[7],source_pool,'realize'))
            exit_claim = self.lineage_claim(1,'restored-realize-exit','restored-close-exit',4,source_pool,'close')
            cut = self.snapshot('maturing')
            maturity = int(next(c['maturity_seconds'] for c in cut['claims'] if c['claim'] == exit_claim['claim']))
            def mature():
                checkpoint = self.api(1,'get_checkpoint',height=self.height()-1)
                block = json.loads(checkpoint.block); header = block.get('result',block)['block']['header']
                return int(datetime.fromisoformat(header['time'].replace('Z','+00:00')).timestamp()) >= maturity
            self.until(mature,bool,'S06_ACTUAL_FINALIZED_MATURITY',seconds=self.plan['controller_seconds'])
            self.settle('restored-close-exit',1,dict(op='close',fee=fee,claim=exit_claim['claim']))
            self.snapshot('redemption-fee-before')
            available = int(read(root/'s06-redemption-fee-before-owner-1-snapshot.json')['balances']['00'*32])
            retained_fees = 4*fee-1
            after_redeem_fees = retained_fees-fee
            need(available > fee+retained_fees,'S06_EXACT_REDEMPTION_FEE_HEADROOM')
            # Retain the owner's existing funding for Redeem, Move, Entry and
            # its possible residual refund. The verified onward change supplies
            # the last atom; no replacement funding is needed.
            self.transfer('retain-exact-redemption-fee',1,2,available-fee-retained_fees)
            self.snapshot('redemption-fee-selected')
            need(int(read(root/'s06-redemption-fee-selected-owner-1-snapshot.json')['balances']['00'*32]) == retained_fees,'S06_EXACT_FEE_BEFORE_REDEMPTION')
            mature_claim = self.lineage_claim(1,'restored-close-exit','restored-redeem',6,source_pool,'redeem')
            redemption = self.settle('restored-redeem',1,dict(op='redeem',fee=fee,claim=mature_claim['claim']))
            need(redemption['payout_atoms'] > fee+1 and redemption['payout_atoms']-1 > after_redeem_fees
                 and redemption['payout_nullifier'],'S06_USABLE_REDEEMED_NOTE')
            self.snapshot('redemption')
            liquid = read(root/'s06-redemption-owner-1-snapshot.json')
            spendable = [row for row in liquid['notes'] if row['eligible'] and row['asset'] == '00'*32]
            payout = [row for row in spendable if row['nullifier'] == redemption['payout_nullifier']]
            need(len(payout) == 1 and int(payout[0]['amount']) == redemption['payout_atoms']
                 and sum(int(row['amount']) for row in spendable if row['nullifier'] != redemption['payout_nullifier']) == after_redeem_fees,
                 'S06_EXACT_AUTHENTICATED_PAYOUT_AND_RETAINED_FEES')
            onward = self.transfer('exact-redeemed-note-onward',1,2,redemption['payout_atoms']-fee-1,redemption['payout_nullifier'])
            received = read(root/'s06-exact-redeemed-note-onward-received-owner-2-snapshot.json')
            need(any(row['origin'] == onward and row['eligible'] and row['asset'] == '00'*32
                     and int(row['amount']) == redemption['payout_atoms']-fee-1 for row in received['notes']),'S06_EXACT_PAYOUT_RECIPIENT_SPENDABLE')
            change = read(root/'s06-exact-redeemed-note-onward-received-owner-1-snapshot.json')
            need(any(row['origin'] == onward and row['eligible'] and row['asset'] == '00'*32 and int(row['amount']) == 1 for row in change['notes']),'S06_EXACT_OWNER_CHANGE_SPENDABLE')
            self.settle('restored-realize-move',1,lambda:self.claim_operation(1,[11],source_pool,'realize_move'))
            moved_ids = read(root/'results/restored-realize-move-prepare.json')['response']['staking']['outputs']
            destination_claim = next(c for c in self.status(1)['claims'] if c['claim'] in moved_ids and c['class'] == 3 and c['pool'] == target_pool)
            need(destination_claim['units'] == move_quote['destination_units'],'S06_MOVE_REALIZATION_DOES_NOT_REPRICE')
            self.boundary(late_deposit['height'])
            self.handover()
            self.settle('restored-realize-pending',1,lambda:self.claim_operation(1,[12],target_pool,'realize_entry'))
            self.refund_entry_residuals(1)
            self.step('recovery-reopen')
            final = self.snapshot('final')
            need(len(final['power']) == 3 and final['latest_reward_atoms'] == 4000000
                 and int(final['funded_subsidy_atoms']) == final['height']*4000000,'S06_ONE_SUBSIDY_PER_SIGNED_BLOCK')
            monetary = read(root/'s06-final-owner-1-snapshot.json')
            transfers = [read(root/'results'/f'{label}.json') for label in ('alice-liquid-funding','retain-exact-redemption-fee','exact-redeemed-note-onward')]
            proved_count = len(list((root/'results').glob('*-prove-candidate.json')))
            exact_fees = proved_count*fee + sum(row['fee'] for row in transfers)
            need(int(monetary['fee_holding']) == 0 and int(final['funded_fee_atoms']) == exact_fees,'S06_ALL_ACTUAL_FEES_RECONCILED')
            need(all(int(row['current_stock']) == int(row['current_flow']) for row in final['pools']),'S06_ALL_POOL_F_CONSERVATION')
            save(root/'result.json',dict(status='PASS',scope='genuine funded entry, actual epoch conversion, direct move, subset handover, independent inactive exit, original-kit restore and exact redeemed-note spend',
                verified_height=final['height'],authenticated_follow_on_height=final['height']+1,fee_atoms=exact_fees,whole_system=final['whole_system'],
                final_stock_quanta=str(sum(int(row['current_stock']) for row in final['pools'])),final_current_flow_quanta=str(sum(int(row['current_flow']) for row in final['pools'])),original_kit_predates_deposits=True,donor_denied=True,native_members=3,
                primary_controller_selection=dict(path=self.primary_controller_selection.name,sha256=sha(self.primary_controller_selection)) if self.primary_controller_selection is not None else None,
                owner_selection=dict(path=f'owner-selection-{self.owner_build}.json',sha256=sha(root/f'owner-selection-{self.owner_build}.json')) if self.owner_build is not None else None,
                native_build_id=self.native_build_id,
                redeemed_payout_nullifier=redemption['payout_nullifier'],clock=self.plan['clock']))
            success = True
        finally:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','finish-prepare','cold-preflight','cold-complete','run','resume','phase'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--phase')
    parser.add_argument('--height',type=int,default=1)
    parser.add_argument('--owner-build')
    parser.add_argument('--native-build')
    supplement = parser.add_mutually_exclusive_group()
    supplement.add_argument('--continuation-build')
    supplement.add_argument('--controller-build')
    args = parser.parse_args()
    need(args.root in ROOTS and args.root.is_absolute() and not args.root.is_symlink(),'S06_EXACT_ROOT')
    base.ROOT = args.root
    need((args.action == 'cold-complete') == (args.continuation_build is not None), 'S06_EXACT_CONTINUATION_ACTION')
    need(args.controller_build is None or (args.root == ROOTS[1] and args.action in ('run','resume','phase')),
         'S06_PRIMARY_CONTROLLER_ACTION')
    need(args.owner_build is None or (args.root == ROOTS[1] and args.action in ('run','resume','phase')
         and args.continuation_build is None), 'S06_PRIMARY_OWNER_ACTION')
    need(args.native_build is None or (args.root == ROOTS[1] and args.action in ('run','resume','phase')
         and args.continuation_build is None), 'S06_PRIMARY_NATIVE_ACTION')
    if args.action in ('prepare','finish-prepare'):
        need(args.roles and args.plan and args.engine_guard_candidate,'S06_PREPARE_INPUTS')
        prepare(args,finish=args.action == 'finish-prepare')
    else:
        journey = Journey(continuation_build=args.continuation_build,controller_build=args.controller_build,owner_build=args.owner_build,native_build=args.native_build)
        if args.action == 'cold-complete':journey.cold_complete()
        elif args.action == 'phase':
            need(args.phase is not None,'S06_EXACT_PHASE')
            phase(journey.capture,journey.roles,args.phase,args.height)
        else:
            need((args.action == 'cold-preflight') == (args.root == ROOTS[0]),'S06_COLD_OR_PRIMARY_ROOT')
            if args.root == ROOTS[1]:
                frozen = read(ROOTS[0]/'cold-preflight.json')
                need(frozen['status'] == 'PASS' and frozen['clock'] == journey.plan['clock']
                     and frozen['roles'] == journey.runtime['roles'],'S06_COLD_PREFLIGHT_FIRST')
            journey.execute_s06(cold=args.action == 'cold-preflight')

if __name__ == '__main__': main()
