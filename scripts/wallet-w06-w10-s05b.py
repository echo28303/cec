#!/usr/bin/env python3
"""One fresh exact S05B supported Derived native recovery, without settlement.

Check immutable role/source/lock selections before services. The original fixed
root and finite monotonic deadline are never reset. Historical S09 routes,
credentials, artifacts and resume flags are not execution inputs.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import errno
import subprocess
import tempfile
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec')
ROOT = EXPECTED_C / '.local/w5b1'
SCHEMA = 'cec-wallet-w06-w10-s05b-artifacts-v1'
LOCK = 'dbab82c0915790dd78b7b12235bc7aa9b73139dd892e9186d51625833b93ed0d'
ROLES = {'wallet_test', 'signed_fixture', 'helper', 'archive', 'provider', 'coordinator',
         'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'history',
         'engine', 'engine_guard', 'view_crypto', 'view_scopes', 'view_reader'}
REQUIRED_SOURCES = {
    'Cargo.lock', 'experiments/pndr-mailbox/Cargo.lock', 'experiments/pndr-private/Cargo.lock',
    'crates/cec-wallet/src/wallet_w06_w10_s05b_journey.rs',
    'crates/cec-wallet/src/native_restore_staging.rs',
    'crates/cec-wallet/src/native_catalog_owner.rs',
    'crates/cec-wallet/src/protected_master_recovery/inactive.rs',
    'crates/cec-wallet/src/protected_master_recovery/progress.rs',
    'crates/cec-wallet/src/wallet_recovery_package/inactive_v3.rs',
    'crates/cec-wallet/src/pndr_owner_backend.rs',
    'crates/cec-wallet/src/personal_records.rs', 'crates/cec-core/src/pndr_wallet_s05b_binding.rs',
    'crates/cec-core/src/pndr_catalog_authority.rs', 'crates/cec-wallet-catalog/src/lineage.rs',
    'crates/cec-wallet/src/native_catalog.rs', 'crates/cec-wallet/src/native_catalog_opening.rs', 'crates/cec-wallet/src/catalog_client.rs',
    'crates/cec-wallet/src/protected_catalog.rs', 'crates/cec-wallet/src/protected_catalog_source.rs',
    'crates/cec-wallet/src/protected_master_recovery.rs', 'crates/cec-wallet/src/native_session_recovered_master.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s05b_journey.rs',
    'experiments/pndr-mailbox/src/catalog_authority.rs',
    'crates/cec-core/src/pndr_s28_grant.rs', 'crates/cec-ledger/src/local_authorization.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s05b_native.rs',
    'crates/cec-wallet/src/protected_recovered_owner.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs', 'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/pndr_recovery.rs', 'crates/cec-wallet/src/protected_worker.rs',
    'crates/cec-wallet/src/pndr_owner_runtime.rs', 'crates/cec-wallet/src/protected_setup.rs',
    'crates/cec-wallet/src/wallet_recovery_package.rs',
    'experiments/pndr-mailbox/src/store.rs', 'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/mod.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/multi_routes.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'scripts/wallet-w06-w10-s05b.py', 'scripts/wallet-w04-w05-s01b.py',
}
SELECTORS = {
    'journey': 'wallet_w06_w10_s05b_native::journey::supported_derived_recovery',
}
spec = importlib.util.spec_from_file_location('s05b_isolation_primitives', C / 'scripts/wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
need, sha, private_dir = base.need, base.sha, base.private_dir


def selection(path):
    need(C == EXPECTED_C and path.is_absolute() and path.resolve(strict=True) == path,
         'exact S05B checkout and canonical role selection required')
    need(path.stat().st_size <= 262144 and sha(C / 'Cargo.lock') == LOCK,
         'reviewed proof lock and bounded role selection required')
    selected = json.loads(path.read_bytes())
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'} and selected['schema'] == SCHEMA
         and set(selected['roles']) == ROLES, 'complete fresh S05B role selection required')
    sources = selected['source_files_sha256']
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources), 'S05B consumed source closure required')
    for relative, digest in sources.items():
        relative = Path(relative)
        target = C / relative
        need(not relative.is_absolute() and '..' not in relative.parts
             and target.resolve(strict=True) == target and sha(target) == digest,
             'S05B selected source closure changed')
    for row in selected['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact immutable executable pin fields required')
        executable = Path(row['path'])
        digest = row['sha256_hex']
        need(executable.is_absolute() and executable.resolve(strict=True) == executable
             and executable.name == digest and sha(executable) == digest,
             'S05B executable must be the selected immutable artifact-store object')
    return selected


def write(path, raw):
    with path.open('xb') as output:
        os.chmod(path, 0o600)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


ORIGINAL_CAPTURE_LAUNCH = 'c823a2a483bfd8c5cc30844271f64c2136471201a6d83ea295cf2c0bae4e7b8a'
ORIGINAL_CAPTURE_STOP = 'e0332220cb3833d3324abd44a235ad8c9123b4af2eacc3109bee913fe3232360'
ORIGINAL_CAPTURE_DEADLINE = 743019773931607
ORIGINAL_CAPTURE_SCRATCH = Path('/dev/shm/cec-w5b-xlktuwvd')


def resume_capture_inputs(selected):
    need(sha(ROOT/'launch.json')==ORIGINAL_CAPTURE_LAUNCH
         and sha(ROOT/'stop.json')==ORIGINAL_CAPTURE_STOP,
         'exact stopped campaign01 launch and failure must remain retained')
    launch=json.loads((ROOT/'launch.json').read_bytes())
    stop=json.loads((ROOT/'stop.json').read_bytes())
    need(launch['schema']=='cec-wallet-w06-w10-s05b-launch-v1'
         and launch['selector']==SELECTORS['journey']
         and launch['block_interval_ms']==12000 and launch['epoch_blocks']==5
         and launch['cleanup_seconds']==90 and launch['new_payments']==0
         and launch['deadline_monotonic_ns']==ORIGINAL_CAPTURE_DEADLINE
         and launch['scratch']==str(ORIGINAL_CAPTURE_SCRATCH)
         and stop['status']=='STOPPED' and stop['result']=='FAIL'
         and stop['test_process_returncode']==101
         and stop['private_runtime_retained']==str(ORIGINAL_CAPTURE_SCRATCH),
         'original pre-capture stop/clock/profile required')
    need(ORIGINAL_CAPTURE_DEADLINE-time.monotonic_ns()>=2010*10**9,
         'original remaining action budget cannot fit the 2010-second tail; no clock renewal')
    original=json.loads((ROOT/'roles.json').read_bytes())
    need(sha(ROOT/'roles.json')==launch['roles_sha256'] and original['schema']==SCHEMA
         and set(original['roles'])==ROLES, 'original immutable role selection changed')
    for name in ROLES-{'wallet_test'}:
        need(original['roles'][name]==selected['roles'][name],
             'capture continuation preserves every original signed worker/service pin')
    scratch=ORIGINAL_CAPTURE_SCRATCH
    private_dir(scratch); private_dir(scratch/'run'); private_dir(scratch/'inputs')
    for name in ('a','b','c','package'):
        path=scratch/'inputs'/name
        m=path.lstat()
        need(path.resolve(strict=True)==path and stat.S_ISREG(m.st_mode)
             and m.st_uid==os.getuid() and stat.S_IMODE(m.st_mode)==0o600 and m.st_size==32,
             'original independent credentials must remain retained')
    need(not (scratch/'inputs/companion').exists()
         and {p.name for p in (ROOT/'recovery').iterdir()}=={'receive-bundle','change-bundle'}
         and not any((ROOT/'b').iterdir()) and not any((ROOT/'c').iterdir()),
         'exact pre-export/pre-destination checkpoint required')
    source=ROOT/'a/vault'
    for name in ('custody-v1','vault-v1/CURRENT','account/saved/original-kit.cec',
                 'account/saved/original-card.cec','personal-records-v1','catalog/catalog.enc'):
        need((source/name).is_file(), 'original protected source checkpoint is incomplete')
    need(any(source.glob('native-catalog-*.enc'))
         and not any((ROOT/'recovery').glob('portable-recovery-*')),
         'original Catalog enrollment and absent portable intent required')
    run=scratch/'run'
    for name in ('clock','funding-origin'):
        need((run/name).read_bytes()==(112).to_bytes(8,'big'), 'original logical clock changed')
    for name in ('services.plan','native/pndr-local-authorization.json','native/history-trust',
                 'native/public/engine-genesis.json','p/sa/config','p/sb/config','p/ra/config','p/rb/config'):
        need((run/name).is_file(), 'original service/history input is incomplete')
    # Probe only known IPC sockets. Disposal itself occurs inside the resumed
    # process after reauthentication and only for the stale coordinator inode;
    # provider startup owns its existing exact stale-socket protocol.
    for name in ('p/c.sock','p/sa/m.sock','p/sb/m.sock','p/ra/m.sock','p/rb/m.sock'):
        path=run/name
        before=path.lstat()
        need(stat.S_ISSOCK(before.st_mode) and before.st_uid==os.getuid()
             and stat.S_IMODE(before.st_mode)==0o600, 'owner-private original transport required')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try: probe.connect(str(path))
            except OSError as error: need(error.errno==errno.ECONNREFUSED, 'original transport state is uncertain')
            else: need(False, 'live original services cannot be replaced')
        after=path.lstat()
        need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino), 'original transport changed during probe')
    need(not (ROOT/'launch-resume-01.json').exists(), 'one exact capture supplement only')
    checkpoint={}
    for prefix in (source,ROOT/'recovery',run/'native',run/'p'):
        for path in sorted(prefix.rglob('*')):
            if path.is_file() and not path.is_symlink():
                checkpoint[str(path)]=sha(path)
    return scratch,ORIGINAL_CAPTURE_DEADLINE,checkpoint


def run(args, selected, *, s06=False, r2=False, worker_preflight=False):
    record_root = args.preflight_output if worker_preflight else ROOT
    storage_root = ROOT
    leaves = ('a', 'b', 'c', 'recovery', 'public-retained') + (('control',) if r2 else ())
    cleanup_seconds = 600 if s06 else 90
    need(not s06 or (not args.resume_capture and args.seconds == 7800), "exact fresh S06 finite parent required")
    need(ROOT.parent.resolve(strict=True) == ROOT.parent, 'canonical S05B parent required')
    for leaf in ('p/c.sock', 'p/sa/m.sock', 'p/sb/m.sock', 'c/recovered/runtime.control'):
        need(len(os.fsencode(ROOT / leaf)) <= 107, 'S05B Unix socket path exceeds kernel bound')
    if args.resume_capture:
        scratch,deadline,checkpoint=resume_capture_inputs(selected)
        suffix='-resume-01'
        write(ROOT/('roles'+suffix+'.json'),args.roles.read_bytes())
        write(ROOT/('launch'+suffix+'.json'),json.dumps(dict(
            schema='cec-wallet-w06-w10-s05b-capture-supplement-v1',
            original_launch_sha256=ORIGINAL_CAPTURE_LAUNCH,
            original_stop_sha256=ORIGINAL_CAPTURE_STOP,
            original_roles_sha256=sha(ROOT/'roles.json'),
            corrected_roles_sha256=sha(args.roles),original_deadline_monotonic_ns=deadline,
            original_private_runtime=str(scratch),checkpoint_files_sha256=checkpoint,
            exact_original_capture_package_id='b8'*32,new_genesis=False,new_payments=0,
            only_caller_role_may_change=True,minimum_remaining_action_seconds=2010,
            original_cleanup_reserve_seconds=90),sort_keys=True).encode())
    else:
        # Explicitly selected R3/R4 no-funded components mount a new empty
        # scratch/storage tree at this path; it never mounts retained w6s4.
        # Funded launches and all historical launch meanings still refuse an
        # existing root. This is not a restart or a second recovery fixture.
        need((worker_preflight and r2 and args.attempt in ('r3', 'r4-primary', 'r4-replacement', 'r4-final', 'r5-primary', 'r5-replacement', 'r5-final')) or not os.path.lexists(ROOT),
             'fresh absent S05B run root required; no reset or retry root')
        private_dir(record_root, create=True)
        scratch = Path(tempfile.mkdtemp(prefix='cec-w6s-' if s06 else 'cec-w5b-', dir='/dev/shm'))
        private_dir(scratch)
        for leaf in ('inputs', 'run'):
            private_dir(scratch / leaf, create=True)
        storage_root = scratch / 'storage' if worker_preflight else ROOT
        if worker_preflight: private_dir(storage_root, create=True)
        for leaf in leaves:
            private_dir(storage_root / leaf, create=True)
        for device in (() if worker_preflight else ('a', 'b', 'c', 'package')):
            write(scratch / 'inputs' / device, secrets.token_bytes(32))
        deadline = args.r2_action_deadline_ns if r2 else time.monotonic_ns() + (args.seconds - cleanup_seconds) * 10**9
        launch = dict(schema='cec-wallet-w06-w10-s06-launch-v1' if s06 else 'cec-wallet-w06-w10-s05b-launch-v1', roles_sha256=sha(args.roles),
                      deadline_monotonic_ns=deadline, cleanup_seconds=cleanup_seconds,
                      block_interval_ms=12000, epoch_blocks=5, selector=SELECTORS[args.case],
                      scratch=str(scratch), new_payments=1 if s06 and not worker_preflight else 0)
        if r2: launch.update(attempt=args.attempt, cleanup_deadline_monotonic_ns=args.r2_cleanup_deadline_ns, worker_preflight=worker_preflight)
        write(record_root / 'launch.json', json.dumps(launch, sort_keys=True).encode())
        write(record_root / 'roles.json', args.roles.read_bytes())
        suffix=''
    bwrap = Path('/usr/bin/bwrap').resolve(strict=True)
    bash = Path('/bin/bash').resolve(strict=True)
    ldd = Path('/usr/bin/ldd').resolve(strict=True)
    files = {'/usr/bin/bwrap': bwrap, '/bin/bash': bash, '/usr/bin/ldd': ldd}
    for tool in (bwrap, bash, ldd):
        metadata = tool.stat()
        need(metadata.st_uid == 0 and not metadata.st_mode & 0o022, 'trusted sandbox runtime required')
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    for row in selected['roles'].values():
        files[row['path']] = Path(row['path'])
    for program in list(files.values()):
        if program == ldd:
            continue
        probe = subprocess.run([str(ldd), str(program)], env={'LANG':'C','LC_ALL':'C'},
                               capture_output=True, timeout=30)
        if probe.returncode == 0:
            files.update(base.libraries(program))
        else:
            need(b'not a dynamic executable' in probe.stderr or b'statically linked' in probe.stdout,
                 'S05B executable dependency inspection failed')
    command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for target in [*files, str(ROOT), '/inputs']
               for parent in Path(target).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda value:(value.count('/'),value)):
        command += ['--perms','0700','--dir',parent]
    for target, source in files.items():
        command += ['--ro-bind',str(source),target]
    command += ['--bind',str(scratch / 'run'),str(ROOT), '--bind',str(scratch / 'inputs'),'/inputs',
                '--ro-bind',str(args.roles),'/inputs/s05b-roles.json', '--dir','/dev/shm','--tmpfs','/dev/shm']
    for leaf in leaves:
        command += ['--bind',str(storage_root / leaf),str(ROOT / leaf)]
    environment={'HOME':'/tmp', 'TMPDIR':'/tmp', 'LANG':'C','LC_ALL':'C',
                       'CEC_S01B_ROLES':'/inputs/s05b-roles.json','CEC_W06_W10_S05B':'1',
                       'CEC_W06_W10_S05B_DEADLINE_NS':str(deadline),
                       'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1'}
    if s06:
        environment.update(CEC_W06_W10_S06='1', CEC_W06_W10_S06_DEADLINE_NS=str(deadline))
    if r2:
        environment.update(CEC_W06_W10_S06_R2_ATTEMPT=args.attempt, CEC_W06_W10_S06_R2_CLEANUP_DEADLINE_NS=str(args.r2_cleanup_deadline_ns))
        if args.attempt == 'r3':
            environment['CEC_W06_W10_S06_R3'] = '1'
        if args.attempt in ('r4-primary', 'r4-replacement', 'r4-final'):
            environment['CEC_W06_W10_S06_R4'] = '1'
        if args.attempt in ('r5-primary', 'r5-replacement', 'r5-final'):
            environment['CEC_W06_W10_S06_R5'] = '1'
        if worker_preflight: environment['CEC_W06_W10_S06_R2_PREFLIGHT']='1'
    if args.resume_capture:
        environment['CEC_W06_W10_S05B_RESUME_CAPTURE']='1'
    for key,value in environment.items():
        command += ['--setenv',key,value]
    command += ['--remount-ro','/','--chdir',str(ROOT),'--',selected['roles']['wallet_test']['path'],
                '--exact',SELECTORS[args.case],'--ignored','--nocapture','--test-threads=1']
    status = 'FAIL'
    with (scratch / ('stdout'+suffix)).open('xb') as output, (scratch / ('stderr'+suffix)).open('xb') as error:
        if args.resume_capture:
            need(deadline-time.monotonic_ns()>=2010*10**9,
                 'remaining original action budget no longer fits the selected 2010-second tail')
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,stdout=output,stderr=error,
                                   close_fds=True,start_new_session=True)
        try:
            if r2:
                try: process.wait(timeout=max(0,(deadline-time.monotonic_ns())/10**9))
                except subprocess.TimeoutExpired:
                    write(record_root/'action-expired.json',json.dumps(dict(action_deadline_monotonic_ns=deadline, cleanup_deadline_monotonic_ns=args.r2_cleanup_deadline_ns, shutdown='cooperative signer drain; no automatic signal')).encode())
                    # The bounded owner refuses new effects and joins its signer.
                    # A real cleanup overrun is retained rather than killing a
                    # potentially signing process to manufacture on-time cleanup.
                    process.wait()
            else:
                process.wait(timeout=max(0,(deadline-time.monotonic_ns())/10**9))
            need(process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (scratch/('stdout'+suffix)).read_bytes(),
                 'exact S05B native selector failed')
            status = 'PASS'
        finally:
            if r2 and process.poll() is None:
                process.wait()
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid,signal.SIGKILL)
                    process.wait(timeout=10)
            stopped=dict(status='STOPPED', result=status, test_process_returncode=process.returncode,
                         private_runtime_retained=str(scratch))
            if r2:
                ended=time.monotonic_ns()
                stopped.update(ended_monotonic_ns=ended,
                               cleanup_overrun_ns=max(0,ended-args.r2_cleanup_deadline_ns))
            write(record_root / ('stop'+suffix+'.json'),json.dumps(stopped).encode())
    print(f'{"S06-R2" if r2 else "S06" if s06 else "S05B"} {args.case}: {status}; owned test process stopped; private evidence retained')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles',required=True,type=Path)
    parser.add_argument('--seconds',type=int,default=3300)
    parser.add_argument('--check-only',action='store_true')
    parser.add_argument('--resume-capture',action='store_true')
    args=parser.parse_args()
    args.case='journey'
    need(900 <= args.seconds <= 3600, 'finite S05B budget including cleanup required')
    selected=selection(args.roles)
    if args.check_only:
        if args.resume_capture: resume_capture_inputs(selected)
        print('S05B exact role/source/lock selections verified; services NOT_RUN')
    else:
        run(args,selected)

if __name__ == '__main__':
    main()
