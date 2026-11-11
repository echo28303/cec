#!/usr/bin/env python3
"""Run one fresh bounded S09 fixture from reviewed immutable roles.

No build, historical campaign continuation, deadline renewal or arbitrary source
directory is accepted. --resume-initialized only continues this stopped S09
original before its first backend/provider admission; --resume-protected reopens
its checked saved kit and original stopped services before Catalog enrollment. The Rust journey further isolates the recovery destination.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import errno
import subprocess
import tempfile
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec')
ROOT = EXPECTED_C / '.local/w09r3'
SCHEMA = 'cec-wallet-w04-w05-s09-artifacts-v1'
LOCK = 'f46b824e2e5a5af811546df4c8e2d74bd1fde3d89ee9f9fff36ca22c5df98527'
ROLES = {'wallet_test', 'signed_fixture', 'helper', 'archive', 'provider', 'coordinator',
         'envelope', 'seal', 'contact', 'verifier', 'current_discovery', 'history',
         'engine', 'engine_guard', 'view_crypto', 'view_scopes', 'view_reader'}
REQUIRED_SOURCES = {
    'Cargo.lock', 'crates/cec-core/src/pndr_wallet_s09_binding.rs',
    'crates/cec-core/src/pndr_catalog_authority.rs', 'crates/cec-wallet-catalog/src/lineage.rs',
    'crates/cec-wallet/src/native_catalog.rs', 'crates/cec-wallet/src/native_catalog_opening.rs', 'crates/cec-wallet/src/catalog_client.rs',
    'crates/cec-wallet/src/protected_catalog.rs', 'crates/cec-wallet/src/protected_catalog_source.rs',
    'crates/cec-wallet/src/protected_master_recovery.rs', 'crates/cec-wallet/src/native_session_recovered_master.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s09_journey.rs',
    'experiments/pndr-mailbox/src/catalog_authority.rs',
    'crates/cec-core/src/pndr_s28_grant.rs', 'crates/cec-ledger/src/local_authorization.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s09_native.rs',
    'crates/cec-wallet/src/protected_recovered_owner.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs', 'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/pndr_recovery.rs', 'crates/cec-wallet/src/protected_worker.rs',
    'crates/cec-wallet/src/pndr_owner_runtime.rs', 'crates/cec-wallet/src/protected_setup.rs',
    'crates/cec-wallet/src/wallet_recovery_package.rs',
    'experiments/pndr-mailbox/src/store.rs', 'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'scripts/wallet-w04-w05-s09.py', 'scripts/wallet-w04-w05-s01b.py',
}
SELECTORS = {
    'fixture': 'wallet_w04_w05_s09_native::fresh_fixture_services',
    'journey': 'wallet_w04_w05_s09_native::journey::catalog_and_full_master_recovery',
}
spec = importlib.util.spec_from_file_location('s09_isolation_primitives', C / 'scripts/wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
need, sha, private_dir = base.need, base.sha, base.private_dir


def selection(path):
    need(C == EXPECTED_C and path.is_absolute() and path.resolve(strict=True) == path,
         'exact S09 checkout and canonical role selection required')
    need(path.stat().st_size <= 262144 and sha(C / 'Cargo.lock') == LOCK,
         'reviewed proof lock and bounded role selection required')
    selected = json.loads(path.read_bytes())
    need(set(selected) == {'schema', 'roles', 'source_files_sha256'} and selected['schema'] == SCHEMA
         and set(selected['roles']) == ROLES, 'complete fresh S09 role selection required')
    sources = selected['source_files_sha256']
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources), 'S09 consumed source closure required')
    for relative, digest in sources.items():
        relative = Path(relative)
        target = C / relative
        need(not relative.is_absolute() and '..' not in relative.parts
             and target.resolve(strict=True) == target and sha(target) == digest,
             'S09 selected source closure changed')
    for row in selected['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact immutable executable pin fields required')
        executable = Path(row['path'])
        digest = row['sha256_hex']
        need(executable.is_absolute() and executable.resolve(strict=True) == executable
             and executable.name == digest and sha(executable) == digest,
             'S09 executable must be the selected immutable artifact-store object')
    return selected


def write(path, raw):
    with path.open('xb') as output:
        os.chmod(path, 0o600)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def bounded_json(path):
    need(path.resolve(strict=True)==path and path.stat().st_size<=1024*1024,
         'canonical bounded retained S09 record required')
    return json.loads(path.read_bytes())


COMPLETED_OWNER_FILES = (
    'recovered-owner-selection', 'recovered-owner-selection.authority-lock',
    'recovered-owner-lock-selection', 'recovered-owner-lock-selection.authority-lock',
    'recovered-owner-runtime.lock', 'restore-complete',
)


def completed_owner_checkpoint():
    """Pin the completed engine prefix; the adapter authenticates its records."""
    owner=ROOT/'c/recovered'
    if not any(os.path.lexists(owner/name) for name in COMPLETED_OWNER_FILES):
        return {}
    hashes={}
    for name in COMPLETED_OWNER_FILES:
        path=owner/name
        metadata=path.lstat()
        need(path.resolve(strict=True)==path and stat.S_ISREG(metadata.st_mode)
             and metadata.st_uid==os.getuid() and stat.S_IMODE(metadata.st_mode)==0o600,
             'exact private completed owner checkpoint files required')
        if name.endswith('.authority-lock') or name=='recovered-owner-runtime.lock':
            need(metadata.st_size==0, 'completed owner lock-file shape changed')
        else:
            need(0<metadata.st_size<=4096, 'bounded completed owner checkpoint required')
        hashes[name]=sha(path)
    need((owner/'restore-complete').read_bytes()==b'CEC-S26-RESTORED-REOPENED\n'
         and not os.path.lexists(ROOT/'c/s09-opening-0') and not os.path.lexists(ROOT/'c/s09-result'),
         'completed original restore must precede the first successful runtime opening')
    return hashes


def fenced_attempt():
    """Choose one unused suffix after a complete, stopped original chain."""
    launch=bounded_json(ROOT/'launch.json')
    original=bounded_json(ROOT/'roles.json')
    previous_launch=ROOT/'launch.json';previous_stop=ROOT/'stop.json'
    initial_stop=bounded_json(previous_stop)
    need(initial_stop.get('status')=='STOPPED' and initial_stop.get('result')=='FAIL'
         and initial_stop.get('test_process_returncode')==101
         and initial_stop.get('private_runtime_retained')==launch['scratch'],
         'original stopped failed launch is required for fenced continuation')
    available=None
    for ordinal in range(1,6):
        suffix='-owner-fenced-continuation'+('' if ordinal==1 else '-'+str(ordinal))
        paths=[ROOT/(prefix+suffix+'.json') for prefix in ('launch','roles','stop')]
        present=[os.path.lexists(path) for path in paths]
        if not any(present):
            if available is None: available=(ordinal,suffix,previous_launch,previous_stop)
            continue
        need(available is None and all(present),
             'fenced continuation has an incomplete, running or nonconsecutive attempt')
        prior,roles,stopped=map(bounded_json,paths)
        need(prior.get('schema')=='cec-wallet-w04-w05-s09-owner-fenced-continuation-v1'
             and prior.get('attempt_ordinal',1)==ordinal
             and prior.get('original_launch_sha256')==sha(ROOT/'launch.json')
             and prior.get('original_roles_sha256')==sha(ROOT/'roles.json')
             and prior.get('corrected_roles_sha256')==sha(paths[1])
             and prior.get('previous_launch_sha256')==sha(previous_launch)
             and prior.get('previous_stop_sha256')==sha(previous_stop)
             and prior.get('scratch')==launch['scratch'] and prior.get('new_payments')==0
             and prior.get('original_deadline_monotonic_ns')==launch['deadline_monotonic_ns']
             and stopped.get('status')=='STOPPED' and stopped.get('result')=='FAIL'
             and stopped.get('test_process_returncode')==101
             and stopped.get('private_runtime_retained')==launch['scratch']
             and roles.get('schema')==SCHEMA and set(roles.get('roles',{}))==ROLES,
             'exact stopped original fenced continuation chain required')
        for name in ROLES-{'wallet_test'}:
            need(roles['roles'][name]==original['roles'][name], 'prior fenced continuation changed original helper pins')
        for field,relative in (
                ('c_master_marker_sha256','c/vault/custody-v1'),
                ('c_master_current_sha256','c/vault/vault-v1/CURRENT'),
                ('c_owner_pending_sha256','c/recovered/recovered-owner-pending'),
                ('same_pair_fence_sha256','c/recovered/same-pair-fence'),
                ('archive_opening_sha256','c/recovered/shared-archive-opening')):
            need(prior.get(field)==sha(ROOT/relative), 'original fenced owner custody or FENCE changed')
        need(prior.get('original_provider_export_sha256')==sha(Path(launch['scratch'])/'run/catalog-provider-enrollment'),
             'original fenced provider export changed')
        need(prior['original_provider_export_sha256']==sha(Path(launch['scratch'])/('catalog-provider-enrollment-before'+suffix)),
             'retained prior fenced provider export changed')
        for capture in prior.get('retained_child_captures',[]):
            need(sha(Path(capture['retained']))==capture['sha256'], 'retained prior fenced diagnostics changed')
        if 'completed_owner_checkpoint_sha256' in prior:
            need(prior['completed_owner_checkpoint_sha256']==completed_owner_checkpoint(),
                 'completed original owner selection or runtime locks changed')
        previous_launch,previous_stop=paths[0],paths[2]
    need(available is not None, 'five fenced continuation attempts exhausted; no further launch permitted')
    return available


def initialized_inputs(args, selected, *, protected=False, owner=False, owner_import=False, owner_fenced=False):
    """Select the stopped original before backend/provider/Catalog admission."""
    need(args.case=='journey', 'only the original initialized journey may continue')
    private_dir(ROOT)
    launch=bounded_json(ROOT/'launch.json')
    fenced=fenced_attempt() if owner_fenced else None
    stopped=bounded_json(fenced[3] if fenced else ROOT/('stop-owner-continuation.json' if owner_import else 'stop-protected-continuation.json' if owner else 'stop-initialized-continuation.json' if protected else 'stop.json'))
    need(launch.get('schema')=='cec-wallet-w04-w05-s09-launch-v1'
         and launch.get('selector')==SELECTORS['journey'] and launch.get('new_payments')==0
         and launch.get('block_interval_ms')==12000 and launch.get('epoch_blocks')==5
         and launch.get('cleanup_seconds')==90 and stopped.get('status')=='STOPPED'
         and stopped.get('result')=='FAIL' and stopped.get('test_process_returncode')==101,
         'exact stopped initialized original S09 required')
    original=bounded_json(ROOT/'roles.json')
    need(sha(ROOT/'roles.json')==launch['roles_sha256'] and original['schema']==SCHEMA
         and set(original['roles'])==ROLES, 'original role manifest identity changed')
    for name in ROLES-{'wallet_test'}:
        need(original['roles'][name]==selected['roles'][name],
             'initialized continuation preserves every original signed helper/service pin')
    scratch=Path(launch['scratch'])
    need(scratch.parent==Path('/dev/shm') and scratch.name.startswith('cec-w09-')
         and stopped.get('private_runtime_retained')==str(scratch),
         'exact original private runtime required')
    private_dir(scratch);private_dir(scratch/'run');private_dir(scratch/'inputs')
    for name in ('a','b','c','package'):
        path=scratch/'inputs'/name
        need(path.resolve(strict=True)==path and path.stat().st_size==32,
             'original independent credentials must remain unchanged')
    run=scratch/'run'
    if owner:
        if not owner_fenced:
            previous=bounded_json(ROOT/'launch-protected-continuation.json')
            need(previous['original_launch_sha256']==sha(ROOT/'launch.json')
                 and previous['original_roles_sha256']==sha(ROOT/'roles.json')
                 and previous['corrected_roles_sha256']==sha(ROOT/'roles-protected-continuation.json')
                 and previous['scratch']==str(scratch) and previous['original_deadline_monotonic_ns']==launch['deadline_monotonic_ns'],
                 'original protected continuation chain changed')
        c_master=ROOT/'c/vault';c_owner=ROOT/'c/recovered'
        private_dir(c_master);private_dir(c_owner)
        expected_owner={'custody-v1','recovered-owner-pending','recovered-owner-pending.authority-lock'}
        if owner_fenced:
            expected_owner|={'engine-genesis.json','history-cache','owner','public-pages','public-pages.original-sources','reconstruction',
                             'same-pair-fence','shared-archive-opening','shared-archive-opening.authority-lock','writer-context','writer-context.authority-lock'}
            need((c_owner/'same-pair-fence').is_file() and (c_owner/'same-pair-fence').stat().st_size>128
                 and (c_owner/'writer-context').is_file() and (c_owner/'shared-archive-opening').is_file(),
                 'retained signed FENCE, current writer and protected archive opening required')
            checkpoint=completed_owner_checkpoint()
            if checkpoint:
                expected_owner.update(checkpoint)
                verifier_names={p.name for p in c_owner.iterdir()}-expected_owner
                need(len(verifier_names)<=32 and all(re.fullmatch(
                    r'(?:publication-verifier|selected-import-verifier)-[0-9a-f]{32}',name)
                    for name in verifier_names), 'only bounded original completed-owner verifier directories may remain')
                for name in verifier_names: private_dir(c_owner/name)
                expected_owner.update(verifier_names)
        if owner_import:
            expected_owner|={'engine-genesis.json','history-cache','reconstruction'}
            prior_owner=bounded_json(ROOT/'launch-owner-continuation.json')
            need(prior_owner['original_launch_sha256']==sha(ROOT/'launch.json')
                 and prior_owner['original_deadline_monotonic_ns']==launch['deadline_monotonic_ns']
                 and prior_owner['corrected_roles_sha256']==sha(ROOT/'roles-owner-continuation.json')
                 and prior_owner['c_master_marker_sha256']==sha(c_master/'custody-v1')
                 and prior_owner['c_master_current_sha256']==sha(c_master/'vault-v1/CURRENT')
                 and prior_owner['c_owner_pending_sha256']==sha(c_owner/'recovered-owner-pending'),
                 'original owner keys, pending operation, CURRENT or deadline changed')
        need({p.name for p in c_owner.iterdir()}==expected_owner
             and (c_master/'custody-v1').read_bytes()==(c_owner/'custody-v1').read_bytes()
             and (c_master/'captured-master').is_file() and (c_master/'catalog').is_dir()
             and any(c_master.glob('native-catalog-*.enc')) and not (ROOT/'c/s09-result').exists(),
             'exact original C master, selected Catalog and pre-FENCE owner pending required')
        need(all((ROOT/'recovery'/name).is_file() for name in ('full-wallet.cec','catalog-continuity.cec','intended','approval','expected-latest'))
             and (scratch/'inputs/companion').is_file(), 'original saved recovery dependencies required')
    else:
        need(all(not any((ROOT/name).iterdir()) for name in ('b','c','recovery'))
             and not any((ROOT/'a/vault').glob('native-catalog-*.enc')),
             'original continuation precedes Catalog enrollment and all other devices')
    if (protected or owner) and not owner_fenced:
        previous=bounded_json(ROOT/'launch-initialized-continuation.json')
        need(previous['original_launch_sha256']==sha(ROOT/'launch.json')
             and previous['original_roles_sha256']==sha(ROOT/'roles.json')
             and previous['corrected_roles_sha256']==sha(ROOT/'roles-initialized-continuation.json')
             and previous['scratch']==str(scratch)
             and previous['original_deadline_monotonic_ns']==launch['deadline_monotonic_ns'],
             'original initialized continuation chain changed')
        for name in ('w/p','p','runtime-captures'):
            private_dir(run/name)
        need((run/'services.plan').is_file() and (run/'catalog-provider-enrollment').is_file()
             and (run/'catalog-provider-enrollment').read_bytes().startswith(b'PNDRW09CATS\x01')
             and not (scratch/('catalog-provider-enrollment-before-owner-import-continuation' if owner_import else 'catalog-provider-enrollment-before-owner-continuation' if owner else 'catalog-provider-enrollment-before-protected-continuation')).exists()
             and all((ROOT/'a/vault/account/saved'/name).is_file() for name in ('original-kit.cec','original-card.cec')),
             'exact saved protected source and retained original service state required')
    elif not owner_fenced:
        need(not any((run/name).exists() for name in ('w','p','services.plan','catalog-provider-enrollment','runtime-captures'))
             and not (ROOT/'a/vault/account/saved').exists(),
             'initialized continuation must precede all service and Catalog enrollment')
    if owner_fenced:
        for name in ('w/p','p','runtime-captures'): private_dir(run/name)
        need((run/'services.plan').is_file() and (run/'catalog-provider-enrollment').is_file()
             and not (scratch/('catalog-provider-enrollment-before'+fenced[1])).exists(), 'original stopped service state required')
    permit=bounded_json(run/'native/pndr-local-authorization.json')
    need(permit['schema_version']=='cec-wallet-w04-w05-s09-local-network-authorization-v1'
         and permit['pndr_binding']['schema_version']=='cec-wallet-w04-w05-s09-binding-v1'
         and permit['pndr_binding']['owners'][0]['owner_root']==str(ROOT/'a/vault/account')
         and permit['pndr_binding']['restored_owner_root']==str(ROOT/'c/recovered')
         and sha(run/'native/public/engine-genesis.json')==permit['engine_genesis_sha256_hex']
         and sha(run/'native/profile/Cargo.lock')==LOCK,
         'original S09 genesis/profile/purpose and root selections changed')
    need((run/'native/pndr-local-authorization.json').read_bytes()==(ROOT/'public-retained/pndr-local-authorization.json').read_bytes()
         and (run/'native/public/engine-genesis.json').read_bytes()==(ROOT/'public-retained/engine-genesis.json').read_bytes(),
         'original separately retained public authorization/genesis changed')
    for saved in (ROOT/'public-retained/profile').iterdir():
        need(saved.is_file() and saved.read_bytes()==(run/'native/profile'/saved.name).read_bytes(),
             'original separately retained proof profile changed')
    for saved in (ROOT/'public-retained/history').iterdir():
        need(saved.is_file() and saved.read_bytes()==(run/'native/public/blocks'/saved.name).read_bytes(),
             'original separately retained signed history changed')
    for node in permit['nodes']:
        logical=Path(node['engine_config_path'])
        need(logical.is_relative_to(ROOT/'native/validators')
             and sha(run/logical.relative_to(ROOT))==node['engine_config_sha256_hex'],
             'original signed configuration binding changed')
    for name,row in permit['pndr_binding']['workers'].items():
        need(row['path']==original['roles'][name]['path'] and row['sha256_hex']==original['roles'][name]['sha256_hex'],
             'original permit worker binding changed')
    for name in ('clock','funding-origin'):
        need((run/name).read_bytes()==(112).to_bytes(8,'big'), 'original financial clock changed')
    deadline=launch['deadline_monotonic_ns']
    need(type(deadline) is int and deadline>time.monotonic_ns(), 'original S09 deadline expired')
    return scratch,deadline


def stale_original_sockets(scratch):
    """Three disposable IPC inodes after the recorded namespace terminated."""
    rows=[]
    for tail in ('p/c.sock','p/sa/m.sock','p/sb/m.sock'):
        path=scratch/'run'/tail
        try:
            before=path.lstat()
        except FileNotFoundError:
            continue
        private_dir(path.parent)
        need(path.resolve(strict=True)==path and stat.S_ISSOCK(before.st_mode)
             and before.st_uid==os.getuid() and stat.S_IMODE(before.st_mode)==0o600,
             'only exact owner-private original Unix transports may be disposed')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(path))
            except OSError as error:
                need(error.errno==errno.ECONNREFUSED,'original Unix transport is not proven stopped')
            else:
                need(False,'live original Unix transport must not be replaced')
        after=path.lstat()
        need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'original transport inode changed during probe')
        rows.append(dict(relative=tail,device=before.st_dev,inode=before.st_ino,
                         uid=before.st_uid,mode=stat.S_IMODE(before.st_mode),observed='ECONNREFUSED'))
    return rows


def dispose_stale_original_sockets(scratch, rows):
    for row in rows:
        need(row['relative'] in ('p/c.sock','p/sa/m.sock','p/sb/m.sock'),'unselected IPC cleanup refused')
        path=scratch/'run'/row['relative']
        before=path.lstat()
        need(stat.S_ISSOCK(before.st_mode) and (before.st_dev,before.st_ino,before.st_uid,stat.S_IMODE(before.st_mode))
             ==(row['device'],row['inode'],row['uid'],row['mode']),'original stale transport changed before disposal')
        # A successful connection is never treated as stale, even after the
        # retained terminal process record and earlier exact refusal probe.
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try: probe.connect(str(path))
            except OSError as error: need(error.errno==errno.ECONNREFUSED,'original transport became live or uncertain')
            else: need(False,'live original transport must not be replaced')
        after=path.lstat()
        need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),'original transport changed at disposal')
        path.unlink()
        descriptor=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)


def run(args, selected):
    need(ROOT.parent.resolve(strict=True) == ROOT.parent, 'canonical S09 parent required')
    for leaf in ('p/c.sock', 'p/sa/m.sock', 'p/sb/m.sock', 'c/recovered/runtime.control'):
        need(len(os.fsencode(ROOT / leaf)) <= 107, 'S09 Unix socket path exceeds kernel bound')
    if args.resume_initialized or args.resume_protected or args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
        scratch,deadline=initialized_inputs(args,selected,protected=args.resume_protected,owner=args.resume_owner or args.resume_owner_import or args.resume_owner_fenced,owner_import=args.resume_owner_import,owner_fenced=args.resume_owner_fenced)
        stage='owner-fenced' if args.resume_owner_fenced else 'owner-import' if args.resume_owner_import else 'owner' if args.resume_owner else 'protected' if args.resume_protected else 'initialized'
        suffix='-'+stage+'-continuation'
        fenced=fenced_attempt() if args.resume_owner_fenced else None
        if fenced: suffix=fenced[1]
        write(ROOT/('roles'+suffix+'.json'),args.roles.read_bytes())
        continuation=dict(schema='cec-wallet-w04-w05-s09-'+stage+'-continuation-v1',
            original_launch_sha256=sha(ROOT/'launch.json'), original_roles_sha256=sha(ROOT/'roles.json'),
            corrected_roles_sha256=sha(args.roles), scratch=str(scratch),
            original_deadline_monotonic_ns=deadline,new_payments=0)
        if args.resume_protected or args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
            continuation['previous_launch_sha256']=sha(ROOT/('launch.json' if args.resume_owner_fenced else 'launch-initialized-continuation.json'))
            continuation['previous_stop_sha256']=sha(ROOT/('stop.json' if args.resume_owner_fenced else 'stop-initialized-continuation.json'))
            continuation['original_provider_export_sha256']=sha(scratch/'run/catalog-provider-enrollment')
            continuation['stale_original_sockets']=stale_original_sockets(scratch)
            if args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
                continuation['previous_launch_sha256']=sha(ROOT/('launch.json' if args.resume_owner_fenced else 'launch-protected-continuation.json'))
                continuation['previous_stop_sha256']=sha(ROOT/('stop.json' if args.resume_owner_fenced else 'stop-protected-continuation.json'))
                continuation['c_master_marker_sha256']=sha(ROOT/'c/vault/custody-v1')
                continuation['c_master_current_sha256']=sha(ROOT/'c/vault/vault-v1/CURRENT')
                continuation['c_owner_pending_sha256']=sha(ROOT/'c/recovered/recovered-owner-pending')
                if args.resume_owner_fenced:
                    continuation['attempt_ordinal']=fenced[0]
                    continuation['previous_launch_sha256']=sha(fenced[2])
                    continuation['previous_stop_sha256']=sha(fenced[3])
                    continuation['same_pair_fence_sha256']=sha(ROOT/'c/recovered/same-pair-fence')
                    continuation['archive_opening_sha256']=sha(ROOT/'c/recovered/shared-archive-opening')
                    checkpoint=completed_owner_checkpoint()
                    if checkpoint: continuation['completed_owner_checkpoint_sha256']=checkpoint
                if args.resume_owner_import:
                    continuation['previous_launch_sha256']=sha(ROOT/'launch-owner-continuation.json')
                    continuation['previous_stop_sha256']=sha(ROOT/'stop-owner-continuation.json')
                    continuation['retained_child_captures']=[]
                    for extension in ('stdout','stderr','process'):
                        original=scratch/'run'/('recovery-peer-owner-continuation.'+extension)
                        retained=scratch/('before-owner-import-recovery-peer-owner-continuation.'+extension)
                        need(original.is_file() and original.resolve(strict=True)==original and not retained.exists(),
                             'exact original child diagnostics must be retained without replacement')
                        continuation['retained_child_captures'].append(dict(original=str(original),retained=str(retained),sha256=sha(original)))
                if args.resume_owner_fenced and fenced[0]>1:
                    continuation['retained_child_captures']=[]
                    for extension in ('stdout','stderr','process'):
                        original=scratch/'run'/('recovery-peer-owner-continuation.'+extension)
                        retained=scratch/('before'+suffix+'-recovery-peer-owner-continuation.'+extension)
                        metadata=original.lstat()
                        need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid==os.getuid()
                             and stat.S_IMODE(metadata.st_mode)==0o600
                             and original.resolve(strict=True)==original and not os.path.lexists(retained),
                             'exact private prior fenced child diagnostics must be retained without replacement')
                        continuation['retained_child_captures'].append(dict(original=str(original),retained=str(retained),sha256=sha(original)))
        write(ROOT/('launch'+suffix+'.json'),json.dumps(continuation,sort_keys=True).encode())
    else:
        need(not os.path.lexists(ROOT), 'fresh absent S09 run root required; no reset or retry root')
        private_dir(ROOT, create=True)
        scratch = Path(tempfile.mkdtemp(prefix='cec-w09-', dir='/dev/shm'))
        private_dir(scratch)
        for leaf in ('inputs', 'run'):
            private_dir(scratch / leaf, create=True)
        for leaf in ('a', 'b', 'c', 'recovery', 'public-retained'):
            private_dir(ROOT / leaf, create=True)
        for device in ('a', 'b', 'c', 'package'):
            write(scratch / 'inputs' / device, secrets.token_bytes(32))
        deadline = time.monotonic_ns() + (args.seconds - 90) * 10**9
        launch = dict(schema='cec-wallet-w04-w05-s09-launch-v1', roles_sha256=sha(args.roles),
                      deadline_monotonic_ns=deadline, cleanup_seconds=90,
                      block_interval_ms=12000, epoch_blocks=5, selector=SELECTORS[args.case],
                      scratch=str(scratch), new_payments=0)
        write(ROOT / 'launch.json', json.dumps(launch, sort_keys=True).encode())
        write(ROOT / 'roles.json', args.roles.read_bytes())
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
                 'S09 executable dependency inspection failed')
    command = [str(bwrap), '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--clearenv', '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for target in [*files, str(ROOT), '/inputs']
               for parent in Path(target).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda value:(value.count('/'),value)):
        command += ['--perms','0700','--dir',parent]
    for target, source in files.items():
        command += ['--ro-bind',str(source),target]
    command += ['--bind',str(scratch / 'run'),str(ROOT), '--bind',str(scratch / 'inputs'),'/inputs',
                '--ro-bind',str(args.roles),'/inputs/s09-roles.json', '--dir','/dev/shm','--tmpfs','/dev/shm']
    for leaf in ('a', 'b', 'c', 'recovery', 'public-retained'):
        command += ['--bind',str(ROOT / leaf),str(ROOT / leaf)]
    if args.resume_protected or args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
        backup_name='catalog-provider-enrollment-before'+suffix
        command += ['--ro-bind',str(scratch/backup_name),
                    '/inputs/catalog-provider-enrollment-before-protected-continuation']
    environment={'HOME':'/tmp', 'TMPDIR':'/tmp', 'LANG':'C','LC_ALL':'C',
                       'CEC_S01B_ROLES':'/inputs/s09-roles.json','CEC_W04_W05_S09':'1',
                       'CEC_W04_W05_S09_DEADLINE_NS':str(deadline),
                       'RAYON_NUM_THREADS':'4','RUST_TEST_THREADS':'1'}
    if args.resume_initialized:
        environment['CEC_W04_W05_S09_RESUME_INITIALIZED']='1'
    if args.resume_protected:
        environment['CEC_W04_W05_S09_RESUME_PROTECTED']='1'
    if args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
        environment['CEC_W04_W05_S09_RESUME_OWNER']='1'
    if args.resume_owner_fenced:
        environment['CEC_W04_W05_S09_RESUME_OWNER_FENCED']='1'
    for key,value in environment.items():
        command += ['--setenv',key,value]
    command += ['--remount-ro','/','--chdir',str(ROOT),'--',selected['roles']['wallet_test']['path'],
                '--exact',SELECTORS[args.case],'--ignored','--nocapture','--test-threads=1']
    status = 'FAIL'
    with (scratch / ('stdout'+suffix)).open('xb') as output, (scratch / ('stderr'+suffix)).open('xb') as error:
        if args.resume_protected or args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
            dispose_stale_original_sockets(scratch,continuation['stale_original_sockets'])
            if 'retained_child_captures' in continuation:
                for capture in continuation['retained_child_captures']:
                    original=Path(capture['original']);retained=Path(capture['retained'])
                    need(not retained.exists() and sha(original)==capture['sha256'],'original child capture changed before retention')
                    os.rename(original,retained)
                    need(sha(retained)==capture['sha256'],'retained child capture changed')
            original=scratch/'run/catalog-provider-enrollment'
            backup=scratch/backup_name
            need(not backup.exists(), 'original provider export backup must be absent')
            os.rename(original,backup)
            for directory in (scratch,scratch/'run'):
                descriptor=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(descriptor)
                finally: os.close(descriptor)
            need(sha(backup)==continuation['original_provider_export_sha256'], 'original provider export changed while retaining it')
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL,stdout=output,stderr=error,
                                   close_fds=True,start_new_session=True)
        try:
            process.wait(timeout=max(0,(deadline-time.monotonic_ns())/10**9))
            need(process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (scratch/('stdout'+suffix)).read_bytes(),
                 'exact S09 native selector failed')
            status = 'PASS'
        finally:
            if process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid,signal.SIGKILL)
                    process.wait(timeout=10)
            write(ROOT / ('stop'+suffix+'.json'),json.dumps(dict(status='STOPPED', result=status,
                  test_process_returncode=process.returncode, private_runtime_retained=str(scratch))).encode())
    print(f'S09 {args.case}: {status}; owned test process stopped; private evidence retained')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--case', choices=tuple(SELECTORS), default='journey')
    parser.add_argument('--seconds', type=int, default=3300)
    parser.add_argument('--check-only', action='store_true')
    stages=parser.add_mutually_exclusive_group()
    stages.add_argument('--resume-initialized', action='store_true')
    stages.add_argument('--resume-protected', action='store_true')
    stages.add_argument('--resume-owner', action='store_true')
    stages.add_argument('--resume-owner-import', action='store_true')
    stages.add_argument('--resume-owner-fenced', action='store_true')
    args=parser.parse_args()
    need(900 <= args.seconds <= 3600, 'bounded S09 budget including cleanup required')
    selected=selection(args.roles)
    if args.check_only:
        if args.resume_initialized or args.resume_protected or args.resume_owner or args.resume_owner_import or args.resume_owner_fenced:
            initialized_inputs(args,selected,protected=args.resume_protected,owner=args.resume_owner or args.resume_owner_import or args.resume_owner_fenced,owner_import=args.resume_owner_import,owner_fenced=args.resume_owner_fenced)
        print('S09 exact role/source/lock selections verified; runtime NOT_RUN')
    else:
        run(args,selected)

if __name__ == '__main__':
    main()
