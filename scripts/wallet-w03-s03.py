#!/usr/bin/env python3
"""Finite W03 S03: two derived accounts, genuine protection and one CEC/NAM payment."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import socket
import stat
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec')
PARENT = C/'.local/w03-s03'
ROOTS = tuple(PARENT/name for name in ('r1','r2'))
spec = importlib.util.spec_from_file_location('wallet_w03_s03_s06', C/'scripts/dpos-s06.py')
s06 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s06)
base = s06.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
s06.ROOTS = ROOTS
s06.PARENT = PARENT
s06.SELECTOR = 'nam_payments_native::wallet_w03_s03::native_w03_phase'


def preflight(root):
    need(C == EXPECTED_C and root in ROOTS and root.resolve() == root, 'W03_EXACT_SCOPE')
    paths = [root/f'owner-{n}.sock{suffix}' for n in range(3) for suffix in ('','.control')]
    paths += [root/role/'c.sock' for role in ('p','q','r')]
    paths += [root/role/peer/'provider.sock' for role in ('p','q','r') for peer in ('sa','sb','ra','rb')]
    longest = max(len(os.fsencode(path)) for path in paths)
    need(longest <= 107 and s06.EPOCH_BLOCKS == 5, 'W03_SOCKET_AND_FIVE_BLOCK_EPOCH')
    return dict(schema='cec-wallet-w03-s03-preflight-v1',epoch_blocks=5,profile='DposS06Local',
                maximum_socket_bytes=longest,controller_sha256=sha(Path(__file__)))


def free_endpoints(addresses):
    need(len(addresses) == 21 and len(set(addresses)) == 21, 'W03_ALL_21_DISTINCT_ENDPOINTS')
    held = []
    try:
        for address in addresses:
            host, port = address.rsplit(':',1)
            need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536, 'W03_LOOPBACK_ENDPOINT')
            listener = socket.socket(); held.append(listener)
            listener.bind((host,int(port)))
    finally:
        for listener in held: listener.close()


def original_deadline(parent=PARENT, now=None, boot=None):
    """One retained parent across preparation, reopen and conditional r2."""
    now = time.monotonic_ns() if now is None else now
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    path = parent/'live-deadline.json'
    if not os.path.lexists(path):
        exact(path,base.encoded(dict(schema='cec-wallet-w03-s03-original-deadline-v1',
            boot_id=boot,started_monotonic_ns=now,deadline_monotonic_ns=now+7200*10**9)))
    value = read(path)
    need(set(value) == {'schema','boot_id','started_monotonic_ns','deadline_monotonic_ns'}
         and value['schema'] == 'cec-wallet-w03-s03-original-deadline-v1'
         and value['boot_id'] == boot and type(value['started_monotonic_ns']) is int
         and type(value['deadline_monotonic_ns']) is int
         and value['deadline_monotonic_ns']-value['started_monotonic_ns'] == 7200*10**9
         and value['started_monotonic_ns'] <= now < value['deadline_monotonic_ns'], 'W03_ORIGINAL_DEADLINE_EXPIRED_OR_CHANGED')
    return value['deadline_monotonic_ns']


def validate_fixture_input(path):
    need(path.is_absolute() and path.resolve() == path, 'W03_PRIVATE_INPUT_PATH')
    info = path.lstat(); parent = path.parent.stat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
         and info.st_size == 160 and parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
         'W03_OWNER_PRIVATE_160_BYTE_INPUT')


def corrected_r2(diagnosis):
    need(diagnosis is not None and ROOTS[0].is_dir(), 'W03_R2_REQUIRES_RETAINED_R1')
    value = read(diagnosis)
    need(value.get('failed_root') == str(ROOTS[0]) and value.get('diagnosis') and value.get('correction')
         and value.get('prefinancial_failure') is True and value.get('owned_process_cleanup_verified') is True,
         'W03_R2_DIAGNOSED_PREFINANCIAL_CORRECTION')
    need(not (ROOTS[0]/'requests/w03-payment-approval.json').exists()
         and not (ROOTS[0]/'results/w03-payment.json').exists(), 'W03_RECONCILE_ORIGINAL_FINANCIAL_STATE')
    # Confirm every retained child identity is gone; PID reuse is harmless.
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    children = [read(path) for path in (ROOTS[0]/'captures').glob('*/process.json')]
    if (ROOTS[0]/'native/processes.json').exists():
        children += read(ROOTS[0]/'native/processes.json')['processes']
    for child in children:
        proc = Path(f"/proc/{child['pid']}/stat")
        if child.get('boot_id') == boot and proc.exists():
            need(proc.read_text().rsplit(')',1)[1].split()[19] != child['start_ticks'], 'W03_R1_OWNED_CHILD_STILL_ACTIVE')


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root), 'W03_ABSENT_ATTEMPT_ROOT')
    if args.root == ROOTS[1]: corrected_r2(args.correction)
    validate_fixture_input(args.fixture_input)
    selected = read(args.roles)
    need(selected['_build_metadata']['wallet_w03_s03_driver_sha256'] == sha(Path(__file__)), 'W03_SOURCE_BOUND_DRIVER')
    need(s06.policy(args.plan)['controller_seconds'] == 7200, 'W03_ORIGINAL_7200_PLAN')
    lab = base.module('w03_endpoint_preflight',C/'scripts/cec-lab')
    args.w03_endpoints = [f'127.0.0.1:{port}' for port in lab.choose_ports(21)]
    free_endpoints(args.w03_endpoints)
    base.private_dir(PARENT)
    args.w03_deadline_ns = original_deadline()
    args.wallet_w03 = True
    s06.prepare(args)
    save(args.root/'w03-preflight.json',check)


def resume_protection(journey, root):
    if not (root/'recovery-protection-ready.json').exists() and not (root/'setup-result.json').exists():
        journey.step('protect',1)
    if not (root/'recovery-authority-preflight.json').exists():
        journey.step('recovery-authority-preflight',1)
    checked = all((root/'w'/role/'saved-kit-checked').exists() for role in ('p','q','r'))
    if not (root/'setup-result.json').exists() or not checked:
        journey.step('recovery-save-kit',1)


def original_before_snapshot(journey, root):
    paths = [path for n in (0,1) for path in (
        root/f'results/snapshot-w03-before-{n}.json', root/f's06-w03-before-owner-{n}-snapshot.json')]
    existing = [path.exists() for path in paths]
    if any(existing):
        need(all(existing), 'W03_PARTIAL_ORIGINAL_BEFORE_SNAPSHOT_RECONCILE')
        return
    need(not (root/'requests/w03-payment-approval.json').exists()
         and not (root/'results/w03-payment.json').exists(), 'W03_NO_REBASELINE_AFTER_FINANCIAL_EFFECT')
    journey.snapshot('w03-before',height=max(1,journey.height()-1),owners=(0,1))


def check_owner_correction(root, original, supplement):
    """Bind the diagnosed owner repair to this retained fixture and source set."""
    provenance = supplement['provenance']
    expected = dict(scope='W03 S03 same-state owner correction',root=str(root),
        original_runtime_sha256=sha(root/'runtime.json'),
        native_manifest_sha256=sha(root/'native/manifest.json'),
        original_controller_sha256=original['build_metadata']['wallet_w03_s03_driver_sha256'],
        controller_sha256=sha(Path(__file__)))
    need(root == ROOTS[1] and set(supplement['roles']) == {'wallet_test'}
         and all(provenance.get(key) == value for key,value in expected.items())
         and provenance.get('diagnosis'), 'W03_EXACT_RETAINED_OWNER_CORRECTION')
    current = provenance['current_source_files']
    need(set(current) == set(original['current_source_files']), 'W03_CORRECTION_SOURCE_SET')
    changed = {'scripts/wallet-w03-s03.py', 'crates/cec-wallet/src/wallet_accounts.rs',
               'crates/cec-wallet/src/pndr_owner_setup.rs', 'crates/cec-wallet/src/pndr_owner_runtime.rs',
               'crates/cec-wallet/src/pndr_owner_setup_derived_tests.rs'}
    for name,row in current.items():
        need(sha(C/name) == row['sha256']
             and (name in changed or row == original['current_source_files'][name]),
             'W03_CORRECTION_SOURCE_BINDING')


def check_source_selection(root, owner_build):
    check = preflight(root)
    original = read(root/'artifact-bindings.json')['provenance']
    original_driver = original['build_metadata']['wallet_w03_s03_driver_sha256']
    need(read(root/'w03-preflight.json') == {**check,'controller_sha256':original_driver},
         'W03_RETAINED_PREFLIGHT')
    if owner_build is None:
        need(original_driver == check['controller_sha256'], 'W03_FROZEN_CONTROLLER')
        for name,row in original['current_source_files'].items():
            need(sha(C/name) == row['sha256'], 'W03_SOURCE_SELECTION_UNCHANGED')
        return
    need(len(owner_build) == 64 and all(c in '0123456789abcdef' for c in owner_build),
         'W03_EXACT_OWNER_BUILD_ID')
    artifacts = base.module('w03_owner_correction_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    supplement = read(store.root/'builds'/f'{owner_build}.json')
    # Authenticate the small manifest here; Journey's maintained select_owner
    # validates its executable once and retains the original-context selection.
    need(supplement.get('schema') == 'cec-artifact-build-v1'
         and base.hashlib.sha256(artifacts.encoded(supplement)).hexdigest() == owner_build,
         'W03_OWNER_BUILD_MANIFEST')
    check_owner_correction(root,original,supplement)


def run(args):
    root = args.root
    check_source_selection(root,args.owner_build)
    end = original_deadline()
    # Journey receives the retained parent at construction; reopen cannot renew it.
    journey = s06.Journey(owner_build=args.owner_build,original_deadline_ns=end)
    journey.recovery_deadline_ns = end  # Also bounds maintained informational waits.
    previous_alarm = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM,lambda number,frame:(_ for _ in ()).throw(RuntimeError('W03_ORIGINAL_LIVE_PARENT_EXPIRED')))
    signal.setitimer(signal.ITIMER_REAL,max(.001,(end-time.monotonic_ns())/10**9))
    success = False
    stopped = False
    try:
        s06.phase(journey.capture,journey.roles,'w03-profile',1)
        need(read(root/'results/w03-profile.json')['epoch_blocks'] == 5, 'W03_AUTHENTICATED_EPOCH')
        endpoints = read(root/'endpoint-selection.json')
        free_endpoints(endpoints['native']+[endpoints['history']])
        journey.clock(resume=(root/'clock').exists())
        journey.start_native()
        journey.until(journey.height,lambda height:height >= 2,'W03_INITIAL_SIGNED_HISTORY',seconds=900)
        journey.history(2); journey.start_recovery_history(2)
        if not (root/'create-result.json').exists(): journey.step('create',1)
        journey.start_providers()
        resume_protection(journey,root)
        journey.step('w03-reconcile',1)
        if not (root/'contacts-result.json').exists(): journey.step('contacts',1)
        original_before_snapshot(journey,root)
        payment = root/'requests/w03-payment.json'
        exact(payment,base.encoded(dict(schema='cec-dpos-s06-transfer-v1',label='w03-payment',owner=0,
            recipient=1,amount=5,fee=1,required_input=None,additional_asset_hex='01'*32)))
        if not (root/'results/w03-payment.json').exists():
            journey.step('transfer',native_ready_gate='transfer-w03-payment',CEC_DPOS_S06_REQUEST=str(payment))
        tx = read(root/'results/w03-payment.json')['transaction']
        def included():
            row = journey.api(1,'get_payment_status',tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        height = journey.until(included,lambda value:value is not None,'W03_GENUINE_TRANSFER_INCLUDED',seconds=240)
        journey.until(journey.height,lambda value:value > height+1,'W03_SIGNED_SUCCESSOR',seconds=240)
        after_paths = [root/f's06-w03-after-owner-{n}-snapshot.json' for n in (0,1)]
        if any(path.exists() for path in after_paths):
            need(all(path.exists() for path in after_paths), 'W03_PARTIAL_AFTER_SNAPSHOT_RECONCILE')
            target = read(after_paths[0])['height']
            need(read(after_paths[1])['height'] == target, 'W03_ORIGINAL_AFTER_CUT')
            journey.snapshot('w03-after',height=None,owners=(0,1))
        else:
            target = journey.height()-1
            journey.snapshot('w03-after',height=target,owners=(0,1))
        journey.step('w03-accounting',target)
        journey.step('w03-reconcile',target)
        journey.lifecycle('w03-native-stop','stop'); stopped = True
        save(root/'result.json',dict(status='PASS',scope='W03 S03 genuine protected derived-account CEC/NAM payment',
            transaction=tx,transfer_height=height,verified_cut=target,signed_successor=target+1,
            original_deadline_monotonic_ns=end,epoch_blocks=5,profile='DposS06Local',
            accounting=read(root/'results/w03-accounting.json'),controller_sha256=sha(Path(__file__)),
            owner_build=args.owner_build))
        success = True
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,previous_alarm)
        try:
            if not stopped: journey.lifecycle('w03-native-stop','stop')
        finally:
            children = journey.capture.stop()
            journey.stop_clock.set()
            if journey.clock_thread is not None: journey.clock_thread.join(3)
            save(root/f'w03-stop-{time.time_ns()}.json',dict(success=success,owned_stop=children,
                original_deadline_monotonic_ns=end,clock_error=journey.clock_error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preflight','prepare','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--owner-build',help='Immutable diagnosed same-r2 owner correction; run only')
    for name in ('roles','plan','engine-guard-candidate','fixture-input','correction'):
        parser.add_argument('--'+name,type=Path)
    args = parser.parse_args()
    need(args.owner_build is None or args.action == 'run','W03_OWNER_CORRECTION_RUN_ONLY')
    preflight(args.root); base.ROOT = args.root
    if args.action == 'preflight': print(preflight(args.root))
    elif args.action == 'prepare':
        need(args.roles and args.plan and args.engine_guard_candidate and args.fixture_input,'W03_PREPARE_INPUTS')
        prepare(args)
    else: run(args)

if __name__ == '__main__':
    signal.signal(signal.SIGTERM,lambda number,frame:(_ for _ in ()).throw(SystemExit(128+number)))
    main()
