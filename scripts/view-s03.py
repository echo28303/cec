#!/usr/bin/env python3
"""One independent five-block-epoch S03 owner/export integration. No S06 campaign."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import signal
import socket
import time

C = Path(__file__).resolve().parents[1]
ROOTS = tuple(C/'.local/view-s03'/name for name in ('r1','r2'))
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec')
spec = importlib.util.spec_from_file_location('view_s03_s06', C/'scripts/dpos-s06.py')
s06 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s06)
base = s06.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
# Reuse the existing exact-binding initializer and actual protected owner flow.
# This wrapper can select only the two newly authorized independent scopes.
s06.ROOTS = (ROOTS[1],ROOTS[0])
s06.PARENT = C/'.local/view-s03'


def preflight(root):
    need(C == EXPECTED_C and root in ROOTS and root.is_absolute() and not root.is_symlink(), 'VIEW_EXACT_SCOPE')
    endpoints = [root/f'owner-{n}.sock{suffix}' for n in range(3) for suffix in ('','.control')]
    endpoints += [root/role/'c.sock' for role in ('p','q','r')]
    endpoints += [root/role/peer/'provider.sock' for role in ('p','q','r') for peer in ('sa','sb','ra','rb')]
    # These fit even the direct sockaddr_un limit. Maintained provider/owner
    # transports retain their private pinned-parent descriptors independently.
    need(all(len(os.fsencode(p)) <= 107 for p in endpoints), 'VIEW_SOCKET_AND_CONTROL_PATH_LENGTH')
    need(s06.EPOCH_BLOCKS == 5, 'VIEW_FIVE_BLOCK_EPOCH')
    return dict(schema='cec-view-s03-preflight-v1',epoch_blocks=5,
                profile='DposS06Local',maximum_socket_bytes=max(map(lambda p:len(os.fsencode(p)),endpoints)),
                controller_sha256=sha(Path(__file__)))


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root), 'VIEW_ABSENT_ATTEMPT_ROOT')
    selected = read(args.roles)
    need(selected['_build_metadata']['view_s03_driver_sha256'] == sha(Path(__file__)), 'VIEW_SOURCE_BOUND_DRIVER')
    args.view_s03 = True
    s06.prepare(args)
    save(args.root/'view-preflight.json',check)


def run(args):
    check = preflight(args.root)
    need(read(args.root/'view-preflight.json') == check, 'VIEW_UNCHANGED_DRIVER')
    bindings = read(args.root/'artifact-bindings.json')
    need(bindings['provenance']['build_metadata']['view_s03_driver_sha256'] == sha(Path(__file__)), 'VIEW_SOURCE_BOUND_DRIVER')
    journey = s06.Journey()
    root = args.root
    success = False
    stopped = False
    try:
        s06.phase(journey.capture,journey.roles,'view-profile',1)
        need(read(root/'results/view-profile.json')['epoch_blocks'] == 5, 'VIEW_AUTHENTICATED_GENESIS_EPOCH')
        journey.clock(resume=(root/'clock').exists())
        journey.start_native()
        journey.until(journey.height,lambda h:h>=2,'VIEW_INITIAL_SIGNED_HISTORY',seconds=900)
        journey.history(2)
        journey.start_recovery_history(2)
        if not (root/'create-result.json').exists():journey.step('create',1)
        journey.start_providers()
        if not (root/'setup-result.json').exists():
            journey.step('protect',1)
            journey.step('recovery-authority-preflight',1)
            journey.step('recovery-save-kit',1)
        if not (root/'contacts-result.json').exists():journey.step('contacts',1)
        payment = root/'requests/view-payment.json'
        exact(payment,base.encoded(dict(schema='cec-dpos-s06-transfer-v1',label='view-payment',owner=0,
            recipient=1,amount=5,fee=1,required_input=None,additional_asset_hex='01'*32)))
        if not (root/'results/view-payment.json').exists():
            journey.step('transfer',native_ready_gate='transfer-view-payment',CEC_DPOS_S06_REQUEST=str(payment))
        tx = read(root/'results/view-payment.json')['transaction']
        def included():
            row=journey.api(1,'get_payment_status',tx_id_hex=tx)
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        height=journey.until(included,lambda h:h is not None,'VIEW_GENUINE_TRANSFER_INCLUDED',seconds=240)
        journey.until(journey.height,lambda h:h>height+1,'VIEW_SIGNED_SUCCESSOR',seconds=240)
        # Actual encrypted PNDR discovery -> intake -> prepare -> commit.
        target=journey.height()-1
        journey.snapshot('view-received',height=target,owners=(0,1))
        # Prepare one genuine later obligation, withhold it before TCP. This
        # reserves the historical recipient note without another chain tx.
        received=read(root/'s06-view-received-owner-1-snapshot.json')
        native_notes=[row for row in received['notes'] if row['asset']=='00'*32 and row['eligible']]
        need(any(row['origin']==tx and int(row['amount'])==5 for row in native_notes), 'VIEW_ORIGINAL_RECEIVED_NATIVE_NOTE')
        # Use the actual authenticated eligible total, so every native input
        # including this exact historical recipient note must be reserved.
        native_total=sum(int(row['amount']) for row in native_notes)
        need(1 < native_total <= 2**64-1, 'VIEW_FINITE_NATIVE_RESERVATION')
        reservation=root/'requests/view-reservation.json'
        exact(reservation,base.encoded(dict(schema='cec-dpos-s06-transfer-v1',label='view-reservation',owner=1,
            recipient=2,amount=native_total-1,fee=1,required_input=None)))
        if not (root/'results/view-reservation-prepared.json').exists():
            journey.step('transfer-prepare',height=target,CEC_DPOS_S06_REQUEST=str(reservation))
        # Quiescent retained history: native stop occurs before financial
        # snapshots and owner IPC previews/exports; provider protection stays up.
        journey.lifecycle('view-native-stop','stop')
        stopped=True
        s06.phase(journey.capture,journey.roles,'view-export',target)
        result=read(root/'results/view-exports.json')
        need(result['status']=='PASS' and result['financial_nonmutation'] is True, 'VIEW_OWNER_EXPORT_PASS')
        save(root/'result.json',dict(status='PASS',scope='S03 genuine protected multiasset owner export',
            epoch_blocks=5,profile='DposS06Local',offline=False,transfer_height=height,
            verified_cut=target,signed_successor=target+1,transaction=tx,
            native_manifest_sha256=sha(root/'native/manifest.json'),root_cargo_lock_sha256=sha(C/'Cargo.lock'),
            exports=result,controller_sha256=sha(Path(__file__))))
        success=True
    finally:
        try:
            if not stopped:journey.lifecycle('view-native-stop','stop')
        finally:
            children=journey.capture.stop()
            journey.stop_clock.set()
            if journey.clock_thread is not None:journey.clock_thread.join(3)
            save(root/f'view-stop-{time.time_ns()}.json',dict(success=success,owned_stop=children,clock_error=journey.clock_error))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preflight','prepare','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    args=parser.parse_args()
    preflight(args.root)
    base.ROOT=args.root
    if args.action=='preflight':print(preflight(args.root))
    elif args.action=='prepare':
        need(args.roles and args.plan and args.engine_guard_candidate,'VIEW_PREPARE_INPUTS')
        prepare(args)
    else:run(args)

if __name__=='__main__':
    signal.signal(signal.SIGTERM,lambda number,frame:(_ for _ in ()).throw(SystemExit(128+number)))
    main()
