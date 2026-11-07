#!/usr/bin/env python3
"""Two real protected payments and selective encrypted exports at two signed cuts."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import socket
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/viewing-keys/cec')
ROOTS = tuple(C/'.local/view-s07'/name for name in ('r1','r2'))
spec = importlib.util.spec_from_file_location('view_s07_s06', C/'scripts/dpos-s06.py')
s06 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s06)
base = s06.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
s06.ROOTS = (ROOTS[1], ROOTS[0])
s06.PARENT = C/'.local/view-s07'


def preflight(root):
    need(C == EXPECTED_C and root in ROOTS and root.resolve() == root, 'VIEW_S07_EXACT_SCOPE')
    endpoints = [root/f'owner-{n}.sock{suffix}' for n in range(3) for suffix in ('','.control')]
    endpoints += [root/role/'c.sock' for role in ('p','q','r')]
    endpoints += [root/role/peer/'provider.sock' for role in ('p','q','r') for peer in ('sa','sb','ra','rb')]
    maximum = max(len(os.fsencode(p)) for p in endpoints)
    need(maximum <= 107 and s06.EPOCH_BLOCKS == 5, 'VIEW_S07_SOCKET_AND_EPOCH')
    return dict(schema='cec-view-s07-preflight-v1', epoch_blocks=5, profile='DposS06Local',
                maximum_socket_bytes=maximum, controller_sha256=sha(Path(__file__)))


def free_endpoints(addresses):
    need(len(set(addresses)) == len(addresses), 'VIEW_S07_DISTINCT_ENDPOINTS')
    held = []
    try:
        for address in addresses:
            host, port = address.rsplit(':', 1)
            need(host == '127.0.0.1' and 0 < int(port) < 65536, 'VIEW_S07_LOOPBACK')
            listener = socket.socket()
            held.append(listener)
            listener.bind((host, int(port)))
    finally:
        for listener in held:
            listener.close()


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root), 'VIEW_S07_ABSENT_ATTEMPT')
    if args.root == ROOTS[1]:
        need(args.correction is not None and args.correction.is_file(), 'VIEW_S07_R2_DIAGNOSIS_REQUIRED')
        diagnosis = read(args.correction)
        need(diagnosis.get('failed_root') == str(ROOTS[0]) and ROOTS[0].is_dir()
             and diagnosis.get('diagnosis') and diagnosis.get('correction'), 'VIEW_S07_R2_DIAGNOSED')
    selected = read(args.roles)
    need(selected['_build_metadata']['view_s07_driver_sha256'] == sha(Path(__file__)), 'VIEW_S07_SOURCE_BOUND_DRIVER')
    free_endpoints([s06.policy(args.plan)['history_address']])
    args.view_s07 = True
    s06.prepare(args)
    save(args.root/'view-preflight.json', check)


def freeze_history(journey, label, through):
    journey.history(through)
    destination = base.ROOT/f'history-{label}'
    base.private_dir(destination)
    for height in range(1, through+1):
        for stem in ('block','commit'):
            target = destination/f'{stem}-{height}.json'
            exact(target, (base.ROOT/'history'/target.name).read_bytes())
            target.chmod(0o400)
        vector = base.ROOT/'history'/f'validators-{height+1}.json'
        if vector.exists():
            target = destination/vector.name
            exact(target, vector.read_bytes())
            target.chmod(0o400)
    return destination


def run(args):
    root = args.root
    check = preflight(root)
    need(read(root/'view-preflight.json') == check, 'VIEW_S07_UNCHANGED_DRIVER')
    bindings = read(root/'artifact-bindings.json')
    need(bindings['provenance']['build_metadata']['view_s07_driver_sha256'] == sha(Path(__file__)), 'VIEW_S07_SOURCE_BOUND_DRIVER')
    need(not (root/'result.json').exists(), 'VIEW_S07_COMPLETED_ATTEMPT_RETAINED')
    # A stopped attempt is evidence, not automatic permission to replay its
    # setup or uncertain payments. Any continuation needs an explicit diagnosis.
    need(not list(root.glob('view-s07-stop-*.json')), 'VIEW_S07_STOPPED_ATTEMPT_REQUIRES_DIAGNOSIS')
    journey = s06.Journey()
    success = False
    timings = {}
    started = time.monotonic()

    def mark(name):
        timings[name] = round(time.monotonic()-started, 3)

    def included(transaction):
        row = journey.api(1,'get_payment_status',tx_id_hex=transaction)
        return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None

    def transfer(label, owner, recipient, amount, additional=None):
        request = root/'requests'/f'{label}.json'
        body = dict(schema='cec-dpos-s06-transfer-v1', label=label, owner=owner, recipient=recipient,
                    amount=amount, fee=1, required_input=None)
        if additional is not None:
            body['additional_asset_hex'] = additional
        exact(request, base.encoded(body))
        journey.step('transfer', native_ready_gate=f'transfer-{label}', CEC_DPOS_S06_REQUEST=str(request))
        transaction = read(root/'results'/f'{label}.json')['transaction']
        height = journey.until(lambda:included(transaction), lambda h:h is not None,
                               f'VIEW_S07_{label}_INCLUDED', seconds=240)
        return transaction, height

    def export(label, create_height, minimum_cut):
        cut = max(minimum_cut, journey.height()-1)
        anchor = cut+1
        # Ordinary import/synchronization ends before the disclosure baseline.
        # step captures anchor+1 and waits for its follow-on as maintained.
        journey.snapshot(f'view-s07-{label}', height=anchor, owners=(0,1,2))
        blocks = freeze_history(journey, label, anchor)
        if label == 'F2':
            journey.step('view-s07-spend-check',height=anchor)
        wallet = bindings['runtime']['roles']['wallet']['sha256']
        store = base.module('view_s07_artifacts', C/'scripts/cec_artifacts.py').Store(create=False)
        journey.step('view-s07-export', height=anchor,
                     CEC_VIEW_S07_LABEL=label, CEC_VIEW_S07_CUT=str(cut),
                     CEC_VIEW_S07_CREATE_HEIGHT=str(create_height), CEC_VIEW_S07_CHALLENGE=secrets.token_hex(32),
                     CEC_VIEW_S07_BLOCKS=str(blocks), CEC_VIEW_S07_WALLET=str(store.object(wallet)),
                     CEC_VIEW_S07_WALLET_SHA256=wallet)
        result = read(root/'results'/f'view-s07-export-{label}.json')
        need(result['status'] == 'PASS', 'VIEW_S07_EXPORT_PASS')
        return cut, anchor

    try:
        addresses = [journey.runtime['history_address']]
        permit = read(root/'native/pndr-local-authorization.json')
        for node in permit['nodes']:
            addresses += [node[key] for key in ('abci_address','api_address','engine_rpc','engine_p2p_address')]
            addresses.append('127.0.0.1:'+node['transport_address'].rsplit('/',1)[1])
        free_endpoints(addresses)
        save(root/'endpoint-preflight.json', dict(status='PASS', endpoints=addresses, count=len(addresses)))
        s06.phase(journey.capture, journey.roles, 'view-s07-profile', 1)
        need(read(root/'results/view-s07-profile.json')['epoch_blocks'] == 5, 'VIEW_S07_AUTHENTICATED_EPOCH')
        journey.clock()
        journey.start_native()
        journey.until(journey.height, lambda h:h>=2, 'VIEW_S07_INITIAL_SIGNED_HISTORY', seconds=900)
        journey.history(2)
        journey.start_recovery_history(2)
        journey.step('create',1)
        journey.start_providers()
        for phase in ('protect','recovery-authority-preflight','recovery-save-kit','contacts'):
            journey.step(phase,1)
        mark('protected_setup')
        transaction, create_height = transfer('view-payment',0,1,5,'01'*32)
        mark('first_payment')
        f1, r1 = export('F1',create_height,create_height)
        mark('first_export')
        journey.step('view-s07-spend-check',height=r1)
        plan = read(root/'results/view-s07-spend-plan.json')
        need(plan['status'] == 'PASS' and 0 < plan['eligible_native_count'] <= 3
             and plan['amount'] == plan['eligible_total']-1, 'VIEW_S07_GENUINE_SPEND_PLAN')
        spent_transaction, spend_height = transfer('view-spend',1,2,plan['amount'])
        need(create_height <= f1 < spend_height, 'VIEW_S07_PAYMENT_ORDER')
        mark('second_payment')
        f2, r2 = export('F2',create_height,spend_height)
        spend = read(root/'results/view-s07-spend.json')
        need(spend['status'] == 'PASS' and spend['transaction'] == spent_transaction
             and spend['height'] == spend_height, 'VIEW_S07_AUTHENTICATED_SPEND_JOIN')
        mark('second_export')
        save(root/'result.json', dict(status='PASS', scope='S07 genuine protected two-payment owner export',
             epoch_blocks=5, profile='DposS06Local', offline=False, transaction=transaction,
             create_height=create_height, spend_transaction=spent_transaction, spend_height=spend_height,
             F1=f1,R1=r1,F2=f2,R2=r2, native_manifest_sha256=sha(root/'native/manifest.json'),
             root_cargo_lock_sha256=sha(C/'Cargo.lock'),controller_sha256=sha(Path(__file__)),
             phase_elapsed_seconds=timings))
        success = True
    finally:
        try:
            journey.lifecycle('view-s07-native-stop','stop')
        finally:
            children = journey.capture.stop()
            journey.stop_clock.set()
            if journey.clock_thread is not None:
                journey.clock_thread.join(3)
            save(root/f'view-s07-stop-{time.time_ns()}.json',
                 dict(success=success,owned_stop=children,clock_error=journey.clock_error,phase_elapsed_seconds=timings))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('preflight','prepare','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--correction',type=Path,help='Private diagnosed r1 failure/correction required for fresh r2')
    args = parser.parse_args()
    preflight(args.root)
    base.ROOT = args.root
    if args.action == 'preflight':
        print(preflight(args.root))
    elif args.action == 'prepare':
        need(args.roles and args.plan and args.engine_guard_candidate,'VIEW_S07_PREPARE_INPUTS')
        prepare(args)
    else:
        run(args)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda number,frame:(_ for _ in ()).throw(SystemExit(128+number)))
    main()
