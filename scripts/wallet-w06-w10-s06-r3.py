#!/usr/bin/env python3
"""One independent S06-R3 qualification; preflight before the finite funded clock."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import time

C = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('s06_r3_primitives', C / 'scripts/wallet-w06-w10-s06-r2.py')
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
base = previous.base
base.SCHEMA = 'cec-wallet-w06-w10-s06-r3-artifacts-v1'
base.REQUIRED_SOURCES |= {'scripts/wallet-w06-w10-s06-r3.py', 'scripts/wallet-w06-w10-s06-r2-child.py'}
ROOTS = {'r3': base.EXPECTED_C / '.local/w6s4'}
PARENT = C / '.local/s06-r3-build'
CLOCK = PARENT / 'runtime-clock.json'
JOURNEY = 'wallet_w06_w10_s06_native::supported_recovered_original_r3'

# Actual owning ceilings, separate from conservative phase-entry headroom.
# Completed cold Restore reopens Selection; it does not repeat the 900-second
# original restoration. Nominal ceilings are not measured elapsed durations or
# a promise that every stage may consume its ceiling in one finite campaign.
STAGE_LIMITS = {
    'original_owner_restore_request': 900,
    'runtime_startup': 300,
    'runtime_proof': 300,
    'seal': 30,
    'native_release_http': 30,
    'held_original_acquisition': 300,
    'original_workflow_query': 120,
    'recipient_intake': 120,
    'protection_finality_tail': 600,
    'cold_terminal_tail': 300,
}
ENTRY_HEADROOM = {
    'fresh_launch': 6600,
    'before_original_confirm': 5400,
    'before_explicit_hold': 5100,
    'before_fresh_observation': 4800,
    'before_approved_completion': 4200,
    'before_terminal_child': 900,
}
MINIMUM_LAUNCH_SECONDS = 6600


def parent_clock(*, create=False):
    now = time.monotonic_ns()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not CLOCK.exists():
        base.need(create and not os.path.lexists(ROOTS['r3']), 'R3 fresh root and original clock required; no renewal')
        value = dict(schema='cec-wallet-s06-r3-runtime-clock-v1', boot_id=boot,
                     started_monotonic_ns=now, action_deadline_monotonic_ns=now + 7200 * 10**9,
                     cleanup_deadline_monotonic_ns=now + 7800 * 10**9)
        base.write(CLOCK, json.dumps(value, sort_keys=True).encode())
        base.write(PARENT / 'tail-plan.json', json.dumps(dict(
            schema='cec-wallet-s06-r3-prospective-tail-v1', stage_limits_seconds=STAGE_LIMITS,
            entry_headroom_seconds=ENTRY_HEADROOM, minimum_launch_seconds=MINIMUM_LAUNCH_SECONDS,
            minimum_unchanged_monetary_tail_seconds=1500, cleanup_reserved_seconds=600,
            overall_action_seconds=7200, limits_are_not_measured_durations=True,
            completed_restore_reuses_original_selection_and_fence=True,
            early_stages_stop_if_required_remaining_tail_no_longer_fits=True), sort_keys=True).encode())
    value = json.loads(CLOCK.read_bytes())
    base.need(set(value) == {'schema', 'boot_id', 'started_monotonic_ns', 'action_deadline_monotonic_ns', 'cleanup_deadline_monotonic_ns'}
              and value['schema'] == 'cec-wallet-s06-r3-runtime-clock-v1' and value['boot_id'] == boot
              and value['action_deadline_monotonic_ns'] - value['started_monotonic_ns'] == 7200 * 10**9
              and value['cleanup_deadline_monotonic_ns'] - value['action_deadline_monotonic_ns'] == 600 * 10**9
              and value['started_monotonic_ns'] <= now < value['action_deadline_monotonic_ns'],
              'R3 original action clock expired or changed')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path)
    parser.add_argument('--check-only', action='store_true')
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument('--worker-preflight', action='store_true')
    checks.add_argument('--signer-preflight', action='store_true')
    parser.add_argument('--preflight-output', type=Path)
    parser.add_argument('--decision', action='store_true')
    parser.add_argument('--phase', choices=('outage', 'recover', 'cold', 'hold-original', 'inspect-original', 'observe', 'continue', 'terminal'))
    parser.add_argument('--child-attempt', type=int)
    parser.add_argument('--action', choices=('retry', 'stop'))
    parser.add_argument('--diagnosis')
    args = parser.parse_args()
    args.attempt = 'r3'
    if args.decision:
        parent_clock()
        base.need(args.phase and args.child_attempt and args.child_attempt > 0
                  and args.action and args.diagnosis, 'R3 exact diagnosed child decision required')
        event = ROOTS['r3'] / 'control' / f'failed-{args.phase}-{args.child_attempt}.json'
        value = json.loads(event.read_bytes())
        base.need(value.get('schema') == 'cec-wallet-s06-r2-child-failure-v1'
                  and value['phase'] == args.phase and value['attempt'] == args.child_attempt
                  and value['signer_retained'] is True, 'R3 exact original failed child required')
        base.write(event.with_name(f'decision-{args.phase}-{args.child_attempt}.json'), json.dumps(dict(
            schema='cec-wallet-s06-r2-child-decision-v1', event_sha256=hashlib.sha256(event.read_bytes()).hexdigest(),
            phase=args.phase, attempt=args.child_attempt, action=args.action, diagnosis=args.diagnosis), sort_keys=True).encode())
        print('R3 original child decision recorded; original signer/clock unchanged')
        return
    base.need(args.roles is not None, 'R3 selected roles required')
    base.ROOT = ROOTS['r3']
    preflight = args.worker_preflight or args.signer_preflight
    base.SELECTORS = {'journey': previous.PRE if args.worker_preflight else previous.SIGNER_PRE if args.signer_preflight else JOURNEY}
    selected = base.selection(args.roles)
    if args.check_only:
        print('R3 exact current source/role consistency PASS; funded execution NOT_RUN')
        return
    args.case = 'journey'
    args.resume_capture = False
    args.seconds = 7800
    base.private_dir(PARENT)
    if preflight:
        base.need(args.preflight_output is not None and args.preflight_output.parent.resolve() == PARENT
                  and not os.path.lexists(args.preflight_output), 'R3 absent no-funded preflight output required')
        args.r2_action_deadline_ns = time.monotonic_ns() + 600 * 10**9
        args.r2_cleanup_deadline_ns = args.r2_action_deadline_ns
    else:
        base.need(not os.path.lexists(ROOTS['r3']), 'existing w6s4 refuses; no second fresh R3 fixture')
        value = parent_clock(create=True)
        args.r2_action_deadline_ns = value['action_deadline_monotonic_ns']
        args.r2_cleanup_deadline_ns = value['cleanup_deadline_monotonic_ns']
        base.need(args.r2_action_deadline_ns - time.monotonic_ns() >= MINIMUM_LAUNCH_SECONDS * 10**9,
                  'R3 original clock cannot fit the full remaining setup/recovery/payment tail')
    base.run(args, selected, s06=True, r2=True, worker_preflight=preflight)


if __name__ == '__main__':
    main()
