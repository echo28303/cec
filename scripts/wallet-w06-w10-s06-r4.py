#!/usr/bin/env python3
"""Finite S06-R4 carrier: three closed pre-payment routes and one shared clock."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import time

C = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('s06_r4_primitives', C / 'scripts/wallet-w06-w10-s06-r2.py')
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
base = previous.base
base.SCHEMA = 'cec-wallet-w06-w10-s06-r4-artifacts-v1'
base.REQUIRED_SOURCES |= {'scripts/wallet-w06-w10-s06-r4.py', 'scripts/wallet-w06-w10-s06-r2-child.py'}
ROOTS = {name: base.EXPECTED_C / f'.local/w6s{index}' for name, index in
         (('r4-primary', 5), ('r4-replacement', 6), ('r4-final', 7))}
PARENT = C / '.local/s06-r4-build'
CLOCK = PARENT / 'runtime-clock.json'
JOURNEY = 'wallet_w06_w10_s06_native::supported_recovered_original_r4'
SIGNER_PRE = 'wallet_w06_w10_s06_r2_preflight::owned_signer_survives_bootstrap_failure'
STAGE_LIMITS = {
    'original_owner_restore_request': 900, 'runtime_startup': 300,
    'runtime_proof': 300, 'seal': 30, 'native_release_http': 30,
    'held_original_acquisition': 300, 'original_workflow_query': 120,
    'recipient_intake': 120, 'protection_finality_tail': 600, 'cold_terminal_tail': 300,
}
# Price only unfinished stages. These prospective guards never alter an owning
# timeout or the independent original service/proof/quote/height deadlines.
ENTRY_HEADROOM = {
    'fresh_launch': 4500, 'before_original_confirm': 2700,
    'before_explicit_hold': 2700, 'before_fresh_observation': 2400,
    'before_approved_completion': 2100, 'before_terminal_child': 600,
}
MINIMUM_LAUNCH_SECONDS = ENTRY_HEADROOM['fresh_launch']
ABSENCE_FIELDS = ('payment_path_entered', 'original_confirm_retained',
                  'payment_attempt_retained', 'payment_intent_retained',
                  'payment_reservation_retained', 'possible_payment_dispatch')
BOOTSTRAP_STAGES = ('source-fresh', 'provider-and-history-services', 'original-financial-protection')


# R5 reuses this finite launcher and its guarded exact-original decisions. Only
# these two closed selections exist; historical R4 remains the default.
REVISION = 'r4'

def revision(value):
    return value.replace('r4', REVISION).replace('R4', REVISION.upper())


def configure_r5():
    global REVISION, ROOTS, PARENT, CLOCK, JOURNEY, STAGE_LIMITS, ENTRY_HEADROOM, MINIMUM_LAUNCH_SECONDS
    base.need(REVISION == 'r4', 'finite launcher can select R5 only once')
    REVISION = 'r5'
    ROOTS = {f'r5-{name}': base.EXPECTED_C / f'.local/w6s{index}'
             for name, index in (('primary', 8), ('replacement', 9), ('final', 10))}
    PARENT = C / '.local/s06-r5-build'
    CLOCK = PARENT / 'runtime-clock.json'
    JOURNEY = 'wallet_w06_w10_s06_native::supported_recovered_original_r5'
    base.SCHEMA = 'cec-wallet-w06-w10-s06-r5-artifacts-v1'
    base.REQUIRED_SOURCES |= {
        'scripts/wallet-w06-w10-s06-r5.py',
        'crates/cec-wallet/src/wallet_w06_w10_s06_certificates.rs',
        'crates/cec-wallet/src/wallet_w06_w10_s06_checkpoint.rs',
        'crates/cec-wallet/src/wallet_w06_w10_s06_checkpoint_tests.rs',
        'crates/cec-wallet/src/wallet_w06_w10_s06_fee.rs',
    }
    STAGE_LIMITS = dict(STAGE_LIMITS, receipt_certification_proposal_replay=300)
    ENTRY_HEADROOM = dict(fresh_launch=4800, before_original_confirm=3000,
                          before_explicit_hold=3000, before_fresh_observation=2700,
                          before_approved_completion=2400, before_terminal_child=600)
    MINIMUM_LAUNCH_SECONDS = ENTRY_HEADROOM['fresh_launch']


def validate_clock(value, boot, now):
    base.need(set(value) == {'schema', 'boot_id', 'started_monotonic_ns',
                            'action_deadline_monotonic_ns', 'cleanup_deadline_monotonic_ns'}
              and value['schema'] == revision('cec-wallet-s06-r4-runtime-clock-v1')
              and value['boot_id'] == boot
              and value['action_deadline_monotonic_ns'] - value['started_monotonic_ns'] == 7200 * 10**9
              and value['cleanup_deadline_monotonic_ns'] - value['action_deadline_monotonic_ns'] == 600 * 10**9
              and value['started_monotonic_ns'] <= now < value['action_deadline_monotonic_ns'],
              revision('R4 shared original action clock expired or changed; no renewal'))
    return value


def parent_clock(*, create=False):
    now = time.monotonic_ns()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not CLOCK.exists():
        base.need(create and all(not os.path.lexists(root) for root in ROOTS.values()),
                  revision('R4 first fresh root and original clock required; no renewal'))
        value = dict(schema=revision('cec-wallet-s06-r4-runtime-clock-v1'), boot_id=boot,
                     started_monotonic_ns=now, action_deadline_monotonic_ns=now + 7200 * 10**9,
                     cleanup_deadline_monotonic_ns=now + 7800 * 10**9)
        base.write(CLOCK, json.dumps(value, sort_keys=True).encode())
        base.write(PARENT / 'tail-plan.json', json.dumps(dict(
            schema=revision('cec-wallet-s06-r4-prospective-tail-v1'), clock_sha256=base.sha(CLOCK),
            stage_limits_seconds=STAGE_LIMITS,
            entry_headroom_seconds=ENTRY_HEADROOM, minimum_launch_seconds=MINIMUM_LAUNCH_SECONDS,
            launch_plan_seconds=dict(bootstrap_setup=600, original_restore=900, pre_original_cold=300,
                                     approved_hold=300, fresh_observation=300, monetary_to_cold=1500,
                                     postcompletion_private_accounting=300, margin=300,
                                     **({'receipt_certification_proposal_replay': 300} if REVISION == 'r5' else {})),
            measured_compatible_stages=dict(r3_source_and_services_seconds=23.467,
                                           r3_failure_before_protection_seconds=26.671374898,
                                           r4_source_services_seconds=15.233,
                                           r4_protection_readback_seconds=19.021,
                                           r4_payment_proof_seconds=2.835),
            minimum_unchanged_monetary_tail_seconds=1500, cleanup_reserved_seconds=600,
            overall_action_seconds=7200, limits_are_not_measured_durations=True,
            completed_restore_reuses_original_selection_and_fence=True), sort_keys=True).encode())
    base.need(json.loads((PARENT / 'tail-plan.json').read_bytes()).get('clock_sha256') == base.sha(CLOCK),
              revision('R4 original clock differs from its prospective launch plan; no renewal'))
    return validate_clock(json.loads(CLOCK.read_bytes()), boot, now)


def validate_absence(value, prior):
    # Structural owning callsite evidence is affirmative. Empty UI counters,
    # missing files or a dead child cannot satisfy this record.
    base.need(value.get('schema') == revision('cec-wallet-s06-r4-bootstrap-failure-v1')
              and value.get('root') == str(prior) and value.get('stage') in BOOTSTRAP_STAGES
              and value.get('callsite') == 'supported_derived_recovery/bootstrap-before-any-source-denied-peer'
              and all(value.get(field) is False for field in ABSENCE_FIELDS),
              revision('R4 affirmative owning pre-payment absence required; ambiguous state forbids replacement'))


def predates_allowance(stat, started_ns, ticks_per_second):
    # Every funded fixture actor is freshly spawned after this shared clock.
    fields = stat[stat.rfind(')') + 2:].split()
    return int(fields[19]) < started_ns * ticks_per_second // 10**9


def no_selected_processes(roles, started_ns):
    executables = {Path(row['path']) for row in roles.values()}
    alive = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            executable = (proc / 'exe').resolve(strict=True)
        except FileNotFoundError:
            continue
        except PermissionError:
            # Protected pre-existing desktop processes can hide /proc/exe.
            # They cannot be newly spawned fixture actors. A new unreadable
            # same-user process still makes shutdown evidence incomplete.
            if proc.stat().st_uid == os.getuid():
                base.need(predates_allowance((proc / 'stat').read_text(), started_ns, os.sysconf('SC_CLK_TCK')),
                          revision('R4 new same-user process inventory is unreadable'))
            continue
        if executable in executables:
            alive.append(int(proc.name))
    base.need(not alive, f'R4 selected role processes still active: {alive}')


def replacement_evidence(path, attempt):
    names = tuple(ROOTS)
    base.need(attempt in names[1:] and path is not None,
              revision('R4 conditional replacement requires diagnosed owning-absence evidence'))
    clock = parent_clock()
    prior_name = names[names.index(attempt) - 1]
    prior, replacement = ROOTS[prior_name], ROOTS[attempt]
    value = json.loads(path.read_bytes())
    base.need(value.get('schema') == revision('cec-wallet-s06-r4-prepayment-replacement-v1')
              and value.get('prior_root') == str(prior) and value.get('replacement_root') == str(replacement)
              and bool(value.get('root_cause')) and bool(value.get('corrected_check'))
              and value.get('all_owned_workers_stopped') is True,
              revision('R4 diagnosed correction and completed preceding fixture required'))
    expected = {'control/bootstrap-failure.json', revision('public-retained/s06-r4-final-native-counts'), 'stop.json'}
    evidence = value.get('owning_evidence_sha256')
    base.need(type(evidence) is dict and set(evidence) == expected,
              revision('R4 complete bootstrap, owning-native and shutdown evidence required'))
    for relative, digest in evidence.items():
        candidate = prior / relative
        base.need(candidate.resolve(strict=True) == candidate and candidate.is_file()
                  and hashlib.sha256(candidate.read_bytes()).hexdigest() == digest,
                  revision('R4 owning replacement evidence changed or crossed roots'))
    validate_absence(json.loads((prior / 'control/bootstrap-failure.json').read_bytes()), prior)
    counts = json.loads((prior / revision('public-retained/s06-r4-final-native-counts')).read_bytes())
    base.need(counts.get('submission_calls') == 0 and counts.get('committed_transactions') == 0
              and counts.get('candidate_selected') is False and counts.get('charged_fee') == 0,
              revision('R4 monetary native effects forbid replacement'))
    stop = json.loads((prior / 'stop.json').read_bytes())
    base.need(stop.get('status') == 'STOPPED' and stop.get('result') == 'FAIL'
              and isinstance(stop.get('test_process_returncode'), int)
              and stop.get('cleanup_overrun_ns') == 0,
              revision('R4 preceding fixture has not completely stopped safely'))
    for name in names[:names.index(attempt)]:
        root = ROOTS[name]
        base.need(root.is_dir() and (root / 'stop.json').is_file(), revision('R4 attempts must be sequential'))
        validate_absence(json.loads((root / 'control/bootstrap-failure.json').read_bytes()), root)
        launch = json.loads((root / 'launch.json').read_bytes())
        base.need(launch.get('attempt') == name
                  and launch.get('deadline_monotonic_ns') == clock['action_deadline_monotonic_ns']
                  and launch.get('cleanup_deadline_monotonic_ns') == clock['cleanup_deadline_monotonic_ns'],
                  revision('R4 preceding fixture and shared original clock disagree; no renewal'))
        base.need(launch.get('roles_sha256') == base.sha(root / 'roles.json'),
                  revision('R4 original selected role inventory changed before shutdown check'))
        no_selected_processes(json.loads((root / 'roles.json').read_bytes())['roles'], clock['started_monotonic_ns'])
        base.need(not (root / 'c/original-creation-boundary.json').exists(),
                  revision('R4 retained original closes replacement permanently'))
    return value


def validate_child_retry(phase, action):
    base.need(action != 'retry' or phase in ('observe', 'continue', 'terminal', 'inspect-original'),
              revision('R4 only exact-original observation/completion may retry; technical RECOVER/FENCE/hold replay forbidden'))


def decision(args):
    root = ROOTS[args.attempt]
    parent_clock()
    base.need(bool(args.diagnosis), revision('R4 diagnosed exact failure decision required'))
    if args.bootstrap_stop:
        event = root / 'control/bootstrap-failure.json'
        value = json.loads(event.read_bytes())
        validate_absence(value, root)
        output = root / 'control/bootstrap-decision.json'
        decision_value = dict(schema=revision('cec-wallet-s06-r4-bootstrap-decision-v1'),
                              event_sha256=base.sha(event), action='stop', diagnosis=args.diagnosis)
    else:
        base.need(args.phase and args.child_attempt and args.child_attempt > 0 and args.action,
                  revision('R4 exact diagnosed wallet-child decision required'))
        validate_child_retry(args.phase, args.action)
        event = root / 'control' / f'failed-{args.phase}-{args.child_attempt}.json'
        value = json.loads(event.read_bytes())
        base.need(value.get('schema') == 'cec-wallet-s06-r2-child-failure-v1'
                  and value.get('phase') == args.phase and value.get('attempt') == args.child_attempt
                  and value.get('signer_retained') is True, revision('R4 exact retained child failure required'))
        output = event.with_name(f'decision-{args.phase}-{args.child_attempt}.json')
        decision_value = dict(schema='cec-wallet-s06-r2-child-decision-v1', event_sha256=base.sha(event),
                              phase=args.phase, attempt=args.child_attempt, action=args.action, diagnosis=args.diagnosis)
    base.write(output, json.dumps(decision_value, sort_keys=True).encode())
    print(revision('R4 bound diagnosed decision recorded; original signer and clock unchanged'))


def verify_stage_plan():
    import re
    source = (C / 'crates/cec-wallet/src/wallet_w06_w10_s06_native.rs').read_text()
    match = re.search(revision(r'const R4_STAGE_HEADROOM:.*?=\s*\[(.*?)\];'), source, re.S)
    base.need(match is not None, revision('R4 native remaining-stage plan required'))
    native = dict((name, int(seconds)) for name, seconds in
                  re.findall(r'\("([^"\n]+)",\s*(\d+)\s*\)', match.group(1)))
    base.need(native == ENTRY_HEADROOM, revision('R4 caller/native prospective stage plans disagree'))


def self_test():
    # No fixtures, signer, service or wallet are opened by these guard checks.
    import copy
    def refused(call):
        try:
            call()
        except (SystemExit, RuntimeError, ValueError):
            return
        raise AssertionError('expected refusal')
    clock = dict(schema=revision('cec-wallet-s06-r4-runtime-clock-v1'), boot_id='component',
                 started_monotonic_ns=100, action_deadline_monotonic_ns=100 + 7200 * 10**9,
                 cleanup_deadline_monotonic_ns=100 + 7800 * 10**9)
    # Scope unreadable /proc entries by actual process birth, never UI state.
    old_stat = '123 (preexisting process) ' + ' '.join(['S'] + ['0'] * 18 + ['99'])
    new_stat = '124 (new fixture) ' + ' '.join(['S'] + ['0'] * 18 + ['100'])
    assert predates_allowance(old_stat, 10**9, 100)
    assert not predates_allowance(new_stat, 10**9, 100)
    validate_clock(clock, 'component', 101)
    refused(lambda: validate_clock(clock, 'component', clock['action_deadline_monotonic_ns']))
    changed = dict(clock, cleanup_deadline_monotonic_ns=clock['cleanup_deadline_monotonic_ns'] + 1)
    refused(lambda: validate_clock(changed, 'component', 101))
    refused(lambda: validate_clock(clock, 'foreign-boot', 101))
    prior = ROOTS[revision('r4-primary')]
    absence = dict(schema=revision('cec-wallet-s06-r4-bootstrap-failure-v1'), root=str(prior), stage='source-fresh',
                   callsite='supported_derived_recovery/bootstrap-before-any-source-denied-peer',
                   **dict.fromkeys(ABSENCE_FIELDS, False))
    validate_absence(absence, prior)
    refused(lambda: validate_absence(absence, ROOTS[revision('r4-replacement')]))
    for field in ABSENCE_FIELDS:
        changed = copy.deepcopy(absence)
        changed[field] = True
        refused(lambda: validate_absence(changed, prior))
        del changed[field]
        refused(lambda: validate_absence(changed, prior))
    refused(lambda: replacement_evidence(None, revision('r4-primary')))
    refused(lambda: replacement_evidence(None, revision('r4-replacement')))
    refused(lambda: replacement_evidence(None, revision('r4-final')))
    refused(lambda: replacement_evidence(None, revision('r4-fourth')))
    for phase in ('outage', 'recover', 'cold', 'hold-original'):
        refused(lambda: validate_child_retry(phase, 'retry'))
        validate_child_retry(phase, 'stop')
    for phase in ('observe', 'continue', 'terminal', 'inspect-original'):
        validate_child_retry(phase, 'retry')
    assert len(ROOTS) == 3 and len(set(ROOTS.values())) == 3
    verify_stage_plan()
    print(revision('R4 clock/root/affirmative-absence/replacement refusal checks PASS; native execution NOT_RUN'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path)
    parser.add_argument('--attempt', choices=ROOTS, default=revision('r4-primary'))
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument('--worker-preflight', action='store_true')
    checks.add_argument('--signer-preflight', action='store_true')
    parser.add_argument('--preflight-output', type=Path)
    parser.add_argument('--replacement-evidence', type=Path)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--decision', action='store_true')
    actions.add_argument('--bootstrap-stop', action='store_true')
    parser.add_argument('--phase', choices=('outage', 'recover', 'cold', 'hold-original', 'inspect-original', 'observe', 'continue', 'terminal'))
    parser.add_argument('--child-attempt', type=int)
    parser.add_argument('--action', choices=('retry', 'stop'))
    parser.add_argument('--diagnosis')
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.decision or args.bootstrap_stop:
        return decision(args)
    base.need(args.roles is not None, revision('R4 selected roles required'))
    base.ROOT = ROOTS[args.attempt]
    preflight = args.worker_preflight or args.signer_preflight
    base.SELECTORS = {'journey': previous.PRE if args.worker_preflight else SIGNER_PRE if args.signer_preflight else JOURNEY}
    selected = base.selection(args.roles)
    verify_stage_plan()
    if args.check_only:
        print(revision('R4 exact current source/role consistency PASS; funded execution NOT_RUN'))
        return
    args.case, args.resume_capture, args.seconds = 'journey', False, 7800
    base.private_dir(PARENT)
    if preflight:
        base.need(args.preflight_output is not None and args.preflight_output.parent.resolve() == PARENT
                  and not os.path.lexists(args.preflight_output), revision('R4 absent no-funded preflight output required'))
        args.r2_action_deadline_ns = time.monotonic_ns() + 600 * 10**9
        args.r2_cleanup_deadline_ns = args.r2_action_deadline_ns
    else:
        base.need(not os.path.lexists(ROOTS[args.attempt]), revision('existing R4 root refuses; never reset or alias'))
        if args.attempt != revision('r4-primary'):
            replacement_evidence(args.replacement_evidence, args.attempt)
        clock = parent_clock(create=args.attempt == revision('r4-primary'))
        args.r2_action_deadline_ns = clock['action_deadline_monotonic_ns']
        args.r2_cleanup_deadline_ns = clock['cleanup_deadline_monotonic_ns']
        base.need(args.r2_action_deadline_ns - time.monotonic_ns() >= MINIMUM_LAUNCH_SECONDS * 10**9,
                  revision('R4 shared clock cannot fit the complete remaining setup/recovery/payment tail'))
    base.run(args, selected, s06=True, r2=True, worker_preflight=preflight)


if __name__ == '__main__':
    main()
