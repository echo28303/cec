#!/usr/bin/env python3
"""One bounded W03 S08 independent replacement and exact ordinary payment."""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w03/cec')
PARENT = C / '.local/w03-s08'
ROOTS = (PARENT / 'r1',)
CUSTODY = Path('/home/echo/.local/state/cec-w03-s08-20261108')
LIVE_SECONDS, CLEANUP_SECONDS = 7200, 600
SELECTOR = 'nam_payments_native::wallet_w03_s08::native_w03_s08_phase'
PROFILE_SELECTOR = 'nam_payments_native::wallet_w03_s08::compiled_profile'
spec = importlib.util.spec_from_file_location('wallet_w03_s08_shared', C / 'scripts/wallet-w03-s03.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
s06, base = shared.s06, shared.base
need, read, save, exact, sha = base.need, base.read, base.save, base.exact, base.sha
s06.ROOTS, s06.PARENT, s06.SELECTOR = ROOTS, PARENT, SELECTOR


def preflight(root):
    need(C == EXPECTED_C and root in ROOTS and root.resolve() == root, 'S08_EXACT_SCOPE')
    paths = [root / f'owner-{n}.sock{suffix}' for n in range(2) for suffix in ('', '.control')]
    paths += [root / role / 'c.sock' for role in ('p', 'q')]
    paths += [root / role / peer / 'm.sock' for role in ('p', 'q') for peer in ('sa', 'sb', 'ra', 'rb')]
    maximum = max(len(os.fsencode(path)) for path in paths)
    need(maximum <= 107 and s06.EPOCH_BLOCKS == 5, 'S08_SOCKET_AND_EPOCH')
    return dict(schema='cec-wallet-w03-s08-preflight-v1', maximum_socket_bytes=maximum,
                epoch_blocks=5, controller_sha256=sha(Path(__file__)),
                live_seconds=LIVE_SECONDS, cleanup_seconds=CLEANUP_SECONDS)


def original_deadline(*, create=False, now=None, boot=None, require_live=True):
    now = time.monotonic_ns() if now is None else now
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    path = PARENT / 'live-deadline.json'
    if not os.path.lexists(path):
        need(create, 'S08_ORIGINAL_DEADLINE_REQUIRED')
        exact(path, base.encoded(dict(schema='cec-wallet-w03-s08-original-deadline-v1', boot_id=boot,
              started_monotonic_ns=now, deadline_monotonic_ns=now + LIVE_SECONDS * 10**9)))
    value = read(path)
    need(set(value) == {'schema', 'boot_id', 'started_monotonic_ns', 'deadline_monotonic_ns'}
         and value['schema'] == 'cec-wallet-w03-s08-original-deadline-v1' and value['boot_id'] == boot
         and type(value['started_monotonic_ns']) is int and type(value['deadline_monotonic_ns']) is int
         and value['deadline_monotonic_ns'] - value['started_monotonic_ns'] == LIVE_SECONDS * 10**9
         and value['started_monotonic_ns'] <= now
         and (not require_live or now < value['deadline_monotonic_ns']),
         'S08_ORIGINAL_DEADLINE_EXPIRED_OR_CHANGED')
    return value


def admission_deadline():
    end = original_deadline()['deadline_monotonic_ns'] - CLEANUP_SECONDS * 10**9
    need(time.monotonic_ns() < end, 'S08_CLEANUP_RESERVE_NO_NEW_ADMISSION')
    return end


def check_plan(path):
    plan = s06.policy(path)
    need(plan['controller_seconds'] == LIVE_SECONDS and plan['offered_fee_atoms'] == 1
         and plan['clock'] == dict(trust_seconds=3000, evidence_seconds=3600, unbonding_seconds=4200)
         and 0 < plan['work_budget_seconds'] <= 3000, 'S08_EXACT_PROSPECTIVE_PLAN')
    return plan


def compiled_preflight(binary, output):
    base.private_dir(output)
    result = subprocess.run([str(binary), '--exact', PROFILE_SELECTOR, '--nocapture', '--test-threads=1'],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, 'RUST_TEST_THREADS': '1'}, timeout=60)
    exact(output / 'compiled-profile.stdout', result.stdout)
    exact(output / 'compiled-profile.stderr', result.stderr)
    need(result.returncode == 0 and b'1 passed; 0 failed' in result.stdout,
         'S08_FROZEN_COMPILED_PROFILE_NONZERO')
    save(output / 'preflight.json', dict(binary_sha256=sha(binary), exit_code=result.returncode,
                                       selector=PROFILE_SELECTOR))


def phase(capture, roles, name, height=1, native_ready=None, **extra):
    root = base.ROOT
    end = min(admission_deadline(), capture.deadline_ns, time.monotonic_ns() + 7200 * 10**9)
    if 'CEC_NAM_PHASE_DEADLINE_NS' in extra:
        original = int(extra['CEC_NAM_PHASE_DEADLINE_NS'])
        need(time.monotonic_ns() < original <= end, 'S08_UNCHANGED_OPERATION_PARENT')
        end = original
    env = {**os.environ, 'CEC_DPOS_S06_ROOT': str(root), 'CEC_DPOS_S06_PHASE': name,
           'CEC_DPOS_S06_HEIGHT': str(height), 'CEC_NAM_PHASE_DEADLINE_NS': str(end),
           'CEC_W03_S08_CUSTODY': str(CUSTODY / root.name), 'RAYON_NUM_THREADS': '4',
           'RUST_TEST_THREADS': '1', **extra}
    if native_ready is not None:
        env['CEC_NAM_NATIVE_READY_NONCE'] = secrets.token_hex(32)
    argv = [roles['wallet_test']['path'], SELECTOR, '--ignored', '--exact', '--nocapture', '--test-threads=1']
    started = time.monotonic_ns()
    folder = capture.call('s08-' + name, argv, env, timeout=max(.001, (end - started) / 10**9),
                          native_ready=native_ready,
                          native_ready_deadline_ns=end if native_ready is not None else None,
                          completed_without_ready=name == 'payment-query')
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'W03_S08_PHASE_PASS' in stdout,
         'S08_EXACT_NONZERO_PHASE')
    save(folder / 'phase-time.json', dict(phase=name, started_monotonic_ns=started,
         elapsed_seconds=(time.monotonic_ns() - started) / 10**9))


s06.phase = phase


def prepare(args):
    check = preflight(args.root)
    need(not os.path.lexists(args.root), 'S08_ONE_FRESH_ABSENT_ROOT')
    check_plan(args.plan)
    selected = read(args.roles)
    need(selected['_build_metadata']['wallet_w03_s08_driver_sha256'] == sha(Path(__file__)),
         'S08_FROZEN_DRIVER')
    binary = Path(selected['wallet_test']['path'])
    proof = read(args.preflight_evidence / 'preflight.json')
    need(sha(binary) == selected['wallet_test']['sha256_hex'] == proof['binary_sha256']
         and proof['exit_code'] == 0 and proof['selector'] == PROFILE_SELECTOR,
         'S08_SELECTED_PREFLIGHT_EVIDENCE')
    lab = base.module('w03_s08_ports', C / 'scripts/cec-lab')
    args.w03_endpoints = [f'127.0.0.1:{port}' for port in lab.choose_ports(21)]
    shared.free_endpoints(args.w03_endpoints)
    base.private_dir(PARENT)
    # The sole parent starts before either root or any fresh identity is made.
    original_deadline(create=True)
    args.w03_deadline_ns = admission_deadline()
    custody = CUSTODY / args.root.name
    for directory in (CUSTODY, custody, custody / 'keys', custody / 'replacement'):
        base.private_dir(directory)
    args.fixture_input = custody / 'keys/fixture-input-p'
    exact(args.fixture_input, os.urandom(160))
    args.wallet_w03 = args.wallet_w03_s08 = True
    s06.prepare(args)
    save(args.root / 'w03-s08-preflight.json', check)
    capture = base.Capture(args.root / 'captures')
    capture.deadline_ns = admission_deadline()
    try:
        phase(capture, read(args.root / 'runtime.json')['roles'], 'w03-s08-profile', 1)
    finally:
        capture.stop()


def staged_plan(root, roles, owners):
    def blob(path):
        raw = os.fsencode(path)
        return len(raw).to_bytes(4, 'big') + raw
    need(root in ROOTS and owners in ((0,), (0, 1)), 'S08_ORIGINAL_STAGED_SCOPE')
    raw = b'PNDRW03STAGE\x01' + bytes([1])
    for path in (root, root / 'clock', Path(roles['archive']['path'])):
        raw += blob(path)
    raw += bytes.fromhex(roles['archive']['sha256_hex']) + bytes([len(owners), *owners])
    path = root / f's08-services-1-{"".join(map(str, owners))}.plan'
    exact(path, raw)
    return path


class Journey(s06.Journey):
    def __init__(self):
        super().__init__(original_deadline_ns=admission_deadline())

    def services(self, owners):
        root = base.ROOT
        plan = staged_plan(root, self.roles, owners)
        process, folder = self.capture.spawn(f's08-services-{"".join(map(str, owners))}',
            [self.coordinator['path'], '--local-current', plan], {**os.environ, 'RAYON_NUM_THREADS': '4'})
        self.provider = process

        def ready():
            need(process.poll() is None, 'S08_SERVICES_TERMINAL')
            return all(base.coordinator_transport_ready(process, root / ('p', 'q')[n] / 'c.sock')
                       for n in owners)
        self.until(ready, bool, 'S08_SERVICES_READY', seconds=1800)
        return folder

    def stop_services(self):
        if self.provider is not None:
            self.capture.stop_one(self.provider)
            need(self.provider.poll() is not None, 'S08_COORDINATOR_STILL_ACTIVE')
            self.provider = None


def forecast(root, stage, minimum_seconds):
    now = time.monotonic_ns()
    remaining = (original_deadline()['deadline_monotonic_ns'] - now) / 10**9
    timings = [read(path) for path in (root / 'captures').glob('*/phase-time.json')]
    estimate = max(minimum_seconds, max((row['elapsed_seconds'] for row in timings), default=0))
    value = dict(stage=stage, remaining_seconds=remaining, cleanup_seconds=CLEANUP_SECONDS,
                 required_work_seconds=estimate, completed_phases=timings,
                 admitted=remaining > estimate + CLEANUP_SECONDS)
    save(root / f'forecast-{stage}-{now}.json', value)
    need(value['admitted'], 'S08_REMAINING_ORIGINAL_BUDGET_INSUFFICIENT')


def run(args):
    root = args.root
    need(read(root / 'w03-s08-preflight.json') == preflight(root), 'S08_FROZEN_PREFLIGHT')
    provenance = read(root / 'artifact-bindings.json')['provenance']
    need(all(sha(C / name) == row['sha256'] for name, row in provenance['current_source_files'].items()),
         'S08_FROZEN_EXECUTING_SOURCE')
    check_plan(root / 'reviewed-plan.json')
    need(not (root / 'execution-started.json').exists(), 'S08_NO_AUTOMATIC_FRESH_OR_FINANCIAL_RETRY')
    forecast(root, 'startup-setup-payment-intake', 3600)
    exact(root / 'execution-started.json', base.encoded(dict(started_monotonic_ns=time.monotonic_ns(),
                                                           original_deadline=original_deadline())))
    journey = Journey()
    end = original_deadline()['deadline_monotonic_ns']
    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, lambda n, f: (_ for _ in ()).throw(RuntimeError('S08_ADMISSION_CEILING')))
    signal.setitimer(signal.ITIMER_REAL, max(.001, (admission_deadline() - time.monotonic_ns()) / 10**9))
    success, failure = False, None
    try:
        endpoints = read(root / 'endpoint-selection.json')
        shared.free_endpoints(endpoints['native'] + [endpoints['history']])
        journey.clock()
        journey.start_native()
        journey.until(journey.height, lambda h: h >= 2, 'S08_INITIAL_SIGNED_HISTORY', seconds=900)
        journey.history(2)
        journey.start_recovery_history(2)
        journey.step('create-p', 1)
        journey.services((0,))
        journey.step('protect-p', 1)
        journey.step('create-q', 1)
        journey.stop_services()
        journey.services((0, 1))
        journey.step('protect-q-package', 1)
        journey.step('initial', 1)
        forecast(root, 'exact-payment-and-both-intakes', 1800)
        exact(root / 'financial-admission.json', base.encoded(dict(
            ordered_legs=[dict(asset_hex='00' * 32, atomic_amount='37'),
                          dict(asset_hex='01' * 32, atomic_amount='37')],
            from_role='P', to_role='Q', cec_fee_atoms='1', original_deadline=original_deadline())))
        journey.step('payment-cut', native_ready_gate='w03-s08-replacement')
        need(read(root / 'results/replacement-actual-response-cut.json')['client_result'] == 'UNKNOWN',
             'S08_ACTUAL_PROTECTED_REPLY_LOSS')
        journey.step('payment-query', native_ready_gate='w03-s08-replacement')
        retained = read(root / 'results/replacement-reopened-retained.json')

        def included():
            row = journey.api(1, 'get_payment_status', tx_id_hex=retained['transaction'])
            return row.get('checkpoint_height') if row.get('status') == 'CHECKPOINTED' else None
        inclusion = journey.until(included, lambda h: h is not None, 'S08_PAYMENT_INCLUDED', seconds=300)
        journey.until(journey.height, lambda h: h > inclusion + 1, 'S08_SIGNED_SUCCESSOR', seconds=120)
        target = journey.height() - 1
        journey.step('intake-p', target)
        journey.step('intake-q', target)
        journey.step('accounting', target)
        accounting = read(root / 'results/w03-s08-accounting.json')
        need(accounting['status'] == 'PASS', 'S08_SELECTED_ACCOUNTING')
        save(root / 'native-result.json', dict(status='PASS', wallet_root_response='PARTIAL',
             inclusion_height=inclusion, verified_cut=target, signed_successor=target + 1,
             original_deadline_monotonic_ns=end, monetary_operations=1, account_restores=0,
             controller_sha256=sha(Path(__file__))))
        success = True
    except BaseException as problem:
        failure = type(problem).__name__ + ': ' + str(problem)
        save(root / f'native-incomplete-{time.time_ns()}.json', dict(status='INCOMPLETE', failure=failure,
             original_deadline_monotonic_ns=end, financial_admitted=(root / 'financial-admission.json').exists()))
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        try:
            journey.lifecycle('w03-s08-native-stop', 'stop')
        finally:
            children = journey.capture.stop()
            journey.stop_clock.set()
            if journey.clock_thread is not None:
                journey.clock_thread.join(3)
            finished = time.monotonic_ns()
            save(root / f'w03-s08-stop-{time.time_ns()}.json', dict(success=success, failure=failure,
                 owned_stop=children, clock_error=journey.clock_error, original_deadline_monotonic_ns=end,
                 cleanup_finished_monotonic_ns=finished, budget_exceeded=finished > end))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'prepare', 'run'))
    parser.add_argument('--root', type=Path, required=True)
    for name in ('roles', 'plan', 'engine-guard-candidate', 'preflight-evidence', 'binary'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    preflight(args.root)
    base.ROOT = args.root
    if args.action == 'preflight':
        need(args.binary and args.preflight_evidence, 'S08_PREFLIGHT_BINARY_AND_OUTPUT')
        compiled_preflight(args.binary, args.preflight_evidence)
        print('PASS S08 compiled profile/path preflight; live deadline not started')
    elif args.action == 'prepare':
        need(all(getattr(args, name) for name in ('roles', 'plan', 'engine_guard_candidate', 'preflight_evidence')),
             'S08_PREPARE_INPUTS')
        prepare(args)
    else:
        run(args)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda n, f: (_ for _ in ()).throw(SystemExit(128 + n)))
    main()
