#!/usr/bin/env python3
"""One corrected source-denied child of the held S06-R2 replacement carrier.

No setup, services, signing identity, new root, or automatic retry is available.
The original carrier remains the sole signer/service owner. Its failed outer
selector is retained honestly even when these independent children later pass.
"""
from pathlib import Path
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import signal
import subprocess
import time

C = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('s06_r2_child_primitives', C / 'scripts/wallet-w06-w10-s06-r2.py')
r2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r2)
base = r2.base
ROOT = r2.ROOTS['replacement']
SELECTOR = 'wallet_w06_w10_s06_native::supplementary_original_child'
EVENT = ROOT / 'control/failed-recover-1.json'
CALLERS = {'wallet_test', 'external_test'}
# These files are launcher inputs or cfg(test) fixture/consumer modules. They
# are absent from the enrolled normal worker/service compilation paths. Any
# production source change needs a separately reviewed compatibility selection;
# immutable executable equality by itself cannot establish that separation.
R3_CALLER_ONLY_SOURCES = {
    'scripts/wallet-w06-w10-s06-r3.py',
    'scripts/wallet-w06-w10-s06-r2-child.py',
    'scripts/wallet-w06-w10-s05b.py',
    'crates/cec-wallet/src/wallet_w06_w10_s06_native.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s05b_native.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s05b_journey.rs',
    'crates/cec-wallet/tests/native_operation_review.rs',
}

R4_CALLER_ONLY_SOURCES = R3_CALLER_ONLY_SOURCES | {'scripts/wallet-w06-w10-s06-r4.py'}
R5_CALLER_ONLY_SOURCES = R4_CALLER_ONLY_SOURCES | {'scripts/wallet-w06-w10-s06-r5.py'}

# Exact reviewed reply-delivery correction. runtime_ipc.rs was consumed by the
# original verifier build, but its reachable verifier path uses only unchanged
# serde DTO codecs. Immutable worker symbol/call-site review found no transport
# wait/server/client entrypoint. This is not a general production-source waiver.
# Approval/action, service, quote, proof and phase horizons are unchanged.
R5_REPLY_WAIT_SOURCE = 'crates/cec-wallet/src/runtime_ipc.rs'
R5_REPLY_WAIT_ORIGINAL_SHA256 = '2b6ead1a9afb0f8535d7119a522eedde3ab238ab12b56af2aa981721a9c308e7'
R5_REPLY_WAIT_CURRENT_SHA256 = '112c94488ee0cd8762db7d4921f5ca682f9e6982338e0a1214f77438bd26bb81'


def r5_reviewed_reply_wait_compatibility(old_sources, new_sources, changed):
    return (changed == [R5_REPLY_WAIT_SOURCE]
            and old_sources.get(R5_REPLY_WAIT_SOURCE) == R5_REPLY_WAIT_ORIGINAL_SHA256
            and new_sources.get(R5_REPLY_WAIT_SOURCE) == R5_REPLY_WAIT_CURRENT_SHA256)


def load(path):
    base.need(path.stat().st_size <= 262144, 'bounded exact R2 record required')
    return json.loads(path.read_bytes())


def process_identity(pid):
    directory = Path('/proc') / str(pid)
    raw = (directory / 'stat').read_text()
    fields = raw[raw.rfind(')') + 2:].split()
    base.need(fields[0] != 'Z' and directory.stat().st_uid == os.geteuid(), 'live owned carrier required')
    return {'pid': pid, 'start_ticks': int(fields[19]), 'exe': os.readlink(directory / 'exe')}


def source(scratch, relative):
    # Parent overlays these durable leaves onto its otherwise private tmpfs.
    if Path(relative).parts[0] in {'c', 'recovery', 'public-retained', 'control'}:
        return ROOT / relative
    return scratch / 'run' / relative


def namespace_command(fds, command):
    user, network, owner = fds
    # The network namespace's owning user namespace differs from Bubblewrap's
    # final credential namespace. Enter in that order; never join its mounts.
    close_and_exec = ('import os,sys; fds=list(map(int,sys.argv[1].split(","))); '
                      '[os.close(fd) for fd in fds]; os.execv(sys.argv[2],sys.argv[2:])')
    return ['/usr/bin/nsenter', f'--user=/proc/self/fd/{owner}',
            f'--net=/proc/self/fd/{network}', '--preserve-credentials', '--',
            '/usr/bin/nsenter', f'--user=/proc/self/fd/{user}', '--preserve-credentials', '--',
            '/usr/bin/python3', '-c', close_and_exec, ','.join(map(str, fds)), *command]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path, required=True)
    parser.add_argument('--carrier-pid', type=int, required=True)
    parser.add_argument('--carrier-start-ticks', type=int, required=True)
    parser.add_argument('--phase', choices=('recover', 'cold', 'inspect-original', 'hold-original', 'observe', 'continue', 'terminal', 'accounting'), required=True)
    parser.add_argument('--child-attempt', type=int, required=True)
    parser.add_argument('--check-only', action='store_true')
    followup = parser.add_mutually_exclusive_group()
    followup.add_argument('--r3', action='store_true', help='select only the independently authorized w6s4 carrier')
    followup.add_argument('--r4', action='store_true', help='select one authorized exact R4 carrier')
    followup.add_argument('--r5', action='store_true', help='select one authorized exact R5 carrier')
    parser.add_argument('--attempt', choices=('r4-primary', 'r4-replacement', 'r4-final', 'r5-primary', 'r5-replacement', 'r5-final'))
    parser.add_argument('--failed-phase', choices=('outage', 'recover', 'cold', 'hold-original', 'inspect-original', 'observe', 'continue', 'terminal'), default='recover')
    parser.add_argument('--failed-attempt', type=int, default=1)
    args = parser.parse_args()
    global r2, base, ROOT, EVENT
    if args.r4 or args.r5:
        prefix = 'r5' if args.r5 else 'r4'
        base.need(args.attempt is not None and args.attempt.startswith(prefix + '-'), 'exact uncrossed owning carrier attempt required')
        selected_spec = importlib.util.spec_from_file_location('s06_r4_child_primitives', C / 'scripts/wallet-w06-w10-s06-r4.py')
        r2 = importlib.util.module_from_spec(selected_spec)
        selected_spec.loader.exec_module(r2)
        base = r2.base
        if args.r5:
            r2.configure_r5()
        ROOT = r2.ROOTS[args.attempt]
        EVENT = ROOT / 'control' / f'failed-{args.failed_phase}-{args.failed_attempt}.json'
        base.need(args.phase not in ('recover', 'cold')
                  and (ROOT / 'c/original-creation-boundary.json').is_file(),
                  'R4 supplements continue the retained original only; no RECOVER/FENCE/Confirm replay')
    elif args.r3:
        selected_spec = importlib.util.spec_from_file_location('s06_r3_child_primitives', C / 'scripts/wallet-w06-w10-s06-r3.py')
        r2 = importlib.util.module_from_spec(selected_spec)
        selected_spec.loader.exec_module(r2)
        base = r2.base
        ROOT = r2.ROOTS['r3']
        EVENT = ROOT / 'control' / f'failed-{args.failed_phase}-{args.failed_attempt}.json'
    else:
        base.need(args.failed_phase == 'recover' and args.failed_attempt == 1, 'historical R2 event selection unchanged')
    base.need(args.failed_attempt > 0, 'positive original failed-child attempt required')
    base.need((args.r4 or args.r5) or args.attempt is None, 'R4 attempt cannot cross historical carrier selection')
    owning_attempt = args.attempt if args.r4 or args.r5 else 'r3' if args.r3 else 'replacement'
    decision = EVENT.with_name(f'decision-{args.failed_phase}-{args.failed_attempt}.json')
    base.need(args.child_attempt >= (2 if args.phase == 'recover' else 1), 'exact positive child attempt required')
    clock = r2.parent_clock()
    launch = load(ROOT / 'launch.json')
    base.need(launch['attempt'] == owning_attempt
              and launch['deadline_monotonic_ns'] == clock['action_deadline_monotonic_ns']
              and launch['cleanup_deadline_monotonic_ns'] == clock['cleanup_deadline_monotonic_ns'],
              'original replacement clock required')
    scratch = Path(launch['scratch'])
    base.need(scratch.parent == Path('/dev/shm') and scratch.name.startswith('cec-w6s-')
              and scratch.resolve(strict=True) == scratch, 'original private carrier backing required')
    base.private_dir(scratch)
    selected = base.selection(args.roles)
    base.need(selected['source_files_sha256'].get('scripts/wallet-w06-w10-s06-r2-child.py') == base.sha(Path(__file__)),
              'current supplement source closure required')
    original = load(ROOT / 'roles.json')
    base.need(base.sha(ROOT / 'roles.json') == launch['roles_sha256'], 'original role selection changed')
    for name in set(original['roles']) - CALLERS:
        base.need(selected['roles'][name] == original['roles'][name], 'original enrolled worker/helper/service pin changed')
    if args.r3 or args.r4 or args.r5:
        old_sources = original['source_files_sha256']
        new_sources = selected['source_files_sha256']
        allowed = R5_CALLER_ONLY_SOURCES if args.r5 else R4_CALLER_ONLY_SOURCES if args.r4 else R3_CALLER_ONLY_SOURCES
        shared = (set(old_sources) | set(new_sources)) - allowed
        changed = sorted(name for name in shared if old_sources.get(name) != new_sources.get(name))
        if args.r5 and r5_reviewed_reply_wait_compatibility(old_sources, new_sources, changed):
            changed = []
        base.need(not changed, 'follow-up supplement changes enrolled-worker consumed source without reviewed compatibility: ' + ', '.join(changed))
    event = load(EVENT)
    base.need(event['schema'] == 'cec-wallet-s06-r2-child-failure-v1'
              and event['phase'] == args.failed_phase and event['attempt'] == args.failed_attempt
              and event['signer_retained'] is True
              and not decision.exists(),
              'original failed child must remain held without a parent decision')
    identity = process_identity(args.carrier_pid)
    base.need(identity['start_ticks'] == args.carrier_start_ticks
              and identity['exe'] == original['roles']['wallet_test']['path'], 'original immutable carrier identity required')
    proc = Path('/proc') / str(args.carrier_pid)
    for relative in ('clock', 'p/c.sock'):
        current = (proc / 'root' / str(ROOT).lstrip('/') / relative).stat()
        expected = source(scratch, relative).stat()
        base.need((current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino), 'carrier backing changed')
    fds = [os.open(proc / 'ns' / name, os.O_RDONLY | os.O_CLOEXEC) for name in ('user', 'net')]
    fds.append(fcntl.ioctl(fds[1], 0xB701))  # NS_GET_USERNS
    base.need(os.fstat(fds[1]).st_ino != os.stat('/proc/self/ns/net').st_ino, 'host network refused')
    private = ROOT / 'control' / f'supplement-{args.phase}-{args.child_attempt}'
    base.need(not private.exists(), 'fresh supplement diagnostics required; no overwrite')
    files = {'/usr/bin/bwrap': Path('/usr/bin/bwrap').resolve(strict=True),
             '/bin/bash': Path('/bin/bash').resolve(strict=True),
             '/usr/bin/ldd': Path('/usr/bin/ldd').resolve(strict=True)}
    for row in selected['roles'].values():
        files[row['path']] = Path(row['path'])
    for program in list(files.values()):
        if program.name == 'ldd':
            continue
        probe = subprocess.run(['/usr/bin/ldd', str(program)], env={'LANG': 'C', 'LC_ALL': 'C'}, capture_output=True, timeout=30)
        if probe.returncode == 0:
            files.update(base.base.libraries(program))
        else:
            base.need(b'not a dynamic executable' in probe.stderr or b'statically linked' in probe.stdout,
                      'selected executable dependency inspection failed')
    relatives = ['native/public/engine-genesis.json', 'native/pndr-local-authorization.json',
                 'native/history-trust', 'clock', 'funding-origin', 'p/enrollment',
                 'p/original-recovery-kit', 'p/own-receive-enrollment', 'p/own-receive-original',
                 'p/sender-original', 'p/sa/config', 'p/sb/config', 'p/ra/config', 'p/rb/config',
                 'p/c.sock', 'p/sa/m.sock', 'p/sb/m.sock', 'p/ra/m.sock', 'p/rb/m.sock', 'p/loss.sock',
                 'recovery/receive-bundle', 'recovery/change-bundle', 'recovery/expected-latest']
    if args.phase == 'recover':
        relatives.append('recovery/catalog-continuity.cec')
    permit = load(source(scratch, 'native/pndr-local-authorization.json'))
    permit_schema = (f'cec-wallet-w06-w10-s06-{owning_attempt}-local-network-authorization-v1' if args.r4 or args.r5 else
                     'cec-wallet-w06-w10-s06-r3-local-network-authorization-v1' if args.r3 else
                     'cec-wallet-w06-w10-s06-r2-replacement-local-network-authorization-v1')
    base.need(permit['schema_version'] == permit_schema,
              'replacement permit required')
    for node in permit['nodes']:
        path = Path(node['engine_config_path'])
        base.need(path.parent == ROOT / 'native/validators' or ROOT / 'native/validators' in path.parents,
                  'exact selected validator config required')
        relative = str(path.relative_to(ROOT))
        base.need(base.sha(source(scratch, relative)) == node['engine_config_sha256_hex'], 'validator config changed')
        relatives.append(relative)
    for relative in relatives:
        files[str(ROOT / relative)] = source(scratch, relative)
    files['/inputs/c'] = scratch / 'inputs/c'
    if args.phase == 'recover':
        files['/inputs/companion'] = scratch / 'inputs/companion'
    files['/inputs/s05b-roles.json'] = args.roles
    files[str(EVENT)] = EVENT
    directories = [(ROOT / 'c', ROOT / 'c', False),
                   (ROOT / 'public-retained/profile', ROOT / 'native/profile', True),
                   (ROOT / 'public-retained/history', ROOT / 'native/public/blocks', True),
                   (ROOT / 'public-retained/profile', ROOT / 'public-retained/profile', True),
                   (ROOT / 'public-retained/history', ROOT / 'public-retained/history', True),
                   (private, private, False)]
    for target, path in files.items():
        base.need(path.exists(), 'selected original input unavailable')
    command = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
               '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
               '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for path in [*files, *[str(dst) for _, dst, _ in directories]]
               for parent in Path(path).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda p: (p.count('/'), p)):
        command += ['--perms', '0700', '--dir', parent]
        if parent == str(ROOT):
            command += ['--perms', '0700', '--tmpfs', str(ROOT)]
    for target, path in files.items():
        command += ['--ro-bind', str(path), target]
    for path, target, readonly in directories:
        command += ['--ro-bind' if readonly else '--bind', str(path), str(target)]
    command += ['--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    env = {'HOME': '/tmp', 'TMPDIR': '/tmp', 'LANG': 'C', 'LC_ALL': 'C', 'RAYON_NUM_THREADS': '4',
           'RUST_TEST_THREADS': '1', 'CEC_S01B_ROLES': '/inputs/s05b-roles.json',
           'CEC_W06_W10_S05B': '1', 'CEC_W06_W10_S06': '1',
           'CEC_W06_W10_S05B_DEADLINE_NS': str(clock['action_deadline_monotonic_ns']),
           'CEC_W06_W10_S06_DEADLINE_NS': str(clock['action_deadline_monotonic_ns']),
           'CEC_W06_W10_S06_R2_CLEANUP_DEADLINE_NS': str(clock['cleanup_deadline_monotonic_ns']),
           'CEC_W06_W10_S06_R2_ATTEMPT': owning_attempt,
           'CEC_W06_W10_S06_R2_SUPPLEMENT_PHASE': args.phase,
           'CEC_W06_W10_S06_R2_SUPPLEMENT_ATTEMPT': str(args.child_attempt),
           'CEC_W06_W10_S06_R2_SUPPLEMENT_EVENT_SHA256': base.sha(EVENT)}
    if args.r3 or args.r4 or args.r5:
        env.update({'CEC_W06_W10_S06_R5' if args.r5 else 'CEC_W06_W10_S06_R4' if args.r4 else 'CEC_W06_W10_S06_R3': '1'})
        env.update(CEC_W06_W10_S06_R2_SUPPLEMENT_FAILED_PHASE=args.failed_phase,
                   CEC_W06_W10_S06_R2_SUPPLEMENT_FAILED_ATTEMPT=str(args.failed_attempt))
    for key, value in env.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', str(ROOT), '--', selected['roles']['wallet_test']['path'],
                '--exact', SELECTOR, '--ignored', '--nocapture', '--test-threads=1']
    metadata = dict(schema='cec-wallet-s06-r2-child-supplement-v1', phase=args.phase, child_attempt=args.child_attempt,
                    carrier=identity, netns=os.fstat(fds[1]).st_ino, userns=os.fstat(fds[0]).st_ino,
                    net_owner_userns=os.fstat(fds[2]).st_ino, roles_sha256=base.sha(args.roles),
                    original_roles_sha256=base.sha(ROOT / 'roles.json'), failure_event_sha256=base.sha(EVENT),
                    action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],
                    cleanup_deadline_monotonic_ns=clock['cleanup_deadline_monotonic_ns'], new_fixture=False)
    if args.check_only:
        print(json.dumps(metadata, sort_keys=True))
        return
    lock = os.open(ROOT / 'control/supplement.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    base.need(process_identity(args.carrier_pid) == identity and not decision.exists(),
              'carrier changed before child launch')
    base.private_dir(private, create=True)
    base.write(private / 'launch.json', json.dumps(metadata, sort_keys=True).encode())
    interrupted = []
    def defer_interrupt(number, _frame):
        interrupted.append(number)
        print('R2 supplement interruption retained; waiting for original bounded child cleanup', flush=True)
    signal.signal(signal.SIGINT, defer_interrupt)
    signal.signal(signal.SIGTERM, defer_interrupt)
    def capture(name):
        return os.fdopen(os.open(private / name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), 'wb')
    with capture('stdout') as output, capture('stderr') as error:
        child = subprocess.Popen(namespace_command(fds, command), pass_fds=tuple(fds), close_fds=True,
                                 stdout=output, stderr=error, stdin=subprocess.DEVNULL, start_new_session=True)
        for fd in fds:
            os.close(fd)
        crossed_cleanup = False
        while child.poll() is None:
            if not crossed_cleanup and time.monotonic_ns() >= clock['cleanup_deadline_monotonic_ns']:
                crossed_cleanup = True
                print('R2 cleanup reserve exceeded; preserving signing-safe child shutdown', flush=True)
            time.sleep(.2)
        try:
            carrier_unchanged = process_identity(args.carrier_pid) == identity
        except (OSError, ValueError):
            carrier_unchanged = False
        healthy = child.returncode == 0 and carrier_unchanged
        result = dict(status='PASS' if healthy else 'FAIL', exit_code=child.returncode,
                      finished_monotonic_ns=time.monotonic_ns(), cleanup_overrun=crossed_cleanup,
                      interruption_signals=interrupted, carrier_unchanged=carrier_unchanged)
        base.write(private / 'result.json', json.dumps(result, sort_keys=True).encode())
    os.close(lock)
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(0 if healthy else 1)


if __name__ == '__main__':
    main()
