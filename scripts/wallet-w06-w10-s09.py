#!/usr/bin/env python3
"""Run only the frozen S09 recovered-account writer witness in private tmpfs.

No payment Confirm/Continue/proof is selected. One 7200-second action clock and
600-second cleanup reserve cover the fresh logical fixture and any separately
reviewed pre-handoff setup replacement. Existing roots always refuse.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile
import time

C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/w06-w10/cec')
SCHEMA = 'cec-wallet-w06-w10-s09-artifacts-v1'
SELECTOR = 'wallet_w06_w10_s09_fixture::prepare_and_run_recovered_writer'
ROOTS = tuple(EXPECTED_C / '.local' / name for name in ('w9c1', 'w9c2', 'w9c3'))
spec = importlib.util.spec_from_file_location('s09_public_isolation', C / 'scripts/wallet-w04-w05-s01b.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
ROLES = base.ROLES
REQUIRED_SOURCES = {
    'scripts/wallet-w06-w10-s09.py', 'crates/cec-core/src/pndr_wallet_w06_s09_binding.rs',
    'crates/cec-core/src/pndr_s28_grant.rs', 'crates/cec-wallet/src/native_shared_writer.rs',
    'crates/cec-wallet/src/native_shared_host.rs', 'crates/cec-wallet/src/protected_shared_owner.rs',
    'crates/cec-wallet/src/protected_recovered_owner.rs', 'crates/cec-wallet/src/native_catalog_owner.rs',
    'crates/cec-wallet/src/native_session_recovered_master.rs', 'crates/cec-wallet/src/pndr_owner_backend.rs',
    'crates/cec-wallet/src/runtime_actor.rs', 'crates/cec-wallet/src/pndr_recovered_start.rs',
    'crates/cec-wallet/src/wallet_w06_w10_s09_fixture.rs',
    'crates/cec-wallet/tests/recovered_shared_writer.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/pndr_recovery.rs', 'crates/cec-wallet/src/pndr_owner_services.rs',
    'crates/cec-wallet/src/pndr_owner_restore.rs', 'crates/cec-wallet/src/protected_worker.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/wallet_s01b.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs',
    'experiments/pndr-mailbox/src/laboratory.rs',
}
need, sha, private_dir = base.need, base.sha, base.private_dir


def write(path, raw):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def tmpfs(path):
    class Statfs(ctypes.Structure):
        _fields_ = [('f_type', ctypes.c_long), ('remaining', ctypes.c_byte * 248)]
    info = Statfs()
    need(ctypes.CDLL(None).statfs(os.fsencode(path), ctypes.byref(info)) == 0
         and info.f_type == 0x01021994, 'private tmpfs backing required')


def executable(path, digest=None):
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISREG(path.stat().st_mode) and os.access(path, os.X_OK)
         and not path.stat().st_mode & 0o222, 'immutable canonical executable required')
    actual = sha(path)
    need(path.name == actual and (digest is None or digest == actual), 'immutable object hash mismatch')
    return actual


def selection(path):
    need(C == EXPECTED_C and path.is_absolute() and path.resolve(strict=True) == path
         and path.stat().st_size <= 262144, 'exact checkout/canonical bounded selection required')
    value = json.loads(path.read_bytes())
    need(set(value) == {'schema', 'roles', 'source_files_sha256'}
         and value['schema'] == SCHEMA and set(value['roles']) == ROLES,
         'complete exact S09 roles required')
    sources = value['source_files_sha256']
    need(type(sources) is dict and REQUIRED_SOURCES <= set(sources), 'complete selected source closure required')
    for relative, digest in sources.items():
        relative = Path(relative)
        target = C / relative
        need(not relative.is_absolute() and '..' not in relative.parts
             and target.resolve(strict=True) == target and sha(target) == digest,
             'selected consumed source changed')
    for row in value['roles'].values():
        need(set(row) == {'path', 'sha256_hex'}, 'exact role pin fields required')
        executable(Path(row['path']), row['sha256_hex'])
    return value


def replacement_authority(args, root):
    if root == ROOTS[0]:
        need(args.replacement is None, 'primary cannot consume replacement authority')
        return
    need(args.replacement is not None and args.replacement.is_absolute(),
         'diagnosed owning pre-handoff replacement evidence required')
    value = json.loads(args.replacement.read_bytes())
    previous = ROOTS[ROOTS.index(root)-1]
    need(set(value) == {'previous_root', 'previous_stop_sha256', 'owning_absence_sha256',
                        'diagnosis', 'tested_correction', 'correction_result_sha256'}
         and value['previous_root'] == str(previous)
         and isinstance(value['diagnosis'], str) and value['diagnosis']
         and isinstance(value['tested_correction'], str) and value['tested_correction']
         and sha(previous/'stop.json') == value['previous_stop_sha256'],
         'exact diagnosed predecessor required')
    launch = json.loads((previous/'launch.json').read_bytes())
    old_runtime = Path(launch['private_runtime'])
    absence = old_runtime/'run/handoff-never-entered.json'
    owning = json.loads(absence.read_bytes())
    owning_preconsumer = (owning.get('schema') == 'cec-s09-owning-no-handoff-v1'
                          and owning.get('source') == 'wallet_w06_w10_s09_fixture::run_fixture'
                          and owning.get('consumer_started') is False)
    owning_consumer = (owning.get('schema') == 'cec-s09-owning-no-handoff-v1'
                       and owning.get('source') == 'recovered_shared_writer::run_recovered_writer_journey'
                       and owning.get('consumer_started') is True
                       and owning.get('selected_shared_handoff_entered') is False)
    need(sha(absence) == value['owning_absence_sha256']
         and (owning_preconsumer or owning_consumer),
         'affirmative owning callsite evidence must exclude every shared handoff')
    stopped = json.loads((previous/'stop.json').read_bytes())
    need(stopped['status'] == 'STOPPED' and stopped['result'] == 'FAIL',
         'predecessor must be fully stopped')
    test = Path(value['tested_correction'])
    need(test.is_absolute() and sha(test) == value['correction_result_sha256']
         and json.loads(test.read_bytes()).get('status') == 'PASS',
         'tested correction result required')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', type=Path, required=True)
    parser.add_argument('--consumer', type=Path, required=True)
    parser.add_argument('--attempt', choices=('primary', 'replacement', 'final'), default='primary')
    parser.add_argument('--replacement', type=Path)
    parser.add_argument('--clock', type=Path, default=C/'.local/s09-build/shared-clock.json')
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    selected = selection(args.roles)
    consumer_digest = executable(args.consumer)
    root = ROOTS[('primary', 'replacement', 'final').index(args.attempt)]
    need(not os.path.lexists(root) and root.parent.resolve(strict=True) == root.parent,
         'exact new logical root required; no reset/reopen launcher')
    replacement_authority(args, root)
    need(args.clock.is_absolute() and args.clock.parent.resolve(strict=True) == args.clock.parent,
         'canonical shared clock parent required')
    files = {'/usr/bin/bwrap': Path('/usr/bin/bwrap').resolve(strict=True),
             '/usr/bin/ldd': Path('/usr/bin/ldd').resolve(strict=True),
             '/bin/bash': Path('/bin/bash').resolve(strict=True)}
    files.update({row['path']: Path(row['path']) for row in selected['roles'].values()})
    files[str(args.consumer)] = args.consumer
    for program in list(files.values()):
        if program == files['/usr/bin/ldd']:
            continue
        result = subprocess.run(['/usr/bin/ldd', str(program)], env={'LANG':'C','LC_ALL':'C'},
                                capture_output=True, timeout=30)
        if result.returncode == 0:
            need(b'not found' not in result.stdout, 'public runtime dependency unavailable')
            files.update(base.libraries(program))
        else:
            need(b'not a dynamic executable' in result.stderr or b'statically linked' in result.stdout,
                 'public executable dependency inspection failed')
    # Actual per-role horizons remain unchanged; this prospective 1800-second
    # tail is based on scoped setup19.56s/recovery86-123s observations plus room
    # for two writer transitions/reconciliation/startup and a C-only cold open.
    plan = {'setup_protection':120, 'catalog_owner_recovery':300,
            'first_handoff_start':300, 'exact_reconciliation':120,
            'return_handoff_start':300, 'cold_open':300, 'margin':360}
    need(sum(plan.values()) == 1800, 'fixed prospective technical tail required')
    if args.check_only:
        print('S09 immutable roles/source/dependency/route selection PASS; native fixture NOT_RUN')
        return
    if args.clock.exists():
        clock = json.loads(args.clock.read_bytes())
        need(root != ROOTS[0] and clock['action_seconds'] == 7200 and clock['cleanup_seconds'] == 600,
             'one existing exact shared clock required for replacement')
    else:
        need(root == ROOTS[0], 'replacement cannot start a new clock')
        now = time.monotonic_ns()
        clock = {'schema':'cec-wallet-s09-shared-clock-v1', 'started_monotonic_ns':now,
                 'action_deadline_ns':now+7200*10**9, 'cleanup_deadline_ns':now+7800*10**9,
                 'action_seconds':7200, 'cleanup_seconds':600, 'stage_plan_seconds':plan}
        write(args.clock, (json.dumps(clock, sort_keys=True)+'\n').encode())
    need(clock['action_deadline_ns']-time.monotonic_ns() >= 1800*10**9,
         'remaining original action budget cannot fit the prospective technical tail')
    private_dir(root, create=True)
    scratch = Path(tempfile.mkdtemp(prefix='cec-w9-', dir='/dev/shm')); private_dir(scratch); tmpfs(scratch)
    for leaf in ('inputs', 'run'):
        private_dir(scratch/leaf, create=True)
    for leaf in ('a', 'b', 'c', 'recovery', 'public-retained'):
        private_dir(scratch/'run'/leaf, create=True)
    for name in ('a', 'b', 'c', 'package'):
        write(scratch/'inputs'/name, secrets.token_bytes(32))
    launch = {**clock, 'schema':'cec-wallet-s09-launch-v1', 'artifact_schema':SCHEMA,
              'roles_sha256':sha(args.roles), 'consumer_sha256':consumer_digest,
              'private_runtime':str(scratch), 'logical_root':str(root), 'selector':SELECTOR,
              'block_interval_ms':12000, 'epoch_blocks':5, 'new_payments':0}
    write(root/'launch.json', (json.dumps(launch, sort_keys=True)+'\n').encode())
    write(root/'roles.json', args.roles.read_bytes())
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
               '--cap-drop', 'ALL', '--clearenv', '--tmpfs', '/', '--proc', '/proc',
               '--dev', '/dev', '--tmpfs', '/tmp']
    parents = {str(parent) for target in [*files, str(root), '/inputs'] for parent in Path(target).parents
               if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for parent in sorted(parents, key=lambda value:(value.count('/'), value)):
        command += ['--perms', '0700', '--dir', parent]
    for target, source in sorted(files.items()):
        command += ['--ro-bind', str(source), target]
    command += ['--bind', str(scratch/'run'), str(root), '--bind', str(scratch/'inputs'), '/inputs',
                '--ro-bind', str(args.roles), '/inputs/roles.json', '--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    environment = {'HOME':'/tmp', 'TMPDIR':'/tmp', 'LANG':'C', 'LC_ALL':'C',
                   'CEC_S01B_ROLES':'/inputs/roles.json', 'CEC_S09_ROOT':str(root),
                   'CEC_S09_PREPARE':'1', 'CEC_S09_CONSUMER':str(args.consumer),
                   'CEC_S09_DEADLINE_NS':str(clock['action_deadline_ns']),
                   'RAYON_NUM_THREADS':'4', 'RUST_TEST_THREADS':'1'}
    for key, value in environment.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', str(root), '--',
                selected['roles']['wallet_test']['path'], '--exact', SELECTOR,
                '--ignored', '--nocapture', '--test-threads=1']
    status = 'FAIL'
    with (scratch/'stdout').open('xb') as output, (scratch/'stderr').open('xb') as error:
        os.chmod(scratch/'stdout', 0o600)
        os.chmod(scratch/'stderr', 0o600)
        process = subprocess.Popen(command, env={}, stdin=subprocess.DEVNULL, stdout=output,
                                   stderr=error, close_fds=True, start_new_session=True)
        try:
            try:
                process.wait(timeout=max(0, (clock['action_deadline_ns']-time.monotonic_ns())/10**9))
            except subprocess.TimeoutExpired:
                write(root/'action-expired.json', b'{"action_expired":true,"cooperative_cleanup":true}\n')
                # Original finite owners must stop/join signing safely. Do not
                # signal a potentially active signer merely to hide an overrun.
                process.wait()
            if process.returncode == 0 and b'1 passed; 0 failed; 0 ignored' in (scratch/'stdout').read_bytes():
                status = 'PASS'
        finally:
            if process.poll() is None:
                process.wait()
            now = time.monotonic_ns()
            write(root/'stop.json', (json.dumps({'status':'STOPPED', 'result':status,
                'test_process_returncode':process.returncode, 'ended_monotonic_ns':now,
                'elapsed_seconds':round((now-clock['started_monotonic_ns'])/10**9, 3),
                'cleanup_overrun_ns':max(0, now-clock['cleanup_deadline_ns']),
                'private_runtime_retained':str(scratch)}, sort_keys=True)+'\n').encode())
    need(status == 'PASS', 'S09 native fixture FAIL; original private result retained')
    print('S09 native recovered-writer witness PASS; selected process stopped; private state retained')


if __name__ == '__main__':
    main()
