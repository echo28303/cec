#!/usr/bin/env python3
"""Run the fresh two-payment S08 native journey on the exact live fixture."""
from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib


C = Path(__file__).resolve().parents[1]
EXPECTED_C = Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/wallet-w04-w05/cec')
ROOT = EXPECTED_C / '.local/w08r2'
NATIVE = ROOT / 'native'
ROLE_SCHEMA = 'cec-wallet-w04-w05-s08-artifacts-v1'
PURPOSE = 'cec-wallet-w04-w05-s08-local-network-authorization-v1'
LOCK_SHA256 = '26f6342874482b5b0425c79fe504ac39c3372f1b175a9fdc00a17b12e9d61b5e'
GUARD_SHA256 = 'b2dd252c96f338c5b7dd349e070aea432b89588e0e0288ff50aa3da3108b806c'
RUNTIME_ROLES = {'engine', 'engine_guard', 'helper', 'node', 'wallet', 'generator', 'driver', 'artifact_helper'}
WORKER_ABI = {
    'provider': 'pndr-s17-provider-request-file-v1',
    'archive': 'pndr-s17-archive-request-file-v1',
    'envelope': 'pndr-nd1-open-stdio-v1',
    'seal': 'pndr-nd1-seal-stdio-v1',
    'contact': 'pndr-contact-history-stdio-v1',
    'verifier': 'pndr-native-archive-private-root-stdio-v1',
    'current_discovery': 'pndr-current-discovery-request-file-v1',
}
WORKERS = set(WORKER_ABI) | {'coordinator', 'wallet_test', 'engine', 'engine_guard', 'helper',
                            'view_crypto', 'view_scopes'}
REQUIRED_SOURCES = {
    'Cargo.lock',
    'crates/cec-core/src/pndr_wallet_s08_binding.rs',
    'crates/cec-core/src/pndr_device_fence.rs',
    'crates/cec-core/src/pndr_publication.rs',
    'crates/cec-core/src/pndr_s28_grant.rs',
    'crates/cec-wallet/src/dpos_genesis.rs',
    'crates/cec-wallet/src/native_shared_writer.rs',
    'crates/cec-wallet/src/protected_shared_owner.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s01b_native.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s08_native.rs',
    'crates/cec-wallet/src/wallet_w04_w05_s08_journey.rs',
    'experiments/pndr-mailbox/src/store.rs',
    'experiments/pndr-mailbox/src/admission.rs',
    'experiments/pndr-mailbox/src/publication.rs',
    'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/device_fence.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'scripts/cec-lab',
    'scripts/wallet-w04-w05-s08.py',
}


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    selected = importlib.util.module_from_spec(spec)
    sys.modules[name] = selected
    loader.exec_module(selected)
    return selected


base = module('wallet_s08_isolation', C / 'scripts/wallet-w04-w05-s01b.py')
need, sha, private_dir = base.need, base.sha, base.private_dir


def write(path, raw):
    with path.open('xb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def save(path, value):
    write(path, json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def read(path):
    need(path.resolve(strict=True) == path and path.stat().st_size <= 1024 * 1024,
         'canonical bounded selection required')
    return json.loads(path.read_bytes())


def preflight(args, lab, store):
    need(C == EXPECTED_C and ROOT.parent.resolve() == ROOT.parent
         and (ROOT.is_dir() if args.resume_unfunded_clock else not ROOT.exists()),
         'exact S08 checkout and selected run root required')
    need(sha(C / 'Cargo.lock') == LOCK_SHA256 and sha(args.engine_guard_candidate) == GUARD_SHA256,
         'S08 proof lock or guarded engine selection mismatch')
    runtime_id, runtime = store.select(args.artifact_build)
    need(runtime_id == args.artifact_build and set(runtime['roles']) == RUNTIME_ROLES,
         'exact current runtime build ID and roles required')
    for role, name in (('driver', 'cec-lab'), ('artifact_helper', 'cec_artifacts.py')):
        need(runtime['roles'][role]['sha256'] == sha(C / 'scripts' / name), 'current lab driver source changed')
    selection = read(args.roles)
    need(selection.get('schema') == ROLE_SCHEMA and set(selection.get('roles', ())) == WORKERS,
         'exact S08 worker role set required')
    sources = selection.get('source_files_sha256', {})
    need(REQUIRED_SOURCES <= set(sources), 'S08 executing source closure required')
    for relative, digest in sources.items():
        path = C / relative
        need(path.is_relative_to(C) and path.resolve(strict=True) == path and sha(path) == digest,
             'S08 source closure changed')
    selected = {}
    for name, row in selection['roles'].items():
        need(set(row) == {'path', 'sha256_hex'}, 'exact worker pin fields required')
        digest = row['sha256_hex']
        path = store.object(digest)
        need(str(path) == row['path'], 'worker must be in the selected immutable artifact store')
        if name in runtime['roles']:
            need(runtime['roles'][name]['sha256'] == digest, 'worker/runtime executable mismatch')
        elif digest not in selected:
            store.verify(digest)
        selected[digest] = path
    need(selection['roles']['provider'] == selection['roles']['coordinator'],
         'provider children run the same source-including coordinator executable')
    role = runtime['roles']['generator']
    profile, _, _ = lab.reference_profile_identity(store.object(role['sha256']))
    need(profile['artifact_sha256']['Cargo.lock'] == LOCK_SHA256,
         'compiled generator proof lock changed')
    for path in (ROOT / 'p/c.sock', ROOT / 'p/sa/m.sock', ROOT / 'o', ROOT / 'o.control'):
        need(len(os.fsencode(path)) <= 107, 'S08 Unix socket path exceeds kernel bound')
    return runtime, selection, profile


def phase(name, selector, roles_path, roles, scratch, deadline_ns, *, identity=False, clock_overlay=None):
    """Only fresh fixture custody and explicit public/runtime files are mounted."""
    bwrap = Path('/usr/bin/bwrap').resolve(strict=True)
    bash = Path('/bin/bash').resolve(strict=True)
    ldd = Path('/usr/bin/ldd').resolve(strict=True)
    for tool in (bwrap, bash, ldd):
        info = tool.stat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, 'trusted sandbox runtime required')
    need(ldd.read_bytes().startswith(b'#!/bin/bash\n'), 'reviewed ldd interpreter required')
    files = {str(bwrap): bwrap, '/bin/bash': bash, '/usr/bin/ldd': ldd}
    libraries = {}
    for program in {bwrap, bash, *(Path(row['path']) for row in roles.values())}:
        if program != bash:
            files[str(program)] = program
        if program in {bwrap, bash} or program == Path(roles['wallet_test']['path']):
            libraries.update(base.libraries(program))
        else:
            # The guarded engine and verifier helpers may be static.
            result = subprocess.run([str(ldd), str(program)], capture_output=True,
                                    env={'LANG': 'C', 'LC_ALL': 'C'}, timeout=30)
            if result.returncode == 0:
                libraries.update(base.libraries(program))
            else:
                need(b'not a dynamic executable' in result.stderr or b'statically linked' in result.stdout,
                     'worker dynamic dependency inspection failed')
    files.update(libraries)
    public = []
    if not identity:
        permit = read(NATIVE / 'pndr-local-authorization.json')
        public = [NATIVE / item for item in ('engine-genesis.json', 'pndr-local-authorization.json',
                  's08-dispatch-key')]
        public += list((NATIVE / 'profile').iterdir())
        public += [Path(node['engine_config_path']) for node in permit['nodes']]
        for path in public:
            directory = scratch / 'run' / path.parent.relative_to(ROOT)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            private_dir(directory)
    command = [str(bwrap), '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
               '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
               '--tmpfs', '/', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    directories = {str(parent) for path in [*files, *(str(p) for p in public), str(ROOT)]
                   for parent in Path(path).parents if str(parent) not in ('/', '/proc', '/dev', '/tmp')}
    for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
        command += ['--perms', '0700', '--dir', directory]
    for destination, source in files.items():
        command += ['--ro-bind', str(source), destination]
    command += ['--bind', str(scratch / 'credentials'), '/inputs',
                '--ro-bind', str(roles_path), '/inputs/s08-roles.json',
                '--dir', '/dev/shm', '--tmpfs', '/dev/shm']
    if not identity:
        command += ['--bind', str(scratch / 'run'), str(ROOT)]
        for device in ('a', 'b'):
            command += ['--bind', str(ROOT / device), str(ROOT / device)]
        command += ['--bind', str(ROOT / 'history'), str(ROOT / 'history')]
        for path in public:
            command += ['--ro-bind', str(path), str(path)]
        if clock_overlay is not None:
            for leaf in ('clock', 'funding-origin'):
                command += ['--bind', str(clock_overlay / leaf), str(ROOT / leaf)]
    else:
        # An absent vault directory is part of ProtectedSetup::create's contract.
        command += ['--bind', str(ROOT), str(ROOT)]
    environment = {'LANG': 'C', 'LC_ALL': 'C', 'HOME': '/tmp', 'TMPDIR': '/tmp',
                   'CEC_S01B_ROLES': '/inputs/s08-roles.json', 'CEC_W04_W05_S08': 'identity' if identity else 'journey',
                   'CEC_W04_W05_S08_DEADLINE_NS': str(deadline_ns),
                   'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1'}
    if clock_overlay is not None:
        environment['CEC_W04_W05_S08_RESUME_PREFLIGHT'] = '1'
    for key, value in environment.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', str(ROOT), '--',
                roles['wallet_test']['path'], '--exact', selector, '--ignored', '--nocapture', '--test-threads=1']
    with (scratch / f'{name}.stdout').open('xb') as output, (scratch / f'{name}.stderr').open('xb') as error:
        process = subprocess.Popen(command, env={}, stdout=output, stderr=error,
                                   stdin=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        try:
            need(process.wait(timeout=max(0, (deadline_ns - time.monotonic_ns()) / 10**9)) == 0,
                 f'S08 {name} phase failed')
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            raise
    need(b'1 passed; 0 failed; 0 ignored' in (scratch / f'{name}.stdout').read_bytes(),
         'exact S08 native selector did not execute')


def setup_plan(identities, profile, roles):
    plan = read(C / 'crates/cec-lab/examples/local-plan.json')
    plan.update(validator_count=4, nam_owners=identities['owners'], nam_admission_key_hex=identities['admission'],
                pndr_local_authorization=True,
                resource_policy=dict(max_public_bytes=131072, max_work='40000000',
                                     weights=[1, 63, 884499, 812, 1349, 84929, 134442]))
    plan['dpos_s06'] = dict(initial_height=1, protocol_minimum=1000000,
        local_profile_hex=profile['dpos_s06_local_profile_hex'],
        trust_seconds=3000, evidence_seconds=3600, unbonding_seconds=4200)
    plan['dpos_s06_binding'] = dict(schema_version='cec-wallet-w04-w05-s08-binding-v1',
        import_owner_root=str(ROOT / 'b/shared'), return_owner_root=str(ROOT / 'a/shared'),
        dispatch_key_hex=identities['dispatch'], capacity_id_hex=profile['nam_s12_service_capacity_hex'],
        owners=[dict(owner='alice', owner_key_hex=identities['owners']['alice'],
                     owner_root=str(ROOT / 'a/account'), endpoint_root=str(ROOT / 'p'))],
        workers={name: {**roles[name], 'abi': abi} for name, abi in WORKER_ABI.items()})
    plan['consensus_limits'].update(max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
    plan['local'].update(checkpoint_interval_ms=12000, optional_selection=dict(max_public_bytes=131072, max_work='10000000'),
        initializer_proof_threads=4, node_proof_threads=4, proof_workers=4, verification_workers=1,
        collector_workers=1, engine_workers=1, aggregate_worker_budget=32, request_timeout_ms=30000)
    return plan


def run(args, lab, store, selection, profile):
    private_dir(ROOT, create=True)
    private_dir(ROOT / 'history', create=True)
    scratch = Path(tempfile.mkdtemp(prefix='cec-w04-w05-s08-', dir='/dev/shm'))
    private_dir(scratch)
    need(scratch.stat().st_dev == Path('/dev/shm').stat().st_dev, 'private runtime must use tmpfs')
    for directory in ('credentials', 'run', 'run/w', 'run/w/p'):
        private_dir(scratch / directory, create=True)
    for device in ('a', 'b'):
        write(scratch / 'credentials' / device, secrets.token_bytes(32))
    genesis_seed = scratch / 'credentials/genesis'
    write(genesis_seed, secrets.token_bytes(32))
    deadline_ns = time.monotonic_ns() + (args.seconds - 90) * 10**9
    save(ROOT / 'launch.json', dict(roles_sha256=sha(args.roles), runtime_build=args.artifact_build,
         scratch=str(scratch), block_interval_ms=12000, epoch_blocks=5, deadline_monotonic_ns=deadline_ns))
    roles = selection['roles']
    phase('identity', 'wallet_w04_w05_s08_native::provision_identities', args.roles, roles, scratch,
          deadline_ns, identity=True)
    save(ROOT / 'plan.json', setup_plan(read(ROOT / 'identities.json'), profile, roles))
    with (scratch / 'native-init.log').open('xb') as output:
        subprocess.run([sys.executable, '-B', str(C / 'scripts/cec-lab'), 'init', '--run', str(NATIVE),
                        '--input', str(ROOT / 'plan.json'), '--artifact-build', args.artifact_build,
                        '--artifact-store', str(store.root), '--engine-guard-candidate', str(args.engine_guard_candidate)],
                       stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, check=True,
                       env={**os.environ, 'CEC_W04_W05_S08_GENESIS_SEED': str(genesis_seed)},
                       timeout=max(0, (deadline_ns - time.monotonic_ns()) / 10**9))
    run_live(args, lab, roles, scratch, deadline_ns)


def run_live(args, lab, roles, scratch, deadline_ns, *, clock_overlay=None):
    permit = read(NATIVE / 'pndr-local-authorization.json')
    need(permit['schema_version'] == PURPOSE and permit['pndr_binding'] == read(ROOT / 'plan.json')['dpos_s06_binding']
         and sha(NATIVE / 'profile/Cargo.lock') == LOCK_SHA256,
         'native authorization or proof profile differs from prospective selection')
    for node in permit['nodes']:
        config = Path(node['engine_config_path'])
        need(sha(config) == node['engine_config_sha256_hex'], 'signed validator config changed')
        consensus = tomllib.loads(config.read_text())['consensus']
        need(consensus['timeout_commit'] == '12000ms'
             and consensus['create_empty_blocks_interval'] == '12000ms'
             and not consensus['skip_timeout_commit'], 'signed validator cadence differs from S08')
    launch = lab.Run(NATIVE)
    clock_stopped = threading.Event()
    origin = 112
    clock_root = scratch / 'run' if clock_overlay is None else clock_overlay
    clock = clock_root / 'clock'
    write(clock, origin.to_bytes(8, 'big'))
    write(clock_root / 'funding-origin', origin.to_bytes(8, 'big'))

    def tick():
        started = time.monotonic()
        with clock.open('r+b', buffering=0) as output:
            while not clock_stopped.wait(0.25):
                now = origin + int(time.monotonic() - started)
                os.pwrite(output.fileno(), now.to_bytes(8, 'big'), 0)
                os.fsync(output.fileno())

    clock_thread = None
    try:
        ready = launch.start()
        need(ready.get('ready') is True, 'native validator admission did not become ready')
        source = permit['nodes'][1]['api_address']
        while launch.public_request(source, {'operation': 'get_health'})['height'] < 2:
            need(time.monotonic_ns() < deadline_ns, 'native bootstrap history budget expired')
            time.sleep(0.5)
        checkpoint = launch.public_request(source, {'operation': 'get_checkpoint', 'height': 1})
        need(checkpoint.height == 1, 'exact signed bootstrap height required')
        for path, content in ((ROOT / 'history/block-1.json', checkpoint.block),
                              (ROOT / 'history/commit-1.json', checkpoint.commit)):
            if clock_overlay is None:
                write(path, content)
            else:
                need(path.read_bytes() == content, 'original signed bootstrap bytes changed')
        clock_thread = threading.Thread(target=tick, daemon=True)
        clock_thread.start()
        name = 'journey' if clock_overlay is None else 'journey-clock-continuation'
        phase(name, 'wallet_w04_w05_s08_native::journey::shared_writer_journey',
              args.roles, roles, scratch, deadline_ns, clock_overlay=clock_overlay)
    finally:
        clock_stopped.set()
        if clock_thread is not None:
            clock_thread.join(timeout=2)
        name = 'native-stop.json' if clock_overlay is None else 'native-stop-clock-continuation.json'
        save(ROOT / name, launch.stop())
    print('S08 native selector passed and owned validators stopped')


def resume_unfunded_clock(args, lab, roles):
    """Continue only the original stopped r2 before its first provider grant."""
    original = ROOT / 'launch.json'
    entry = read(original)
    stopped = read(ROOT / 'native-stop.json')
    manifest = read(NATIVE / 'manifest.json')
    need(stopped == {'history_preserved': True, 'process_records': 8,
                    'run_id': manifest['run_id'], 'status': 'STOPPED'}
         and entry['runtime_build'] == args.artifact_build
         and entry['epoch_blocks'] == 5 and entry['block_interval_ms'] == 12000,
         'exact stopped original S08 runtime required')
    native = lab.Run(NATIVE)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    processes = native.processes()
    need(len(processes) == 8 and all(row['boot_id'] == boot and not native.check_process(row) for row in processes),
         'original S08 handles must be stopped on this boot')
    scratch = Path(entry['scratch'])
    need(scratch.parent == Path('/dev/shm') and scratch.name.startswith('cec-w04-w05-s08-'),
         'exact retained S08 tmpfs location required')
    private_dir(scratch)
    old_runtime = scratch / 'run'
    private_dir(old_runtime)
    need(scratch.stat().st_dev == Path('/dev/shm').stat().st_dev
         and {p.name for p in (old_runtime / 'p').iterdir()} == {'archive-worker-pin'},
         'S08 provider assembly must have stopped before the first domain')
    permit = read(NATIVE / 'pndr-local-authorization.json')
    for name, pin in permit['pndr_binding']['workers'].items():
        need(roles[name] == {k: pin[k] for k in ('path', 'sha256_hex')},
             'original native permit worker selection changed')
    for name in ('engine', 'engine_guard', 'helper'):
        need(roles[name]['sha256_hex'] == manifest['binaries'][name]['sha256'],
             'original native validator executable selection changed')
    need(all(not os.path.lexists(ROOT / name) for name in
             ('a/account/writer-context', 'a/account/saved', 'a/account/runtime-client',
              'a/shared', 'b/shared')), 'S08 continuation must precede owner admission')
    # The failed launcher did not persist its exact monotonic deadline. The
    # earlier 30-minute wall age limit is conservative against its original
    # 90-minute allowance. Retain this one shorter selection before startup.
    age = time.time_ns() - original.stat().st_mtime_ns
    need(0 <= age < (1800 - 90) * 10**9, 'earlier S08 continuation ceiling expired')
    ceiling = time.monotonic_ns() + (1800 - 90) * 10**9 - age
    if 'deadline_monotonic_ns' in entry:
        ceiling = min(ceiling, entry['deadline_monotonic_ns'])
    clock_overlay = scratch / 'clock-continuation'
    save(ROOT / 'clock-continuation.json', {
        'run_id': manifest['run_id'], 'original_launch_sha256': sha(original),
        'original_manifest_sha256': sha(NATIVE / 'manifest.json'),
        'original_clock_sha256': sha(old_runtime / 'clock'),
        'original_funding_origin_sha256': sha(old_runtime / 'funding-origin'),
        'original_monotonic_deadline_recorded': 'deadline_monotonic_ns' in entry,
        'boot_id': boot, 'deadline_monotonic_ns': ceiling,
        'roles_sha256': sha(args.roles), 'clock_root': str(clock_overlay),
    })
    private_dir(clock_overlay, create=True)
    run_live(args, lab, roles, scratch, ceiling, clock_overlay=clock_overlay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--engine-guard-candidate', required=True, type=Path)
    parser.add_argument('--seconds', type=int, default=5400)
    parser.add_argument('--preflight', action='store_true')
    parser.add_argument('--resume-unfunded-clock', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    need(300 <= args.seconds <= 7200, 'bounded S08 fixture lifetime required')
    sys.path.insert(0, str(C / 'scripts'))
    lab = module('wallet_s08_lab', C / 'scripts/cec-lab')
    artifacts = module('wallet_s08_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, selection, profile = preflight(args, lab, store)
    if args.preflight:
        print('S08 exact role, proof lock and launch selections verified')
    elif args.resume_unfunded_clock:
        resume_unfunded_clock(args, lab, selection['roles'])
    else:
        run(args, lab, store, selection, profile)


if __name__ == '__main__':
    main()
