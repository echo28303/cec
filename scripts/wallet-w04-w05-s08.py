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
ROOT = EXPECTED_C / '.local/w08r6'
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
    'crates/cec-wallet/src/wallet_w04_w05_s08_peer.rs',
    'experiments/pndr-mailbox/src/store.rs',
    'experiments/pndr-mailbox/src/admission.rs',
    'experiments/pndr-mailbox/src/publication.rs',
    'experiments/pndr-mailbox/src/laboratory.rs',
    'experiments/pndr-mailbox/src/bin/s17_coordinator/device_fence.rs',
    'experiments/pndr-private/src/bin/s17-archive-owner.rs',
    'scripts/cec-lab',
    'scripts/wallet-w04-w05-s08.py',
    'scripts/wallet-w04-w05-s08-handover.py',
    'scripts/dpos-s06.py',
    'scripts/nam-payments.py',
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
         and (ROOT.is_dir() if (args.resume_unfunded_clock or args.resume_provider_provisioned or args.resume_a_payment or args.resume_b_current or args.resume_b_payment) else not ROOT.exists()),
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
    # Signed request-file workers are independent of the native host's
    # coordinator/daemon executable; each immutable role was verified above.
    role = runtime['roles']['generator']
    profile, _, _ = lab.reference_profile_identity(store.object(role['sha256']))
    need(profile['artifact_sha256']['Cargo.lock'] == LOCK_SHA256,
         'compiled generator proof lock changed')
    for path in (ROOT / 'p/c.sock', ROOT / 'p/sa/m.sock', ROOT / 'o', ROOT / 'o.control'):
        need(len(os.fsencode(path)) <= 107, 'S08 Unix socket path exceeds kernel bound')
    return runtime, selection, profile


def phase(name, selector, roles_path, roles, scratch, deadline_ns, *, identity=False, clock_overlay=None, resume_mode="1", controller=None, diagnostic_capture=None):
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
    if diagnostic_capture is not None:
        allowed = {'s08-destination-process-stderr.cec'} | {
            f's08-destination-process-stderr-{index:02}.cec' for index in range(1, 64)}
        need(identity and diagnostic_capture in allowed, 'exact readonly private capture selection required')
        environment['CEC_W04_W05_S08_DIAGNOSTIC_CAPTURE'] = diagnostic_capture
    if clock_overlay is not None:
        environment['CEC_W04_W05_S08_RESUME_PREFLIGHT'] = resume_mode
    for key, value in environment.items():
        command += ['--setenv', key, value]
    command += ['--remount-ro', '/', '--chdir', str(ROOT), '--',
                roles['wallet_test']['path'], '--exact', selector, '--ignored', '--nocapture', '--test-threads=1']
    with (scratch / f'{name}.stdout').open('xb') as output, (scratch / f'{name}.stderr').open('xb') as error:
        process = subprocess.Popen(command, env={}, stdout=output, stderr=error,
                                   stdin=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        try:
            while process.poll() is None:
                if controller is not None:
                    controller.check()
                left = (deadline_ns - time.monotonic_ns()) / 10**9
                need(left > 0, f'S08 {name} original deadline expired')
                try:
                    process.wait(timeout=min(1, left))
                except subprocess.TimeoutExpired:
                    pass
            need(process.returncode == 0, f'S08 {name} phase failed')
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
    original_roles = ROOT / 'original-roles.json'
    write(original_roles, args.roles.read_bytes())
    save(ROOT / 'launch.json', dict(roles_sha256=sha(args.roles), original_roles_sha256=sha(original_roles),
         runtime_build=args.artifact_build, scratch=str(scratch), block_interval_ms=12000,
         epoch_blocks=5, deadline_monotonic_ns=deadline_ns))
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


def run_live(args, lab, roles, scratch, deadline_ns, *, clock_overlay=None, retained_clock=None):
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
    if retained_clock is None:
        write(clock, origin.to_bytes(8, 'big'))
        write(clock_root / 'funding-origin', origin.to_bytes(8, 'big'))
        clock_started_ns = None
    else:
        origin, clock_started_ns = retained_clock

    def tick():
        started_ns = time.monotonic_ns() if clock_started_ns is None else clock_started_ns
        with clock.open('r+b', buffering=0) as output:
            while not clock_stopped.wait(0.25):
                now = origin + (time.monotonic_ns() - started_ns) // 10**9
                os.pwrite(output.fileno(), now.to_bytes(8, 'big'), 0)
                os.fsync(output.fileno())

    clock_thread = None
    controller = None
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
        if clock_started_ns is None:
            clock_started_ns = time.monotonic_ns()
        original_deadline_ns = deadline_ns
        provider_deadline_ns = clock_started_ns + (3600 - 90 - origin) * 10**9
        deadline_ns = min(deadline_ns, provider_deadline_ns)
        if clock_overlay is None:
            save(ROOT / 'runtime-limits.json', {
                'native_deadline_monotonic_ns': original_deadline_ns,
                'provider_drain': 3600, 'provider_clock_origin': origin,
                'provider_clock_anchor_monotonic_ns': clock_started_ns,
                'provider_deadline_monotonic_ns': provider_deadline_ns,
                'effective_deadline_monotonic_ns': deadline_ns,
            })
        print(f'S08 current provider drain=3600; clock origin={origin}; funding origin=112; '
              f'effective runtime headroom={(deadline_ns - time.monotonic_ns()) // 10**9}s')
        clock_thread = threading.Thread(target=tick, daemon=True)
        clock_thread.start()
        handover = module('wallet_s08_handover', C / 'scripts/wallet-w04-w05-s08-handover.py')
        maintained = module('wallet_s08_s06_assembler', C / 'scripts/dpos-s06.py')
        controller = handover.Controller(launch, deadline_ns, maintained)
        controller.start()
        name = ('journey-b-payment-continuation' + getattr(args, 'b_payment_suffix', '') if args.resume_b_payment else
                'journey-b-current-continuation' + getattr(args, 'b_current_suffix', '') if args.resume_b_current else
                'journey-a-payment-continuation' + getattr(args, 'a_payment_suffix', '') if args.resume_a_payment else
                'journey-provider-continuation' if retained_clock is not None else
                'journey' if clock_overlay is None else 'journey-clock-continuation')
        phase(name, 'wallet_w04_w05_s08_native::journey::shared_writer_journey',
              args.roles, roles, scratch, deadline_ns, clock_overlay=clock_overlay,
              resume_mode="b-payment" if args.resume_b_payment else
              "b-current" if args.resume_b_current else
              "a-payment" if args.resume_a_payment else
              "providers" if retained_clock is not None else "1", controller=controller)
    finally:
        if controller is not None:
            try:
                controller.close()
            except BaseException:
                # Native writer seals/pins remain durable on any failure. The
                # outer runtime must still stop every owned validator below.
                clock_stopped.set()
                if clock_thread is not None:
                    clock_thread.join(timeout=2)
                name = ('native-stop-b-payment-continuation' + getattr(args, 'b_payment_suffix', '') + '.json' if args.resume_b_payment else
                        'native-stop-b-current-continuation' + getattr(args, 'b_current_suffix', '') + '.json' if args.resume_b_current else
                        'native-stop-a-payment-continuation' + getattr(args, 'a_payment_suffix', '') + '.json' if args.resume_a_payment else 'native-stop-controller-failure.json')
                save(ROOT / name, launch.stop())
                raise
        clock_stopped.set()
        if clock_thread is not None:
            clock_thread.join(timeout=2)
        name = ('native-stop-b-payment-continuation' + getattr(args, 'b_payment_suffix', '') + '.json' if args.resume_b_payment else
                        'native-stop-b-current-continuation' + getattr(args, 'b_current_suffix', '') + '.json' if args.resume_b_current else
                'native-stop-a-payment-continuation' + getattr(args, 'a_payment_suffix', '') + '.json' if args.resume_a_payment else
                'native-stop-provider-continuation.json' if retained_clock is not None else
                'native-stop.json' if clock_overlay is None else 'native-stop-clock-continuation.json')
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
    # original command used the default 90-minute allowance. Anchor to the
    # retained launch mtime and reserve 90 seconds for stopping; never reset it.
    age = time.time_ns() - original.stat().st_mtime_ns
    need(0 <= age < (5400 - 90) * 10**9, 'original S08 continuation ceiling expired')
    ceiling = time.monotonic_ns() + (5400 - 90) * 10**9 - age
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


def resume_provider_provisioned(args, lab, roles, *, validate_only=False):
    """Reopen the original stopped signed domains before owner or money use."""
    original = ROOT / 'launch.json'
    entry = read(original)
    manifest = read(NATIVE / 'manifest.json')
    prior = read(ROOT / 'clock-continuation.json')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(prior['boot_id'] == boot and prior['original_launch_sha256'] == sha(original)
         and prior['original_manifest_sha256'] == sha(NATIVE / 'manifest.json')
         and prior['run_id'] == manifest['run_id']
         and entry['runtime_build'] == args.artifact_build
         and entry['epoch_blocks'] == 5 and entry['block_interval_ms'] == 12000,
         'exact original S08 clock and runtime lineage required')
    for leaf, count in [('native-stop.json', 8), ('native-stop-clock-continuation.json', 16)]:
        need(read(ROOT / leaf) == {'history_preserved': True, 'process_records': count,
                                  'run_id': manifest['run_id'], 'status': 'STOPPED'},
             'exact retained stop receipts required')
    native = lab.Run(NATIVE)
    processes = native.processes()
    need(len(processes) == 16 and all(row['boot_id'] == boot and not native.check_process(row)
                                    for row in processes), 'original S08 handles must remain stopped')
    scratch = Path(entry['scratch'])
    need(scratch == Path('/dev/shm/cec-w04-w05-s08-p5hkiijc'), 'exact retained scratch required')
    private_dir(scratch)
    old_runtime = scratch / 'run'
    private_dir(old_runtime)
    need(scratch.stat().st_dev == Path('/dev/shm').stat().st_dev,
         'retained runtime must remain private tmpfs')
    need(sha(old_runtime / 'clock') == prior['original_clock_sha256']
         and sha(old_runtime / 'funding-origin') == prior['original_funding_origin_sha256'],
         'original failed-clock evidence changed')
    permit = read(NATIVE / 'pndr-local-authorization.json')
    for name, pin in permit['pndr_binding']['workers'].items():
        need(roles[name] == {key: pin[key] for key in ('path', 'sha256_hex')},
             'original signed provider executable selection changed')
    for name in ('engine', 'engine_guard', 'helper'):
        need(roles[name]['sha256_hex'] == manifest['binaries'][name]['sha256'],
             'original native executable selection changed')
    need(all(not os.path.lexists(ROOT / name) for name in
             ('a/account/writer-context', 'a/account/saved', 'a/account/runtime-client',
              'a/shared', 'b/shared')) and all(not os.path.lexists(old_runtime / name) for name in
             ('initial-share.cec', 'p/send/active-device-fence')),
         'provider continuation must precede owner runtime, export and FENCE')
    need((old_runtime / 'p/send').is_dir() and not any((old_runtime / 'p/send').iterdir()),
         'provider continuation must precede all payments')
    immutable = ('provider-setup-inputs-p', 'provider-setup-plan-p', 'domain-a', 'domain-b',
                 'service-a', 'service-b', 'services.plan', 'p/enrollment',
                 'p/own-receive-enrollment', 'p/original-recovery-kit', 'p/original-kit-binding',
                 'p/recipient-original', 'p/sender-original', 'p/writer-context')
    for domain in ('sa', 'sb', 'ra', 'rb'):
        need((old_runtime / f'p/{domain}/db').is_dir(), 'original signed domain database missing')
        immutable += tuple(f'p/{domain}/{leaf}' for leaf in ('config', 'seed', 'catalog-readiness'))
    retained = {name: sha(old_runtime / name) for name in immutable}
    clock_root = Path(prior['clock_root'])
    need(clock_root == scratch / 'clock-continuation', 'original clock overlay required')
    private_dir(clock_root)
    clock, funding = clock_root / 'clock', clock_root / 'funding-origin'
    need(clock.stat().st_size == funding.stat().st_size == 8,
         'retained logical service clock must be exact')
    previous_clock = int.from_bytes(clock.read_bytes(), 'big')
    need(int.from_bytes(funding.read_bytes(), 'big') == 112 and previous_clock >= 112,
         'original service funding origin changed')
    wall_ns, monotonic_ns = time.time_ns(), time.monotonic_ns()
    age = wall_ns - original.stat().st_mtime_ns
    need(0 <= age < (5400 - 90) * 10**9, 'original 90-minute S08 allowance expired')
    ceiling = monotonic_ns + (5400 - 90) * 10**9 - age
    if 'deadline_monotonic_ns' in entry:
        ceiling = min(ceiling, entry['deadline_monotonic_ns'])
    elapsed = wall_ns - clock.stat().st_mtime_ns
    need(0 <= elapsed < age, 'retained clock chronology invalid')
    continued_clock = previous_clock + elapsed // 10**9
    need(continued_clock < 3600 - 90, 'original provider drain allowance expired')
    # Keep the fractional elapsed remainder when mapping the retained last tick
    # back to this same boot's monotonic clock. Funding origin never changes.
    anchor_ns = monotonic_ns - elapsed % 10**9
    native_ceiling = ceiling
    provider_ceiling = anchor_ns + (3600 - 90 - continued_clock) * 10**9
    ceiling = min(native_ceiling, provider_ceiling)
    print(f'S08 original native headroom={(native_ceiling - monotonic_ns) // 10**9}s; '
          f'provider drain headroom={3600 - continued_clock}s; logical clock={continued_clock}; '
          f'funding origin=112; effective headroom={(ceiling - monotonic_ns) // 10**9}s')
    marker = {
        'run_id': manifest['run_id'], 'original_launch_sha256': sha(original),
        'original_manifest_sha256': sha(NATIVE / 'manifest.json'),
        'prior_continuation_sha256': sha(ROOT / 'clock-continuation.json'),
        'original_seconds': 5400, 'cleanup_seconds': 90,
        'deadline_basis': 'original-launch-mtime-plus-original-default5400-seconds',
        'corrected_prior_unrequired_shorter_ceiling': True,
        'boot_id': boot, 'deadline_monotonic_ns': ceiling, 'roles_sha256': sha(args.roles),
        'clock_sha256_before': sha(clock), 'funding_origin_sha256': sha(funding),
        'clock_before': previous_clock, 'clock_after_downtime': continued_clock,
        'clock_anchor_monotonic_ns': anchor_ns, 'immutable_provider_sha256': retained,
        'native_deadline_monotonic_ns': native_ceiling,
        'provider_drain': 3600, 'provider_deadline_monotonic_ns': provider_ceiling,
    }
    need(not (ROOT / 'provider-continuation.json').exists(), 'provider continuation already selected')
    if validate_only:
        print('S08 retained provider lineage, original 5400-second ceiling and clock continuity verified')
        return
    save(ROOT / 'provider-continuation.json', marker)
    run_live(args, lab, roles, scratch, ceiling, clock_overlay=clock_root,
             retained_clock=(continued_clock, anchor_ns))



def resume_a_payment(args, lab, roles, *, validate_only=False):
    """Resume only the original r3 A payment with its retained signing history."""
    need(ROOT.name == 'w08r3', 'use the retained exact R3 financial continuation launcher')
    original = ROOT / 'launch.json'
    entry, limits = read(original), read(ROOT / 'runtime-limits.json')
    manifest = read(NATIVE / 'manifest.json')
    need(entry['runtime_build'] == args.artifact_build
         and entry['block_interval_ms'] == 12000 and entry['epoch_blocks'] == 5
         and read(ROOT / 'native-stop.json') == {'history_preserved': True,
             'process_records': 8, 'run_id': manifest['run_id'], 'status': 'STOPPED'},
         'exact stopped original financial runtime required')
    native = lab.Run(NATIVE)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    processes = native.processes()
    need(len(processes) >= 8 and len(processes) % 8 == 0
         and all(row['boot_id'] == boot and not native.check_process(row) for row in processes),
         'original financial runtime handles must be stopped')
    attempt = len(processes) // 8
    args.a_payment_suffix = '' if attempt == 1 else f'-{attempt:02d}'
    for prior_attempt in range(1, attempt):
        suffix = '' if prior_attempt == 1 else f'-{prior_attempt:02d}'
        prior = read(ROOT / f'a-payment-continuation{suffix}.json')
        need(prior['original_launch_sha256'] == sha(original)
             and prior['original_manifest_sha256'] == sha(NATIVE/'manifest.json')
             and read(ROOT / f'native-stop-a-payment-continuation{suffix}.json') == {
                 'history_preserved': True, 'process_records': 8*(prior_attempt+1),
                 'run_id': manifest['run_id'], 'status': 'STOPPED'},
             'exact original financial continuation lineage required')
        for relative, digest in prior['retained_client_records_sha256'].items():
            if relative.endswith('.request.json'):
                need(sha(ROOT/relative) == digest, 'original financial retained request changed')
    permit = read(NATIVE / 'pndr-local-authorization.json')
    for name, pin in permit['pndr_binding']['workers'].items():
        need(roles[name] == {key: pin[key] for key in ('path', 'sha256_hex')},
             'original financial provider pin changed')
    original_roles = C / '.local/s08-build/roles-7f630ecefca8.json'
    need(sha(original_roles) == entry['roles_sha256'], 'original financial role lineage changed')
    for name, pin in read(original_roles)['roles'].items():
        need(name == 'wallet_test' or roles[name] == pin,
             'financial continuation can change only the native caller')
    scratch = Path(entry['scratch'])
    need(scratch == Path('/dev/shm/cec-w04-w05-s08-o3unrpos')
         and scratch.stat().st_dev == Path('/dev/shm').stat().st_dev,
         'exact original financial scratch required')
    private_dir(scratch)
    runtime = scratch / 'run'
    private_dir(runtime)
    owner = ROOT / 'a/account'
    need(all((owner / leaf).exists() for leaf in
             ('writer-context', 'saved/original-kit.cec', 'saved/original-card.cec', 'runtime-client'))
         and (runtime / 'initial-share.cec').is_file()
         and all(not os.path.lexists(ROOT / leaf) for leaf in ('a/shared', 'b/shared'))
         and not os.path.lexists(runtime / 'p/send/active-device-fence')
         and not any((runtime / 'p/send').glob('device-fence-*')),
         'financial continuation must retain original A before the first shared handoff')
    need((runtime / 'funding-origin').read_bytes() == (112).to_bytes(8, 'big')
         and limits['provider_drain'] == 3600 and limits['provider_clock_origin'] == 112,
         'original financial service funding/cadence changed')
    now = time.monotonic_ns()
    anchor = limits['provider_clock_anchor_monotonic_ns']
    need(now >= anchor, 'original financial clock boot changed')
    previous_clock = int.from_bytes((runtime / 'clock').read_bytes(), 'big')
    continued_clock = 112 + (now - anchor) // 10**9
    need(previous_clock <= continued_clock, 'original financial clock would rewind')
    ceiling = min(entry['deadline_monotonic_ns'], limits['effective_deadline_monotonic_ns'])
    need(now < ceiling, 'original financial/provider allowance expired')
    pins = {str(path.relative_to(ROOT)): sha(path) for path in sorted((owner/'runtime-client').glob('*'))
            if path.is_file()}
    need(pins, 'original financial client records missing')
    marker = dict(run_id=manifest['run_id'], original_launch_sha256=sha(original),
        original_manifest_sha256=sha(NATIVE/'manifest.json'),
        original_stop_sha256=sha(ROOT/'native-stop.json'),
        original_runtime_limits_sha256=sha(ROOT/'runtime-limits.json'),
        original_roles_sha256=sha(original_roles), roles_sha256=sha(args.roles),
        boot_id=boot, deadline_monotonic_ns=ceiling,
        clock_sha256_before=sha(runtime/'clock'), funding_origin_sha256=sha(runtime/'funding-origin'),
        previous_clock=previous_clock, continued_clock=continued_clock,
        original_clock_anchor_monotonic_ns=anchor, retained_client_records_sha256=pins)
    marker_path = ROOT / ('a-payment-continuation' + args.a_payment_suffix + '.json')
    need(not marker_path.exists(), 'selected financial continuation has not stopped')
    print(f'S08 original financial continuation: logical clock={continued_clock}; '
          f'funding=112; provider drain headroom={3600-continued_clock}s; '
          f'effective original headroom={(ceiling-now)//10**9}s')
    if validate_only:
        print('S08 exact original A payment, runtime pins and financial clock lineage verified')
        return
    save(marker_path, marker)
    # Preserve fractional elapsed time from the original monotonic clock.
    current_anchor = anchor + (continued_clock - 112) * 10**9
    run_live(args, lab, roles, scratch, ceiling, clock_overlay=runtime,
             retained_clock=(continued_clock, current_anchor))



def resume_b_current(args, lab, roles, *, validate_only=False):
    """Continue the known current B from its original completed first FENCE."""
    need(ROOT.name == 'w08r6', 'exact current B continuation fixture required')
    entry, limits = read(ROOT/'launch.json'), read(ROOT/'runtime-limits.json')
    manifest = read(NATIVE/'manifest.json')
    need(entry['runtime_build'] == args.artifact_build
         and entry['block_interval_ms'] == 12000 and entry['epoch_blocks'] == 5
         and read(ROOT/'native-stop.json') == {'history_preserved': True, 'process_records': 8,
             'run_id': manifest['run_id'], 'status': 'STOPPED'},
         'exact original current-B native lineage required')
    native = lab.Run(NATIVE)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    processes = native.processes()
    need(len(processes) >= 8 and len(processes) % 8 == 0
         and all(row['boot_id'] == boot and not native.check_process(row) for row in processes),
         'current-B original native handles must be stopped')
    attempt = len(processes)//8
    args.b_current_suffix = '' if attempt == 1 else f'-{attempt:02d}'
    for prior_attempt in range(1, attempt):
        suffix = '' if prior_attempt == 1 else f'-{prior_attempt:02d}'
        previous = read(ROOT/f'b-current-continuation{suffix}.json')
        need(previous['original_launch_sha256'] == sha(ROOT/'launch.json')
             and previous['original_manifest_sha256'] == sha(NATIVE/'manifest.json')
             and read(ROOT/f'native-stop-b-current-continuation{suffix}.json') == {
                 'history_preserved': True, 'process_records': 8*(prior_attempt+1),
                 'run_id': manifest['run_id'], 'status': 'STOPPED'},
             'exact retained current-B continuation lineage required')
        for relative, digest in previous['retained_A_requests_sha256'].items():
            need(sha(ROOT/relative) == digest, 'original settled A request changed')
    permit = read(NATIVE/'pndr-local-authorization.json')
    for name, pin in permit['pndr_binding']['workers'].items():
        need(roles[name] == {key: pin[key] for key in ('path','sha256_hex')},
             'original current-B signed worker pin changed')
    original_roles = ROOT/'original-roles.json'
    need(sha(original_roles) == entry['original_roles_sha256'] == entry['roles_sha256'],
         'original current-B roles changed')
    for name, pin in read(original_roles)['roles'].items():
        need(name == 'wallet_test' or roles[name] == pin,
             'current-B continuation changes only native caller code')
    scratch = Path(entry['scratch'])
    need(scratch.parent == Path('/dev/shm') and scratch.name.startswith('cec-w04-w05-s08-')
         and scratch.stat().st_dev == Path('/dev/shm').stat().st_dev,
         'exact original current-B private scratch required')
    private_dir(scratch)
    runtime = scratch/'run'
    private_dir(runtime)
    current = ROOT/'b/shared'
    need(all((current/leaf).exists() for leaf in ('restore-complete', 'same-pair-fence',
        'shared-owner-selection', 'shared-owner-lock-selection', 'writer-context',
        'owner', 'reconstruction/restored/data', 'reconstruction/restored/keyring'))
         and not (current/'runtime-client').exists()
         and not (ROOT/'a/shared').exists()
         and not (runtime/'p/send/active-device-fence').exists()
         and not (ROOT/'a/account/keyring/shared-account-handoff-incomplete').exists(),
         'current B must retain its completed first restore, before its first payment')
    cuts = list((runtime/'p/send').glob('device-fence-*'))
    need(len(cuts) == 1 and cuts[0].is_dir()
         and all((cuts[0]/name).is_file() for name in ('request','predecessor','committed')),
         'exact single reconciled original device handoff required')
    fence_pins = {str(path.relative_to(runtime)):sha(path) for path in sorted(cuts[0].iterdir())
                  if path.is_file()}
    owner_pins = {str((current/name).relative_to(ROOT)):sha(current/name) for name in
                  ('restore-complete','same-pair-fence','shared-owner-selection','writer-context')}
    original_requests = {str(path.relative_to(ROOT)):sha(path) for path in
                         sorted((ROOT/'a/account/runtime-client').glob('*.request.json'))}
    need(original_requests, 'settled original A client records required')
    need((runtime/'funding-origin').read_bytes() == (112).to_bytes(8,'big')
         and limits['provider_drain'] == 3600 and limits['provider_clock_origin'] == 112,
         'original current-B funding/grant limits changed')
    now = time.monotonic_ns()
    anchor = limits['provider_clock_anchor_monotonic_ns']
    need(now >= anchor, 'original current-B clock boot changed')
    logical = 112 + (now-anchor)//10**9
    need(int.from_bytes((runtime/'clock').read_bytes(),'big') <= logical,
         'current-B continuation would rewind original clock')
    deadline = min(entry['deadline_monotonic_ns'], limits['effective_deadline_monotonic_ns'])
    need(now < deadline, 'original current-B service/native deadline expired')
    marker = dict(run_id=manifest['run_id'], boot_id=boot,
        original_launch_sha256=sha(ROOT/'launch.json'),
        original_manifest_sha256=sha(NATIVE/'manifest.json'),
        original_runtime_limits_sha256=sha(ROOT/'runtime-limits.json'),
        original_roles_sha256=sha(original_roles), roles_sha256=sha(args.roles),
        retained_first_fence_sha256=fence_pins, retained_B_selection_sha256=owner_pins,
        retained_A_requests_sha256=original_requests, original_clock_anchor_monotonic_ns=anchor,
        funding_origin_sha256=sha(runtime/'funding-origin'),
        clock_sha256_before=sha(runtime/'clock'), continued_clock=logical,
        deadline_monotonic_ns=deadline)
    marker_path = ROOT/('b-current-continuation'+args.b_current_suffix+'.json')
    need(not marker_path.exists(), 'selected current-B continuation has not stopped')
    print(f'S08 same first-FENCE current B: clock={logical}; funding=112; '
          f'original effective headroom={(deadline-now)//10**9}s; no B payment yet')
    if validate_only:
        print('S08 exact completed B restore/first FENCE and immutable financial lineage verified')
        return
    save(marker_path, marker)
    current_anchor = anchor+(logical-112)*10**9
    run_live(args, lab, roles, scratch, deadline, clock_overlay=runtime,
             retained_clock=(logical,current_anchor))


def resume_b_payment(args, lab, roles, *, validate_only=False):
    """Resume the exact original current-B payment; no new handoff or Confirm."""
    need(ROOT.name == 'w08r6', 'exact original current-B payment fixture required')
    entry, limits = read(ROOT/'launch.json'), read(ROOT/'runtime-limits.json')
    manifest = read(NATIVE/'manifest.json')
    need(entry['runtime_build'] == args.artifact_build
         and entry['block_interval_ms'] == 12000 and entry['epoch_blocks'] == 5
         and read(ROOT/'native-stop.json') == {'history_preserved': True, 'process_records': 8,
             'run_id': manifest['run_id'], 'status': 'STOPPED'},
         'original current-B payment native lineage required')
    native = lab.Run(NATIVE)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    processes = native.processes()
    need(len(processes) >= 8 and len(processes) % 8 == 0
         and all(row['boot_id'] == boot and not native.check_process(row) for row in processes),
         'original current-B payment runtime handles must be stopped')
    attempt = len(processes)//8
    args.b_payment_suffix = '' if attempt == 1 else f'-{attempt:02d}'
    for prior_attempt in range(1, attempt):
        suffix = '' if prior_attempt == 1 else f'-{prior_attempt:02d}'
        prior = read(ROOT/f'b-payment-continuation{suffix}.json')
        need(prior['original_launch_sha256'] == sha(ROOT/'launch.json')
             and prior['original_manifest_sha256'] == sha(NATIVE/'manifest.json')
             and read(ROOT/f'native-stop-b-payment-continuation{suffix}.json') == {
                 'history_preserved': True, 'process_records': 8*(prior_attempt+1),
                 'run_id': manifest['run_id'], 'status': 'STOPPED'},
             'exact original current-B monetary continuation lineage required')
        for relative, digest in prior['retained_original_requests_sha256'].items():
            need(sha(ROOT/relative) == digest, 'an original monetary request changed')
    original_roles = ROOT/'original-roles.json'
    need(sha(original_roles) == entry['original_roles_sha256'] == entry['roles_sha256'],
         'original current-B monetary roles changed')
    for name, pin in read(original_roles)['roles'].items():
        need(name in ('wallet_test', 'coordinator') or roles[name] == pin,
             'current-B monetary continuation changes only native caller/coordinator hosts')
    permit = read(NATIVE/'pndr-local-authorization.json')
    for name, pin in permit['pndr_binding']['workers'].items():
        need(roles[name] == {key: pin[key] for key in ('path','sha256_hex')},
             'original current-B monetary signed worker pin changed')
    scratch = Path(entry['scratch'])
    need(scratch.parent == Path('/dev/shm') and scratch.name.startswith('cec-w04-w05-s08-')
         and scratch.stat().st_dev == Path('/dev/shm').stat().st_dev,
         'original current-B monetary tmpfs required')
    private_dir(scratch)
    runtime = scratch/'run'
    private_dir(runtime)
    current = ROOT/'b/shared'
    need(all((current/leaf).exists() for leaf in ('restore-complete','same-pair-fence',
        'shared-owner-selection','shared-owner-lock-selection','writer-context','owner',
        'reconstruction/restored/data','reconstruction/restored/keyring','runtime-client'))
         and not (ROOT/'b/s08-destination-result').exists()
         and not (ROOT/'a/shared').exists()
         and not (runtime/'p/send/active-device-fence').exists()
         and not (ROOT/'a/account/keyring/shared-account-handoff-incomplete').exists(),
         'retain current B and original monetary records before its first return')
    cuts = list((runtime/'p/send').glob('device-fence-*'))
    need(len(cuts) == 1 and cuts[0].is_dir()
         and all((cuts[0]/name).is_file() for name in ('request','predecessor','committed')),
         'exact single reconciled original device handoff required')
    requests = {str(path.relative_to(ROOT)):sha(path) for device in ('a/account','b/shared')
                for path in sorted((ROOT/device/'runtime-client').glob('*.request.json'))}
    need(any(name.startswith('a/account/') for name in requests)
         and any(name.startswith('b/shared/') for name in requests),
         'both original A and B monetary request sets required')
    records = {str(path.relative_to(ROOT)):sha(path) for path in
               sorted((current/'runtime-client').iterdir()) if path.is_file()}
    need((runtime/'funding-origin').read_bytes() == (112).to_bytes(8,'big')
         and limits['provider_drain'] == 3600 and limits['provider_clock_origin'] == 112,
         'original current-B monetary funding and grant limits changed')
    now = time.monotonic_ns()
    anchor = limits['provider_clock_anchor_monotonic_ns']
    need(now >= anchor, 'original current-B monetary clock boot changed')
    logical = 112 + (now-anchor)//10**9
    need(int.from_bytes((runtime/'clock').read_bytes(),'big') <= logical,
         'original current-B monetary continuation would rewind clock')
    deadline = min(entry['deadline_monotonic_ns'], limits['effective_deadline_monotonic_ns'])
    need(now < deadline, 'original current-B monetary service/native deadline expired')
    marker = dict(run_id=manifest['run_id'], boot_id=boot,
        original_launch_sha256=sha(ROOT/'launch.json'),
        original_manifest_sha256=sha(NATIVE/'manifest.json'),
        original_runtime_limits_sha256=sha(ROOT/'runtime-limits.json'),
        original_roles_sha256=sha(original_roles), roles_sha256=sha(args.roles),
        retained_original_requests_sha256=requests, retained_B_client_records_sha256=records,
        retained_first_fence_sha256={str(path.relative_to(runtime)):sha(path)
            for path in sorted(cuts[0].iterdir()) if path.is_file()},
        retained_B_selection_sha256={str((current/name).relative_to(ROOT)):sha(current/name)
            for name in ('restore-complete','same-pair-fence','shared-owner-selection','writer-context')},
        original_clock_anchor_monotonic_ns=anchor,
        funding_origin_sha256=sha(runtime/'funding-origin'), clock_sha256_before=sha(runtime/'clock'),
        continued_clock=logical, deadline_monotonic_ns=deadline)
    marker_path = ROOT/('b-payment-continuation'+args.b_payment_suffix+'.json')
    need(not marker_path.exists(), 'selected current-B monetary continuation has not stopped')
    print(f'S08 exact original current-B monetary continuation: clock={logical}; funding=112; '
          f'original effective headroom={(deadline-now)//10**9}s; query original B first')
    if validate_only:
        print('S08 original A/B requests, completed first FENCE and immutable monetary lineage verified')
        return
    save(marker_path, marker)
    current_anchor = anchor+(logical-112)*10**9
    run_live(args, lab, roles, scratch, deadline, clock_overlay=runtime,
             retained_clock=(logical,current_anchor))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--roles', required=True, type=Path)
    parser.add_argument('--artifact-build', required=True)
    parser.add_argument('--engine-guard-candidate', required=True, type=Path)
    parser.add_argument('--seconds', type=int, default=5400)
    parser.add_argument('--preflight', action='store_true')
    continuation = parser.add_mutually_exclusive_group()
    continuation.add_argument('--resume-unfunded-clock', action='store_true')
    continuation.add_argument('--resume-provider-provisioned', action='store_true')
    continuation.add_argument('--resume-a-payment', action='store_true')
    continuation.add_argument('--resume-b-current', action='store_true')
    continuation.add_argument('--resume-b-payment', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    need(300 <= args.seconds <= 7200, 'bounded S08 fixture lifetime required')
    sys.path.insert(0, str(C / 'scripts'))
    lab = module('wallet_s08_lab', C / 'scripts/cec-lab')
    artifacts = module('wallet_s08_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifacts.Store(create=False)
    _, selection, profile = preflight(args, lab, store)
    if args.preflight:
        if args.resume_b_payment:
            resume_b_payment(args, lab, selection['roles'], validate_only=True)
        elif args.resume_b_current:
            resume_b_current(args, lab, selection['roles'], validate_only=True)
        elif args.resume_a_payment:
            resume_a_payment(args, lab, selection['roles'], validate_only=True)
        elif args.resume_provider_provisioned:
            resume_provider_provisioned(args, lab, selection['roles'], validate_only=True)
        print('S08 exact role, proof lock and launch selections verified')
    elif args.resume_b_payment:
        resume_b_payment(args, lab, selection['roles'])
    elif args.resume_b_current:
        resume_b_current(args, lab, selection['roles'])
    elif args.resume_a_payment:
        resume_a_payment(args, lab, selection['roles'])
    elif args.resume_provider_provisioned:
        resume_provider_provisioned(args, lab, selection['roles'])
    elif args.resume_unfunded_clock:
        resume_unfunded_clock(args, lab, selection['roles'])
    else:
        run(args, lab, store, selection, profile)


if __name__ == '__main__':
    main()
