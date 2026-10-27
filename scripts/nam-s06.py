#!/usr/bin/env python3
"""Current isolated NAM owner journey using maintained lab, services and actors.

The Rust phase adapter drives ordinary owner interfaces. This supervisor only
owns local lifecycles, captured signed history and private fixture scheduling.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import threading
import time

C = Path(__file__).resolve().parents[1]
ROOT = C / '.local/CEC-NAM/S06/run-01'
SELECTOR = 'nam_s06_native::native_two_payment_phase'
os.umask(0o077)


def need(value, code):
    if not value:
        raise RuntimeError(code)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def read(path):
    return json.loads(Path(path).read_bytes())


def put(path, raw):
    path = Path(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    put(path, encoded(value))


def exact(path, raw):
    path = Path(path)
    if path.exists():
        need(path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
             'RETAINED_BYTES_CHANGED')
    else:
        put(path, raw)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    loader.exec_module(value)
    return value


def private_dir(path):
    path = Path(path)
    if not path.exists():
        path.mkdir(mode=0o700)
    need(path.is_dir() and not path.is_symlink() and path.resolve() == path
         and path.stat().st_uid == os.geteuid() and path.stat().st_mode & 0o777 == 0o700,
         'CANONICAL_PRIVATE_DIRECTORY')


def retained_handle_live(record):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if record.get('boot_id', boot) != boot:
        return False
    try:
        fields = Path(f"/proc/{record['pid']}/stat").read_text().rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return False
    return fields[0] != 'Z' and fields[19] == str(record['start_ticks'])


def coordinator_available(record):
    # Availability only: current startup already authenticates provider HEADs
    # and inventories. Wallet operations retain their own authority guards.
    need('boot_id' in record, 'OWNED_COORDINATOR_BOOT_ID_REQUIRED')
    if not retained_handle_live(record):
        return False
    owned_sockets = set()
    for descriptor in (Path('/proc')/str(record['pid'])/'fd').iterdir():
        try:
            target = os.readlink(descriptor)
        except FileNotFoundError:
            continue
        if target.startswith('socket:[') and target.endswith(']'):
            owned_sockets.add(target[8:-1])
    listening = {}
    for line in Path('/proc/net/unix').read_text().splitlines()[1:]:
        fields = line.split(maxsplit=7)
        if (len(fields) == 8 and int(fields[3], 16) & 0x10000
                and fields[4] == '0001' and fields[6] in owned_sockets):
            listening[fields[7]] = fields[6]
    for name in ['p', 'q', 'r']:
        parent = ROOT/name
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o7777 == 0o700 and parent.resolve() == parent,
             'PRIVATE_COORDINATOR_SOCKET_PARENT_REQUIRED')
        endpoint = parent/'c.sock'
        try:
            info = endpoint.lstat()
        except FileNotFoundError:
            return False
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_mode & 0o7777 == 0o600, 'PRIVATE_COORDINATOR_SOCKET_REQUIRED')
        if str(endpoint) not in listening:
            return False
    return retained_handle_live(record)


def stopped_execution_outcomes(expected):
    paths = {path.name: path for path in ROOT.glob('execution-outcome*.json')}
    need(set(paths) == set(expected), 'EXACT_REVIEWED_STARTUP_PREDECESSORS_REQUIRED')
    for path in paths.values():
        outcome = read(path)
        need(outcome.get('success') is False and outcome.get('work_success') is False
             and outcome.get('native_stop') == 'STOPPED'
             and outcome.get('cleanup_errors') == []
             and outcome.get('clock_thread_stopped') is True,
             'ALL_PREDECESSOR_EXECUTIONS_MUST_BE_STOPPED_FAILURES')
    return {name: sha(path) for name, path in sorted(paths.items())}


def stopped_owned_handles(run):
    need(not any(retained_handle_live(row) for row in run.processes()),
         'RETAINED_NATIVE_HANDLE_STILL_LIVE')
    captures = [read(path) for path in (ROOT/'captures').glob('*/process.json')]
    need(not any(retained_handle_live(row) for row in captures), 'RETAINED_CAPTURE_HANDLE_STILL_LIVE')
    groups = {int(row['pid']): int(row['start_ticks']) for row in captures}
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            fields = path.read_text().rsplit(')', 1)[1].split()
        except FileNotFoundError:
            continue
        group = int(fields[2])
        need(not (fields[0] != 'Z' and group in groups and int(fields[3]) == group
                  and int(fields[19]) >= groups[group]), 'RETAINED_CHILD_GROUP_STILL_LIVE')


class Capture:
    def __init__(self, parent):
        self.parent = Path(parent)
        private_dir(self.parent)
        self.children = []

    def spawn(self, label, argv, env=None):
        folder = self.parent / label
        ordinal = 1
        while folder.exists():
            ordinal += 1
            folder = self.parent / f'{label}-{ordinal:02}'
        private_dir(folder)
        out = (folder / 'stdout').open('xb')
        err = (folder / 'stderr').open('xb')
        try:
            process = subprocess.Popen(list(map(str, argv)), cwd=C, env=env,
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       start_new_session=True)
        finally:
            out.close()
            err.close()
        ticks = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        record = {'pid': process.pid, 'start_ticks': ticks,
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'label': label, 'capture': folder.name,
                  'argv': list(map(str, argv))}
        save(folder / 'process.json', record)
        self.children.append((process, folder, record))
        return process, folder

    def call(self, label, argv, env=None, timeout=300):
        process, folder = self.spawn(label, argv, env)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.stop_one(process)
            save(folder / 'wait.json', {'timed_out': True, 'actual_exit': process.returncode})
            raise RuntimeError('OWNED_PHASE_TIMEOUT_QUERY_RETAINED_STATE_BEFORE_CONTINUATION')
        save(folder / 'wait.json', {'timed_out': False, 'actual_exit': code})
        need(code == 0, f'PHASE_FAILED_{label}')
        return folder

    def stop_one(self, process):
        if process.poll() is not None:
            return
        record = next(row for child, _, row in self.children if child is process)
        ticks = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        need(ticks == record['start_ticks'], 'OWNED_PROCESS_IDENTITY_CHANGED')
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)

    def stop(self):
        rows = []
        for process, _, record in reversed(self.children):
            self.stop_one(process)
            rows.append({'label': record['label'], 'pid': process.pid,
                         'actual_exit': process.returncode if process.returncode >= 0 else None,
                         'actual_signal': -process.returncode if process.returncode < 0 else None})
        return rows


def phase(capture, roles, name, height=1):
    env = {**os.environ, 'RAYON_NUM_THREADS': '4', 'RUST_TEST_THREADS': '1',
           'CEC_NAM_S06_PHASE': name, 'CEC_NAM_S06_HEIGHT': str(height),
           'CEC_NAM_S06_ROOT': str(ROOT)}
    if name == 'contacts':
        env['CEC_NAM_S06_CONTACT_TRACE'] = '1'
    folder = capture.call(name, [roles['wallet_test']['path'], SELECTOR, '--ignored',
                                '--exact', '--nocapture', '--test-threads=1'], env, 2400)
    stdout = (folder / 'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in stdout and b'NAM_S06_PHASE_PASS' in stdout,
         'NONZERO_CURRENT_PHASE_REQUIRED')
    return folder


def prepare(args):
    need(not ROOT.exists(), 'FRESH_ABSENT_SELECTED_RUN_REQUIRED')
    roles_input = read(args.roles)
    build_metadata = roles_input.pop('_build_metadata', None)
    need(isinstance(build_metadata, dict) and build_metadata, 'CURRENT_BUILD_METADATA_REQUIRED')
    paths = {name: Path(value['path'] if isinstance(value, dict) else value).resolve(strict=True)
             for name, value in roles_input.items()}
    runtime_names = {'engine', 'helper', 'node', 'wallet', 'generator', 'engine_guard',
                     'driver', 'artifact_helper'}
    worker_names = {'wallet_test', 'provider', 'archive', 'envelope', 'seal', 'contact', 'verifier'}
    need(set(paths) == runtime_names | worker_names, 'EXACT_CURRENT_ROLE_SET')
    need(paths['driver'] == C / 'scripts/cec-lab'
         and paths['artifact_helper'] == C / 'scripts/cec_artifacts.py',
         'MAINTAINED_INITIALIZER_REQUIRED')
    artifact = module('nam_s06_artifacts', C / 'scripts/cec_artifacts.py')
    store = artifact.Store()
    git = lambda command: subprocess.check_output(['git', *command], cwd=C, timeout=30)
    # These are this slice's new executable source files. Keep unrelated
    # untracked owner work outside both content reads and this source snapshot.
    owned_new_sources = {
        'crates/cec-wallet/src/nam_s06_checks.rs',
        'crates/cec-wallet/src/nam_s06_native.rs',
        'crates/cec-wallet/src/pndr_archive_order.rs',
        'scripts/nam-s06.py',
    }
    untracked = {os.fsdecode(name) for name in
                 git(['ls-files', '--others', '--exclude-standard', '-z']).split(b'\0') if name}
    new_source_files = {}
    for name in sorted(owned_new_sources & untracked):
        path = C/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,
             'EXACT_CURRENT_NEW_SOURCE_REQUIRED')
        new_source_files[name] = {'sha256': sha(path), 'bytes': path.stat().st_size}
    provenance = {'scope': 'NAM-S06 current isolated synthetic development journey',
                  'source_head': git(['rev-parse', 'HEAD']).decode().strip(),
                  'tracked_diff_sha256': hashlib.sha256(git(['diff', '--binary', 'HEAD'])).hexdigest(),
                  'new_source_files': new_source_files,
                  'cargo_locks': {str(path.relative_to(C)): sha(path) for path in
                                  [C/'Cargo.lock', C/'experiments/pndr-private/Cargo.lock',
                                   C/'experiments/pndr-mailbox/Cargo.lock']},
                  'build_metadata': build_metadata}
    runtime_build = store.publish_build({name: paths[name] for name in runtime_names}, provenance)
    worker_build = store.publish_build({name: paths[name] for name in worker_names}, provenance)
    _, runtime = store.select(runtime_build)
    _, workers = store.select(worker_build)
    roles = {name: {'path': str(store.verify(row['sha256'], row['bytes'])),
                    'sha256_hex': row['sha256']} for name, row in workers['roles'].items()}
    helper = runtime['roles']['helper']
    roles['helper'] = {'path': str(store.verify(helper['sha256'], helper['bytes'])),
                       'sha256_hex': helper['sha256']}
    for path in [C/'.local/CEC-NAM', C/'.local/CEC-NAM/S06', ROOT]:
        private_dir(path)
    for name in ['captures', 'history', 'surfaces']:
        private_dir(ROOT/name)
    native_directory = ROOT/'native'
    save(ROOT/'runtime.json', {'schema': 'cec-nam-s06-runtime-v1', 'roles': roles,
                              'native_directory': str(native_directory),
                              'coordinator': roles['provider'],
                              'token_hex': '01'*32, 'runtime_build': runtime_build,
                              'worker_build': worker_build})
    save(ROOT/'artifact-bindings.json', {'runtime': runtime, 'workers': workers,
                                       'provenance': provenance})
    capture = Capture(ROOT/'captures')
    try:
        phase(capture, roles, 'identity')
        plan = read(C/'crates/cec-lab/examples/local-plan.json')
        plan.update(wallets=['alice', 'bob', 'carol'], validator_count=4,
                    nam_owners=read(ROOT/'owners.json'), pndr_local_authorization=True)
        plan['consensus_limits'].update(max_transaction_bytes=67000, max_frame_bytes=131072,
                                       max_checkpoint_bytes=1048576, max_checkpoint_transactions=64)
        plan['local'].update(initializer_proof_threads=4)
        if ROOT.name == 'run-02':
            # Select supported timing prospectively. Keep the signed height128
            # service envelope while allowing the two-payment owner work time.
            plan['local']['checkpoint_interval_ms'] = 60000
        save(ROOT/'plan.json', plan)
        capture.call('initialize', [sys.executable, '-B', C/'scripts/cec-lab', 'init',
                                   '--artifact-build', runtime_build, '--input', ROOT/'plan.json',
                                   '--run', native_directory], {**os.environ, 'CEC_LAB_REPOSITORY': str(C)}, 300)
    finally:
        save(ROOT/'prepare-cleanup.json', capture.stop())
    print('NAM_S06_PREPARED', flush=True)


class Journey:
    def __init__(self):
        self.runtime = read(ROOT/'runtime.json')
        self.roles = self.runtime['roles']
        self.coordinator = self.runtime['coordinator']
        need(set(self.coordinator) == {'path', 'sha256_hex'}, 'COORDINATOR_PIN_REQUIRED')
        self.lab = module('nam_s06_lab', C/'scripts/cec-lab')
        self.native_directory = Path(self.runtime['native_directory'])
        need(self.native_directory.is_absolute() and self.native_directory.is_dir()
             and not self.native_directory.is_symlink()
             and self.native_directory.resolve() == self.native_directory
             and self.native_directory.parent == ROOT, 'NATIVE_DIRECTORY_CANONICAL_SCOPE')
        self.run = self.lab.Run(self.native_directory)
        self.capture = Capture(ROOT/'captures')
        self.provider = None
        self.stop_clock = threading.Event()
        self.clock_thread = None
        self.clock_error = None

    def api(self, index, operation, **data):
        return self.run.public_request(self.run.manifest['validators'][index]['api_address'],
                                       {'operation': operation, **data}, timeout=5)

    def until(self, action, predicate, code, seconds=120):
        end = time.monotonic()+seconds
        while time.monotonic() < end:
            need(self.clock_error is None, self.clock_error or 'CLOCK_FAILURE')
            if self.provider is not None:
                need(self.provider.poll() is None, 'OWNED_PROVIDER_TERMINAL')
            try:
                value = action()
                if predicate(value):
                    return value
            except (OSError, self.lab.LabError):
                pass
            time.sleep(.25)
        raise RuntimeError(code)

    def clock(self, resume=False):
        if resume:
            origin = read(ROOT/'clock-origin.json')['unix_seconds']
            raw = (ROOT/'clock').read_bytes()
            need(len(raw) == 8 and (ROOT/'funding-origin').is_file(), 'RETAINED_CLOCK_REQUIRED')
            previous = int.from_bytes(raw, 'big')
        else:
            need(not os.path.lexists(ROOT/'clock'), 'FRESH_CLOCK_REQUIRED')
            origin = int(time.time())
            save(ROOT/'clock-origin.json', {'unix_seconds': origin})
            put(ROOT/'clock', (100).to_bytes(8, 'big'))
            previous = 100
        def advance():
            nonlocal previous
            now = 100+int(time.time()-origin)
            need(now >= previous, 'CLOCK_REWIND')
            funding_origin = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big') if (ROOT/'funding-origin').exists() else 100
            need(now < funding_origin+read(ROOT/'limits.json')['funded_seconds'], 'FINITE_SERVICE_HORIZON')
            temporary = ROOT/'clock-next'
            with temporary.open('wb') as stream:
                stream.write(now.to_bytes(8, 'big'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, ROOT/'clock')
            previous = now
        # Resume advances using the original wall origin before any provider is
        # opened. Paused controller time never extends the original service term.
        advance()
        def tick():
            try:
                while not self.stop_clock.wait(.25):
                    advance()
            except Exception as error:
                self.clock_error = type(error).__name__
        self.clock_thread = threading.Thread(target=tick, daemon=True)
        self.clock_thread.start()

    def history(self, through):
        need(0 < through <= read(ROOT/'limits.json')['max_native_height'], 'SELECTED_FINITE_NATIVE_HISTORY')
        for height in range(1, through+1):
            retained = [(ROOT/'history'/f'block-{height}.json', self.lab.checkpoints.MAX_BLOCK),
                        (ROOT/'history'/f'commit-{height}.json', self.lab.checkpoints.MAX_COMMIT)]
            present = [os.path.lexists(path) for path, _ in retained]
            need(all(present) or not any(present), 'PARTIAL_RETAINED_SIGNED_HISTORY')
            if all(present):
                for path, bound in retained:
                    info = path.lstat()
                    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                         and info.st_mode & 0o777 == 0o600 and 0 < info.st_size <= bound,
                         'BOUNDED_PRIVATE_RETAINED_HISTORY_REQUIRED')
                # Native replay authenticates these exact retained bytes. Later
                # RPC metadata or signature aggregation is not a freshness gate.
                continue
            checkpoint = self.api(0, 'get_checkpoint', height=height)
            need(type(checkpoint) is self.lab.checkpoints.Checkpoint
                 and checkpoint.height == height, 'CURRENT_CHECKPOINT_SEQUENCE')
            for raw, stem, bound in [(checkpoint.block, 'block', self.lab.checkpoints.MAX_BLOCK),
                                     (checkpoint.commit, 'commit', self.lab.checkpoints.MAX_COMMIT)]:
                need(0 < len(raw) <= bound, 'SIGNED_HISTORY_CAPTURE_BOUND')
                exact(ROOT/'history'/f'{stem}-{height}.json', raw)

    def start_providers(self):
        def blob(path):
            raw = str(path).encode()
            return len(raw).to_bytes(4, 'big')+raw
        raw = b'PNDRCURRENTD\x01\x01'
        for path in [ROOT, ROOT/'clock', Path(self.roles['archive']['path'])]:
            raw += blob(path)
        raw += bytes.fromhex(self.roles['archive']['sha256_hex'])
        for name in ['p', 'q', 'r']:
            owner = ROOT/'w'/name
            for path in [owner/'original', owner/'recovery-backend', owner/'receive-key.cipher',
                         owner/'change-key.cipher']:
                raw += blob(path)
        exact(ROOT/'provider-plan', raw)
        coordinator = Path(self.coordinator['path'])
        need(coordinator.is_file() and not coordinator.is_symlink()
             and coordinator.resolve() == coordinator
             and sha(coordinator) == self.coordinator['sha256_hex'], 'COORDINATOR_PIN')
        self.provider, folder = self.capture.spawn('providers', [coordinator,
                                                           '--local-current', ROOT/'provider-plan'],
                                                {**os.environ, 'RAYON_NUM_THREADS': '4'})
        record = read(folder/'process.json')
        def ready():
            return coordinator_available(record)
        # Reopening retained signed history can include a pending publication.
        # This is only the supervisor's availability window; protocol deadlines
        # and the authenticated startup checks retain their own bounds.
        self.until(ready, bool, 'PROVIDER_ENDPOINT_STARTUP', seconds=300)

    def leg(self, n, previous_height, resume_original=False, resume_candidate=False, resume_bob=False):
        candidate_phase = ('resume-original-alice-candidate-' + str(resume_candidate).zfill(2)
                           if resume_candidate in (2, 3) else 'resume-original-alice-candidate')
        bob_phase = f'bob-send-resume-{resume_bob:02}' if resume_bob and resume_bob > 1 else 'bob-send-resume'
        phase(self.capture, self.roles, bob_phase if n == 1 and resume_bob else candidate_phase if resume_candidate else
              'resume-original-alice' if resume_original else
              ['alice-send', 'bob-send'][n], previous_height)
        submitted = read(ROOT/f'submitted-{n}.json')
        tx = submitted['transaction']
        rows = self.until(lambda: [self.api(index, 'get_payment_status', tx_id_hex=tx)
                                  for index in range(4)],
                          lambda value: all(row.get('status') == 'CHECKPOINTED' for row in value),
                          'NATIVE_FOUR_MEMBER_INCLUSION')
        heights = {row['checkpoint_height'] for row in rows}
        need(len(heights) == 1, 'COMMON_NATIVE_INCLUSION_HEIGHT')
        inclusion = next(iter(heights))
        through = inclusion+1
        self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                   lambda height: height >= through, 'AUTHENTICATED_FOLLOW_ON_HEADER')
        self.history(through)
        save(ROOT/f'leg-{n}-node-observations.json', rows)
        for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt']:
            response = self.api(0, 'get_artifact', tx_id_hex=tx, kind=kind)
            save(ROOT/'surfaces'/f'{kind}-{n}.json', response)
            put(ROOT/'surfaces'/f'{kind}-{n}.bin', base64.b64decode(response['artifact_b64'], validate=True))
        if n == 0:
            phase(self.capture, self.roles, 'checks-after-first', through)
        phase(self.capture, self.roles, ['alice-finish', 'bob-finish'][n], through)
        phase(self.capture, self.roles, ['bob-receive', 'carol-receive'][n], through)
        return through

    def resume_corrected_startup(self):
        """Use the explicitly prepared correction before any wallet operation."""
        selection_path = ROOT/'corrected-startup-selection.json'
        selection = read(selection_path)
        prior_path = ROOT/'runtime-before-native-03.json'
        prior_native = ROOT/'native-02'
        need(selection.get('schema') == 'cec-nam-s06-corrected-startup-selection-v1'
             and selection.get('prior_runtime') == {'path': str(prior_path), 'sha256': sha(prior_path)}
             and selection.get('prior_native_directory') == str(prior_native)
             and selection.get('native_directory') == str(ROOT/'native-03')
             and self.native_directory == ROOT/'native-03'
             and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and selection.get('native_manifest_sha256') == self.run.manifest_hash
             and selection.get('runtime_build') == self.runtime['runtime_build']
             and selection.get('worker_build') == self.runtime['worker_build']
             and bool(selection.get('correction')),
             'EXPLICIT_CORRECTED_STARTUP_SELECTION_REQUIRED')
        prior = read(prior_path)
        need(prior.get('native_directory') == str(prior_native)
             and prior.get('roles') == self.roles,
             'UNCHANGED_PRE_WALLET_WORKER_IDENTITIES_REQUIRED')
        corrected = selection.get('corrected_source_files')
        need(corrected == {'scripts/cec-lab': sha(C/'scripts/cec-lab')}
             and sha(self.run.binary('driver')) == corrected['scripts/cec-lab'],
             'SELECTED_STARTUP_CORRECTION_REQUIRED')
        preparation = selection['preparation_metadata']
        need(preparation == {'path': str(ROOT/'native03-preparation.json'),
                             'sha256': sha(ROOT/'native03-preparation.json')},
             'CORRECTED_INITIALIZATION_METADATA_REQUIRED')
        prior_manifest = read(prior_native/'manifest.json')
        prior_hash = sha(prior_native/'manifest.json')
        need(selection.get('prior_native_manifest_sha256') == prior_hash
             and prior_manifest['run_id'] != self.run.manifest['run_id'],
             'FRESH_CORRECTED_NATIVE_RETAINING_PREDECESSOR_REQUIRED')
        processes = read(prior_native/'processes.json')
        need(processes['run_id'] == prior_manifest['run_id']
             and processes['manifest_sha256'] == prior_hash
             and not any(retained_handle_live(record) for record in processes['processes']),
             'PREDECESSOR_NATIVE_HANDLES_MUST_BE_STOPPED')
        predecessors = stopped_execution_outcomes([
            'execution-outcome.json', 'execution-outcome-startup-continuation-01.json'])
        self.resume_startup(selection_path, predecessors)

    def resume_history_capture(self):
        """Continue the same stopped native03 after the typed-carrier repair."""
        outcome_path = ROOT/'execution-outcome-startup-continuation-02.json'
        outcome = read(outcome_path)
        metadata = read(ROOT/'startup-continuation-02.json')
        need(outcome.get('primary_error') == 'tuple indices must be integers or slices, not str'
             and self.native_directory == ROOT/'native-03'
             and metadata.get('native_directory') == str(self.native_directory)
             and metadata.get('native_run_id') == self.run.manifest['run_id']
             and metadata.get('native_manifest_sha256') == self.run.manifest_hash
             and metadata.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and metadata.get('controller_sha256') != sha(__file__),
             'EXACT_PRE_WALLET_HISTORY_ADAPTER_FAILURE_REQUIRED')
        selection_path = ROOT/'corrected-startup-selection.json'
        need(metadata.get('corrected_selection') ==
             {'path': str(selection_path), 'sha256': sha(selection_path)},
             'UNCHANGED_NATIVE03_SELECTION_REQUIRED')
        selection = read(selection_path)
        prior_native = ROOT/'native-02'
        prior_manifest = read(prior_native/'manifest.json')
        prior_processes = read(prior_native/'processes.json')
        prior_hash = sha(prior_native/'manifest.json')
        need(selection.get('prior_native_manifest_sha256') == prior_hash
             and prior_processes['run_id'] == prior_manifest['run_id']
             and prior_processes['manifest_sha256'] == prior_hash
             and not any(retained_handle_live(row) for row in prior_processes['processes']),
             'PREDECESSOR_NATIVE_HANDLES_MUST_BE_STOPPED')
        started = read(ROOT/'captures/native-start-03/stdout')
        need(read(ROOT/'captures/native-start-03/wait.json').get('actual_exit') == 0
             and started.get('ready') is True and started.get('run_id') == self.run.manifest['run_id']
             and len(started.get('nodes', [])) == 4,
             'COMPLETED_NATIVE_START_BEFORE_ADAPTER_FAILURE_REQUIRED')
        need(not list((ROOT/'history').iterdir()), 'INITIAL_CAPTURE_FAILURE_EXPECTED_EMPTY_COLLECTOR')
        predecessors = stopped_execution_outcomes([
            'execution-outcome.json', 'execution-outcome-startup-continuation-01.json',
            'execution-outcome-startup-continuation-02.json'])
        self.resume_startup(selection_path, predecessors, {
            'boundary': 'current typed CECCHK1 checkpoint block/commit capture',
            'prior_outcome': outcome_path.name, 'prior_outcome_sha256': sha(outcome_path),
            'prior_controller_sha256': metadata['controller_sha256'],
            'native_initialization': 'UNCHANGED', 'native_key_history': 'RETAINED',
        })

    def resume_protection(self, selected=None):
        """Continue exact retained setup after its selected service or harness correction."""
        selection_path = ROOT/'protection-continuation-selection.json' if selected is None else selected
        second = selection_path == ROOT/'protection-continuation-selection-02.json'
        third = selection_path == ROOT/'protection-continuation-selection-03.json'
        fourth = selection_path == ROOT/'protection-continuation-selection-04.json'
        fifth = selection_path == ROOT/'protection-continuation-selection-05.json'
        sixth = selection_path == ROOT/'protection-continuation-selection-06.json'
        seventh = selection_path == ROOT/'protection-continuation-selection-07.json'
        eighth = selection_path == ROOT/'protection-continuation-selection-08.json'
        need(eighth or seventh or sixth or fifth or fourth or third or second or selection_path == ROOT/'protection-continuation-selection.json',
             'EXPLICIT_PROTECTION_SELECTION_REQUIRED')
        selection = read(selection_path)
        prior_path = ROOT/('runtime-before-protection-continuation-08.json' if eighth else
                           'runtime-before-protection-continuation-07.json' if seventh else
                           'runtime-before-protection-continuation-06.json' if sixth else
                           'runtime-before-protection-continuation-05.json' if fifth else
                           'runtime-before-protection-continuation-04.json' if fourth else
                           'runtime-before-protection-continuation-03.json' if third else
                           'runtime-before-protection-continuation-02.json' if second else
                           'runtime-before-protection-continuation-01.json')
        prior = read(prior_path)
        roles_match = prior.get('roles') == self.roles
        worker_build_matches = prior.get('worker_build') == self.runtime['worker_build']
        if third or fourth or fifth or sixth or seventh:
            previous_roles = dict(prior['roles'])
            current_roles = dict(self.roles)
            previous_test = previous_roles.pop('wallet_test')
            current_test = current_roles.pop('wallet_test')
            roles_match = previous_roles == current_roles and previous_test != current_test
            worker_build_matches = prior.get('worker_build') != self.runtime['worker_build']
            need(selection.get('wallet_test') == current_test
                 and prior.get('coordinator') == self.coordinator, 'ONLY_CURRENT_HARNESS_ROLE_MAY_CHANGE')
        need(selection.get('schema') == 'cec-nam-s06-protection-continuation-selection-v1'
             and selection.get('prior_runtime') == {'path': str(prior_path), 'sha256': sha(prior_path)}
             and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and selection.get('coordinator') == self.coordinator
             and selection.get('native_directory') == str(self.native_directory)
             and self.native_directory == ROOT/'native-03'
             and selection.get('native_manifest_sha256') == self.run.manifest_hash
             and bool(selection.get('correction'))
             and prior.get('native_directory') == str(self.native_directory)
             and roles_match
             and prior.get('runtime_build') == self.runtime['runtime_build']
             and worker_build_matches,
             'EXPLICIT_SAME_STATE_SETUP_CORRECTION_REQUIRED')
        files = ['experiments/pndr-mailbox/src/bin/s17_coordinator/'+name for name in
                 ['current_local.rs', 'mod.rs', 's18.rs', 's19.rs']]
        files += ['experiments/pndr-mailbox/src/'+name for name in
                  ['s23_retained_upload.rs', 's23_service_workload.rs', 's23_coordinator.rs']]
        if second:
            files.append('experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs')
            old_selection = ROOT/'protection-continuation-selection.json'
            need(selection.get('prior_selection') ==
                 {'path': str(old_selection), 'sha256': sha(old_selection)},
                 'RETAINED_PRIOR_COORDINATOR_SELECTION_REQUIRED')
        if eighth:
            files += ['experiments/pndr-mailbox/src/bin/s17_coordinator/s26.rs',
                      'experiments/pndr-mailbox/src/bin/s12h-coordinator.rs',
                      'experiments/pndr-mailbox/src/laboratory.rs']
            need(prior.get('coordinator') != self.coordinator, 'CORRECTED_COORDINATOR_ONLY_REQUIRED')
        if third:
            files = ['crates/cec-wallet/src/nam_s06_native.rs']
            old_selection = ROOT/'protection-continuation-selection-02.json'
            need(selection.get('prior_selection') ==
                 {'path': str(old_selection), 'sha256': sha(old_selection)},
                 'RETAINED_PRIOR_PROTECTION_SELECTION_REQUIRED')
        if fourth:
            files = ['crates/cec-wallet/src/pndr_recovery_kit.rs']
            old_selection = ROOT/'protection-continuation-selection-03.json'
            need(selection.get('prior_selection') ==
                 {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and selection.get('retained_kit') ==
                     {'path': str(ROOT/'w/p/original-kit'), 'sha256': sha(ROOT/'w/p/original-kit')},
                 'RETAINED_PRIOR_SELECTION_AND_EXACT_SAVED_KIT_REQUIRED')
        if fifth or sixth or seventh or eighth:
            if not eighth:
                files = ['crates/cec-wallet/src/nam_s06_native.rs']
            if sixth:
                files.append('crates/cec-wallet/src/runtime_actor.rs')
            old_selection = ROOT/('protection-continuation-selection-07.json' if eighth else
                                  'protection-continuation-selection-06.json' if seventh else
                                  'protection-continuation-selection-05.json' if sixth else
                                  'protection-continuation-selection-04.json')
            setup_files = ['setup-result.json'] + [f'w/{name}/{item}'
                          for name in ['p', 'q', 'r']
                          for item in ['original-kit', 'saved-kit-checked']]
            need(selection.get('prior_selection') ==
                 {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and selection.get('retained_setup') ==
                     {name: sha(ROOT/name) for name in setup_files},
                 'RETAINED_PRIOR_SELECTION_AND_CHECKED_SETUP_REQUIRED')
            if seventh or eighth:
                ready_files = [f'captures/{label}/{item}' for label in ['contacts-03', 'initial']
                               for item in ['stdout', 'wait.json']]
                ready_files += [f'contacts-{n}-actor.json' for n in range(3)]
                ready_files += [f'initial-{n}-snapshot.json' for n in range(3)]
                need(selection.get('retained_contact_initial') ==
                     {name: sha(ROOT/name) for name in ready_files},
                     'EXACT_PASSED_CONTACT_AND_INITIAL_EVIDENCE_REQUIRED')
        need(selection.get('corrected_source_files') == {name: sha(C/name) for name in files},
             'EXACT_SELECTED_SETUP_CORRECTION_REQUIRED')
        latest = ROOT/('execution-outcome-protection-continuation-08.json' if eighth else
                       'execution-outcome-protection-continuation-07.json' if seventh else
                       'execution-outcome-protection-continuation-06.json' if sixth else
                       'execution-outcome-protection-continuation-05.json' if fifth else
                       'execution-outcome-protection-continuation-04.json' if fourth else
                       'execution-outcome-protection-continuation-03.json' if third else
                       'execution-outcome-protection-continuation-02.json' if second else
                       'execution-outcome-startup-continuation-03.json')
        outcome = read(latest)
        metadata = read(ROOT/('protection-continuation-08.json' if eighth else
                              'protection-continuation-07.json' if seventh else
                              'protection-continuation-06.json' if sixth else
                              'protection-continuation-05.json' if fifth else
                              'protection-continuation-04.json' if fourth else
                              'protection-continuation-03.json' if third else
                              'protection-continuation-02.json' if second else 'startup-continuation-03.json'))
        need(outcome.get('primary_error') == ('OWNED_PROVIDER_TERMINAL' if eighth else
                                             'PHASE_FAILED_alice-send' if seventh else
                                             'PHASE_FAILED_contacts' if fifth or sixth else
                                             'OWNED_PROVIDER_TERMINAL' if second else 'PHASE_FAILED_protect')
             and outcome.get('clock_failure') is None
             and metadata.get('native_directory') == str(self.native_directory)
             and metadata.get('native_run_id') == self.run.manifest['run_id']
             and metadata.get('native_manifest_sha256') == self.run.manifest_hash
             and metadata.get('runtime_sha256') == sha(prior_path),
             'EXACT_RETAINED_PROTECTION_FAILURE_REQUIRED')
        expected = ['execution-outcome.json', 'execution-outcome-startup-continuation-01.json',
                    'execution-outcome-startup-continuation-02.json',
                    'execution-outcome-startup-continuation-03.json']
        ordinal = 1
        collector_correction = None
        preceding = ROOT/'execution-outcome-protection-continuation-01.json'
        if preceding.exists() and not (second or third or fourth or fifth or sixth or seventh or eighth):
            failure = read(preceding)
            prior_continuation = read(ROOT/'protection-continuation-01.json')
            need(failure.get('primary_error') == 'RETAINED_BYTES_CHANGED'
                 and [row['label'] for row in failure.get('owned_stop', [])] ==
                     ['native-stop', 'native-start']
                 and prior_continuation.get('selection') ==
                     {'path': str(selection_path), 'sha256': sha(selection_path)}
                 and prior_continuation.get('native_manifest_sha256') == self.run.manifest_hash
                 and prior_continuation.get('runtime_sha256') == sha(ROOT/'runtime.json')
                 and prior_continuation.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and prior_continuation.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and prior_continuation.get('retained_clock') ==
                     int.from_bytes((ROOT/'clock').read_bytes(), 'big'),
                 'EXACT_STOPPED_PRE_PROVIDER_COLLECTOR_FAILURE_REQUIRED')
            expected.append(preceding.name)
            ordinal = 2
            collector_correction = {'prior_outcome': preceding.name,
                                    'prior_outcome_sha256': sha(preceding),
                                    'behavior': 'reuse complete bounded private signed pairs; fetch only missing heights'}
        if second:
            old_selection = ROOT/'protection-continuation-selection.json'
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']},
                 'UNCHANGED_RETAINED_SETUP_AND_FUNDING_REQUIRED')
            need('CURRENT_LOCAL_STARTUP_FAIL stage=INVENTORY_P class=2' in
                 (ROOT/'captures/providers-02/stderr').read_text(),
                 'EXACT_UNEXPLAINED_PROVIDER_FAILURE_REQUIRED')
            expected += ['execution-outcome-protection-continuation-01.json',
                         'execution-outcome-protection-continuation-02.json']
            ordinal = 3
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'prior_provider_result': 'FAIL Invalid2; exact cause unproven',
                                    'behavior': 'complete read-only readiness request; providers before native start'}
        if third:
            old_selection = ROOT/'protection-continuation-selection-02.json'
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
                 and 'ACTUAL_SETUP_PROTECTION' in (ROOT/'captures/protect-02/stderr').read_text(),
                 'EXACT_PROTECTED_HANDLE_STAGE_ASSERTION_FAILURE_REQUIRED')
            expected += [f'execution-outcome-protection-continuation-{n:02}.json' for n in [1, 2, 3]]
            ordinal = 4
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'behavior': 'honor Save/Check/Ready kit stages; require live protection after actual saved-kit check'}
        if fourth:
            old_selection = ROOT/'protection-continuation-selection-03.json'
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
                 and 'NAM_S06_PHASE_FAIL class=CHECK_SAVED_KIT' in
                     (ROOT/'captures/protect-03/stderr').read_text(),
                 'EXACT_RETAINED_SAVED_KIT_ROLE_VALIDATION_FAILURE_REQUIRED')
            expected += [f'execution-outcome-protection-continuation-{n:02}.json' for n in [1, 2, 3, 4]]
            ordinal = 5
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'behavior': 'check retained kit with distinct authenticated outbound and own-receiving roles before native startup',
                                    'retained_kit': selection['retained_kit']}
        if fifth or sixth:
            old_selection = ROOT/('protection-continuation-selection-05.json' if sixth else
                                  'protection-continuation-selection-04.json')
            actor_report = read(ROOT/'contacts-0-actor.json')
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
                 and ('NAM_S06_PHASE_FAIL class=VERIFY_CONTACT_RUNTIME_CLIENT_UNKNOWN_QUERY_ORIGINAL_COMMAND' if sixth else
                      'NAM_S06_PHASE_FAIL class=VERIFY_CONTACT') in
                     (ROOT/('captures/contacts-02/stderr' if sixth else 'captures/contacts/stderr')).read_text()
                 and read(ROOT/'setup-result.json') ==
                     {'status': 'PASS', 'owners': 3, 'actual_two_copy_protection': True, 'saved_kit_checked': True}
                 and actor_report.get('outcome') == 'stopped'
                 and actor_report.get('terminal_error') is None
                 and actor_report.get('proof_jobs_started') == 0
                 and actor_report.get('network_jobs_started') == 0,
                 'EXACT_STOPPED_CONTACT_FAILURE_WITH_CHECKED_SETUP_REQUIRED')
            if sixth:
                need(outcome.get('native_start_attempted') is False
                     and outcome.get('native_stop_action') == 'NOT_RUN_NO_NATIVE_START',
                     'EXACT_CONTACT_ONLY_UNKNOWN_OBSERVATION_REQUIRED')
            expected += [f'execution-outcome-protection-continuation-{n:02}.json'
                         for n in range(1, 7 if sixth else 6)]
            ordinal = 7 if sixth else 6
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'behavior': ('one verification for missing trust; observe same-root result for finite30s with200ms quiescence and test-only execution/cache diagnostics' if sixth else
                                                 'reuse checked setup; observe exact-root durable contact after unknown reply without repeating trust; contacts and initial before native startup'),
                                    'retained_setup': selection['retained_setup']}
        if seventh:
            old_selection = ROOT/'protection-continuation-selection-06.json'
            send_report = read(ROOT/'send-0-actor.json')
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
                 and 'NAM_S06_PHASE_FAIL class=OWNER_QUOTE' in
                     (ROOT/'captures/alice-send/stderr').read_text()
                 and send_report.get('outcome') == 'stopped'
                 and send_report.get('terminal_error') is None
                 and send_report.get('proof_jobs_started') == 0
                 and send_report.get('network_jobs_started') == 0
                 and all(read(ROOT/f'captures/{label}/wait.json').get('actual_exit') == 0
                         for label in ['contacts-03', 'initial'])
                 and all(read(ROOT/f'contacts-{n}-actor.json').get('proof_jobs_started') == 0
                         and read(ROOT/f'contacts-{n}-actor.json').get('network_jobs_started') == 0
                         and read(ROOT/f'contacts-{n}-actor.json').get('outcome') == 'stopped'
                         for n in range(3)),
                 'EXACT_STOPPED_PRE_CONFIRMATION_QUOTE_FAILURE_REQUIRED')
            expected += [f'execution-outcome-protection-continuation-{n:02}.json' for n in range(1, 8)]
            ordinal = 8
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'behavior': 'reuse passed setup, contacts and initial; observe only exact quote after unknown; assert durable monetary absence before native',
                                    'retained_setup': selection['retained_setup'],
                                    'retained_contact_initial': selection['retained_contact_initial']}
        if eighth:
            old_selection = ROOT/'protection-continuation-selection-07.json'
            provider_stops = outcome.get('owned_stop', [])
            need(metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
                 and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
                 and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
                 and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
                 and metadata.get('setup_command_sha256') ==
                     {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
                 and outcome.get('native_start_attempted') is False
                 and outcome.get('native_stop_action') == 'NOT_RUN_NO_NATIVE_START'
                 and len(provider_stops) == 1 and provider_stops[0].get('label') == 'providers'
                 and provider_stops[0].get('actual_exit') == 1
                 and provider_stops[0].get('actual_signal') is None
                 and read(ROOT/'captures/providers-08/process.json')['pid'] == provider_stops[0]['pid']
                 and 'CURRENT_LOCAL_INVENTORY_FAIL stage=SENDER_CATALOG domain=0 class=2' in
                     (ROOT/'captures/providers-08/stderr').read_text()
                 and not (ROOT/'captures/pre-confirmation').exists(),
                 'EXACT_STOPPED_PRE_WALLET_PROVIDER_INVENTORY_FAILURE_REQUIRED')
            expected += [f'execution-outcome-protection-continuation-{n:02}.json' for n in range(1, 9)]
            ordinal = 9
            collector_correction = {'prior_outcome': latest.name, 'prior_outcome_sha256': sha(latest),
                                    'behavior': 'authenticated inner readiness and signed inventory; current owned listeners establish availability; actual pre-confirmation guard before native',
                                    'retained_setup': selection['retained_setup'],
                                    'retained_contact_initial': selection['retained_contact_initial']}
        predecessors = stopped_execution_outcomes(expected)
        need(read(ROOT/'captures/create/wait.json').get('actual_exit') == 0
             and read(ROOT/'create-result.json') ==
                 {'authenticated_genesis': True, 'owners': 3, 'status': 'PASS'}
             and (fifth or sixth or seventh or eighth or not os.path.lexists(ROOT/'setup-result.json'))
             and not list(ROOT.glob('operation-*.json'))
             and not list(ROOT.glob('submitted-*.json'))
             and not any(path.name.startswith(('send-', 'alice-', 'bob-') if fifth or sixth or seventh or eighth else
                                             ('contacts-', 'send-', 'alice-', 'bob-'))
                         and not ((seventh or eighth) and path.name == 'alice-send')
                         for path in (ROOT/'captures').iterdir()),
             'COMPLETED_CREATE_WITHOUT_CONTACT_OR_PAYMENT_REQUIRED')
        for name in ['p', 'q', 'r']:
            owner = ROOT/'w'/name
            need(all((owner/item).exists() for item in
                     ['setup-command', 'identity-ready', 'wallet', 'keyring', 'original',
                      'receive-key.cipher', 'change-key.cipher', 'recovery-backend'])
                 and (all(os.path.lexists(owner/item) for item in
                          ['original-kit', 'saved-kit-exported', 'saved-kit-checked']) if fifth or sixth or seventh or eighth else
                      all(os.path.lexists(owner/item) for item in
                          ['original-kit', 'saved-kit-exported'])
                      and not os.path.lexists(owner/'saved-kit-checked')
                      if fourth and name == 'p' else
                      not any(os.path.lexists(owner/item) for item in
                              ['original-kit', 'saved-kit-exported', 'saved-kit-checked'])),
                 'EXACT_PARTIAL_SETUP_STATE_REQUIRED')
            protected_markers = [os.path.lexists(owner/item) for item in
                                 ['protection-ready', 'receive-bundle', 'change-bundle']]
            need(all(protected_markers) if fifth or sixth or seventh or eighth or ((third or fourth) and name == 'p') else not any(protected_markers),
                 'EXACT_RETAINED_SAVE_KIT_STAGE_REQUIRED')
            if seventh or eighth:
                need({path.name for path in (owner/'client').iterdir()} == {'context.json'},
                     'NO_RETAINED_CLIENT_CONFIRMATION_OR_REQUEST')
        need((ROOT/'provider-plan').read_bytes() == (ROOT/'provider-setup-plan').read_bytes(),
             'EXACT_RETAINED_PROVIDER_PLAN_REQUIRED')
        stopped_owned_handles(self.run)
        origin = read(ROOT/'clock-origin.json')['unix_seconds']
        clock = int.from_bytes((ROOT/'clock').read_bytes(), 'big')
        funding = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big')
        now = 100+int(time.time()-origin)
        need(clock <= now < funding+read(ROOT/'limits.json')['funded_seconds'],
             'ORIGINAL_MONOTONIC_FUNDED_CLOCK_REQUIRED')
        outcome_path = ROOT/f'execution-outcome-protection-continuation-{ordinal:02}.json'
        metadata_path = ROOT/f'protection-continuation-{ordinal:02}.json'
        need(not os.path.lexists(outcome_path) and not os.path.lexists(metadata_path),
             'PROTECTION_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata_path, {
            'schema': 'cec-nam-s06-protection-continuation-v1',
            'collector_correction': collector_correction,
            'selection': {'path': str(selection_path), 'sha256': sha(selection_path)},
            'predecessor_outcomes': predecessors,
            'native_directory': str(self.native_directory), 'native_run_id': self.run.manifest['run_id'],
            'native_manifest_sha256': self.run.manifest_hash, 'runtime_sha256': sha(ROOT/'runtime.json'),
            'controller_sha256': sha(__file__),
            'command': [os.fsdecode(part) for part in Path('/proc/self/cmdline').read_bytes().split(b'\0') if part],
            'clock_origin_sha256': sha(ROOT/'clock-origin.json'), 'retained_clock': clock,
            'funding_origin_sha256': sha(ROOT/'funding-origin'),
            'provider_plan_sha256': sha(ROOT/'provider-plan'),
            'setup_command_sha256': {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']},
            'new_initialization': False, 'create_repeated': False, 'payment_started': False,
        })
        self.execute(outcome_path, metadata_path, resume_protection=True, reuse_setup=fifth or sixth or seventh or eighth,
                     reuse_contacts=seventh or eighth)

    def resume_original_alice(self, selection_path):
        """Continue only the original accepted Alice reservation after its connected repair."""
        need(selection_path == ROOT/'original-alice-continuation-selection.json',
             'EXPLICIT_ORIGINAL_ALICE_SELECTION_REQUIRED')
        selection = read(selection_path)
        prior_path = ROOT/'runtime-before-original-alice-continuation-01.json'
        prior = read(prior_path)
        previous_roles, current_roles = dict(prior['roles']), dict(self.roles)
        previous_test, current_test = previous_roles.pop('wallet_test'), current_roles.pop('wallet_test')
        old_selection = ROOT/'protection-continuation-selection-08.json'
        approval_path = ROOT/'operation-0.json'
        approval = read(approval_path)
        client = ROOT/'w/p/client'
        client_files = [client/f"{approval['local_request_id']}.{kind}.json" for kind in ['request', 'receipt']]
        sources = ['crates/cec-wallet/src/'+name for name in
                   ['nam_s06_native.rs', 'pndr_api.rs', 'pndr_contact_runtime.rs',
                    'pndr_owner_backend.rs', 'runtime_client.rs']]
        sources.append('experiments/pndr-mailbox/src/bin/s17_coordinator/current_local.rs')
        need(selection.get('schema') == 'cec-nam-s06-original-alice-continuation-selection-v1'
             and selection.get('prior_runtime') == {'path': str(prior_path), 'sha256': sha(prior_path)}
             and selection.get('prior_selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
             and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and selection.get('coordinator') == self.coordinator and prior.get('coordinator') != self.coordinator
             and selection.get('wallet_test') == current_test and previous_test != current_test
             and previous_roles == current_roles
             and prior.get('worker_build') != self.runtime['worker_build']
             and prior.get('runtime_build') == self.runtime['runtime_build']
             and selection.get('native_directory') == str(self.native_directory)
             and prior.get('native_directory') == str(self.native_directory)
             and self.native_directory == ROOT/'native-03'
             and selection.get('native_manifest_sha256') == self.run.manifest_hash
             and selection.get('original_operation') == {'path': str(approval_path), 'sha256': sha(approval_path)}
             and selection.get('original_command') == approval['command']
             and selection.get('client_request_sha256') == approval['request_sha256']
             and selection.get('original_client_files') == {str(path): sha(path) for path in client_files}
             and selection.get('corrected_source_files') == {name: sha(C/name) for name in sources}
             and bool(selection.get('correction')),
             'EXACT_ORIGINAL_COMMAND_CONNECTED_REPAIR_REQUIRED')
        setup_files = ['setup-result.json'] + [f'w/{name}/{item}' for name in ['p', 'q', 'r']
                      for item in ['original-kit', 'saved-kit-checked']]
        ready_files = [f'captures/{label}/{item}' for label in ['contacts-03', 'initial']
                       for item in ['stdout', 'wait.json']]
        ready_files += [f'contacts-{n}-actor.json' for n in range(3)]
        ready_files += [f'initial-{n}-snapshot.json' for n in range(3)]
        need(selection.get('retained_setup') == {name: sha(ROOT/name) for name in setup_files}
             and selection.get('retained_contact_initial') == {name: sha(ROOT/name) for name in ready_files},
             'EXACT_RETAINED_CHECKED_SETUP_CONTACTS_AND_INITIAL_REQUIRED')
        outcome_path = ROOT/'execution-outcome-protection-continuation-09.json'
        outcome = read(outcome_path)
        metadata = read(ROOT/'protection-continuation-09.json')
        report = read(ROOT/'send-0-quote-continuation-01-actor.json')
        need(selection.get('prior_outcome') == {'path': str(outcome_path), 'sha256': sha(outcome_path)}
             and outcome.get('primary_error') == 'PHASE_FAILED_alice-send'
             and outcome.get('clock_failure') is None
             and metadata.get('selection') == {'path': str(old_selection), 'sha256': sha(old_selection)}
             and metadata.get('runtime_sha256') == sha(prior_path)
             and metadata.get('native_manifest_sha256') == self.run.manifest_hash
             and metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
             and metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
             and metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
             and metadata.get('setup_command_sha256') ==
                 {name: sha(ROOT/'w'/name/'setup-command') for name in ['p', 'q', 'r']}
             and report.get('outcome') == 'failed' and report.get('terminal_error') == 'backend'
             and report.get('terminal_stage') == 'capacity_funding_preproof'
             and report.get('terminal_wallet_error') == 'limit'
             and report.get('proof_jobs_started') == 0 and report.get('network_jobs_started') == 0
             and sorted(path.name for path in ROOT.glob('operation-*.json')) == ['operation-0.json']
             and not list(ROOT.glob('submitted-*.json'))
             and not (ROOT/'send-0-retained.json').exists()
             and not (ROOT/'protection-later-change-refusal.json').exists()
             and not (ROOT/'original-alice-continue-attempt.json').exists(),
             'EXACT_STOPPED_ACCEPTED_PREPROOF_ALICE_FAILURE_REQUIRED')
        expected = ['execution-outcome.json'] + [f'execution-outcome-startup-continuation-{n:02}.json'
                    for n in range(1, 4)] + [f'execution-outcome-protection-continuation-{n:02}.json'
                    for n in range(1, 10)]
        predecessors = stopped_execution_outcomes(expected)
        stopped_owned_handles(self.run)
        need((ROOT/'provider-plan').read_bytes() == (ROOT/'provider-setup-plan').read_bytes(),
             'EXACT_RETAINED_PROVIDER_PLAN_REQUIRED')
        clock = int.from_bytes((ROOT/'clock').read_bytes(), 'big')
        now = 100+int(time.time()-read(ROOT/'clock-origin.json')['unix_seconds'])
        funding = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big')
        need(clock <= now < funding+read(ROOT/'limits.json')['funded_seconds'],
             'ORIGINAL_MONOTONIC_FUNDED_CLOCK_REQUIRED')
        metadata_path = ROOT/'original-alice-continuation-01.json'
        result_path = ROOT/'execution-outcome-original-alice-continuation-01.json'
        need(not metadata_path.exists() and not result_path.exists(), 'ORIGINAL_ALICE_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata_path, {'schema': 'cec-nam-s06-original-alice-continuation-v1',
             'selection': {'path': str(selection_path), 'sha256': sha(selection_path)},
             'predecessor_outcomes': predecessors,
             'native_directory': str(self.native_directory), 'native_run_id': self.run.manifest['run_id'],
             'native_manifest_sha256': self.run.manifest_hash, 'runtime_sha256': sha(ROOT/'runtime.json'),
             'original_operation': selection['original_operation'], 'original_command': approval['command'],
             'client_request_sha256': approval['request_sha256'], 'original_client_files': selection['original_client_files'],
             'clock_origin_sha256': sha(ROOT/'clock-origin.json'), 'retained_clock': clock,
             'funding_origin_sha256': sha(ROOT/'funding-origin'),
             'provider_plan_sha256': sha(ROOT/'provider-plan'),
             'controller_sha256': sha(__file__),
             'command': [os.fsdecode(part) for part in Path('/proc/self/cmdline').read_bytes().split(b'\0') if part],
             'new_initialization': False, 'new_quote': False, 'new_confirmation': False,
             'continue_original_once_after_authenticated_unsigned_reservation_readback': True})
        self.execute(result_path, metadata_path, resume_protection=True, reuse_setup=True,
                     reuse_contacts=True, resume_original=True)

    def resume_original_alice_candidate(self, selection_path):
        if selection_path in [ROOT/f'original-alice-candidate-continuation-selection-{n:02}.json' for n in (2, 3)]:
            return self.resume_original_alice_frames(selection_path)
        """One explicitly selected continuation of the inspected original candidate."""
        need(selection_path == ROOT/'original-alice-candidate-continuation-selection.json',
             'EXPLICIT_ORIGINAL_CANDIDATE_SELECTION_REQUIRED')
        selection = read(selection_path)
        inspection_path = ROOT/'original-alice-inspection-01.json'
        inspection = read(inspection_path)
        approval_path = ROOT/'operation-0.json'
        approval = read(approval_path)
        old_metadata = read(ROOT/'original-alice-continuation-01.json')
        prior_outcome = ROOT/'execution-outcome-original-alice-continuation-01.json'
        outcome = read(prior_outcome)
        probe_path = ROOT/'original-alice-inspection-probe-outcome.json'
        probe = read(probe_path)
        attempt_path = ROOT/'original-alice-continue-attempt.json'
        report = read(ROOT/'send-0-original-continuation-01-actor.json')
        candidate = inspection.get('candidate', {})
        need(selection.get('schema') == 'cec-nam-s06-original-alice-candidate-continuation-selection-v1'
             and selection.get('execution_authorized') is True
             and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and selection.get('wallet_test') == self.roles['wallet_test']
             and selection.get('coordinator') == self.coordinator
             and selection.get('runtime_build') == self.runtime['runtime_build']
             and selection.get('worker_build') == self.runtime['worker_build']
             and selection.get('native_directory') == str(self.native_directory)
             and self.native_directory == ROOT/'native-03'
             and selection.get('native_manifest_sha256') == self.run.manifest_hash
             and selection.get('original_operation_sha256') == sha(approval_path)
             and selection.get('inspection_sha256') == sha(inspection_path)
             and selection.get('command') == approval['command'] == inspection.get('command')
             and inspection.get('client_request_sha256') == approval['request_sha256']
             and selection.get('transaction') == candidate.get('transaction')
             and selection.get('candidate_sha256') == candidate.get('sha256')
             and selection.get('prior_outcome') == {'path': str(prior_outcome), 'sha256': sha(prior_outcome)}
             and selection.get('inspection_probe_outcome') == {'path': str(probe_path), 'sha256': sha(probe_path)}
             and selection.get('prior_continue_attempt') == {'path': str(attempt_path), 'sha256': sha(attempt_path)}
             and selection.get('original_client_files') == old_metadata['original_client_files']
             and all(sha(path) == digest for path, digest in old_metadata['original_client_files'].items()),
             'EXACT_INSPECTED_ORIGINAL_CANDIDATE_AUTHORIZATION_REQUIRED')
        need(inspection.get('schema') == 'cec-nam-s06-original-alice-inspection-v1'
             and inspection.get('proof_dispatched') is True
             and inspection.get('hard_stop_no_reproof') is False
             and inspection.get('initial_protection') is False
             and candidate.get('all_output_bindings_valid') is True
             and candidate.get('local_state', {}).get('state') == 'Pending'
             and [row.get('role') for row in candidate.get('outputs', [])] == [1, 2, 2]
             and all(row.get('retained_request_and_key_guard_valid') is True for row in candidate['outputs'])
             and inspection.get('frame_count') == 0 and inspection.get('expected_frame_count') == 3
             and len(inspection.get('frames', [])) == 3
             and all(row.get('present') is False and row.get('sha256') is None for row in inspection['frames'])
             and inspection.get('locked_input_count') == inspection.get('reserved_input_count') == 2
             and len(inspection.get('inputs', [])) == 2
             and all(row.get('locked') is True and row.get('lock_original') == candidate['transaction']
                     for row in inspection.get('inputs', []))
             and probe.get('success') is True and probe.get('native_started') is False
             and probe.get('financial_execution_authorized') is False
             and probe.get('cleanup_errors') == [] and probe.get('clock_thread_stopped') is True
             and sorted(row.get('label') for row in probe.get('owned_stop', [])) == ['inspect-original-alice', 'providers']
             and all(row.get('actual_exit') == 0 and row.get('actual_signal') is None
                     for row in probe.get('owned_stop', []))
             and outcome.get('primary_error') == 'PHASE_FAILED_resume-original-alice'
             and outcome.get('clock_failure') is None
             and 'NAM_S06_PHASE_FAIL class=ORIGINAL_SEND_OBSERVATION_DEADLINE' in
                 (ROOT/'captures/resume-original-alice/stderr').read_text()
             and report.get('outcome') == 'stopped' and report.get('terminal_error') is None
             and report.get('proof_jobs_started') == 1 and report.get('network_jobs_started') == 0,
             'ACTUAL_RETAINED_CANDIDATE_AFTER_CLEAN_OBSERVER_STOP_REQUIRED')
        old_selection = read(ROOT/'original-alice-continuation-selection.json')
        setup_files = selection.get('retained_setup', {})
        ready_files = selection.get('retained_contact_initial', {})
        need(setup_files == old_selection['retained_setup']
             and ready_files == old_selection['retained_contact_initial']
             and all(sha(ROOT/name) == digest for name, digest in {**setup_files, **ready_files}.items())
             and old_metadata.get('clock_origin_sha256') == sha(ROOT/'clock-origin.json')
             and old_metadata.get('funding_origin_sha256') == sha(ROOT/'funding-origin')
             and old_metadata.get('provider_plan_sha256') == sha(ROOT/'provider-plan')
             and (ROOT/'provider-plan').read_bytes() == (ROOT/'provider-setup-plan').read_bytes()
             and not list(ROOT.glob('submitted-*.json'))
             and sorted(path.name for path in ROOT.glob('operation-*.json')) == ['operation-0.json']
             and not (ROOT/'original-alice-candidate-continue-attempt.json').exists()
             and not (ROOT/'protection-later-change-refusal.json').exists(),
             'UNCHANGED_ORIGINAL_AUTHORITY_AND_UNATTEMPTED_CANDIDATE_RELEASE_REQUIRED')
        expected = ['execution-outcome.json'] + [f'execution-outcome-startup-continuation-{n:02}.json'
                    for n in range(1, 4)] + [f'execution-outcome-protection-continuation-{n:02}.json'
                    for n in range(1, 10)] + [prior_outcome.name]
        predecessors = stopped_execution_outcomes(expected)
        stopped_owned_handles(self.run)
        clock = int.from_bytes((ROOT/'clock').read_bytes(), 'big')
        now = 100+int(time.time()-read(ROOT/'clock-origin.json')['unix_seconds'])
        funding = int.from_bytes((ROOT/'funding-origin').read_bytes(), 'big')
        need(clock <= now < funding+read(ROOT/'limits.json')['funded_seconds'],
             'ORIGINAL_MONOTONIC_FUNDED_CLOCK_REQUIRED')
        metadata_path = ROOT/'original-alice-candidate-continuation-01.json'
        result_path = ROOT/'execution-outcome-original-alice-candidate-continuation-01.json'
        need(not metadata_path.exists() and not result_path.exists(), 'ORIGINAL_CANDIDATE_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata_path, {'schema': 'cec-nam-s06-original-alice-candidate-continuation-v1',
             'selection': {'path': str(selection_path), 'sha256': sha(selection_path)},
             'predecessor_outcomes': predecessors,
             'native_directory': str(self.native_directory), 'native_run_id': self.run.manifest['run_id'],
             'native_manifest_sha256': self.run.manifest_hash, 'runtime_sha256': sha(ROOT/'runtime.json'),
             'original_operation_sha256': sha(approval_path), 'original_command': approval['command'],
             'client_request_sha256': approval['request_sha256'], 'original_client_files': old_metadata['original_client_files'],
             'inspection_sha256': sha(inspection_path), 'candidate_sha256': candidate['sha256'],
             'transaction': candidate['transaction'], 'clock_origin_sha256': sha(ROOT/'clock-origin.json'),
             'funding_origin_sha256': sha(ROOT/'funding-origin'), 'retained_clock': clock,
             'provider_plan_sha256': sha(ROOT/'provider-plan'), 'controller_sha256': sha(__file__),
             'command': [os.fsdecode(part) for part in Path('/proc/self/cmdline').read_bytes().split(b'\0') if part],
             'candidate_result_observation_seconds': 480, 'phase_outer_seconds': 600,
             'new_initialization': False, 'alice_new_quote': False, 'alice_new_confirmation': False,
             'alice_new_proof_or_candidate_authorized': False, 'alice_continue_existing_candidate_once': True})
        self.execute(result_path, metadata_path, resume_protection=True, reuse_setup=True,
                     reuse_contacts=True, resume_candidate=True)

    def resume_original_alice_frames(self, selection_path):
        """Continue the exact inspected frames through protection; never create another proof."""
        ordinal = 3 if selection_path.name.endswith('-03.json') else 2
        selection = read(selection_path)
        inspection_path = ROOT/'original-alice-inspection-02.json'
        inspection = read(inspection_path)
        first = read(ROOT/'original-alice-inspection-01.json')
        approval_path = ROOT/'operation-0.json'
        approval = read(approval_path)
        candidate = inspection.get('candidate', {})
        probe_path = ROOT/'original-alice-inspection02-probe-outcome-02.json'
        probe = read(probe_path)
        prior_path = ROOT/f'execution-outcome-original-alice-candidate-continuation-{ordinal-1:02}.json'
        prior = read(prior_path)
        report = read(ROOT/f'send-0-candidate-continuation-{ordinal-1:02}-actor.json')
        need(selection.get('schema') == 'cec-nam-s06-original-alice-candidate-continuation-selection-v1'
             and selection.get('execution_authorized') is True
             and selection.get('continuation_mode') == 'retained_frames_protection_only'
             and selection.get('inspection_path') == str(inspection_path)
             and selection.get('inspection_sha256') == sha(inspection_path)
             and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
             and selection.get('native_manifest_sha256') == self.run.manifest_hash
             and selection.get('original_operation_sha256') == sha(approval_path)
             and selection.get('command') == inspection.get('command') == approval['command'] == first['command']
             and selection.get('transaction') == candidate.get('transaction') == first['candidate']['transaction']
             and selection.get('candidate_sha256') == candidate.get('sha256') == first['candidate']['sha256']
             and selection.get('frames') == inspection.get('frames')
             and selection.get('inspection_probe_outcome') == {'path': str(probe_path), 'sha256': sha(probe_path)}
             and selection.get('prior_outcome') == {'path': str(prior_path), 'sha256': sha(prior_path)},
             'EXACT_INSPECTED_RETAINED_FRAMES_AUTHORIZATION_REQUIRED')
        need(inspection.get('inspection_only') is True and inspection.get('execution_authorized') is False
             and inspection.get('proof_dispatched') is True and inspection.get('hard_stop_no_reproof') is False
             and inspection.get('initial_protection') is False
             and inspection.get('frame_count') == inspection.get('expected_frame_count') == 3
             and len(inspection.get('frames', [])) == 3
             and all(row.get('index') == index and row.get('present') is True
                     and row.get('grammar_valid') is True and isinstance(row.get('sha256'), str)
                     for index, row in enumerate(inspection['frames']))
             and candidate.get('all_output_bindings_valid') is True
             and candidate.get('outputs') == first['candidate']['outputs']
             and candidate.get('local_state', {}).get('state') == 'Pending'
             and inspection.get('locked_input_count') == inspection.get('reserved_input_count') == 2
             and inspection.get('inputs') == first['inputs']
             and all(inspection.get(key) == first.get(key) for key in
                     ['native_command', 'client_request_sha256', 'approved_quote_sha256', 'request_sha256', 'reservation_sha256'])
             and probe.get('success') is True and probe.get('native_started') is False
             and probe.get('financial_execution_authorized') is False
             and probe.get('cleanup_errors') == [] and probe.get('clock_thread_stopped') is True
             and probe.get('clock_failure') is None
             and sorted(row.get('label') for row in probe.get('owned_stop', []))
                 == ['inspect-original-alice-02', 'providers']
             and all(row.get('actual_exit') == 0 and row.get('actual_signal') is None
                     for row in probe.get('owned_stop', []))
             and prior.get('success') is False and prior.get('native_stop') == 'STOPPED'
             and prior.get('cleanup_errors') == [] and prior.get('clock_thread_stopped') is True
             and prior.get('clock_failure') is None
             and prior.get('primary_error') == ('PHASE_FAILED_resume-original-alice-candidate'
                                              + ('-02' if ordinal == 3 else ''))
             and report.get('outcome') == 'stopped'
             and report.get('proof_jobs_started') == 0 and report.get('network_jobs_started') == ordinal-1
             and report.get('terminal_error') is None,
             'VALIDATED_ORIGINAL_FRAMES_AFTER_CLEAN_STOP_REQUIRED')
        original = read(ROOT/'original-alice-continuation-01.json')
        need(all(sha(path) == digest for path, digest in original['original_client_files'].items())
             and original['clock_origin_sha256'] == sha(ROOT/'clock-origin.json')
             and original['funding_origin_sha256'] == sha(ROOT/'funding-origin')
             and original['provider_plan_sha256'] == sha(ROOT/'provider-plan')
             and self.native_directory == ROOT/'native-03'
             and not list(ROOT.glob('submitted-*.json'))
             and not (ROOT/f'original-alice-candidate-continue-attempt-{ordinal:02}.json').exists()
             and (ordinal == 3 or not (ROOT/'protection-later-change-refusal.json').exists()),
             'UNCHANGED_ORIGINAL_INTENT_AND_UNATTEMPTED_FRAME_CONTINUATION_REQUIRED')
        if ordinal == 3:
            refusal_path = ROOT/'protection-later-change-refusal.json'
            refusal = read(refusal_path)
            need(selection.get('retained_refusal_sha256') == sha(refusal_path)
                 and refusal.get('candidate') == candidate['sha256']
                 and refusal.get('command') == inspection['native_command']
                 and refusal.get('withheld_digest') == inspection['frames'][2]['sha256']
                 and refusal.get('refusal') == 'Incomplete' and refusal.get('escape_attempted') is False,
                 'REUSE_ACTUAL_LATER_CHANGE_REFUSAL_WITH_IDENTICAL_FRAME')
        stopped_owned_handles(self.run)
        result_path = ROOT/f'execution-outcome-original-alice-candidate-continuation-{ordinal:02}.json'
        need(not result_path.exists(), 'FRAME_CONTINUATION_ALREADY_ATTEMPTED')
        self.execute(result_path, selection_path, resume_protection=True, reuse_setup=True,
                     reuse_contacts=True, resume_candidate=ordinal)

    def resume_startup(self, corrected_selection=None, predecessors=None, adapter_correction=None):
        """Continue a stopped pre-wallet startup using the same native run."""
        if corrected_selection is None:
            need(not list(ROOT.glob('execution-outcome-startup-continuation-*.json')),
                 'LATER_STARTUP_CONTINUATION_REQUIRES_EXPLICIT_CORRECTION')
        original_path = ROOT/'execution-outcome.json'
        original = read(original_path)
        need(original.get('success') is False and original.get('work_success') is False
             and original.get('primary_error') ==
                 'OWNED_PHASE_TIMEOUT_QUERY_RETAINED_STATE_BEFORE_CONTINUATION'
             and original.get('native_stop') == 'STOPPED'
             and original.get('cleanup_errors') == []
             and original.get('clock_thread_stopped') is True,
             'STOPPED_STARTUP_TIMEOUT_REQUIRED')
        need(not any(os.path.lexists(ROOT/name) for name in ['clock', 'clock-origin.json', 'clock-next', 'setup-result.json'])
             and not list(ROOT.glob('operation-*.json'))
             and not list(ROOT.glob('submitted-*.json')),
             'STARTUP_CONTINUATION_MUST_PRECEDE_WALLET_AND_PAYMENT')
        captures = list((ROOT/'captures').iterdir())
        need(not any(path.name == 'create' or path.name.startswith('create-')
                     for path in captures), 'NO_CREATE_PHASE_BEFORE_STARTUP_CONTINUATION')
        for owner in ['p', 'q', 'r']:
            need(not any(os.path.lexists(ROOT/'w'/owner/name) for name in
                         ['setup-command', 'identity-ready', 'wallet', 'keyring', 'public-pages']),
                 'NO_NATIVE_WALLET_STATE_BEFORE_STARTUP_CONTINUATION')

        # Run.processes authenticates the retained manifest/run identity. Ignore
        # terminal labels here: live /proc identity is the current authority.
        native_records = self.run.processes()
        need(not any(retained_handle_live(record) for record in native_records),
             'RETAINED_NATIVE_HANDLE_STILL_LIVE')
        for folder in captures:
            process_path = folder/'process.json'
            if process_path.is_file():
                need(not retained_handle_live(read(process_path)), 'RETAINED_CAPTURE_HANDLE_STILL_LIVE')

        ordinal = 1
        while True:
            outcome_path = ROOT/f'execution-outcome-startup-continuation-{ordinal:02}.json'
            metadata_path = ROOT/f'startup-continuation-{ordinal:02}.json'
            if not os.path.lexists(outcome_path) and not os.path.lexists(metadata_path):
                break
            ordinal += 1
        save(metadata_path, {
            'schema': 'cec-nam-s06-startup-continuation-v1',
            'corrected_selection': ({'path': str(corrected_selection), 'sha256': sha(corrected_selection)}
                                    if corrected_selection else None),
            'predecessor_outcomes': predecessors,
            'adapter_correction': adapter_correction,
            'original_outcome': original_path.name, 'original_outcome_sha256': sha(original_path),
            'native_directory': str(self.native_directory),
            'native_run_id': self.run.manifest['run_id'],
            'native_manifest_sha256': self.run.manifest_hash,
            'runtime_sha256': sha(ROOT/'runtime.json'),
            'controller': str(Path(__file__).resolve()), 'controller_sha256': sha(__file__),
            'command': [os.fsdecode(part) for part in
                        Path('/proc/self/cmdline').read_bytes().split(b'\0') if part],
            'native_start_outer_timeout_seconds': 900,
            'retained_native_handles_checked': len(native_records),
            'retained_capture_handles_checked': sum((folder/'process.json').is_file()
                                                    for folder in captures),
            'wallet_or_payment_started': False,
            'new_initialization': False,
        })
        self.execute(outcome_path, metadata_path)

    def resume_after_first(self, ordinal=1):
        """Reuse the settled first payment and continue only its receipt and onward journey."""
        need(ROOT == C/'.local/CEC-NAM/S06/run-02', 'EXACT_FRESH_FIXTURE_CONTINUATION_REQUIRED')
        need(ordinal in (1, 2), 'EXPLICIT_RECEIPT_CONTINUATION_REQUIRED')
        previous_path = ROOT/('execution-outcome.json' if ordinal == 1 else
                             'execution-outcome-after-first-receipt-continuation.json')
        previous = read(previous_path)
        actor = read(ROOT/('alice-finish-actor.json' if ordinal == 1 else 'bob-receive-actor.json'))
        checked = read(ROOT/'checks-after-first.json')
        submitted = read(ROOT/'submitted-0.json')
        retained = read(ROOT/'send-0-retained.json')
        operation = read(ROOT/'operation-0.json')
        observations = read(ROOT/'leg-0-node-observations.json')
        sent = read(ROOT/'captures/alice-send/wait.json')
        height = checked.get('authenticated_height')
        expected_failure = 'PHASE_FAILED_alice-finish' if ordinal == 1 else 'PHASE_FAILED_bob-receive'
        actor_scope = (actor.get('outcome') == 'stopped' and actor.get('terminal_error') is None
                       and actor.get('worker_failures') == 0) if ordinal == 1 else (
                       actor.get('outcome') == 'failed' and actor.get('terminal_error') == 'backend'
                       and actor.get('terminal_wallet_error') == 'recovery_guarded'
                       and actor.get('worker_failures') == 1)
        need(previous.get('primary_error') == expected_failure
             and previous.get('success') is False and previous.get('native_stop') == 'STOPPED'
             and previous.get('cleanup_errors') == [] and previous.get('clock_thread_stopped') is True
             and previous.get('clock_failure') is None
             and actor_scope
             and actor.get('proof_jobs_started') == 0 and actor.get('network_jobs_started') == 1
             and checked.get('status') == 'PASS'
             and checked.get('transaction') == submitted.get('transaction') == retained.get('transaction')
             and operation.get('command') == submitted.get('command') == retained.get('command')
             and sent.get('actual_exit') == 0 and sent.get('timed_out') is False
             and isinstance(height, int) and 1 < height <= read(ROOT/'limits.json')['max_native_height']
             and len(observations) == 4
             and all(row.get('status') == 'CHECKPOINTED' and row.get('checkpoint_height') == height-1
                     for row in observations)
             and not (ROOT/'operation-1.json').exists() and not (ROOT/'submitted-1.json').exists(),
             'RETAINED_FIRST_PAYMENT_AND_CLEAN_RECEIPT_OBSERVER_STOP_REQUIRED')
        if ordinal == 2:
            selection = read(ROOT/'current-own-receive-discovery-selection.json')
            prior_readback = read(ROOT/'captures/alice-first-readback/wait.json')
            need(previous.get('native_start_attempted') is False
                 and prior_readback.get('actual_exit') == 0 and prior_readback.get('timed_out') is False
                 and isinstance(self.runtime.get('current_discovery'), dict)
                 and set(self.runtime['current_discovery']) == {'path', 'sha256_hex'}
                 and selection.get('runtime_sha256') == sha(ROOT/'runtime.json')
                 and selection.get('native_manifest_sha256') == self.run.manifest_hash
                 and selection.get('current_discovery') == self.runtime.get('current_discovery')
                 and selection.get('enrolled_provider_unchanged') == self.roles['provider']
                 and all(sha(ROOT/name) == digest for name, digest in selection['retained_first_results'].items())
                 and all(sha(ROOT/name) == digest for name, digest in selection['retained_setup_bindings'].items()),
                 'EXPLICIT_AUTHENTICATED_CURRENT_READER_WITH_ORIGINAL_SETUP_REQUIRED')
        stopped_owned_handles(self.run)
        suffix = '' if ordinal == 1 else '-02'
        metadata = ROOT/f'after-first-receipt-continuation{suffix}.json'
        outcome = ROOT/f'execution-outcome-after-first-receipt-continuation{suffix}.json'
        need(not metadata.exists() and not outcome.exists(), 'RECEIPT_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata, {'schema': 'cec-nam-s06-after-first-receipt-continuation-v1',
             'prior_outcome_sha256': sha(previous_path), 'runtime_sha256': sha(ROOT/'runtime.json'),
             'native_manifest_sha256': self.run.manifest_hash, 'transaction': retained['transaction'],
             'candidate_sha256': retained['candidate_sha256'], 'command': retained['command'],
             'frames_sha256': retained['frames_sha256'], 'authenticated_height': height,
             'first_checks_sha256': sha(ROOT/'checks-after-first.json'),
             'current_discovery': self.runtime.get('current_discovery'),
             'reuse_authenticated_alice_snapshot': ordinal == 2,
             'new_alice_quote_confirmation_proof_submission': False,
             'reuse_completed_reopen_and_refusals': True,
             'native_stopped_during_first_receipts': True})
        self.execute(outcome, metadata, resume_protection=True, reuse_setup=True,
                     reuse_contacts=True, completed_first=height, reuse_alice_readback=ordinal == 2)

    def resume_second(self, ordinal=1):
        """Finish the already accepted zero-fee payment without replacing its proof or inputs."""
        need(ROOT == C/'.local/CEC-NAM/S06/run-02', 'EXACT_SECOND_PAYMENT_FIXTURE_REQUIRED')
        need(ordinal in (1, 2, 3), 'EXPLICIT_SECOND_PAYMENT_CONTINUATION_REQUIRED')
        prior_path = ROOT/('execution-outcome-after-first-receipt-continuation-02.json' if ordinal == 1
                           else 'execution-outcome-second-payment-continuation.json' if ordinal == 2
                           else 'execution-outcome-second-payment-continuation-02.json')
        prior = read(prior_path)
        report_path = ROOT/('send-1-actor.json' if ordinal == 1 else 'bob-send-resume-actor.json')
        report = read(report_path)
        operation = read(ROOT/'operation-1.json')
        received_path = ROOT/'bob-receive-snapshot.json'
        received = read(received_path)
        checked = read(ROOT/'checks-after-receive.json')
        first = read(ROOT/'checks-after-first.json')
        note = received.get('notes', [])
        height = checked.get('authenticated_height')
        selection = read(ROOT/'current-own-receive-discovery-selection.json')
        report_scope = (report.get('outcome') == 'stopped' and report.get('terminal_error') is None
                        and report.get('proof_jobs_started') == 1 and report.get('network_jobs_started') == 2) if ordinal == 1 else (
                        report.get('outcome') == 'failed' and report.get('terminal_error') == 'backend'
                        and report.get('terminal_wallet_error') == 'io'
                        and report.get('proof_jobs_started') == 0 and report.get('network_jobs_started') == 3)
        prior_scope = (prior.get('primary_error') == ('PHASE_FAILED_bob-send' if ordinal == 1
                       else 'PHASE_FAILED_bob-send-resume')) if ordinal < 3 else (
                       prior.get('primary_error') is None and prior.get('native_start_attempted') is False
                       and prior.get('native_stop_action') == 'NOT_RUN_NO_NATIVE_START'
                       and not (ROOT/'bob-continue-attempt-02.json').exists())
        need(prior.get('success') is False and prior_scope
             and prior.get('native_stop') == 'STOPPED' and prior.get('cleanup_errors') == []
             and prior.get('clock_thread_stopped') is True and prior.get('clock_failure') is None
             and report_scope
             and report.get('worker_failures') == 0
             and first.get('status') == checked.get('status') == 'PASS'
             and height == received.get('height') == first.get('authenticated_height')
             and len(note) == 1 and note[0].get('nullifier') == checked.get('actual_imported_nullifier')
             and note[0].get('origin') == first.get('transaction') and note[0].get('index') == 0
             and note[0].get('position') == 8 and note[0].get('asset') == self.runtime['token_hex']
             and note[0].get('amount') == '200' and note[0].get('eligible') is True
             and received.get('balances', {}).get('00'*32, '0') == '0'
             and selection.get('current_discovery') == self.runtime.get('current_discovery')
             and selection.get('enrolled_provider_unchanged') == self.roles['provider']
             and all(sha(ROOT/name) == digest for name, digest in selection['retained_setup_bindings'].items())
             and not (ROOT/f'bob-continue-attempt-{ordinal:02}.json').exists()
             and not (ROOT/'submitted-1.json').exists(),
             'EXACT_ORIGINAL_BOB_PAYMENT_AFTER_CLEAN_OBSERVER_STOP_REQUIRED')
        stopped_owned_handles(self.run)
        client = ROOT/'w/q/client'
        files = [client/f"{operation['local_request_id']}.{kind}.json" for kind in ['request', 'receipt']]
        if ordinal > 1:
            original = read(ROOT/'second-payment-continuation.json')
            need(original.get('original_command') == operation['command']
                 and original.get('client_request_sha256') == operation['request_sha256']
                 and all(sha(path) == digest for path, digest in original['original_client_files'].items()),
                 'UNCHANGED_ORIGINAL_BOB_APPROVAL_AFTER_UNKNOWN_TRANSPORT_REQUIRED')
        if ordinal == 3:
            aborted = read(ROOT/'second-payment-continuation-02.json')
            need(aborted.get('original_operation_sha256') == sha(ROOT/'operation-1.json')
                 and aborted.get('original_command') == operation['command']
                 and aborted.get('client_request_sha256') == operation['request_sha256']
                 and all(sha(path) == digest for path, digest in aborted['original_client_files'].items()),
                 'UNCHANGED_ORIGINAL_AFTER_PRE_NATIVE_STARTUP_STOP_REQUIRED')
        suffix = '' if ordinal == 1 else f'-{ordinal:02}'
        metadata = ROOT/f'second-payment-continuation{suffix}.json'
        outcome = ROOT/f'execution-outcome-second-payment-continuation{suffix}.json'
        need(not metadata.exists() and not outcome.exists(), 'SECOND_PAYMENT_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata, {'schema': 'cec-nam-s06-second-payment-continuation-v1',
             'execution_authorized': True, 'runtime_sha256': sha(ROOT/'runtime.json'),
             'native_manifest_sha256': self.run.manifest_hash,
             'prior_outcome_sha256': sha(prior_path), 'prior_actor_sha256': sha(report_path),
             'original_operation_sha256': sha(ROOT/'operation-1.json'),
             'original_command': operation['command'], 'client_request_sha256': operation['request_sha256'],
             'original_client_files': {str(path): sha(path) for path in files},
             'received_snapshot_sha256': sha(received_path), 'received_nullifier': note[0]['nullifier'],
             'first_history_target': height, 'first_checks_sha256': sha(ROOT/'checks-after-first.json'),
             'receive_checks_sha256': sha(ROOT/'checks-after-receive.json'),
             'new_bob_quote_confirmation_proof_or_replacement': False,
             'lookup_existing_native_result_before_explicit_continue': True,
             'wire_outcome_before_lookup': 'UNKNOWN' if ordinal > 1 else 'NO_SUBMISSION_RECORD'})
        self.execute(outcome, metadata, resume_protection=True, reuse_setup=True, reuse_contacts=True,
                     completed_first=height, completed_receipts=True, resume_bob=ordinal)

    def resume_settled_receipts(self, ordinal=1):
        """Reuse both genuine settlements; finish only authenticated private receipt work."""
        need(ROOT == C/'.local/CEC-NAM/S06/run-02' and ordinal in (1, 2), 'EXACT_SETTLED_FIXTURE_REQUIRED')
        prior_path = ROOT/'execution-outcome-second-payment-continuation-03.json'
        prior = read(prior_path)
        failed = read(ROOT/'bob-finish-actor.json')
        sent = read(ROOT/'bob-send-resume-03-actor.json')
        submitted = read(ROOT/'submitted-1.json')
        retained = read(ROOT/'send-1-retained.json')
        before = read(ROOT/'bob-send-resume-before-03.json')
        after = read(ROOT/'bob-send-resume-after-03.json')
        received = read(ROOT/'checks-after-receive.json')
        observations_path = ROOT/'leg-1-node-observations.json'
        observations = read(observations_path)
        selection = read(ROOT/'current-own-receive-discovery-selection.json')
        need(prior.get('success') is False and prior.get('primary_error') == 'PHASE_FAILED_bob-finish'
             and prior.get('native_stop') == 'STOPPED' and prior.get('cleanup_errors') == []
             and prior.get('clock_thread_stopped') is True and prior.get('clock_failure') is None
             and failed.get('terminal_error') == 'backend' and failed.get('terminal_wallet_error') == 'history'
             and failed.get('proof_jobs_started') == 0 and failed.get('worker_failures') == 0
             and sent.get('outcome') == 'stopped' and sent.get('terminal_error') is None
             and sent.get('proof_jobs_started') == 0 and sent.get('worker_failures') == 0
             and before == after and retained['transaction'] == before['transaction'] == submitted['transaction']
             and retained['candidate_sha256'] == before['candidate_sha256']
             and retained['inputs'] == [received['actual_imported_nullifier']] and retained['fee'] == '0'
             and received.get('status') == 'PASS' and read(ROOT/'checks-after-first.json').get('status') == 'PASS'
             and len(observations) == 4 and all(row.get('status') == 'CHECKPOINTED'
                 and row.get('checkpoint_height') == 72 and row.get('tx_id_hex') == retained['transaction']
                 for row in observations)
             and all((ROOT/'history'/f'{kind}-{height}.json').is_file()
                     for kind in ['block', 'commit'] for height in range(1, 74))
             and all((ROOT/'surfaces'/f'{kind}-1.bin').is_file()
                     for kind in ['payment', 'reservation_certificate', 'publish_vote', 'receipt'])
             and selection['current_discovery'] == self.runtime.get('current_discovery')
             and selection['enrolled_provider_unchanged'] == self.roles['provider']
             and all(sha(ROOT/name) == digest for name, digest in selection['retained_setup_bindings'].items()),
             'BOTH_SETTLED_PAYMENTS_AND_EXACT_RECEIPT_FAILURE_REQUIRED')
        if ordinal == 2:
            preceding_path = ROOT/'execution-outcome-settled-receipt-continuation.json'
            preceding = read(preceding_path)
            stop = read(ROOT/'stop-before-carol-empty-page-repair.json')
            completed = read(ROOT/'bob-finish-snapshot.json')
            completion = read(ROOT/'bob-finish-resume-actor.json')
            need(preceding.get('success') is False and preceding.get('primary_error') is None
                 and preceding.get('native_start_attempted') is False and preceding.get('native_stop') == 'STOPPED'
                 and preceding.get('cleanup_errors') == [] and preceding.get('clock_thread_stopped') is True
                 and preceding.get('clock_failure') is None
                 and stop.get('after_authenticated_bob_change') is True and stop.get('new_financial_action') is False
                 and completed.get('height') == 73 and completed.get('fee_holding') == '7'
                 and completed.get('balances', {}).get(self.runtime['token_hex']) == '100'
                 and completed.get('balances', {}).get('00'*32, '0') == '0'
                 and any(note.get('nullifier') == received['actual_imported_nullifier']
                         and note.get('spent') is True and note.get('locked') is False
                         for note in completed.get('notes', []))
                 and completion.get('outcome') == 'stopped' and completion.get('terminal_error') is None
                 and completion.get('proof_jobs_started') == 0 and completion.get('worker_failures') == 0
                 and not (ROOT/'carol-receive-snapshot.json').exists(),
                 'COMPLETED_BOB_CHANGE_AND_CLEAN_PRE_CAROL_REPAIR_STOP_REQUIRED')
        stopped_owned_handles(self.run)
        suffix = '' if ordinal == 1 else '-02'
        metadata = ROOT/f'settled-receipt-continuation{suffix}.json'
        outcome = ROOT/f'execution-outcome-settled-receipt-continuation{suffix}.json'
        need(not metadata.exists() and not outcome.exists() and not (ROOT/'result.json').exists(),
             'SETTLED_RECEIPT_CONTINUATION_ALREADY_ATTEMPTED')
        save(metadata, {'schema': 'cec-nam-s06-settled-receipt-continuation-v1',
             'runtime_sha256': sha(ROOT/'runtime.json'), 'native_manifest_sha256': self.run.manifest_hash,
             'prior_outcome_sha256': sha(prior_path), 'second_node_observations_sha256': sha(observations_path),
             'transaction': retained['transaction'], 'candidate_sha256': retained['candidate_sha256'],
             'retained_payment_sha256': sha(ROOT/'send-1-retained.json'),
             'original_candidate_pin_sha256': sha(ROOT/'bob-send-resume-after-03.json'),
             'actual_received_nullifier': received['actual_imported_nullifier'],
             'checkpoint_height': 72, 'authenticated_history_height': 73,
             'history_tail': {kind: sha(ROOT/'history'/f'{kind}-73.json') for kind in ['block', 'commit']},
             'new_native_start_quote_confirmation_proof_or_submission': False,
             'reuse_completed_bob_change': ordinal == 2,
             'preceding_receipt_outcome_sha256': sha(preceding_path) if ordinal == 2 else None,
             'completed_bob_change_sha256': sha(ROOT/'bob-finish-snapshot.json') if ordinal == 2 else None})
        self.execute(outcome, metadata, completed_first=19, completed_receipts=True, completed_second=73,
                     completed_bob_change=ordinal == 2)

    def execute(self, outcome_path=None, continuation_metadata=None, resume_protection=False, reuse_setup=False,
                reuse_contacts=False, resume_original=False, resume_candidate=False, completed_first=None,
                reuse_alice_readback=False, completed_receipts=False, resume_bob=False, completed_second=None, completed_bob_change=False):
        if outcome_path is None:
            outcome_path = ROOT/'execution-outcome.json'
        need(not os.path.lexists(outcome_path), 'RETAINED_EXECUTION_REQUIRES_EXPLICIT_CONTINUATION')
        work = False
        error = None
        cleanup = []
        native_stop = None
        native_start_attempted = False
        driver = self.run.binary('driver') if completed_second is None else None
        env = {**os.environ, 'CEC_LAB_REPOSITORY': str(C), 'RAYON_NUM_THREADS': '4'}
        try:
            if completed_second is not None:
                need(completed_first == 19 and completed_receipts and not resume_bob,
                     'SETTLED_RECEIPT_ONLY_ROUTE_REQUIRED')
                self.clock(resume=True)
                self.start_providers()
                if not completed_bob_change:
                    phase(self.capture, self.roles, 'bob-settled-readback', completed_second)
                    prefix = read(ROOT/'bob-settled-readback-snapshot.json')
                    received_nf = read(ROOT/'checks-after-receive.json')['actual_imported_nullifier']
                    need(prefix.get('height') == completed_second and prefix.get('fee_holding') == '7'
                         and any(note.get('nullifier') == received_nf and note.get('spent') is True
                                 and note.get('locked') is True and note.get('eligible') is False
                                 for note in prefix.get('notes', [])),
                         'COMMITTED_SETTLED_HISTORY_AND_UNRELEASED_ORIGINAL_INPUT_REQUIRED')
                    phase(self.capture, self.roles, 'bob-finish-resume', completed_second)
                phase(self.capture, self.roles, 'carol-receive-resume' if completed_bob_change else 'carol-receive', completed_second)
                second = completed_second
            else:
                if completed_receipts:
                    need(completed_first is not None and resume_bob, 'RETAINED_SECOND_PAYMENT_ROUTE_REQUIRED')
                    self.clock(resume=True)
                    self.start_providers()
                elif completed_first is not None:
                    self.clock(resume=True)
                    self.start_providers()
                    if not reuse_alice_readback:
                        phase(self.capture, self.roles, 'alice-first-readback', completed_first)
                    snapshot = read(ROOT/'alice-finish-snapshot.json')
                    retained = read(ROOT/'send-0-retained.json')
                    initial = read(ROOT/'initial-0-snapshot.json')
                    token, cec = self.runtime['token_hex'], '00'*32
                    expected = {**initial['balances'], token: '500', cec: '993'}
                    changes = [row for row in retained['outputs'] if row['role'] == 2]
                    need(len(changes) == 2, 'EXACT_TWO_RETAINED_ALICE_CHANGES_REQUIRED')
                    def complete(snapshot):
                        notes = snapshot.get('notes', [])
                        return (snapshot.get('height') == completed_first
                                and snapshot.get('fee_holding') == '7' and snapshot.get('balances') == expected
                                and all(any(note['origin'] == retained['transaction']
                                            and note['index'] == row['index'] and note['commitment'] == row['commitment']
                                            and note['asset'] == row['asset'] and note['amount'] == row['amount']
                                            and note['eligible'] and not note['locked'] and not note['spent']
                                            for note in notes) for row in changes)
                                and all(any(note['nullifier'] == nf and note['spent'] and not note['locked']
                                            for note in notes) for nf in retained['inputs']))
                    if not complete(snapshot):
                        need(not reuse_alice_readback, 'RETAINED_AUTHENTICATED_ALICE_COMPLETION_CHANGED')
                        phase(self.capture, self.roles, 'alice-finish-resume', completed_first)
                        need(complete(read(ROOT/'alice-finish-resume-snapshot.json')),
                             'ACTUAL_COMPLETE_AUTHENTICATED_ALICE_CHANGES_REQUIRED')
                    phase(self.capture, self.roles, 'bob-receive-resume' if reuse_alice_readback else 'bob-receive', completed_first)
                    phase(self.capture, self.roles, 'checks-after-receive', completed_first)
                elif resume_protection:
                    self.clock(resume=True)
                    self.start_providers()
                    # Retained setup authenticates local history and PNDR services;
                    # finish protection and the saved-kit check before native startup.
                    if resume_original:
                        phase(self.capture, self.roles, 'original-alice-readback')
                    elif reuse_contacts:
                        # Candidate inspection is already authenticated and bound by
                        # the explicit selection; Rust rechecks its current pin before Continue.
                        if not resume_candidate:
                            phase(self.capture, self.roles, 'pre-confirmation')
                    elif reuse_setup:
                        phase(self.capture, self.roles, 'contacts')
                        phase(self.capture, self.roles, 'initial')
                    else:
                        phase(self.capture, self.roles, 'protect')
                native_start_attempted = True
                self.capture.call('native-start', [sys.executable, '-B', driver, 'start', '--run', self.native_directory], env, 900)
                self.until(lambda: min(self.api(index, 'get_health')['height'] for index in range(4)),
                           lambda height: height >= 2, 'NATIVE_INITIAL_HISTORY')
                self.history(2)
                if not resume_protection:
                    self.clock()
                    phase(self.capture, self.roles, 'create')
                    self.start_providers()
                    phase(self.capture, self.roles, 'protect')
                if not reuse_setup:
                    phase(self.capture, self.roles, 'contacts')
                    phase(self.capture, self.roles, 'initial')
                if completed_first is None:
                    first = self.leg(0, 1, resume_original=resume_original, resume_candidate=resume_candidate)
                    phase(self.capture, self.roles, 'checks-after-receive', first)
                else:
                    first = completed_first
                second = self.leg(1, first, resume_bob=resume_bob)
            phase(self.capture, self.roles, 'alice-update', second)
            phase(self.capture, self.roles, 'accounting', second)
            self.capture.call('native-replay', [self.run.binary('generator'), '__replay_identity',
                                               self.native_directory, ROOT/'history', str(second)], env, 180)
            work = True
        except Exception as problem:
            error = str(problem)
            raise
        finally:
            try:
                if native_start_attempted:
                    self.capture.call('native-stop', [sys.executable, '-B', driver, 'stop', '--run', self.native_directory], env, 90)
                # A retained-provider refusal precedes any native launch; the
                # continuation guard already verified the retained run stopped.
                native_stop = 'STOPPED'
            except Exception as problem:
                cleanup.append(str(problem))
            try:
                stopped = self.capture.stop()
            except Exception as problem:
                stopped = None
                cleanup.append(str(problem))
            self.stop_clock.set()
            if self.clock_thread is not None:
                self.clock_thread.join(3)
            save(outcome_path, {'continuation_metadata': str(continuation_metadata) if continuation_metadata else None,
                 'success': work and not cleanup and native_stop == 'STOPPED',
                 'work_success': work, 'primary_error': error, 'native_stop': native_stop,
                 'native_start_attempted': native_start_attempted,
                 'native_stop_action': 'EXECUTED' if native_start_attempted else 'NOT_RUN_NO_NATIVE_START',
                 'owned_stop': stopped, 'cleanup_errors': cleanup,
                 'clock_thread_stopped': self.clock_thread is None or not self.clock_thread.is_alive(),
                 'clock_failure': self.clock_error})


def main():
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'run', 'resume-startup', 'resume-corrected-startup', 'resume-history-capture', 'resume-protection', 'resume-original-alice', 'resume-original-alice-candidate', 'resume-after-first', 'resume-second', 'resume-settled-receipts', 'phase'])
    parser.add_argument('--roles', type=Path, help='exact current compiled role paths for prepare')
    parser.add_argument('--root', type=Path, default=ROOT, help='explicit canonical run-01 or run-02 fixture root')
    parser.add_argument('--protection-selection', type=Path, help='explicit retained coordinator correction selection')
    parser.add_argument('--original-selection', type=Path, help='explicit connected repair of the original accepted Alice command')
    parser.add_argument('--candidate-selection', type=Path, help='explicit single continuation of the inspected original Alice candidate')
    parser.add_argument('--phase', help='explicit retained safe phase, never an automatic resend')
    parser.add_argument('--height', type=int, default=1)
    parser.add_argument('--receipt-continuation', type=int, choices=[1, 2], default=1)
    parser.add_argument('--second-continuation', type=int, choices=[1, 2, 3], default=1)
    parser.add_argument('--settled-receipt-continuation', type=int, choices=[1, 2], default=1)
    args = parser.parse_args()
    need(args.root in [C/'.local/CEC-NAM/S06'/f'run-{n:02}' for n in (1, 2)]
         and args.root.is_absolute() and not args.root.is_symlink(),
         'EXPLICIT_CANONICAL_S06_FIXTURE_ROOT_REQUIRED')
    ROOT = args.root
    if args.action == 'prepare':
        need(args.roles is not None, 'CURRENT_ROLES_REQUIRED')
        prepare(args)
    elif args.action == 'run':
        Journey().execute()
    elif args.action == 'resume-startup':
        Journey().resume_startup()
    elif args.action == 'resume-corrected-startup':
        Journey().resume_corrected_startup()
    elif args.action == 'resume-history-capture':
        Journey().resume_history_capture()
    elif args.action == 'resume-protection':
        Journey().resume_protection(args.protection_selection)
    elif args.action == 'resume-original-alice':
        Journey().resume_original_alice(args.original_selection)
    elif args.action == 'resume-original-alice-candidate':
        Journey().resume_original_alice_candidate(args.candidate_selection)
    elif args.action == 'resume-after-first':
        Journey().resume_after_first(args.receipt_continuation)
    elif args.action == 'resume-second':
        Journey().resume_second(args.second_continuation)
    elif args.action == 'resume-settled-receipts':
        Journey().resume_settled_receipts(args.settled_receipt_continuation)
    else:
        need(args.phase is not None, 'EXPLICIT_PHASE_REQUIRED')
        capture = Capture(ROOT/'captures')
        try:
            phase(capture, read(ROOT/'runtime.json')['roles'], args.phase, args.height)
        finally:
            capture.stop()


if __name__ == '__main__':
    main()
