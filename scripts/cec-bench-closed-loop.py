#!/usr/bin/env python3
"""Finite closed-loop native benchmark supervisor for a fresh frozen lab run.

A private workload supplies only existing wallet names, amounts and dependencies.
It is never copied into public results. The Rust driver owns one timing origin;
this supervisor records a separate whole-process resource observation interval.
"""
from __future__ import annotations
import argparse
import contextlib
import functools
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MAX_SECONDS = 1000
MIN_FREE = 100 * 1024**3
EXPECTED_RESOURCES = {
    'checkpoint_interval_ms': 15000, 'proof_workers': 2, 'verification_workers': 1,
    'node_proof_threads': 1, 'collector_workers': 1, 'max_pending': 32,
    'max_per_peer': 4, 'request_timeout_ms': 2000, 'engine_workers': 1,
}
TERMINATION_REQUESTED = None
CLEANUP_DEPTH = 0

class Failure(Exception):
    pass

class Termination(Exception):
    """External shutdown must not be caught as unavailable telemetry."""

def request_termination(number, frame):
    global TERMINATION_REQUESTED
    first = TERMINATION_REQUESTED is None
    TERMINATION_REQUESTED = number
    if first and CLEANUP_DEPTH == 0:
        raise Termination('EXTERNAL_TERMINATION')

def cleanup_guard(function):
    @functools.wraps(function)
    def guarded(*args, **kwargs):
        global CLEANUP_DEPTH
        CLEANUP_DEPTH += 1
        try:
            return function(*args, **kwargs)
        finally:
            CLEANUP_DEPTH -= 1
    return guarded

def require(ok, code):
    if not ok:
        raise Failure(code)

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'DUPLICATE_FIELD')
        result[key] = value
    return result

def read(path, maximum=16 * 1024 * 1024):
    p = Path(path)
    m = p.lstat()
    require(stat.S_ISREG(m.st_mode) and not stat.S_ISLNK(m.st_mode)
            and m.st_uid == os.getuid() and m.st_mode & 0o077 == 0 and m.st_size <= maximum,
            'PRIVATE_BOUNDED_INPUT_REQUIRED')
    return json.loads(p.read_bytes(), object_pairs_hook=pairs)

def load_lab(run):
    helper = ROOT / 'scripts/cec-scenarios.py'
    loader = importlib.machinery.SourceFileLoader('cec_bench_scenario_support', str(helper))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.driver(run)

def proc_snapshot(pid):
    try:
        path = Path('/proc') / str(pid)
        raw = (path / 'stat').read_text()
        fields = raw[raw.rfind(')') + 1:].split()
        status = dict(line.split(':', 1) for line in (path / 'status').read_text().splitlines() if ':' in line)
        try:
            io = dict((key, int(value)) for key, value in (line.split(':', 1) for line in (path / 'io').read_text().splitlines()))
        except PermissionError:
            # Namespace children drop capabilities after entry. Their readable
            # stat/status remain useful even when the kernel denies task IO;
            # exact terminal wait4 and dedicated-cgroup accounting are separate
            # evidence. An unreadable task counter is never an observed zero.
            io = None
        size = lambda key: int(status[key].split()[0]) * 1024 if key in status else None
        return {'pid': pid, 'start_ticks': int(fields[19]), 'cpu_ticks': int(fields[11]) + int(fields[12]),
                'rss_bytes': size('VmRSS'), 'lifetime_hwm_bytes': size('VmHWM'), 'io': io,
                'threads': int(status.get('Threads', '0')), 'state': fields[0]}
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None

def cgroup_snapshot():
    # Only an explicitly named CEC transient service may stand for this whole
    # experiment. Never attribute a shared session/user cgroup to the run.
    relative = Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]
    path = Path('/sys/fs/cgroup') / relative.lstrip('/')
    if not re.fullmatch(r'cec-bench-[a-z0-9-]+\.service', path.name):
        return None
    result = {'unit': path.name, 'scope': 'entire dedicated supervisor service, including setup and warmup'}
    for name in ['cpu.stat', 'memory.peak', 'memory.current', 'memory.events', 'io.stat', 'pids.current']:
        try:
            raw = (path / name).read_text()
            require(len(raw) <= 65536, 'CGROUP_METRIC_BOUND')
            result[name] = raw.strip()
        except FileNotFoundError:
            result[name] = None
    return result

def descendants(pid):
    result = {pid}
    pending = [pid]
    while pending and len(result) <= 256:
        parent = pending.pop()
        try:
            tasks = list((Path('/proc') / str(parent) / 'task').iterdir())
        except FileNotFoundError:
            continue
        for task in tasks:
            try:
                children = [int(p) for p in (task / 'children').read_text().split()]
            except FileNotFoundError:
                continue
            for child in children:
                if child not in result:
                    result.add(child)
                    pending.append(child)
    require(len(result) <= 256, 'OWNED_TASK_BOUND')
    return result

def storage_snapshot(run):
    values = []
    for member in run.manifest['validators']:
        directory = run.path / 'validators' / member['operator_id']
        for role, root in [('cec_database', directory / 'cec-data'), ('native_database', directory / 'comet-home/data')]:
            files = size = allocated = 0
            incomplete = not root.is_dir()
            for path in root.rglob('*'):
                try:
                    m = path.lstat()
                except FileNotFoundError:
                    incomplete = True
                    continue
                require(not stat.S_ISLNK(m.st_mode), 'STORAGE_SYMLINK_REJECTED')
                if stat.S_ISREG(m.st_mode):
                    files += 1
                    require(files <= 100000, 'STORAGE_FILE_BOUND')
                    size += m.st_size
                    allocated += m.st_blocks * 512
            values.append({'operator_id': member['operator_id'], 'role': role, 'files': files,
                           'file_length_bytes': None if incomplete else size,
                           'allocated_bytes': None if incomplete else allocated,
                           'status': 'UNAVAILABLE_DURING_SCAN' if incomplete else 'OBSERVED',
                           'scope': 'file scan, not an atomic database snapshot; final stopped scan is separate'})
    return values

def metrics_snapshot(lab, run):
    result = []
    for member in run.manifest['validators']:
        try:
            records = run.processes()
            owned = [run.latest(records, member['operator_id'], kind) for kind in ['node', 'engine']]
            require(all(r is not None and run.check_process(r) for r in owned), 'METRIC_NODE_NOT_OWNED')
            health = lab.request(member['api_address'], {'operation': 'get_health'}, timeout=2)
            require(health['config_hash_hex'] == run.manifest['config_hash_hex'] and health['ready']
                    and health['profile_id_hex'] == run.manifest['profile_id_hex'], 'METRICS_CONTEXT')
            require(all(run.check_process(r) for r in owned), 'METRIC_NODE_CHANGED')
            token_path = run.path / 'validators' / member['operator_id'] / 'metrics-token'
            lab.private(token_path)
            token = token_path.read_text()
            require(re.fullmatch('[0-9a-f]{64}', token) is not None, 'METRICS_TOKEN_FORMAT')
            value = lab.request(member['api_address'], {'operation': 'get_metrics'}, token=token, timeout=2)
            result.append({'operator_id': member['operator_id'], 'metrics': value, 'health': health})
        except (Failure, OSError, ValueError, KeyError, TypeError, lab.LabError):
            result.append({'operator_id': member['operator_id'], 'metrics': None, 'health': None})
    return result

def child_exited(child):
    # WNOWAIT keeps this direct child's PID allocated until its private session
    # has been checked for orphaned helpers. Popen.poll() would reap too early.
    return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

def session_members(session):
    values = []
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            if path.stat().st_uid != os.getuid():
                continue
            raw = (path / 'stat').read_text()
            fields = raw[raw.rfind(')') + 1:].split()
            if int(fields[3]) == session and fields[0] != 'Z':
                values.append({'pid': int(path.name), 'start_ticks': int(fields[19]),
                               'session': int(fields[3]), 'process_group': int(fields[2])})
        except (FileNotFoundError, ProcessLookupError):
            continue
    require(len(values) <= 256, 'OWNED_SESSION_PROCESS_BOUND')
    return values

def stop_session_member(member):
    try:
        descriptor = os.pidfd_open(member['pid'])
    except ProcessLookupError:
        return
    try:
        current = next((r for r in session_members(member['session']) if r['pid'] == member['pid']), None)
        if current == member:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
    finally:
        os.close(descriptor)

@cleanup_guard
def cleanup_child(child, cleanup):
    # The direct child has not been reaped. Its PID therefore still pins the
    # identity of the private session/group created by Popen, even if the leader
    # has exited. This also makes a group signal safe if /proc sampling fails.
    errors = []
    try:
        members = session_members(child.pid)
    except (OSError, ValueError, Failure) as error:
        members = None
        errors.append(type(error).__name__)
    if members is None or members:
        cleanup['forced_termination'] = True
        cleanup['members_signaled'] = members
        for member in members or []:
            try:
                stop_session_member(member)
            except (OSError, ValueError, Failure) as error:
                errors.append(type(error).__name__)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as error:
            errors.append(type(error).__name__)
    deadline = time.monotonic() + 10
    while True:
        try:
            members = session_members(child.pid)
        except (OSError, ValueError, Failure) as error:
            members = None
            if type(error).__name__ not in errors:
                errors.append(type(error).__name__)
        if members == [] or time.monotonic() >= deadline:
            break
        # Catch an already-owned helper that was forking while termination began.
        for member in members or []:
            try:
                stop_session_member(member)
            except (OSError, ValueError, Failure) as error:
                if type(error).__name__ not in errors:
                    errors.append(type(error).__name__)
        time.sleep(0.02)
    cleanup['live_members_after'] = members
    cleanup['errors'] = errors
    # Never inspect or signal the session ID after this wait reaps its leader.
    child.wait(timeout=10)
    require(members == [], 'DRIVER_SESSION_CLEANUP_UNCONFIRMED')
    require(not errors, 'DRIVER_SESSION_CLEANUP_ERROR')

@contextlib.contextmanager
def owned_child(argv, stdout, stderr):
    cleanup = {'forced_termination': False, 'members_signaled': [], 'live_members_after': None, 'errors': []}
    child = subprocess.Popen(argv, cwd=ROOT, env={**os.environ, 'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '1'},
                             stdout=stdout, stderr=stderr, start_new_session=True)
    # Everything after creation, including the first identity/evidence read,
    # is protected. The unreaped direct-child PID pins the new session identity.
    try:
        child.cec_cleanup = cleanup
        yield child
    finally:
        cleanup_child(child, cleanup)

def command_record(lab, argv, stdout, stderr, timeout):
    with stdout.open('xb') as out, stderr.open('xb') as err:
        completed = subprocess.run(argv, cwd=ROOT, env={**os.environ, 'RAYON_NUM_THREADS': '2', 'GOMAXPROCS': '1'},
                                   stdout=out, stderr=err, timeout=timeout, check=False)
    require(stdout.stat().st_size + stderr.stat().st_size <= 65536, 'SETUP_OUTPUT_BOUND')
    return completed.returncode

def prepare(lab, run, directory, workload, executable):
    require(set(workload) == {'schema', 'actions'} and workload['schema'] == 'cec-closed-loop-workload-v0'
            and isinstance(workload['actions'], list) and 1 <= len(workload['actions']) <= 16, 'WORKLOAD_SCHEMA')
    private = directory / 'private'
    lab.new_directory(private)
    actions = []
    warmup_done = False
    for index, action in enumerate(workload['actions']):
        require(set(action) == {'sample', 'sender', 'recipient', 'amount', 'depends_on'}, 'WORKLOAD_ACTION_SCHEMA')
        require(action['sample'] in ['warmup', 'measured'] and not (warmup_done and action['sample'] == 'warmup'), 'SAMPLE_ORDER')
        warmup_done |= action['sample'] == 'measured'
        require(type(action['amount']) is int and 0 < action['amount'] <= 2**63-1, 'PRIVATE_AMOUNT_BOUND')
        for role in ['sender', 'recipient']:
            require(isinstance(action[role], str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', action[role]), 'WALLET_NAME')
        dep = action['depends_on']
        require(dep is None or type(dep) is int and 0 <= dep < index, 'DEPENDENCY_ORDER')
        sender = run.path / 'wallet-configs' / (action['sender'] + '.json')
        recipient = run.path / 'wallet-configs' / (action['recipient'] + '.json')
        require(all(str(p.relative_to(run.path)) in run.manifest['immutable_files_sha256'] for p in [sender, recipient]), 'UNPINNED_WALLET_CONFIG')
        out, err = private / f'address-{index}.stdout', private / f'address-{index}.stderr'
        code = command_record(lab, [run.binary('wallet'), 'address', '--config', str(recipient)], out, err, 120)
        require(code == 0, 'REQUEST_ADDRESS_FAILED')
        address = read(out, 65536)['address']
        request = private / f'request-{index}.json'
        lab.write_new(request, lab.encoded({'address': address, 'amount': action['amount']}))
        actions.append({'sample': action['sample'], 'sender_config': str(sender), 'recipient_config': str(recipient),
                        'request_file': str(request), 'deadline_seconds': 120, 'depends_on': dep})
    require(warmup_done, 'MEASURED_SAMPLE_REQUIRED')
    plan = {'schema': 'cec-wallet-end-to-end-plan-v1', 'run_directory': str(run.path),
            'run_id': run.manifest['run_id'], 'run_manifest_sha256': run.manifest_hash,
            'output_directory': str(directory / 'driver'), 'poll_interval_ms': 250,
            'max_polls_per_action': 120, 'artifact_timeout_ms': 2000, 'max_exact_retries': 1, 'actions': actions}
    plan_path = private / 'driver-plan.json'
    lab.write_new(plan_path, lab.encoded(plan))
    return plan_path

def supervise(lab, run, directory, executable, plan):
    records = [r for r in run.processes() if run.check_process(r)]
    require(len(records) == 2 * len(run.manifest['validators']), 'EXPECTED_OWNED_PROCESSES')
    start = time.monotonic_ns()
    clock_ticks = os.sysconf('SC_CLK_TCK')
    snapshots = []
    metrics = [{'elapsed_ns': 0, 'nodes': metrics_snapshot(lab, run)}]
    before_storage = storage_snapshot(run)
    private = directory / 'private'
    stdout, stderr = private / 'driver.stdout', private / 'driver.stderr'
    argv = ['/usr/bin/time', '-v', '-o', str(private / 'driver-time.txt'), str(executable), '--plan', str(plan)]
    require(TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
    child = None
    identity = None
    try:
        with stdout.open('xb') as out, stderr.open('xb') as err, owned_child(argv, out, err) as child:
            identity = {'pid': child.pid, 'process_group': child.pid, 'start_ticks': None,
                        'argv': argv, 'timeout_seconds': MAX_SECONDS, 'state': 'STARTING'}
            child_initial = proc_snapshot(child.pid)
            require(child_initial is not None, 'DRIVER_IDENTITY_MISSING')
            identity.update(start_ticks=child_initial['start_ticks'],
                            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                            executable_sha256=sha(executable), state='RUNNING')
            lab.write_new(directory / 'process.json', lab.encoded(identity))
            next_metric = 5_000_000_000
            while True:
                elapsed = time.monotonic_ns() - start
                data = []
                for record in records:
                    require(run.check_process(record), 'OWNED_NODE_EXITED')
                    value = proc_snapshot(record['pid'])
                    require(value is not None and value['start_ticks'] == int(record['start_ticks']), 'OWNED_PROCESS_CHANGED')
                    data.append({'operator_id': record['operator'], 'kind': record['kind'], **value})
                driver = [v for pid in descendants(child.pid) if (v := proc_snapshot(pid)) is not None]
                snapshots.append({'elapsed_ns': elapsed, 'nodes': data, 'driver_processes': driver})
                require(len(snapshots) <= MAX_SECONDS + 8, 'RESOURCE_SAMPLE_BOUND')
                require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= MIN_FREE, 'DISK_RESOURCE_STOP')
                rss = sum(v['rss_bytes'] or 0 for v in data + driver)
                require(rss <= 32 * 1024**3, 'MEMORY_RESOURCE_STOP')
                if elapsed >= next_metric:
                    metrics.append({'elapsed_ns': elapsed, 'nodes': metrics_snapshot(lab, run)})
                    next_metric = elapsed + 5_000_000_000
                # Serial API calls can take time. Test the actual current bound
                # before accepting completion, not the timestamp before calls.
                require(time.monotonic_ns() - start <= MAX_SECONDS * 1_000_000_000, 'WHOLE_DRIVER_TIMEOUT')
                require(stdout.stat().st_size + stderr.stat().st_size <= 16 * 1024 * 1024, 'DRIVER_LOG_BOUND')
                if child_exited(child):
                    require(not session_members(child.pid), 'DRIVER_LEFT_LIVE_HELPERS')
                    break
                time.sleep(1)
    finally:
        # The owned_child context has finished cleanup even if the very first
        # identity/evidence read failed. Retain a terminal record on that path.
        try:
            if child is not None:
                identity.update(state='TERMINAL' if child.returncode is not None else 'CLEANUP_FAILED',
                                exit_code=child.returncode, cleanup=child.cec_cleanup)
                lab.atomic_json(directory / 'process.json', identity)
        finally:
            lab.atomic_json(directory / 'resources.json', {'schema': 'cec-closed-loop-resource-observations-v0',
                'run_id': run.manifest['run_id'], 'scope': 'whole driver including setup/warmup/observation; separate parent monotonic origin',
                'clock_ticks_per_second': clock_ticks, 'nominal_sample_period_seconds': 1, 'process_observations': snapshots,
                'node_metric_observations': metrics, 'storage_before': before_storage,
                'dedicated_cgroup': cgroup_snapshot(),
                'limitations': ['RSS samples are a lower bound on simultaneous peak; per-process high-water marks have lifetime scope.',
                 'Short-lived native observer children can be missed by polling; time(1) CPU includes reaped descendants.',
                 'No physical packet-byte or kernel device-IO attribution is claimed. API metric polling is measured supervisor overhead.']})
    require(TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
    metrics.append({'elapsed_ns': time.monotonic_ns()-start, 'nodes': metrics_snapshot(lab, run)})
    resource = read(directory / 'resources.json')
    resource['node_metric_observations'] = metrics
    resource['storage_after_active'] = storage_snapshot(run)
    lab.atomic_json(directory / 'resources.json', resource)
    return child.returncode

@cleanup_guard
def finalize_run(lab, run, directory, result):
    # Preserve outcome and cleanup independently. A failed pre-cleanup evidence
    # write still must stop the owned run and must not leave a PASS result.
    if TERMINATION_REQUESTED is not None:
        result['status'] = 'FAIL'
        result['failure_code'] = 'EXTERNAL_TERMINATION'
        result['termination_signal'] = TERMINATION_REQUESTED
    elif result['status'] == 'RUNNING':
        result['status'] = 'FAIL'
        result['failure_code'] = 'INTERRUPTED_OR_UNRECORDED_FAILURE'
    try:
        lab.atomic_json(directory / 'result.json', result)
    except (OSError, ValueError, lab.LabError) as error:
        result['status'] = 'FAIL'
        result['evidence_error'] = type(error).__name__
    try:
        result['stopped'] = run.stop()
        require(not any(run.check_process(r) for r in run.processes()), 'OWNED_PROCESSES_REMAIN')
        result['storage_after_stop'] = storage_snapshot(run)
        result['dedicated_cgroup_after'] = cgroup_snapshot()
    except (Failure, lab.LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        result['status'] = 'FAIL'
        result['cleanup_error'] = str(error) if isinstance(error, Failure) else type(error).__name__
    finally:
        if TERMINATION_REQUESTED is not None:
            result['status'] = 'FAIL'
            result['failure_code'] = 'EXTERNAL_TERMINATION'
            result['termination_signal'] = TERMINATION_REQUESTED
        lab.atomic_json(directory / 'result.json', result)

def main():
    signal.signal(signal.SIGTERM, request_termination)
    signal.signal(signal.SIGINT, request_termination)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', required=True, type=Path)
    parser.add_argument('--workload', required=True, type=Path)
    parser.add_argument('--driver', required=True, type=Path)
    parser.add_argument('--driver-sha256', required=True)
    parser.add_argument('--name', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,63}', args.name) is not None, 'BENCHMARK_NAME')
    run_path = args.run_dir.resolve(strict=True)
    require(run_path == args.run_dir.absolute(), 'CANONICAL_RUN_REQUIRED')
    executable = args.driver.resolve(strict=True)
    require(executable.is_relative_to((ROOT / '.local').resolve(strict=True))
            and sha(executable) == args.driver_sha256, 'REVIEWED_DRIVER_IDENTITY')
    workload_path = args.workload.resolve(strict=True)
    require(workload_path.is_relative_to((ROOT / '.local').resolve(strict=True)), 'PRIVATE_WORKLOAD_BOUNDARY')
    workload = read(workload_path, 65536)
    lab = load_lab(run_path)
    run = lab.Run(run_path)
    require(len(run.manifest['validators']) == 4, 'N4_BENCHMARK_REQUIRED')
    require(run.manifest['resources'] == EXPECTED_RESOURCES, 'PREDECLARED_RESOURCE_SETTINGS_REQUIRED')
    require(run.manifest.get('guarded_engine') is not None, 'REVIEWED_NATIVE_GUARD_REQUIRED')
    require(not any(run.check_process(r) for r in run.processes()), 'STOPPED_FRESH_RUN_REQUIRED')
    require(not run.processes(), 'NEVER_STARTED_RUN_REQUIRED')
    require(os.statvfs(run.path).f_bavail * os.statvfs(run.path).f_frsize >= MIN_FREE, 'DISK_RESOURCE_STOP')
    directory = run.path / 'evidence' / ('closed-loop-' + args.name)
    lab.new_directory(directory)
    result = {'schema': 'cec-closed-loop-supervisor-v0', 'status': 'RUNNING', 'run_id': run.manifest['run_id'],
              'mode': run.manifest['mode'], 'manifest_sha256': run.manifest_hash, 'workload_sha256': sha(workload_path),
              'supervisor_sha256': sha(Path(__file__)), 'driver_sha256': sha(executable),
              'timing': 'All payment milestone differences use the Rust driver single Instant; supervisor clocks never mix with it.',
              'resource_budget': {'planned_heavy_workers': 12, 'max_additional_rss_bytes': 32 * 1024**3, 'min_free_bytes': MIN_FREE},
              'validated_resource_settings': run.manifest['resources'],
              'planned_actions': len(workload['actions']), 'warmup_actions': sum(a['sample'] == 'warmup' for a in workload['actions']),
              'measured_actions': sum(a['sample'] == 'measured' for a in workload['actions'])}
    result['dedicated_cgroup_before'] = cgroup_snapshot()
    lab.write_new(directory / 'result.json', lab.encoded(result))
    try:
        with run.lock():
            plan = prepare(lab, run, directory, workload, executable)
        run.start()
        with run.lock():
            status = run.status()
            require(status['ready'], 'NETWORK_NOT_READY')
            require(all(n['health']['reserve_count'] == 0 and n['health']['backlog'] == 0
                        for n in status['nodes']), 'FRESH_LEDGER_REQUIRED')
            result['driver_exit_code'] = supervise(lab, run, directory, executable, plan)
        require(TERMINATION_REQUESTED is None, 'EXTERNAL_TERMINATION')
        result['verified_replay'] = run.verify()
        trace = read(directory / 'driver/trace.json')
        result['driver_state'] = trace['state']
        result['status'] = 'PASS' if result['driver_exit_code'] == 0 and trace['state'] == 'PASS' else 'FAIL'
    except (Failure, Termination, lab.LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        result['status'] = 'FAIL'
        result['failure_code'] = str(error) if isinstance(error, (Failure, Termination)) else type(error).__name__
    finally:
        finalize_run(lab, run, directory, result)

    print(json.dumps({'status': result['status'], 'run_id': result['run_id'], 'result': str(directory / 'result.json')}))
    return 0 if result['status'] == 'PASS' else 1

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Failure, Termination, OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('CEC_CLOSED_LOOP_FAILED_PRIVATE_DETAILS_SUPPRESSED', file=sys.stderr)
        raise SystemExit(1)
