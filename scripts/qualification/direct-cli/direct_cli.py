#!/usr/bin/env python3
"""One bounded, reviewed fresh-run CLI lifecycle. No initializer or shell API."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time

SCHEMA = 'cec-direct-cli-lifecycle-plan-v1'
FIELDS = set('schema controller_sha256 repository_root source_commit source_tree source_files_sha256 run_dir run_id manifest sentinel initialization_result initialization_record review_adoption images driver_sha256 ready_report stopped_report output_dir vertical limits resources'.split())
SOURCE_REQUIRED = {'scripts/cec-lab', 'scripts/cec-ram-only.py', 'crates/cec-lab/src/main.rs', 'crates/cec-lab/src/lib.rs', 'Cargo.lock'}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, 'DUPLICATE_JSON')
        value[key] = item
    return value


def canonical(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, 'CANONICAL_PATH')
    return path


def raw(path, maximum=8 * 1024**2):
    path = canonical(path)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'REGULAR_FILE_BOUND')
    with path.open('rb') as stream:
        value = stream.read(maximum + 1)
    need(len(value) <= maximum, 'READ_BOUND')
    return value


def digest(path, maximum=1024**3):
    path = canonical(path)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'HASH_FILE_BOUND')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def parsed(path):
    return json.loads(raw(path), object_pairs_hook=unique)


def reference(value):
    need(type(value) is dict and set(value) == {'path', 'sha256'} and re.fullmatch('[0-9a-f]{64}', value['sha256']), 'REFERENCE_SHAPE')
    need(digest(value['path']) == value['sha256'], 'REFERENCE_PIN')
    return Path(value['path'])


def write_new(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def plan_body_sha256(plan):
    body = {key: value for key, value in plan.items() if key != 'review_adoption'}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def identity(pid):
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if fields[0] == 'Z':
            return None
        return {'pid': pid, 'start_ticks': fields[19], 'ppid': int(fields[1]), 'pgid': int(fields[2]), 'executable': str(Path(f'/proc/{pid}/exe').resolve(strict=True))}
    except FileNotFoundError:
        return None


class Enclosure:
    """Only this exclusive service's non-ancestor processes are owned here."""
    def __init__(self):
        group = Path('/proc/self/cgroup').read_text().strip()
        need(group.startswith('0::/') and '\n' not in group and '..' not in Path(group[3:]).parts, 'UNIFIED_CGROUP')
        self.path = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
        need(self.path.name.startswith('cec-ram-') and self.path.name.endswith('.service'), 'DEDICATED_CEC_SERVICE')
        ancestors, pid = set(), os.getpid()
        while pid and pid not in ancestors:
            ancestors.add(pid)
            # Parent membership needs only public stat, not another uid's exe.
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            pid = int(fields[1])
        self.baseline = self.pids()
        need(self.baseline <= ancestors, 'SERVICE_HAS_UNRELATED_PROCESSES')
        # Reap orphaned CLI/daemon descendants without inventing their exit code.
        need(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0, 'SUBREAPER_REQUIRED')
        self.reaped = []
        self.seen = {}
        self.snapshot()

    def pids(self):
        paths = [self.path / 'cgroup.procs', *self.path.glob('**/*/cgroup.procs')]
        need(len(paths) <= 32, 'CGROUP_COUNT_BOUND')
        ids = {int(p) for path in paths for p in path.read_text().split()}
        need(len(ids) <= 256, 'CGROUP_PROCESS_BOUND')
        return ids

    def snapshot(self):
        values = {name: (self.path / name).read_text().strip() for name in ['memory.swap.max', 'memory.swap.current', 'memory.swap.peak']}
        need(set(values.values()) == {'0'}, 'ZERO_SWAP_REQUIRED')
        events = dict(line.split() for line in (self.path / 'memory.swap.events').read_text().splitlines())
        need(all(v == '0' for v in events.values()), 'SWAP_EVENTS')
        live = self.live_owned()
        for info in live:
            pid = info['pid']
            try:
                status = Path(f'/proc/{pid}/status').read_text()
            except FileNotFoundError:
                continue
            need(re.search(r'^VmSwap:\s+0 kB$', status, re.M) is not None or identity(pid) is None, 'PROCESS_SWAP')
        return {'cgroup': str(self.path), 'swap': values, 'swap_events': events, 'live_owned': live}

    def live_owned(self):
        live = []
        for pid in self.pids() - self.baseline:
            info = identity(pid)
            if info:
                self.seen[(pid, info['start_ticks'])] = info
                live.append(info)
        return live

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if not pid:
                return
            self.reaped.append({'pid': pid, 'wait_status': status, 'exit_code': os.waitstatus_to_exitcode(status), 'observed_monotonic_ns': time.monotonic_ns()})

    def signal_owned(self, sig, pgid=None):
        for info in self.live_owned():
            if pgid is not None and info['pgid'] != pgid:
                continue
            try:
                descriptor = os.pidfd_open(info['pid'])
                try:
                    current = identity(info['pid'])
                    if current and current['start_ticks'] == info['start_ticks'] and info['pid'] in self.pids():
                        signal.pidfd_send_signal(descriptor, sig)
                finally:
                    os.close(descriptor)
            except ProcessLookupError:
                pass

    def close_owned(self, seconds=5):
        self.signal_owned(signal.SIGTERM)
        deadline = time.monotonic() + min(2, seconds / 2)
        while self.live_owned() and time.monotonic() < deadline:
            self.reap()
            time.sleep(0.02)
        self.signal_owned(signal.SIGKILL)
        deadline = time.monotonic() + min(3, seconds / 2)
        while self.live_owned() and time.monotonic() < deadline:
            self.reap()
            time.sleep(0.02)
        self.reap()
        try:
            return self.snapshot()
        except (OSError, ValueError) as error:
            return {'cgroup': str(self.path), 'live_owned': self.live_owned(), 'guard_error': str(error)}


def check_bindings(plan):
    root, run = canonical(plan['repository_root']), canonical(plan['run_dir'])
    need(run.is_relative_to(root / '.local') and run != root / '.local', 'RUN_BOUNDARY')
    need(run.stat().st_uid == os.getuid() and stat.S_IMODE(run.stat().st_mode) & 0o077 == 0, 'RUN_OWNER_MODE')
    for value in [plan['manifest'], plan['sentinel'], plan['review_adoption']]:
        reference(value)
    adoption = parsed(Path(plan['review_adoption']['path']))
    need(set(adoption) == {'schema', 'state', 'plan_body_sha256'} and adoption['schema'] == 'cec-direct-cli-run-review-v1' and adoption['state'] == 'APPROVED_FOR_FRESH_CLI_LIFECYCLE' and adoption['plan_body_sha256'] == plan_body_sha256(plan), 'EXACT_REVIEWED_PLAN_BODY')
    need(plan['manifest']['path'] == str(run / 'manifest.json') and plan['sentinel']['path'] == str(run / 'RUN-SENTINEL.json'), 'RUN_PUBLIC_PATHS')
    manifest, sentinel = parsed(run / 'manifest.json'), parsed(run / 'RUN-SENTINEL.json')
    need(manifest['schema'] == 'cec-lab-manifest-v0' and sentinel['schema'] == 'cec-lab-run-v0' and manifest['run_id'] == sentinel['run_id'] == plan['run_id'], 'RUN_IDENTITY')
    need(manifest['canonical_path'] == sentinel['canonical_path'] == str(run) and manifest['sentinel_sha256'] == plan['sentinel']['sha256'] and manifest['mode'] == 'cec' and len(manifest['validators']) == 4, 'ORDINARY_FRESH_N4')
    need(raw(run / 'manifest.sha256', 128).decode().strip() == plan['manifest']['sha256'], 'MANIFEST_SIDECAR')
    need(plan['images'] == manifest['binaries'] and {'generator', 'node', 'wallet', 'engine', 'helper', 'driver', 'engine_guard'} <= set(plan['images']), 'EXACT_MANIFEST_IMAGES')
    for entry in plan['images'].values():
        name = entry['file']
        need(Path(name).parts[:1] == ('bin',) and '..' not in Path(name).parts, 'IMAGE_PATH')
        need(digest(run / name) == entry['sha256'], 'IMAGE_PIN')
    need(plan['images']['generator']['file'] == 'bin/cec-lab' and plan['images']['driver']['file'] == 'bin/cec-lab-driver.py', 'MATCHING_LAUNCHER_DRIVER_PATH')
    need(plan['driver_sha256'] == manifest['driver_sha256'] == plan['images']['driver']['sha256'] == plan['source_files_sha256']['scripts/cec-lab'], 'MATCHING_DRIVER_PIN')
    with (run / 'bin/cec-lab').open('rb') as image:
        need(image.read(4) == b'\x7fELF', 'COMPILED_LAB_IMAGE')
    for name, pin in plan['source_files_sha256'].items():
        need(not Path(name).is_absolute() and '..' not in Path(name).parts and digest(root / name) == pin, 'REVIEWED_SOURCE_PIN')
    need(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() == plan['source_commit'] and subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=root, text=True).strip() == plan['source_tree'], 'CURRENT_SOURCE_IDENTITY')
    return manifest


def load_plan(path, checksum):
    reference({'path': str(path), 'sha256': checksum})
    plan = parsed(path)
    need(type(plan) is dict and set(plan) == FIELDS and plan['schema'] == SCHEMA, 'CLOSED_PLAN_SCHEMA')
    need(plan['controller_sha256'] == digest(Path(__file__).resolve()), 'CONTROLLER_SOURCE_PIN')
    need(re.fullmatch('[0-9a-f]{40}', plan['source_commit']) and re.fullmatch('[0-9a-f]{40}', plan['source_tree']) and re.fullmatch('[0-9a-f]{32}', plan['run_id']), 'PLAN_IDENTITIES')
    need(type(plan['vertical']) is bool and SOURCE_REQUIRED <= set(plan['source_files_sha256']) and len(plan['source_files_sha256']) <= 1024, 'PLAN_SCOPE')
    limits = plan['limits']
    need(set(limits) == {'live_seconds', 'cleanup_seconds', 'stage_seconds', 'output_bytes'}, 'LIMIT_FIELDS')
    need(all(type(v) is int for v in limits.values()) and 1 <= limits['live_seconds'] <= 6000 and 60 <= limits['cleanup_seconds'] <= 900 and 1 <= limits['stage_seconds'] <= 1800 and 1024 <= limits['output_bytes'] <= 1024**2, 'FINITE_LIMITS')
    resources = plan['resources']
    need(set(resources) == {'cpus', 'memory_bytes', 'rayon_threads', 'go_workers'} and set(resources['cpus']) == os.sched_getaffinity(0) and all(type(resources[k]) is int and 1 <= resources[k] <= 4 for k in ['rayon_threads', 'go_workers']), 'RESOURCE_ALLOCATION')
    need(type(resources['memory_bytes']) is int and 1024**3 <= resources['memory_bytes'] <= 64 * 1024**3 and type(resources['cpus']) is list and 1 <= len(resources['cpus']) <= 32 and all(type(cpu) is int and 0 <= cpu <= 1023 for cpu in resources['cpus']) and len(set(resources['cpus'])) == len(resources['cpus']), 'RESOURCE_BOUNDS')
    root = canonical(plan['repository_root'])
    for key in ['ready_report', 'stopped_report', 'output_dir']:
        destination = canonical(plan[key])
        need(destination.is_relative_to(root.parent / 'cec-support/evidence') and not destination.exists() and destination.parent.is_dir(), 'NEW_PUBLIC_OUTPUT')
    paths = [Path(plan[k]) for k in ['ready_report', 'stopped_report', 'output_dir']]
    need(all(a != b and not a.is_relative_to(b) for a in paths for b in paths if a is not b), 'DISTINCT_OUTPUTS')
    manifest = check_bindings(plan)
    if plan['vertical']:
        need('scenario' in manifest['binaries'], 'FROZEN_VERTICAL_DRIVER_REQUIRED')
    init = parsed(reference(plan['initialization_result']))
    record_path = reference(plan['initialization_record'])
    record = parsed(record_path)
    need(init['status'] == 'INITIALIZED' and init['run_id'] == plan['run_id'] and init['run_directory'] == plan['run_dir'], 'ACTUAL_FRESH_INITIALIZATION')
    command = record['command']
    need(record['state'] == 'TERMINAL' and type(record['exit_code']) is int and record['exit_code'] == 0 and record['timed_out'] is False and type(command) is list and command.count('init') == 1 and record['cwd'] == plan['repository_root'], 'TERMINAL_INITIALIZATION_RECORD')
    tail = command[command.index('init') + 1:]
    need(tail.count('--run-dir') == 1 and tail[tail.index('--run-dir') + 1] == plan['run_dir'], 'INITIALIZATION_RUN_ARGV')
    for option, role in [('--generator', 'generator'), ('--node', 'node'), ('--wallet', 'wallet'), ('--engine', 'engine'), ('--helper', 'helper')]:
        need(tail.count(option) == 1 and digest(tail[tail.index(option) + 1]) == plan['images'][role]['sha256'], 'INITIALIZATION_IMAGE_ARGV')
    need(command.index('init') > 0 and digest(command[command.index('init') - 1]) == plan['images']['generator']['sha256'], 'INITIALIZER_IMAGE_PIN')
    log = record_path.with_suffix('.log')
    need(record_path.suffix == '.json' and digest(log) == record['log_sha256'], 'INITIALIZATION_LOG_PIN')
    initialized = []
    for line in raw(log, 16 * 1024**2).splitlines():
        try:
            value = json.loads(line, object_pairs_hook=unique)
        except json.JSONDecodeError:
            continue
        if type(value) is dict and value.get('status') == 'INITIALIZED':
            initialized.append(value)
    need(initialized == [init], 'INITIALIZATION_RESULT_LOG_JOIN')
    processes = parsed(Path(plan['run_dir']) / 'processes.json')
    need(processes['run_id'] == plan['run_id'] and processes['manifest_sha256'] == plan['manifest']['sha256'] and processes['processes'] == [], 'NEW_RUN_NO_PROCESS_HISTORY')
    need(not any((Path(plan['run_dir']) / n).exists() for n in ['last-start.json', 'last-verify.json']), 'UNUSED_FRESH_RUN')
    return plan


class Controller:
    def __init__(self, plan, enclosure, bind=check_bindings):
        self.plan, self.enclosure, self.bind = plan, enclosure, bind
        self.output = Path(plan['output_dir'])
        self.output.mkdir(mode=0o700)
        self.started = time.monotonic()
        self.live_deadline = self.started + plan['limits']['live_seconds']
        self.cleanup_deadline = None
        self.rows, self.original_error, self.cleanup_errors = [], None, []
        self.reports = {}
        self.plan_reference = None
        self.interrupted = False

    def argv(self, command, extra):
        return [str(Path(self.plan['run_dir']) / 'bin/cec-lab'), command, '--run-dir', self.plan['run_dir'], *extra]

    def invoke(self, label, command, extra=(), cleanup=False):
        self.enclosure.snapshot()
        self.bind(self.plan)
        need(cleanup or not self.interrupted, 'CONTROLLER_INTERRUPTED')
        remaining = (self.cleanup_deadline if cleanup else self.live_deadline) - time.monotonic()
        need(remaining > 0, 'PHASE_DEADLINE')
        timeout = min(remaining, self.plan['limits']['stage_seconds'])
        argv = self.argv(command, extra)
        stdout, stderr = self.output / (label + '.stdout'), self.output / (label + '.stderr')
        row = {'label': label, 'command': argv, 'cwd': self.plan['repository_root'], 'started_monotonic_ns': time.monotonic_ns(), 'timeout_seconds': timeout, 'state': 'RUNNING'}
        self.rows.append(row)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'CEC_LAB_REPOSITORY': self.plan['repository_root'], 'RAYON_NUM_THREADS': str(self.plan['resources']['rayon_threads']), 'GOMAXPROCS': str(self.plan['resources']['go_workers'])}
        failure, child, code = None, None, None
        with stdout.open('xb') as out, stderr.open('xb') as err:
            try:
                child = subprocess.Popen(argv, cwd=self.plan['repository_root'], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                row['child_identity'] = identity(child.pid) or {'pid': child.pid, 'exited_before_identity': True}
                deadline, captured = time.monotonic() + timeout, 0
                with selectors.DefaultSelector() as selector:
                    for stream, target in [(child.stdout, out), (child.stderr, err)]:
                        os.set_blocking(stream.fileno(), False)
                        selector.register(stream, selectors.EVENT_READ, target)
                    while child.poll() is None or selector.get_map():
                        self.enclosure.snapshot()
                        if time.monotonic() >= deadline:
                            failure = 'CLI_TIMEOUT'
                        elif self.interrupted and not cleanup:
                            failure = 'CONTROLLER_INTERRUPTED'
                        if failure:
                            break
                        for key, _ in selector.select(0.02):
                            data = os.read(key.fd, 16384)
                            if not data:
                                selector.unregister(key.fileobj)
                            else:
                                remaining_bytes = self.plan['limits']['output_bytes'] - captured
                                key.data.write(data[:remaining_bytes])
                                captured += min(len(data), remaining_bytes)
                                if len(data) > remaining_bytes:
                                    failure = 'CLI_OUTPUT_BOUND'
                if failure:
                    raise ValueError(failure)
            except Exception as error:
                failure = failure or str(error)
            finally:
                if child is not None and (child.poll() is None or failure):
                    self.enclosure.signal_owned(signal.SIGTERM, child.pid)
                    try:
                        child.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        self.enclosure.signal_owned(signal.SIGKILL, child.pid)
                        child.wait(timeout=2)
                if child is not None:
                    code = child.wait()
                    child.stdout.close()
                    child.stderr.close()
        row.update(state='TERMINAL', exit_code=code, failure=failure, ended_monotonic_ns=time.monotonic_ns(), stdout={'path': str(stdout), 'sha256': digest(stdout)}, stderr={'path': str(stderr), 'sha256': digest(stderr)})
        row['duration_seconds'] = (row['ended_monotonic_ns'] - row['started_monotonic_ns']) / 1e9
        write_new(self.output / (label + '.json'), row)
        need(failure is None and code == 0, failure or 'CLI_NONZERO_' + label)
        need(stdout.stat().st_size + stderr.stat().st_size <= self.plan['limits']['output_bytes'], 'CLI_OUTPUT_BOUND')
        value = parsed(stdout)
        need(type(value) is dict, 'CLI_JSON_OBJECT')
        return value

    def status(self, label, ready, cleanup=False):
        value = self.invoke(label, 'status', cleanup=cleanup)
        need(value['schema'] == 'cec-lab-status-v0' and value['run_id'] == self.plan['run_id'] and len(value['nodes']) == 4, 'STATUS_IDENTITY')
        need(value['ready'] is ready and all(set(n['processes']) == {'node', 'engine'} and all(v is ready for v in n['processes'].values()) for n in value['nodes']), 'READY_OR_STOPPED_STATE')
        return value

    def report(self, label, key, ready, cleanup=False):
        value = self.invoke(label, 'report', ('--output', self.plan[key]), cleanup)
        need(value['status'] == 'EXPORTED' and value['private_key_scan'] == 'PASS' and value['output'] == self.plan[key], 'SANITIZED_REPORT')
        summary = parsed(Path(self.plan[key]) / 'report.json')
        need(summary['status'] == 'PASS' and summary['private_key_scan'] == 'PASS' and summary['run_id'] == self.plan['run_id'], 'REPORT_IDENTITY')
        need(digest(Path(self.plan[key]) / 'status.json') == summary['files_sha256']['status.json'], 'REPORT_STATUS_PIN')
        status_value = parsed(Path(self.plan[key]) / 'status.json')
        need(status_value['ready'] is ready and status_value['run_id'] == self.plan['run_id'], 'REPORT_READY_STATE')
        self.reports[key] = {'path': str(Path(self.plan[key]) / 'report.json'), 'sha256': digest(Path(self.plan[key]) / 'report.json'), 'status_sha256': summary['files_sha256']['status.json'], 'ready': ready}

    def run(self):
        owned = False
        try:
            need(self.invoke('doctor', 'doctor')['status'] == 'PASS', 'DOCTOR_FAILED')
            self.status('initial_stopped_status', False)
            owned = True  # A partial start may already have launched children.
            self.invoke('start', 'start')
            self.status('ready_status', True)
            if self.plan['vertical']:
                need(self.invoke('vertical', 'scenario', ('--name', 'vertical'))['status'] == 'PASS', 'VERTICAL_FAILED')
            verified = self.invoke('verify', 'verify')
            need(verified['status'] == 'PASS' and verified['validators'] == 4 and type(verified['height']) is int and 1 <= verified['height'] <= 4096, 'VERIFIED_READY_BASELINE')
            self.report('ready_report', 'ready_report', True)
        except Exception as error:
            self.original_error = {'type': type(error).__name__, 'code': str(error), 'monotonic_ns': time.monotonic_ns()}
        finally:
            self.cleanup_deadline = time.monotonic() + self.plan['limits']['cleanup_seconds']
            if owned:
                for label, action in [('stop', lambda: need(self.invoke('stop', 'stop', cleanup=True)['status'] == 'STOPPED', 'STOP_RESULT')), ('stopped_status', lambda: self.status('stopped_status', False, True)), ('stopped_report', lambda: self.report('stopped_report', 'stopped_report', False, True))]:
                    try:
                        action()
                    except Exception as error:
                        self.cleanup_errors.append({'stage': label, 'type': type(error).__name__, 'code': str(error)})
            leftover = self.enclosure.live_owned()
            if leftover:
                self.cleanup_errors.append({'stage': 'service_closure', 'code': 'FORCED_OWNED_DESCENDANT_CLEANUP', 'processes': leftover})
            closure = self.enclosure.close_owned()
            if closure['live_owned']:
                self.cleanup_errors.append({'stage': 'service_closure', 'code': 'OWNED_PROCESSES_STILL_LIVE'})
            if closure.get('guard_error'):
                self.cleanup_errors.append({'stage': 'service_closure', 'code': closure['guard_error']})
        result = {'schema': 'cec-direct-cli-lifecycle-result-v1', 'status': 'PASS' if self.original_error is None and not self.cleanup_errors else 'FAIL', 'run_id': self.plan['run_id'], 'plan_reference': self.plan_reference, 'controller_sha256': digest(Path(__file__).resolve()), 'original_error': self.original_error, 'cleanup_errors': self.cleanup_errors, 'owned_start_attempted': owned, 'commands': self.rows, 'reports': self.reports, 'closure': closure, 'observed_process_identities': list(self.enclosure.seen.values()), 'reaped_descendants': self.enclosure.reaped, 'duration_seconds': time.monotonic() - self.started, 'gate_promotion': 'NONE', 'external_service_closeout_required': True}
        write_new(self.output / 'RESULT.json', result)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--plan-sha256', required=True)
    args = parser.parse_args()
    enclosure = Enclosure()
    plan = load_plan(args.plan, args.plan_sha256)
    need(int((enclosure.path / 'memory.max').read_text()) == plan['resources']['memory_bytes'], 'EXACT_MEMORY_ALLOCATION')
    controller = Controller(plan, enclosure)
    controller.plan_reference = {'path': str(args.plan), 'sha256': args.plan_sha256}
    def interrupted(_number, _frame):
        controller.interrupted = True
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    result = controller.run()
    print(json.dumps({'status': result['status'], 'result': str(controller.output / 'RESULT.json'), 'sha256': digest(controller.output / 'RESULT.json')}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
