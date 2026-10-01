#!/usr/bin/env python3
"""Run one fresh, source-matched W07 or W08 CEC smoke.

This is the bounded successor to the historical W07 queue runner. It accepts
one case only, consumes that case's create-only attempt immediately before
initialization, and keeps raw command output and runtime evidence under CEC's
ignored .local tree. It never exports or publishes a candidate.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import types

ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'

HERE = Path(__file__).resolve().parent
INPUTS = HERE / 'inputs'
DEFAULT_CHECKOUT = HERE.parents[2]
P = DEFAULT_CHECKOUT.parent
R = DEFAULT_CHECKOUT
S = P / 'cec-support'
BASE = None
PUBLISHER = HERE / 'publish.py'
PRODUCER = HERE / 'build.py'
ADOPTION = None
ADOPTION_SHA256 = None
DESCRIPTOR_RECEIPT = None
PUBLISH_RECEIPT = None
GUARD = None
W07_INIT = INPUTS / 'cec-initializer-plan.json'
W07_WORKLOAD = INPUTS / 'w07-slot-41-workload.json'
W08_INIT = INPUTS / 'w08-initializer-plan.json'
W08_WORKLOAD = INPUTS / 'w08-delayed-publication-workload.json'
ROUTE_PATH = None
ROUTE_SHA256 = None
RUN_NAME = None
RUN_PATH = None
DESTINATION = None
OUTPUT = None
PRIVATE = None
ATTEMPT_DIR = None
ATTEMPT_NUMBER = None
ATTEMPT_LIMIT = 2
ATTEMPT_CEILINGS = {'W07': 6, 'W08': 4}
W07_CLOSEOUT = None
W07_CLOSEOUT_SHA256 = None
EXPECTED_INPUTS = {
    'W07': {
        'queue_sha256': '58ca7856b16c42cb39c57e028f3e6e337bdad7e601e21c40d820d580957403b9',
        'initializer': (W07_INIT, '3c61505cdfe2d152fb1e435a8f60c9ae5cf9f5d3d9e0cda264eb697536616ccd'),
        'workload': (W07_WORKLOAD, 'e35cf0a30142fff16894eb508a3a77433a5cf37a30b8c621287acc90600bcc84'),
    },
    'W08': {
        'initializer': (W08_INIT, '877931660117f89b820f30c67c8ba84bced26cf2ff410f2d024038c4b19a5847'),
        'workload': (W08_WORKLOAD, 'e6baffc77c22fa23412fd40d63099e70b71897fc2e4d09938601fbe1f2083bd3'),
    },
}
ZERO = {'max_bytes': 0, 'current_bytes': 0, 'peak_bytes': 0,
        'events': {'high': 0, 'max': 0, 'fail': 0}}
MAX_PRIVATE_LOG_BYTES = 64 * 1024**2
ACTION_COUNTS = (
    'offers_recorded', 'enqueues_recorded', 'issuer_dequeues_recorded',
    'known_logical_submissions', 'known_http_attempts', 'known_retry_attempts',
    'reserved', 'pc_observed', 'final', 'checkpointed', 'spendable',
    'invalid_evidence', 'locally_rejected', 'timed_out', 'stalled_poll_limit',
    'known_unresolved_submitted',
)
OUTCOMES = ('PASS', 'INVALID_EVIDENCE', 'LOCAL_REJECTED', 'TIMED_OUT', 'POLL_LIMIT')


class Refused(Exception):
    pass


class _RunnerCancelled(Exception):
    pass


class CommandAborted(Refused):
    def __init__(self, code: str, cleanup: dict):
        super().__init__(code)
        self.cleanup = cleanup


def need(ok: bool, code: str) -> None:
    if not ok:
        raise Refused(code)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def open_pinned(path: Path) -> int:
    """Keep missing/unreadable evidence distinct without logging its contents."""
    try:
        need(path.is_absolute() and path.resolve(strict=True) == path, 'PINNED_PATH_CANONICAL')
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError as error:
        raise Refused('PINNED_FILE_MISSING') from error
    except OSError as error:
        raise Refused('PINNED_FILE_OPEN_FAILED') from error


def artifact_store(*, create=True):
    """Execute only the source-pinned helper bytes held by this reader."""
    path = R / 'scripts/cec_artifacts.py'
    need(path.is_absolute() and path.resolve(strict=True) == path, 'ARTIFACT_HELPER_SOURCE_PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and not before.st_mode & 0o022 and 0 < before.st_size <= 1024**2,
             'ARTIFACT_HELPER_SOURCE_METADATA')
        raw = stream.read(1024**2 + 1)
        version = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        need(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
             == version(path.stat(follow_symlinks=False)), 'ARTIFACT_HELPER_SOURCE_CHANGED')
    need(sha(raw) == ARTIFACT_HELPER_SHA256, 'ARTIFACT_HELPER_SOURCE_HASH')
    module = types.ModuleType('cec_native_artifacts')
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module.Store(create=create)


def file_sha(path: Path, maximum: int = 64 * 1024**2, *, image_sha256: str | None = None) -> str:
    fd = open_pinned(path)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and (before.st_nlink == 1 or image_sha256 is not None)
             and 0 < before.st_size <= maximum, 'PINNED_FILE_IDENTITY')
        if before.st_nlink != 1:
            obj = artifact_store(create=False).verify(image_sha256, size=before.st_size)
            need(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o500
                 and os.path.samestat(before, obj.stat(follow_symlinks=False)), 'PINNED_SHARED_IMAGE_BINDING')
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            part = os.read(fd, min(1024 * 1024, remaining))
            need(part, 'PINNED_FILE_TRUNCATED')
            digest.update(part)
            remaining -= len(part)
        after = os.fstat(fd)
        need((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_nlink,
              before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
             (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_nlink,
              after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'PINNED_FILE_CHANGED')
        return digest.hexdigest()
    finally:
        os.close(fd)


def read_bytes(path: Path, expected: str | None = None, maximum: int = 4 * 1024**2) -> bytes:
    fd = open_pinned(path)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
             'PINNED_FILE_IDENTITY')
        chunks = []
        left = maximum + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b''.join(chunks)
        after = os.fstat(fd)
        need(len(raw) == before.st_size and
             (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_nlink,
              before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
             (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_nlink,
              after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'PINNED_FILE_CHANGED')
        need(expected is None or sha(raw) == expected, 'PINNED_FILE_HASH')
        return raw
    finally:
        os.close(fd)


def object_json(raw: bytes) -> dict:
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, 'DUPLICATE_JSON_KEY')
            out[key] = value
        return out
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(Refused('JSON_NUMBER')))
    except (ValueError, UnicodeDecodeError) as error:
        raise Refused('PINNED_JSON_INVALID') from error
    need(type(value) is dict, 'JSON_OBJECT_REQUIRED')
    return value


def read_json(path: Path, expected: str | None = None, maximum: int = 4 * 1024**2) -> dict:
    return object_json(read_bytes(path, expected, maximum))


def encode(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def write_new(path: Path, raw: bytes, mode: int = 0o600) -> None:
    need(not os.path.lexists(path), 'CREATE_ONLY_OUTPUT')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_json(path: Path, value: dict, mode: int = 0o600) -> None:
    write_new(path, encode(value), mode)


def ref(path: Path) -> dict:
    return {'path': str(path), 'sha256': file_sha(path)}


def import_producer(path: Path, expected_sha: str, route_path: Path, route_sha256: str):
    raw = read_bytes(path, expected_sha, 1024 * 1024)
    route_value = read_json(route_path, route_sha256)
    module = types.ModuleType('cec_current_source_build_route')
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    need(module.__file__ == str(path), 'PRODUCER_IDENTITY')
    module.configure(str(R), str(S), str(Path(route_value['stage_evidence_root']).parent),
        route_value['target'], route_value['artifact_root_w07'], route_value['artifact_root'],
        route_value['candidate_root_w07'], route_value['candidate_root'],
        route_path=str(route_path), route_sha256=route_sha256,
        source_review=route_value['source_review']['path'],
        source_review_sha256=route_value['source_review']['sha256'],
        external_manifest=route_value['external_manifest']['path'],
        external_manifest_sha256=route_value['external_manifest']['sha256'],
        guard_candidate=route_value['guard_candidate']['path'],
        guard_candidate_sha256=route_value['guard_candidate']['sha256'],
        cargo=route_value['toolchain']['cargo'])
    route = module.load_route()
    snapshot = module.source_check(route)
    need(type(snapshot) is dict and snapshot.get('commit') == route['source_commit']
         and snapshot.get('tree') == route['source_tree'], 'SOURCE_ROUTE_CHECK')
    return module, route, snapshot, sha(raw)


def parse_wrapper_log(raw: bytes, cpus: str, memory_gib: int, expected_label: str) -> list[dict]:
    rows = []
    for line in raw.splitlines():
        try:
            item = object_json(line)
        except (ValueError, TypeError, Refused):
            continue
        if item.get('schema') == 'cec-zero-swap-command-v1':
            rows.append(item)
    first = list(range(int(cpus.split('-')[0]), int(cpus.split('-')[1]) + 1))
    need(len(rows) == 2 and [row.get('stage') for row in rows] == ['before', 'after'],
         'RAM_WRAPPER_OBSERVATION_COUNT')
    need(all(row.get('swap') == ZERO for row in rows),
         'RAM_WRAPPER_ZERO_SWAP')
    need(rows[0].get('cpus') == first and rows[0].get('memory_max_bytes') == memory_gib * 1024**3
         and type(rows[0].get('unit')) is str
         and re.fullmatch(r'cec-ram-' + re.escape(expected_label) + r'-[0-9a-f]{8}\.service',
                          rows[0]['unit']) is not None,
         'RAM_WRAPPER_BOUNDS')
    need(rows[1].get('exit_code') == 0, 'RAM_WRAPPER_TERMINAL')
    return rows


def sanitized_receipt(output: Path, private_log: Path, command: list[str], timeout: int,
                      started: str, duration: float, exit_code: int, timed_out: bool,
                      cpus: str, memory_gib: int) -> dict:
    raw = read_bytes(private_log, maximum=64 * 1024**2)
    try:
        label = command[command.index('--label') + 1]
    except (ValueError, IndexError):
        raise Refused('RAM_WRAPPER_COMMAND_LABEL') from None
    rows = parse_wrapper_log(raw, cpus, memory_gib, label)
    # The preparer consumes this derivative. It contains only the wrapper's two
    # zero-swap records, never initializer/preparer stdout or private run data.
    projection = b''.join(encode(row) for row in rows)
    record = {'schema': 'cec-current-source-smoke-sanitized-command-v1',
        'state': 'TERMINAL', 'command': command, 'cwd': str(R),
        'started_utc': started, 'timeout_seconds': timeout, 'duration_seconds': duration,
        'exit_code': exit_code, 'timed_out': timed_out,
        'log_sha256': sha(projection), 'sanitized_projection': 'cec-zero-swap-command-v1-lines-only',
        'raw_log_local': str(private_log), 'raw_log_sha256': sha(raw)}
    write_new(output.with_suffix('.log'), projection)
    write_json(output, record)
    return {'path': str(output), 'sha256': file_sha(output)}


def _stop_owned_service(command: list[str]) -> dict:
    unit = next((item.split('=', 1)[1] for item in command
                 if item.startswith('--unit=')), None)
    label = None
    if unit is None and 'scripts/cec-ram-only.py' in command:
        try:
            label = command[command.index('--label') + 1]
        except (ValueError, IndexError):
            raise Refused('OWNED_SERVICE_LABEL_MISSING') from None
        need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,47}', label) is not None,
             'OWNED_SERVICE_LABEL_INVALID')
        try:
            listed = subprocess.run(['systemctl', '--user', 'list-units', '--all', '--type=service',
                '--no-legend', '--plain'], cwd=R, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise Refused('OWNED_SERVICE_LIST_FAILED') from None
        need(listed.returncode == 0, 'OWNED_SERVICE_LIST_FAILED')
        pattern = re.compile(r'cec-ram-' + re.escape(label) + r'-[0-9a-f]{8}\.service')
        matches = [line.split()[0] for line in listed.stdout.decode('ascii', 'ignore').splitlines()
                   if line.split() and pattern.fullmatch(line.split()[0])]
        need(len(matches) <= 1, 'OWNED_SERVICE_AMBIGUOUS')
        if not matches:
            return {'status': 'NOT_FOUND'}
        unit = matches[0]
    if unit is None:
        return {'status': 'NOT_APPLICABLE'}
    safe = (re.fullmatch(r'cec-bench-concurrent-[A-Za-z0-9._-]+\.service', unit)
            or re.fullmatch(r'cec-ram-[a-z0-9-]+\.service', unit))
    need(safe is not None, 'OWNED_SERVICE_UNIT_INVALID')
    try:
        state = subprocess.run(['systemctl', '--user', 'show', '--property=LoadState', '--value', unit], cwd=R,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused('OWNED_SERVICE_READBACK_FAILED') from None
    need(state.returncode == 0, 'OWNED_SERVICE_READBACK_FAILED')
    if state.stdout.strip() == b'not-found':
        return {'status': 'NOT_FOUND', 'unit': unit}
    need(state.stdout.strip() == b'loaded', 'OWNED_SERVICE_READBACK_FAILED')
    try:
        stopped = subprocess.run(['systemctl', '--user', 'stop', unit], cwd=R,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused('OWNED_SERVICE_STOP_FAILED') from None
    need(stopped.returncode == 0, 'OWNED_SERVICE_STOP_FAILED')
    return {'status': 'STOPPED', 'unit': unit}


def _terminate_process_group(child: subprocess.Popen) -> dict:
    result = {'status': 'REAPED'}
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        result = {'status': 'FAILED', 'failure_code': 'PROCESS_GROUP_TERM_FAILED'}
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        result = {'status': 'FAILED', 'failure_code': 'PROCESS_REAP_FAILED'}
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        result = {'status': 'FAILED', 'failure_code': 'PROCESS_GROUP_KILL_FAILED'}
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        result = {'status': 'FAILED', 'failure_code': 'OWNED_PROCESS_REAP_FAILED'}
    except OSError:
        result = {'status': 'FAILED', 'failure_code': 'OWNED_PROCESS_REAP_FAILED'}
    return result


def _stop_owned_service_status(command: list[str]) -> dict:
    try:
        return _stop_owned_service(command)
    except Refused as error:
        return {'status': 'FAILED', 'failure_code': str(error)}
    except (OSError, subprocess.TimeoutExpired):
        return {'status': 'FAILED', 'failure_code': 'OWNED_SERVICE_CLEANUP_FAILED'}


def run_private(label: str, command: list[str], timeout: int,
                log_dir: Path) -> dict:
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}', label) is not None
         and type(timeout) is int and 1 <= timeout <= 1800
         and type(command) is list and command and all(type(item) is str and item for item in command),
         'PRIVATE_COMMAND_CONTRACT')
    need(log_dir.is_dir() and not log_dir.is_symlink()
         and log_dir.resolve(strict=True) == log_dir and log_dir.is_relative_to(R / '.local')
         and stat.S_IMODE(log_dir.stat().st_mode) == 0o700,
         'PRIVATE_LOG_DIRECTORY_REQUIRED')
    log_path = log_dir / (label + '.raw.log')
    need(not os.path.lexists(log_path), 'CREATE_ONLY_RAW_LOG')
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    start = time.monotonic()
    timed_out = False
    output_limit_exceeded = False
    child = None
    process_cleanup = {'status': 'NOT_STARTED'}
    service_cleanup = {'status': 'NOT_APPLICABLE'}
    original_term = signal.getsignal(signal.SIGTERM)

    def cancel_on_term(_signum, _frame):
        raise _RunnerCancelled()

    signal.signal(signal.SIGTERM, cancel_on_term)
    try:
        with log_path.open('xb') as output:
            os.chmod(log_path, 0o600)
            child = subprocess.Popen(command, cwd=R, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, start_new_session=True, bufsize=0)
            written = 0
            deadline = start + timeout
            stream_open = True
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while stream_open and not timed_out and not output_limit_exceeded:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    events = selector.select(min(remaining, 0.25))
                    if not events:
                        continue
                    try:
                        chunk = os.read(child.stdout.fileno(), min(65536,
                            MAX_PRIVATE_LOG_BYTES - written + 1))
                    except InterruptedError:
                        continue
                    if not chunk:
                        selector.unregister(child.stdout)
                        stream_open = False
                        break
                    available = MAX_PRIVATE_LOG_BYTES - written
                    output.write(chunk[:available])
                    written += min(len(chunk), available)
                    if len(chunk) > available:
                        output_limit_exceeded = True
                        break
            if timed_out or output_limit_exceeded:
                process_cleanup = _terminate_process_group(child)
                service_cleanup = _stop_owned_service_status(command)
                exit_code = child.returncode
            else:
                try:
                    exit_code = child.wait(timeout=max(0.001, deadline - time.monotonic()))
                    process_cleanup = {'status': 'REAPED'}
                    service_cleanup = {'status': 'NOT_REQUIRED'}
                except subprocess.TimeoutExpired:
                    timed_out = True
                    process_cleanup = _terminate_process_group(child)
                    service_cleanup = _stop_owned_service_status(command)
                    exit_code = child.returncode
            output.flush()
            os.fsync(output.fileno())
    except (_RunnerCancelled, KeyboardInterrupt):
        if child is not None:
            process_cleanup = _terminate_process_group(child)
            service_cleanup = _stop_owned_service_status(command)
            cleanup = {'process_group': process_cleanup, 'service': service_cleanup}
        else:
            cleanup = {'process_group': {'status': 'NOT_STARTED'},
                       'service': {'status': 'NOT_APPLICABLE'}}
        raise CommandAborted('COMMAND_CANCELLED', cleanup) from None
    except OSError:
        if child is not None:
            process_cleanup = _terminate_process_group(child)
            service_cleanup = _stop_owned_service_status(command)
            cleanup = {'process_group': process_cleanup, 'service': service_cleanup}
        else:
            cleanup = {'process_group': {'status': 'NOT_STARTED'},
                       'service': {'status': 'NOT_APPLICABLE'}}
        raise CommandAborted('COMMAND_START_OR_LOG_FAILED', cleanup) from None
    except BaseException as error:
        if child is not None:
            process_cleanup = _terminate_process_group(child)
            service_cleanup = _stop_owned_service_status(command)
            try:
                error.runner_cleanup = {'process_group': process_cleanup, 'service': service_cleanup}
            except Exception:
                pass
        raise
    finally:
        signal.signal(signal.SIGTERM, original_term)
        if child is not None and child.stdout is not None:
            child.stdout.close()
    return {'exit_code': exit_code, 'timed_out': timed_out,
            'output_limit_exceeded': output_limit_exceeded,
            'owned_service_cleanup': service_cleanup,
            'owned_process_cleanup': process_cleanup,
            'duration_seconds': time.monotonic() - start,
            'started_utc': started, 'raw_log': str(log_path),
            'raw_log_sha256': file_sha(log_path, MAX_PRIVATE_LOG_BYTES)}


def command_passed(outcome: dict) -> bool:
    return (outcome.get('exit_code') == 0 and outcome.get('timed_out') is False
            and outcome.get('output_limit_exceeded') is False)


def combine_native_functional(functional: dict, native_stage: str) -> dict:
    result = dict(functional)
    evidence_status = functional.get('functional_status', 'NOT_ESTABLISHED')
    result['functional_oracle_status'] = evidence_status
    result['native_command_pass'] = native_stage == 'PASS'
    result['functional_status'] = (evidence_status if native_stage == 'PASS'
                                   else 'FAIL_NATIVE_COMMAND')
    return result


def native_smoke_succeeded(native_stage: str, functional_status: str,
                           cleanup_status: str) -> bool:
    return (native_stage == 'PASS' and functional_status == 'PASS_NATIVE_PRE_EXPORT'
            and cleanup_status == 'PASS')


def wrapper(label: str, memory: int, cpus: str) -> list[str]:
    return ['python3', '-B', 'scripts/cec-ram-only.py', '--label', label,
            '--timeout', '600', '--memory-gib', str(memory), '--cpus', cpus, '--']


def validate_input_case(case: str) -> tuple[dict, dict, dict, dict]:
    spec = EXPECTED_INPUTS[case]
    sources = read_json(INPUTS / 'SOURCES.json')
    need(sources.get('schema') == 'cec-native-validation-public-input-sources-v1',
         'PUBLIC_INPUT_SOURCE_SCHEMA')
    rows = sources.get('inputs')
    need(type(rows) is dict and set(rows) == {
        'cec-initializer-plan.json', 'w08-initializer-plan.json', 'w07-slot-41-workload.json',
        'w08-delayed-publication-workload.json'}, 'PUBLIC_INPUT_SOURCE_SET')
    selected_workload = 'w07-slot-41-workload.json' if case == 'W07' else 'w08-delayed-publication-workload.json'
    selected_initializer = 'cec-initializer-plan.json' if case == 'W07' else 'w08-initializer-plan.json'
    for name, path in [(selected_initializer, spec['initializer'][0]), (selected_workload, spec['workload'][0])]:
        raw = read_bytes(path, rows[name].get('sha256'))
        support_rel = Path(rows[name].get('support_path', ''))
        need(not support_rel.is_absolute() and '..' not in support_rel.parts,
             'PUBLIC_INPUT_SOURCE_SCOPE')
        source_path = S / support_rel
        need(source_path.is_relative_to(S) and source_path.resolve(strict=True) == source_path
             and file_sha(source_path) == rows[name].get('support_sha256')
             and raw == read_bytes(source_path, rows[name].get('support_sha256')),
             'PUBLIC_INPUT_SOURCE_JOIN')
    if case == 'W07':
        declaration = rows['w07-slot-41-workload.json'].get('declaration')
        need(declaration == {'queue_path': 'evidence/owner-benchmark-only-20260927/w07-wallet-name-correction-01/QUEUE.json',
             'queue_sha256': spec['queue_sha256'], 'ordinal': 41,
             'campaign_id': 'W07_ALLOWED_VALIDATOR_OUTAGE', 'mode': 'cec',
             'kind': 'real_wallet', 'execution': 'concurrent'}, 'W07_SLOT_41_DECLARATION')
        queue_path = S / declaration['queue_path']
        need(queue_path.is_relative_to(S / 'evidence')
             and queue_path.resolve(strict=True) == queue_path, 'W07_QUEUE_PATH')
        queue = read_json(queue_path, spec['queue_sha256'])
        rows = [row for row in queue.get('rows', []) if row.get('ordinal') == 41]
        need(len(rows) == 1, 'W07_SLOT_41_QUEUE_ROW')
        row = rows[0]
        need(row.get('campaign_id') == 'W07_ALLOWED_VALIDATOR_OUTAGE' and row.get('mode') == 'cec'
             and row.get('kind') == 'real_wallet' and row.get('execution') == 'concurrent',
             'W07_SLOT_41_SCOPE')
        need(row.get('workload') == {'path': str(S / 'evidence/a5-w07-build-plan-bd8b725-astra-20260921/w07-bd8-runtime-candidate/workload.json'),
                                     'sha256': spec['workload'][1]},
             'W07_QUEUE_WORKLOAD')
        need(row.get('authoritative_initializer_plan') ==
             {'path': str(S / 'evidence/owner-benchmark-only-20260927/w07-wallet-name-correction-01/initializer-cec.json'),
              'sha256': spec['initializer'][1]}, 'W07_QUEUE_INITIALIZER')
    init_path, init_sha = spec['initializer']
    workload_path, workload_sha = spec['workload']
    init_source = S / sources['inputs'][selected_initializer]['support_path']
    workload_source = S / sources['inputs'][selected_workload]['support_path']
    need(init_source.is_relative_to(S / 'evidence') and init_source.resolve(strict=True) == init_source
         and workload_source.is_relative_to(S / 'evidence') and workload_source.resolve(strict=True) == workload_source,
         'PUBLIC_INPUT_EVIDENCE_SCOPE')
    init = read_json(init_path, init_sha)
    workload = read_json(workload_path, workload_sha)
    need(init.get('schema') == 'cec-lab-plan-v0' and init.get('mode') == 'cec'
         and init.get('validator_count') == 4 and init.get('fixed_fee_atomic') == '1',
         'CEC_INITIALIZER_CONTRACT')
    collectors = init.get('local', {}).get('collector_workers')
    need(type(collectors) is int and collectors == (3 if case == 'W08' else 1),
         'CEC_INITIALIZER_COLLECTOR_WORKERS')
    aliases = sorted(row.get('name') for row in init.get('wallets', []) if type(row) is dict)
    expected_aliases = [f'{side}{index:02}' for side in ('r', 's') for index in range(7)]
    need(aliases == expected_aliases and len(set(aliases)) == 14, 'CEC_INITIALIZER_WALLETS')
    actions = workload.get('actions')
    need(workload.get('schema') == ('cec-w07-workload-v1' if case == 'W07' else 'cec-w08-workload-v1')
         and type(actions) is list and len(actions) == 7, 'WORKLOAD_SCHEMA_OR_COUNT')
    for index, action in enumerate(actions):
        want = {'sample': 'warmup' if index == 0 else 'measured',
                'sender': f's{index:02}', 'recipient': f'r{index:02}',
                'amount': 40, 'depends_on': None}
        if case == 'W08':
            want['release_delay_ms'] = 0 if index == 0 else 30000
        need(action == want, 'WORKLOAD_ACTION_CONTRACT')
    schedule = workload.get('schedule')
    wanted_schedule = ({'arrival_interval_ms': 5000, 'offered_interval_ms': 30000, 'drain_seconds': 120}
                       if case == 'W07' else
                       {'arrival_interval_ms': 10000, 'offered_interval_ms': 60000, 'drain_seconds': 120})
    need(schedule == wanted_schedule, 'WORKLOAD_SCHEDULE_CONTRACT')
    if case == 'W08':
        need(workload.get('economics') == {'sender_allocation': 100, 'transfer_amount': 40,
             'fee': 1, 'genesis_notes': 7, 'genesis_supply': 700, 'wallets': 14,
             'native_actions_per_payment': 2}, 'W08_ECONOMICS_CONTRACT')
        need(workload.get('release_policy') == {'schema': 'cec-w08-root-release-policy-v1',
             'slot_capacity': 3, 'hold_ms': 30000, 'action_cutoff_seconds': 120,
             'release_order': 'action_index', 'admit_before_acquisition': True,
             'expired_index_advances_order': True, 'retry_preserves_bytes_and_target': True,
             'native_status': 'NOT_READY'}, 'W08_RELEASE_CONTRACT')
    return init, workload, {'path': str(init_source), 'sha256': init_sha}, {
        'path': str(workload_source), 'sha256': workload_sha}


def check_descriptor_receipt(publisher_sha: str) -> dict:
    record = read_json(PUBLISH_RECEIPT)
    exact = ['python3', '-B', 'scripts/cec-ram-only.py', '--label', 'nv-descriptor-freeze',
        '--timeout', '600', '--memory-gib', '4', '--cpus', '20-23', '--',
        'python3', '-I', '-B', str(PUBLISHER), '--checkout', str(R), '--support', str(S),
        '--route', str(ROUTE_PATH), '--route-sha256', ROUTE_SHA256,
        '--adoption', str(ADOPTION), '--adoption-sha256', ADOPTION_SHA256,
        '--output', str(BASE)]
    need(record.get('state') == 'TERMINAL' and record.get('exit_code') == 0
         and record.get('timed_out') is False and record.get('cwd') == str(R)
         and record.get('timeout_seconds') == 660 and record.get('command') == exact,
         'DESCRIPTOR_FREEZE_COMMAND')
    log = read_bytes(PUBLISH_RECEIPT.with_suffix('.log'), record.get('log_sha256'), 32 * 1024**2)
    parse_wrapper_log(log, '20-23', 4, 'nv-descriptor-freeze')
    need(file_sha(PUBLISHER, 1024 * 1024) == publisher_sha, 'PUBLISHER_CHANGED_AFTER_PREFLIGHT')
    return {'receipt': ref(PUBLISH_RECEIPT), 'publisher_sha256': publisher_sha,
            'command_sha256': sha(encode(exact))}


def check_publication(case: str, adoption: dict, adoption_sha: str, route: dict,
                      source_map: dict) -> dict:
    directory = BASE / case.lower()
    publication_path = directory / 'PUBLICATION.json'
    publication = read_json(publication_path)
    need(publication.get('schema') == 'cec-current-source-descriptor-publication-v1'
         and publication.get('state') == 'REVIEWED_DESCRIPTORS_NATIVE_NOT_RUN'
         and publication.get('source_commit') == route['source_commit']
         and publication.get('source_tree') == route['source_tree']
         and publication.get('route') == {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256}
         and publication.get('qualification') == adoption.get('qualification')
         and publication.get('actual_freeze') == adoption.get('actual_freeze')
         and publication.get('adoption') == {'path': str(ADOPTION), 'sha256': adoption_sha}
         and publication.get('native') == 'NOT_RUN' and publication.get('requirements_promoted') == [],
         'PUBLICATION_SOURCE_OR_SCOPE')
    expected_names = {'runtime-build-freeze.json', 'network-build-freeze.json',
                      'concurrent-driver-freeze.json', 'sequential-driver-freeze.json'}
    if case == 'W08':
        expected_names.add('w08-node-build.json')
    descriptors = publication.get('descriptors')
    need(type(descriptors) is dict and set(descriptors) == expected_names, 'PUBLICATION_DESCRIPTOR_ROLES')
    docs = {}
    for name, row in descriptors.items():
        path = directory / name
        need(type(row) is dict and set(row) == {'path', 'sha256', 'bytes'}
             and row['path'] == str(path) and type(row['bytes']) is int, 'PUBLICATION_DESCRIPTOR_REF')
        raw = read_bytes(path, row['sha256'], 8 * 1024**2)
        need(len(raw) == row['bytes'], 'PUBLICATION_DESCRIPTOR_SIZE')
        docs[name] = object_json(raw)
    runtime = docs['runtime-build-freeze.json']
    network = docs['network-build-freeze.json']
    driver = docs['concurrent-driver-freeze.json']
    need(runtime.get('schema') == 'cec-ironwood-smoke-build-freeze-v1'
         and runtime.get('source_commit') == route['source_commit']
         and runtime.get('source_files') == source_map
         and network.get('schema') == 'cec-concurrent-network-freeze-v2'
         and network.get('state') == 'REVIEWED_LOCAL_BUILD'
         and network.get('source_sha256') == source_map
         and driver.get('git_head') == route['source_commit']
         and driver.get('source_sha256') == source_map
         and driver.get('state') == 'COMPONENT_PASS_NATIVE_NOT_RUN', 'DESCRIPTOR_SOURCE_JOIN')
    prep_hash = source_map.get('scripts/cec-namespace-benchmark-prepare.py')
    controller_hash = source_map.get('scripts/ironwood-concurrent-namespace.py')
    need(type(prep_hash) is str and type(controller_hash) is str
         and re.fullmatch(r'[0-9a-f]{64}', prep_hash)
         and re.fullmatch(r'[0-9a-f]{64}', controller_hash), 'SOURCE_RUNTIME_PINS')
    for role, image in network.get('binaries', {}).items():
        need(type(image) is dict and Path(image.get('path', '')).is_absolute()
             and re.fullmatch(r'[0-9a-f]{64}', image.get('sha256', '')), 'NETWORK_IMAGE_DESCRIPTOR')
        path = Path(image['path'])
        need(file_sha(path, 1024**3, image_sha256=image['sha256']) == image['sha256'], 'NETWORK_IMAGE_CONTENT')
    retained = adoption.get('bundles', {}).get(case.lower(), {}).get('retained_images')
    image_roles = {'node', 'wallet', 'generator', 'engine', 'helper', 'engine_guard', 'driver'}
    need(type(retained) is dict and image_roles.issubset(retained)
         and set(network.get('binaries', {})) == image_roles, 'ADOPTED_IMAGE_ROLES')
    for role in image_roles:
        actual, pinned = network['binaries'][role], retained[role]
        need(type(pinned) is dict and actual == {key: pinned[key] for key in ('path', 'sha256')}
             and file_sha(Path(pinned['path']), 1024**3, image_sha256=pinned['sha256']) == pinned['sha256']
             and Path(pinned['path']).stat().st_size == pinned['bytes'], 'ADOPTED_IMAGE_JOIN')
    if case == 'W08':
        node = docs['w08-node-build.json']
        need(node.get('schema') == 'cec-w08-node-test-build-v1'
             and node.get('state') == 'REVIEWED_LOCAL_BUILD'
             and node.get('source_commit') == route['source_commit']
             and node.get('source_sha256') == source_map
             and node.get('binary') == retained['node']
             and {key: node['binary'][key] for key in ('path', 'sha256')} == network['binaries']['node']
             and file_sha(Path(node['binary']['path']), 1024**3, image_sha256=node['binary']['sha256']) == node['binary']['sha256']
             and node.get('test_entry') == 'w08_gate::native_entry', 'W08_INSTRUMENTED_NODE_JOIN')
        production_path = BASE / 'w07/PUBLICATION.json'
        production_publication = read_json(production_path)
        production_ref = production_publication.get('descriptors', {}).get('network-build-freeze.json')
        production_network_path = BASE / 'w07/network-build-freeze.json'
        need(type(production_ref) is dict and production_ref.get('path') == str(production_network_path),
             'W07_PRODUCTION_DESCRIPTOR_REQUIRED')
        production_network = read_json(production_network_path, production_ref.get('sha256'))
        need(production_publication.get('schema') == 'cec-current-source-descriptor-publication-v1'
             and production_publication.get('state') == 'REVIEWED_DESCRIPTORS_NATIVE_NOT_RUN'
             and production_publication.get('adoption') == {'path': str(ADOPTION), 'sha256': adoption_sha}
             and production_publication.get('native') == 'NOT_RUN'
             and production_publication.get('requirements_promoted') == []
             and production_publication.get('source_commit') == route['source_commit']
             and production_publication.get('source_tree') == route['source_tree']
             and production_network.get('source_sha256') == source_map
             and production_network.get('binaries', {}).get('node', {}).get('sha256')
                 == adoption['bundles']['w07']['retained_images']['node']['sha256']
             and production_network.get('binaries', {}).get('node', {}).get('sha256')
                 != network['binaries']['node']['sha256'],
             'W08_PRODUCTION_INSTRUMENTED_NODE_DISTINCTION')
    else:
        need(network['binaries']['node']['sha256'] == runtime['binary_files']['cec-node']['sha256'],
             'W07_PRODUCTION_NODE_JOIN')
    need(runtime.get('public_files') == network.get('profile') == driver.get('profile'),
         'DESCRIPTOR_PROFILE_JOIN')
    return {'directory': str(directory), 'publication': ref(publication_path),
            'runtime': ref(directory / 'runtime-build-freeze.json'),
            'network': ref(directory / 'network-build-freeze.json'),
            'driver': ref(directory / 'concurrent-driver-freeze.json'),
            'w08_node_build': (ref(directory / 'w08-node-build.json') if case == 'W08' else None),
            'source_commit': route['source_commit'],
            'source_tree': route['source_tree'], 'controller_sha256': controller_hash,
            'preparer_sha256': prep_hash, 'network_descriptor': network,
            'driver_descriptor': driver,
            'node_build_descriptor': docs.get('w08-node-build.json')}


def check_actual_freeze(build, route: dict, adoption: dict) -> dict:
    qualification_ref = adoption.get('qualification')
    freeze_ref = adoption.get('actual_freeze')
    need(type(qualification_ref) is dict and type(freeze_ref) is dict
         and Path(qualification_ref.get('path', '')).is_relative_to(S / 'evidence')
         and Path(freeze_ref.get('path', '')).is_relative_to(S / 'evidence'),
         'ACTUAL_FREEZE_REFS')
    qualification_path = Path(qualification_ref['path'])
    qualification = read_json(qualification_path, qualification_ref.get('sha256'))
    need(qualification.get('schema') == 'cec-w07-w08-direct-qualification-v1'
         and qualification.get('route_sha256') == ROUTE_SHA256
         and qualification.get('source_commit') == route['source_commit'],
         'QUALIFICATION_FREEZE_JOIN')
    freeze_path = Path(freeze_ref['path'])
    freeze = read_json(freeze_path, freeze_ref.get('sha256'))
    expected = build.operation_argv('freeze', qualification=qualification_path,
                                    qualification_sha256=qualification_ref['sha256'])
    need(freeze.get('state') == 'TERMINAL' and freeze.get('exit_code') == 0
         and freeze.get('timed_out') is False and freeze.get('cwd') == str(R)
         and freeze.get('timeout_seconds') == 660 and freeze.get('command') == expected,
         'ACTUAL_FREEZE_COMMAND')
    log = read_bytes(freeze_path.with_suffix('.log'), freeze.get('log_sha256'), 32 * 1024**2)
    parse_wrapper_log(log, route['resources']['cpus'], route['resources']['memory_gib'], 'nv-freeze')
    return {'receipt': ref(freeze_path), 'qualification': ref(qualification_path),
            'command_sha256': sha(encode(expected))}


def path_under(path: Path, root: Path, code: str, *, must_exist: bool = False) -> Path:
    need(path.is_absolute() and path.resolve(strict=must_exist) == path
         and path.is_relative_to(root) and '..' not in path.parts, code)
    return path


def validate_artifact_review(review: dict, adoption: dict, route: dict,
                             build, producer_sha: str) -> dict:
    """Require the independent review to name the exact current frozen graph."""
    row = adoption.get('independent_artifact_review')
    need(type(row) is dict and set(row) in ({'path', 'sha256'}, {'path', 'sha256', 'bytes'}),
         'INDEPENDENT_ARTIFACT_REVIEW_REF')
    review_path = Path(row['path'])
    need(review_path.is_absolute() and review_path.is_relative_to(S / 'evidence')
         and review_path.resolve(strict=True) == review_path
         and review_path.parent == ADOPTION.parent, 'INDEPENDENT_ARTIFACT_REVIEW_SCOPE')
    route_ref = {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256}
    producer_ref = adoption.get('producer')
    expected_bundles = {
        name: {'candidate': adoption['bundles'][name]['candidate'],
               'retained_images': adoption['bundles'][name]['retained_images']}
        for name in ('w07', 'w08')}
    need(type(review) is dict and review.get('schema') == 'cec-current-source-artifact-review-v1'
         and review.get('state') == 'ACCEPT'
         and type(review.get('review_result')) is str
         and review['review_result'].startswith('PASS:')
         and review.get('source_commit') == route['source_commit']
         and review.get('source_tree') == route['source_tree']
         and review.get('route') == route_ref
         and review.get('producer') == producer_ref
         and review.get('qualification') == adoption.get('qualification')
         and review.get('actual_freeze') == adoption.get('actual_freeze')
         and review.get('qualification_stage_count') == len(build.STAGES) == 19
         and review.get('qualification_stages') == list(build.STAGES)
         and review.get('bundles') == expected_bundles,
         'INDEPENDENT_ARTIFACT_REVIEW_JOIN')
    if 'bytes' in row:
        need(type(row['bytes']) is int and review_path.stat().st_size == row['bytes'],
             'INDEPENDENT_ARTIFACT_REVIEW_SIZE')
    return {'path': str(review_path), 'sha256': row['sha256']}


def namespace_probe(unshare_path: Path, expected_sha256: str) -> dict:
    """Prove the required user/network namespace helper without touching a run."""
    need(unshare_path.is_absolute() and unshare_path.resolve(strict=True) == unshare_path
         and file_sha(unshare_path) == expected_sha256, 'NAMESPACE_HELPER_IDENTITY')
    try:
        result = subprocess.run([str(unshare_path), '--user', '--net', '--map-current-user',
            '--keep-caps', 'true'], cwd=R, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused('USER_NETWORK_NAMESPACE_UNAVAILABLE') from None
    need(result.returncode == 0, 'USER_NETWORK_NAMESPACE_UNAVAILABLE')
    need(file_sha(unshare_path) == expected_sha256, 'NAMESPACE_HELPER_CHANGED')
    return {'helper_sha256': expected_sha256, 'exit_code': result.returncode, 'timeout_seconds': 15}


def configure_arguments(args) -> None:
    global P, R, S, BASE, ADOPTION, ADOPTION_SHA256, ROUTE_PATH, ROUTE_SHA256
    global RUN_NAME, RUN_PATH, DESTINATION, OUTPUT, PRIVATE
    global ATTEMPT_DIR, ATTEMPT_NUMBER, ATTEMPT_LIMIT, W07_CLOSEOUT, W07_CLOSEOUT_SHA256
    global PUBLISH_RECEIPT, DESCRIPTOR_RECEIPT
    R = Path(args.checkout).resolve(strict=True)
    need(R == DEFAULT_CHECKOUT and (R / 'Cargo.toml').is_file(), 'CHECKOUT_SCRIPT_IDENTITY')
    P = R.parent
    S = Path(args.support).resolve(strict=True)
    need(S.is_dir() and S == P / 'cec-support', 'SUPPORT_PATH')
    BASE = Path(args.descriptors).absolute()
    path_under(BASE, S / 'evidence', 'DESCRIPTOR_OUTPUT_SCOPE')
    ADOPTION = Path(args.adoption).resolve(strict=True)
    ADOPTION_SHA256 = args.adoption_sha256
    ROUTE_PATH = Path(args.route).resolve(strict=True)
    ROUTE_SHA256 = args.route_sha256
    PUBLISH_RECEIPT = Path(args.publish_receipt).resolve(strict=True)
    DESCRIPTOR_RECEIPT = PUBLISH_RECEIPT
    RUN_PATH = Path(args.run).absolute()
    DESTINATION = Path(args.destination).absolute()
    OUTPUT = Path(args.output).absolute()
    PRIVATE = Path(args.private_output).absolute()
    ATTEMPT_DIR = Path(args.attempt_dir).absolute()
    ATTEMPT_NUMBER = args.attempt_number
    ATTEMPT_LIMIT = args.attempt_limit
    W07_CLOSEOUT = Path(args.w07_closeout).resolve(strict=True) if args.w07_closeout else None
    W07_CLOSEOUT_SHA256 = args.w07_closeout_sha256
    RUN_NAME = RUN_PATH.name
    need(re.fullmatch(r'[0-9a-f]{64}', ADOPTION_SHA256 or '') is not None
         and re.fullmatch(r'[0-9a-f]{64}', ROUTE_SHA256 or '') is not None,
         'PINNED_INPUT_DIGEST_REQUIRED')
    path_under(ADOPTION, S / 'evidence', 'ADOPTION_PATH', must_exist=True)
    path_under(ROUTE_PATH, S / 'evidence', 'ROUTE_PATH', must_exist=True)
    path_under(PUBLISH_RECEIPT, S / 'evidence', 'PUBLISH_RECEIPT_PATH', must_exist=True)
    path_under(OUTPUT, S / 'evidence', 'SMOKE_OUTPUT_SCOPE')
    need(ADOPTION.parent == BASE.parent and PUBLISH_RECEIPT.parent == BASE.parent,
         'DESCRIPTOR_CANDIDATE_ROOT_JOIN')
    need(BASE.name == 'descriptors' and ADOPTION.parent.is_relative_to(S / 'evidence'),
         'DESCRIPTOR_OUTPUT_LAYOUT')
    need(OUTPUT.parent.is_relative_to(S / 'evidence') and OUTPUT.parent != BASE
         and not OUTPUT.parent.is_relative_to(BASE), 'SMOKE_OUTPUT_CANDIDATE_SEPARATION')
    need(OUTPUT != BASE and not BASE.is_relative_to(OUTPUT)
         and not OUTPUT.is_relative_to(BASE), 'SMOKE_DESCRIPTOR_OUTPUT_ALIAS')
    need((W07_CLOSEOUT is None) == (W07_CLOSEOUT_SHA256 is None), 'W07_CLOSEOUT_PIN_PAIR')
    if W07_CLOSEOUT is not None:
        need(re.fullmatch(r'[0-9a-f]{64}', W07_CLOSEOUT_SHA256 or '') is not None,
             'W07_CLOSEOUT_DIGEST')
        path_under(W07_CLOSEOUT, S / 'evidence', 'W07_CLOSEOUT_PATH', must_exist=True)
    need(W07_CLOSEOUT is not None or args.case != 'W08', 'W07_CLOSEOUT_REQUIRED')


def validate_attempt_budget(case: str) -> Path:
    need(type(ATTEMPT_LIMIT) is int and 1 <= ATTEMPT_LIMIT <= ATTEMPT_CEILINGS[case],
         'NATIVE_ATTEMPT_LIMIT_INVALID')
    need(type(ATTEMPT_NUMBER) is int and 1 <= ATTEMPT_NUMBER <= ATTEMPT_LIMIT,
         'NATIVE_ATTEMPT_BUDGET_EXHAUSTED')
    need(ATTEMPT_DIR.is_absolute() and ATTEMPT_DIR.is_relative_to(R / '.local')
         and ATTEMPT_DIR.resolve(strict=False) == ATTEMPT_DIR, 'ATTEMPT_DIRECTORY_SCOPE')
    if ATTEMPT_DIR.exists():
        need(ATTEMPT_DIR.is_dir() and not ATTEMPT_DIR.is_symlink()
             and ATTEMPT_DIR.resolve(strict=True) == ATTEMPT_DIR
             and stat.S_IMODE(ATTEMPT_DIR.stat().st_mode) == 0o700,
             'ATTEMPT_DIRECTORY_PRIVATE_REQUIRED')
    else:
        need(ATTEMPT_DIR.parent.is_dir() and ATTEMPT_DIR.parent.resolve(strict=True) == ATTEMPT_DIR.parent
             and not ATTEMPT_DIR.parent.is_symlink(), 'ATTEMPT_DIRECTORY_PARENT_REQUIRED')
    seen = []
    for path in ATTEMPT_DIR.glob(case + '-attempt-*.json'):
        need(path.resolve(strict=True) == path and not path.is_symlink(), 'ATTEMPT_MARKER_IDENTITY')
        marker = read_json(path)
        need(marker.get('schema') == 'cec-native-validation-attempt-marker-v1'
             and marker.get('case') == case and marker.get('attempt_consumed_before_initialization') is True,
             'ATTEMPT_MARKER_SCHEMA')
        number = marker.get('attempt_number')
        need(type(number) is int and 1 <= number <= ATTEMPT_LIMIT
             and path.name == f'{case}-attempt-{number}.json', 'ATTEMPT_MARKER_NUMBER')
        # Historical markers predate configurable limits and retain their two slots.
        # Changing a candidate or a CLI value must not expand a consumed task budget.
        need(type(marker.get('attempt_limit', 2)) is int
             and marker.get('attempt_limit', 2) == ATTEMPT_LIMIT,
             'NATIVE_ATTEMPT_LIMIT_CHANGED')
        seen.append(number)
    need(len(seen) <= ATTEMPT_LIMIT and len(set(seen)) == len(seen),
         'NATIVE_ATTEMPT_BUDGET_EXHAUSTED')
    need(ATTEMPT_NUMBER not in seen, 'NATIVE_ATTEMPT_SLOT_CONSUMED')
    need(sorted(seen) == list(range(1, ATTEMPT_NUMBER)), 'NATIVE_ATTEMPT_SEQUENCE')
    return ATTEMPT_DIR / f'{case}-attempt-{ATTEMPT_NUMBER}.json'


def validate_w07_closeout(route: dict, w07_publication: dict) -> dict:
    need(W07_CLOSEOUT is not None and re.fullmatch(r'[0-9a-f]{64}', W07_CLOSEOUT_SHA256 or '') is not None,
         'W07_CLOSEOUT_REQUIRED')
    closeout = read_json(W07_CLOSEOUT, W07_CLOSEOUT_SHA256)
    need(closeout.get('schema') == 'cec-native-validation-smoke-closeout-v1'
         and closeout.get('case') == 'W07' and closeout.get('state') == 'PASS'
         and closeout.get('functional_status') == 'PASS'
         and closeout.get('collection_status') == 'PASS'
         and closeout.get('replay_status') == 'PASS'
         and closeout.get('export_status') == 'PASS'
         and closeout.get('physical_cleanup_status') == 'PASS',
         'W07_COMPLETE_CLOSEOUT_REQUIRED')
    need(closeout.get('source_commit') == route['source_commit']
         and closeout.get('source_tree') == route['source_tree']
         and closeout.get('route') == {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256}
         and closeout.get('publication') == w07_publication,
         'W07_CLOSEOUT_CANDIDATE_JOIN')
    details = closeout.get('evidence')
    required = {'functional', 'collection', 'replay', 'export', 'physical_cleanup'}
    need(type(details) is dict and set(details) == required, 'W07_CLOSEOUT_EVIDENCE_SET')
    documents = {}
    for name, row in details.items():
        need(type(row) is dict and set(row) in ({'path', 'sha256'}, {'path', 'sha256', 'bytes'}),
             'W07_CLOSEOUT_EVIDENCE_REF')
        path = Path(row['path'])
        need(path.is_absolute() and (path.is_relative_to(R / '.local') or
             path.is_relative_to(S / 'evidence')), 'W07_CLOSEOUT_EVIDENCE_SCOPE')
        raw = read_bytes(path, row['sha256'], 32 * 1024**2)
        if 'bytes' in row:
            need(len(raw) == row['bytes'], 'W07_CLOSEOUT_EVIDENCE_SIZE')
        documents[name] = object_json(raw)
    validate_w07_closeout_evidence(closeout, route, w07_publication, documents)
    return closeout


def same_reference(left, right) -> bool:
    return (type(left) is dict and type(right) is dict
            and all(left.get(key) == right.get(key) and type(left.get(key)) is str
                    for key in ('path', 'sha256')))


def validate_w07_privacy_provenance(privacy, route, manifest, signed, group, aggregate_path):
    """Check the scanner's source/image identity and complete public result fields."""
    def digest(value):
        return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None

    scanner = privacy.get('wallet_scanner', {})
    descriptor_ref = scanner.get('descriptor', {})
    need(type(descriptor_ref) is dict and type(descriptor_ref.get('path')) is str
         and digest(descriptor_ref.get('sha256'))
         and descriptor_ref['sha256'] == scanner.get('descriptor_sha256')
         and Path(descriptor_ref['path']).is_relative_to(S / 'evidence'),
         'W07_CLOSEOUT_SCANNER_REFERENCE')
    raw = read_bytes(Path(descriptor_ref['path']), descriptor_ref['sha256'])
    need(descriptor_ref.get('bytes') == len(raw), 'W07_CLOSEOUT_SCANNER_REFERENCE')
    descriptor = object_json(raw)
    entry = 'privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan'
    source_files = ('crates/cec-wallet/src/privacy_scan_tests.rs', 'scripts/cec-dev.py')
    sources = route.get('source_sha256', {})
    need(descriptor.get('schema') == 'cec-native-validation-wallet-scanner-freeze-v1'
         and descriptor.get('status') == 'QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN'
         and all(descriptor.get(key) == route[key] for key in
                 ('source_commit', 'source_tree', 'source_map_sha256'))
         and descriptor.get('route') == {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256}
         and all(digest(sources.get(name)) for name in source_files)
         and descriptor.get('source_sha256') == {name: sources[name] for name in source_files}
         and descriptor.get('qualification_graph') == {
             'schema': 'cec-w07-w08-combined-qualification-v1',
             'stage_count': 19, 'scanner_is_graph_stage': False}
         and scanner.get('scan_entry') == entry
         and scanner.get('bounded_runner_source_sha256') == sources['scripts/cec-dev.py']
         and type(scanner.get('cargo_fresh')) is bool
         and descriptor.get('cargo', {}).get('fresh') is scanner['cargo_fresh'],
         'W07_CLOSEOUT_SCANNER_SOURCE')
    image = descriptor.get('image', {})
    need(type(image.get('path')) is str
         and Path(image['path']).is_relative_to(R / '.local/native-validation-wallet-scanners')
         and digest(image.get('sha256')) and image['sha256'] == scanner.get('image_sha256')
         and type(image.get('bytes')) is int and image['bytes'] > 0,
         'W07_CLOSEOUT_SCANNER_IMAGE')
    image_path = Path(image['path'])
    need(file_sha(image_path, 1024**3, image_sha256=image['sha256']) == image['sha256']
         and image_path.stat().st_size == image['bytes'], 'W07_CLOSEOUT_SCANNER_IMAGE')
    test_evidence = descriptor.get('test_evidence', {})
    tests = test_evidence.get('public_test_result', {})
    expected_runner = {'path': str(R / 'scripts/cec-dev.py'),
        'sha256': sources['scripts/cec-dev.py'], 'entrypoint': 'bounded_command',
        'record_schema': 'cec-dev-bounded-command-record-v1'}
    need(test_evidence.get('scanner_entry') == entry
         and test_evidence.get('scanner_entry_state') == 'IGNORED_NOT_RUN'
         and test_evidence.get('runner') == expected_runner
         and test_evidence.get('result') == 'PASS' and test_evidence.get('exit_code') == 0
         and test_evidence.get('timed_out_or_interrupted') is False
         and test_evidence.get('output_limit_exceeded') is False
         and type(tests.get('passed')) is int and tests['passed'] > 0
         and tests.get('failed') == 0 and type(tests.get('ignored')) is int and tests['ignored'] >= 1,
         'W07_CLOSEOUT_SCANNER_QUALIFICATION')
    hashes = ('core_report_sha256', 'candidate_manifest_sha256', 'candidate_identity_sha256',
              'combined_export_report_sha256')
    group_hashes = ('plan_sha256', 'result_sha256', 'command_record_sha256', 'command_log_sha256')
    result = group.get('scanner_result', {})
    history = signed.get('verified_history_files_sha256')
    need(all(digest(privacy.get(key)) for key in hashes)
         and all(digest(group.get(key)) for key in group_hashes)
         and type(group.get('result_bytes')) is int and group['result_bytes'] > 0
         and type(group.get('command_log_bytes')) is int and group['command_log_bytes'] > 0
         and type(result.get('scanned_files')) is int and result['scanned_files'] > 0
         and type(result.get('scanned_bytes')) is int and result['scanned_bytes'] > 0
         and result.get('matched') is False and result.get('history_kind') == 'native_signed_history'
         and result.get('verified_height') == signed['height']
         and type(history) is dict and history
         and all(type(name) is str and name.startswith('verified-history/') and digest(value)
                 for name, value in history.items())
         and digest(history.get('verified-history/result.json'))
         and signed.get('verified_history_file_count') == len(history)
         and result['scanned_files'] >= len(history)
         and signed.get('verified_history_map_sha256') == sha(
             (json.dumps(history, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()),
         'W07_CLOSEOUT_SCANNER_RESULT')
    operators = [row.get('operator_id') for row in manifest.get('validators', [])]
    need(len(operators) == 4 and len(set(operators)) == 4
         and all(type(name) is str and re.fullmatch(r'v[0-9]{3}', name) for name in operators)
         and 1 <= signed['height'] <= 4096, 'W07_CLOSEOUT_SCANNER_HISTORY')
    required_history = {'verified-history/result.json'}
    for operator in operators:
        required_history.add(f'verified-history/{operator}-observer.log')
        for height in range(1, signed['height'] + 1):
            required_history.update(f'verified-history/{operator}/{kind}-{height}.json'
                                    for kind in ('block', 'commit'))
    need(required_history <= set(history), 'W07_CLOSEOUT_SCANNER_HISTORY')
    # Read the actual bounded command and Rust result retained beside the public
    # aggregate. No wallet state is opened and the ignored scan is never rerun.
    directory = aggregate_path.parent
    run = Path(manifest['canonical_path'])
    plan_ref = group.get('plan', {})
    need(type(plan_ref) is dict and type(plan_ref.get('path')) is str
         and plan_ref.get('sha256') == group['plan_sha256']
         and Path(plan_ref['path']).is_relative_to(run / 'evidence'),
         'W07_CLOSEOUT_SCANNER_PLAN')
    plan_raw = read_bytes(Path(plan_ref['path']), plan_ref['sha256'])
    need(len(plan_raw) == plan_ref.get('bytes'), 'W07_CLOSEOUT_SCANNER_PLAN')
    plan = object_json(plan_raw)
    roster = read_json(run / 'generated-public.json',
        manifest['immutable_files_sha256']['generated-public.json']).get('wallet_names')
    need(type(roster) is list and len(roster) == 14
         and all(type(name) is str for name in roster)
         and set(roster) == {f'{role}{index:02}' for role in ('s', 'r') for index in range(7)},
         'W07_CLOSEOUT_SCANNER_PLAN')
    export_dir = Path(plan.get('export_directory', ''))
    need(export_dir.is_absolute() and export_dir.parent == S / 'evidence/lab' / privacy['run_id']
         and plan.get('schema') == 'cec-wallet-privacy-scan-plan-v1'
         and plan.get('run_directory') == str(run)
         and plan.get('run_manifest_sha256') == privacy['run_manifest_sha256']
         and plan.get('export_report_sha256') == privacy['combined_export_report_sha256']
         and plan.get('history') == {'kind': 'signed', 'height': signed['height'],
             'directory': str(export_dir / 'verified-history/v000')}
         and plan.get('output_file') == str(directory / 'all.json')
         and plan.get('wallets') == [{'wallet_directory': str(run / 'wallets' / name),
             'keyring_directory': str(run / 'keyrings' / name)} for name in roster],
         'W07_CLOSEOUT_SCANNER_PLAN')
    read_bytes(export_dir / 'report.json', privacy['combined_export_report_sha256'], 16 * 1024**2)
    raw_result = read_bytes(directory / 'all.json', group['result_sha256'])
    need(len(raw_result) == group['result_bytes'], 'W07_CLOSEOUT_SCANNER_RESULT')
    result_document = object_json(raw_result)
    export_path = HERE / 'export.py'
    need(digest(sources.get('scripts/qualification/native-validation/export.py')),
         'W07_CLOSEOUT_SCANNER_SOURCE')
    export_source = read_bytes(export_path, sources['scripts/qualification/native-validation/export.py'])
    validator = types.ModuleType('cec_smoke_privacy_validator')
    validator.__file__ = str(export_path)
    exec(compile(export_source, str(export_path), 'exec'), validator.__dict__)
    need(validator.scan_result_valid(result_document, run_id=privacy['run_id'],
         report_sha256=privacy['combined_export_report_sha256'], height=signed['height'],
         scanned_files=result['scanned_files'], scanned_bytes=result['scanned_bytes'], wallet_count=14),
         'W07_CLOSEOUT_SCANNER_RESULT')
    command_path = directory / 'wallet-scan-command-all.json'
    log_path = directory / 'wallet-scan-command-all.log'
    command = read_json(command_path, group['command_record_sha256'])
    need(command.get('command') == [image['path'], '--ignored', '--exact', entry, '--test-threads=1']
         and command.get('cwd') == str(R) and command.get('timeout_seconds') == 600
         and command.get('result') == 'PASS' and command.get('exit_code') == 0
         and command.get('timed_out_or_interrupted') is False
         and command.get('output_limit_exceeded') is False
         and command.get('output_limit_bytes') == 64 * 1024**2
         and command.get('log') == str(log_path)
         and file_sha(log_path) == group['command_log_sha256']
         and log_path.stat().st_size == group['command_log_bytes'],
         'W07_CLOSEOUT_SCANNER_COMMAND')


def validate_w07_closeout_evidence(closeout, route, publication_ref, documents):
    """Join actual producer results, rather than treating hashes as PASS evidence."""
    refs = closeout['evidence']
    functional, native = documents['functional'], documents['collection']
    source = functional.get('source', {})
    need(functional.get('schema') == 'cec-current-source-native-smoke-result-v1'
         and functional.get('case') == 'W07'
         and functional.get('stage_status') == {'initializer': 'PASS', 'preparation': 'PASS', 'native': 'PASS'}
         and functional.get('functional_status') == 'PASS_NATIVE_PRE_EXPORT'
         and functional.get('collection_status') == 'PASS', 'W07_CLOSEOUT_FUNCTIONAL_RESULT')
    need(source.get('commit') == route['source_commit'] and source.get('tree') == route['source_tree']
         and source.get('source_map_sha256') == route['source_map_sha256']
         and source.get('operational_map_sha256') == route['source_map_sha256']
         and source.get('route') == closeout['route'], 'W07_CLOSEOUT_FUNCTIONAL_SOURCE')
    run_id, name = functional.get('run_id'), functional.get('run_name')
    need(type(run_id) is str and re.fullmatch('[0-9a-f]{32}', run_id)
         and type(name) is str and re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name)
         and closeout.get('run_id') == run_id and closeout.get('run_name') == name,
         'W07_CLOSEOUT_RUN_IDENTITY')
    run = R / '.local/runs' / name
    directory = run / 'evidence' / ('concurrent-' + name)
    need(functional.get('private_run') == str(run)
         and refs['collection']['path'] == str(directory / 'result.json')
         and same_reference(functional.get('functional', {}).get('native_result'), refs['collection'])
         and same_reference(refs['replay'], refs['collection']), 'W07_CLOSEOUT_NATIVE_REFERENCE')
    publication = read_json(Path(publication_ref['path']), publication_ref['sha256'])
    descriptors = functional.get('descriptors', {})
    need(same_reference(descriptors.get('publication'), publication_ref)
         and all(same_reference(descriptors.get(role), publication.get('descriptors', {}).get(filename))
                 for role, filename in (('driver', 'concurrent-driver-freeze.json'),
                                        ('network', 'network-build-freeze.json'),
                                        ('runtime', 'runtime-build-freeze.json'))),
         'W07_CLOSEOUT_ARTIFACT_REFERENCE')
    network = read_json(Path(descriptors['network']['path']), descriptors['network']['sha256'])
    context = {'case': 'W07', 'run': run, 'run_name': name, 'route': route,
               'descriptor': {'network_descriptor': network},
               'workload': read_json(W07_WORKLOAD, EXPECTED_INPUTS['W07']['workload'][1])}
    manifest, manifest_sha = check_initialized_run(context)
    need(manifest_sha == functional.get('manifest_sha256') and manifest.get('run_id') == run_id
         and native.get('schema') == 'cec-concurrent-supervisor-v1'
         and native.get('status') == 'PASS' and native.get('run_id') == run_id
         and native.get('manifest_sha256') == manifest_sha
         and native.get('lifecycle_task_io', {}).get('complete') is True
         and native.get('cleanup_failure_codes') == [], 'W07_CLOSEOUT_COLLECTION_RESULT')
    recalculated = combine_native_functional(inspect_functional_evidence(
        context, native, Path(refs['collection']['path']), manifest, manifest_sha), 'PASS')
    need(recalculated == functional.get('functional')
         and recalculated['functional_status'] == 'PASS_NATIVE_PRE_EXPORT',
         'W07_CLOSEOUT_FUNCTIONAL_RECHECK')
    stopped = read_json(directory / 'closeout.json')
    need(stopped.get('schema') == 'cec-concurrent-closeout-v1' and stopped.get('status') == 'PASS'
         and stopped.get('supervisor_result_status') == 'PASS' and stopped.get('run_id') == run_id
         and stopped.get('result_sha256') == refs['collection']['sha256']
         and stopped.get('lifecycle_accounting_complete') is True
         and stopped.get('resource_accounting_disposition') == 'MATCHING_LIFECYCLE_ACCOUNTING'
         and stopped.get('cgroup_io_mode') == native.get('cgroup_io_mode'),
         'W07_CLOSEOUT_STOPPED_RESULT')
    replay = native['verified_replay']
    privacy = documents['export']
    need(privacy.get('schema') == 'cec-native-validation-wallet-privacy-export-v1'
         and privacy.get('status') == 'PASS' and privacy.get('run_id') == run_id
         and privacy.get('run_manifest_sha256') == manifest_sha and privacy.get('mode') == 'cec'
         and privacy.get('source_commit') == route['source_commit']
         and privacy.get('source_tree') == route['source_tree']
         and privacy.get('source_map_sha256') == route['source_map_sha256']
         and privacy.get('route_sha256') == ROUTE_SHA256
         and privacy.get('driver_freeze_sha256') == descriptors['driver']['sha256']
         and privacy.get('network_freeze_sha256') == descriptors['network']['sha256'],
         'W07_CLOSEOUT_EXPORT_SOURCE_JOIN')
    signed = privacy.get('signed_replay', {})
    scans = privacy.get('wallet_derived_scan', {})
    groups = scans.get('groups')
    need(privacy.get('nonwallet_scan') == {'status': 'PASS', 'private_key_scan': 'PASS',
             'wallet_derived_scan_at_combine': 'NOT_RUN_FOR_THIS_EXPORT'}
         and privacy.get('wallet_histories_unchanged') is True
         and privacy.get('private_values_exported') is False
         and signed.get('status') == 'PASS' and signed.get('validators') == 4
         and signed.get('verification') == 'VERIFIED_SIGNED_FULL_REPLAY'
         and signed.get('height') == replay.get('height')
         and type(signed.get('height')) is int and signed['height'] >= 1
         and scans.get('status') == 'PASS' and scans.get('required_group_sizes') == [14]
         and type(groups) is list and len(groups) == 1
         and groups[0].get('group') == 'all' and groups[0].get('wallet_count') == 14
         and groups[0].get('status') == 'PASS' and groups[0].get('exit_code') == 0
         and groups[0].get('timed_out_or_interrupted') is False
         and groups[0].get('output_limit_exceeded') is False
         and groups[0].get('scanner_result', {}).get('wallet_histories_unchanged') is True,
         'W07_CLOSEOUT_EXPORT_PRIVACY_RESULT')
    validate_w07_privacy_provenance(privacy, route, manifest, signed, groups[0],
                                  Path(refs['export']['path']))
    physical = documents['physical_cleanup']
    checks = physical.get('checks', {})
    required_checks = {'full_launch_terminal_census_join', 'current_identities_absent',
        'original_census_closed', 'cleanup_rows_complete', 'waited_children_terminal',
        'wait4_census_complete', 'remaining_direct_children_empty', 'no_unexpected_adopted_children',
        'native_daemons_zero_exit_joined', 'barrier_peer_zero_exit_joined', 'forwarders_closed',
        'namespace_fds_closed', 'namespace_lease_released', 'native_stopped_history_preserved',
        'daemon_handles_terminal', 'all_three_services_closed', 'exact_cgroup_absent',
        'zero_swap_before_after'}
    need(physical.get('schema') == 'cec-native-validation-physical-cleanup-v1'
         and physical.get('case') == 'W07' and physical.get('status') == 'PASS'
         and physical.get('source_commit') == route['source_commit'] and physical.get('run_name') == name
         and same_reference(physical.get('runner_result'), refs['functional'])
         and same_reference(physical.get('native_result'), refs['collection'])
         and same_reference(physical.get('readback_source'), {
             'path': str(R / 'scripts/qualification/native-validation/physical.py'),
             'sha256': route.get('source_sha256', {}).get('scripts/qualification/native-validation/physical.py')})
         and physical.get('signing_history_preserved') is True
         and physical.get('lifecycle_accounting_complete') is True
         and all(checks.get(key) is True for key in required_checks),
         'W07_CLOSEOUT_PHYSICAL_RESULT')


def preflight(case: str) -> dict:
    need(Path.cwd() == R, 'CEC_WORKING_DIRECTORY')
    need(all(path.is_absolute() and path.resolve(strict=True) == path
         for path in (R, S, HERE, INPUTS, BASE, ADOPTION, ROUTE_PATH, PUBLISH_RECEIPT)),
         'CANONICAL_REPOSITORY_PATHS')
    init, workload, init_ref, workload_ref = validate_input_case(case)
    adoption_sha = file_sha(ADOPTION)
    need(adoption_sha == ADOPTION_SHA256, 'ADOPTION_HASH')
    adoption = read_json(ADOPTION, ADOPTION_SHA256)
    producer_ref = adoption.get('producer')
    need(type(producer_ref) is dict and producer_ref.get('path') == str(PRODUCER)
         and re.fullmatch(r'[0-9a-f]{64}', producer_ref.get('sha256', '')) is not None,
         'FINAL_PRODUCER_PATH')
    build, route, source_snapshot, producer_sha = import_producer(
        PRODUCER, producer_ref['sha256'], ROUTE_PATH, ROUTE_SHA256)
    need(producer_ref == build.ref(PRODUCER) and producer_ref.get('sha256') == producer_sha
         and route['source_sha256'].get('scripts/qualification/native-validation/build.py') == producer_sha,
         'PRODUCER_SOURCE_MAP_JOIN')
    need(adoption.get('schema') == 'cec-current-source-artifact-adoption-v1'
         and adoption.get('state') == 'APPROVED_BUILD_FOR_TWO_FRESH_SMOKES'
         and adoption.get('native') == 'NOT_RUN' and adoption.get('requirements_promoted') == []
         and adoption.get('source_commit') == route['source_commit']
         and adoption.get('source_tree') == route['source_tree']
         and adoption.get('route') == {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256},
         'ADOPTION_ROUTE_JOIN')
    source_map = route['operational_source_sha256']
    need(type(source_map) is dict and source_snapshot.get('operational_map_sha256')
         == sha(build.encoded(source_map)), 'SOURCE_MAP_JOIN')
    need(type(adoption.get('independent_artifact_review')) is dict,
         'INDEPENDENT_ARTIFACT_REVIEW_REF')
    review_row = adoption['independent_artifact_review']
    review_path = Path(review_row.get('path', ''))
    need(review_path.is_absolute() and review_path.is_relative_to(S / 'evidence')
         and review_path.resolve(strict=True) == review_path
         and review_path.parent == ADOPTION.parent, 'INDEPENDENT_ARTIFACT_REVIEW_SCOPE')
    review_value = read_json(review_path, review_row.get('sha256'), 512 * 1024)
    review_ref = validate_artifact_review(review_value, adoption, route, build, producer_sha)
    publisher_raw = read_bytes(PUBLISHER, source_map.get('scripts/qualification/native-validation/publish.py'))
    publisher_sha = sha(publisher_raw)
    actual_freeze = check_actual_freeze(build, route, adoption)
    publisher_receipt = check_descriptor_receipt(publisher_sha)
    descriptors = check_publication(case, adoption, adoption_sha, route, source_map)
    GUARD_PATH = Path(route['guard_candidate']['path'])
    need(GUARD_PATH.is_absolute() and GUARD_PATH.is_relative_to(S / 'evidence')
         and file_sha(GUARD_PATH) == route['guard_candidate']['sha256']
         and descriptors['network_descriptor'].get('guard_candidate_sha256')
         == route['guard_candidate']['sha256'], 'ENGINE_GUARD_CANDIDATE_JOIN')
    run = path_under(RUN_PATH, R / '.local/runs', 'RUN_PATH_SCOPE')
    destination = path_under(DESTINATION, R / '.local', 'DESTINATION_PATH_SCOPE')
    output = path_under(OUTPUT, S / 'evidence', 'ATTEMPT_OUTPUT_SCOPE')
    private = path_under(PRIVATE, R / '.local', 'PRIVATE_OUTPUT_SCOPE')
    attempt_marker = path_under(ATTEMPT_DIR, R / '.local', 'ATTEMPT_INDEX_SCOPE') / (
        f'{case}-attempt-{ATTEMPT_NUMBER}.json')
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,95}', RUN_NAME) is not None,
         'RUN_NAME_SAFE')
    need(not any(os.path.lexists(path) for path in (run, destination, output, private, attempt_marker)),
         'FRESH_CREATE_ONLY_PATHS')
    for parent in (run.parent, destination.parent, output.parent, private.parent):
        need(parent.is_dir() and parent.resolve(strict=True) == parent,
             'OUTPUT_PARENT_REQUIRED')
    need(not output.parent.is_symlink() and not private.parent.is_symlink(), 'OUTPUT_PARENT_SYMLINK')
    attempt_marker = validate_attempt_budget(case)
    idle = subprocess.run(['systemctl', '--user', 'list-units', 'cec-*', '--state=running',
                           '--no-legend', '--plain'], cwd=R, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=15, check=False)
    need(idle.returncode == 0 and not idle.stdout.strip(), 'CEC_SERVICE_BUSY_OR_UNAVAILABLE')
    accounting = subprocess.run(['systemctl', '--user', 'show-environment'], cwd=R,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=15, check=False)
    need(accounting.returncode == 0, 'CEC_ACCOUNTING_ROUTE_UNAVAILABLE')
    w07_closeout = validate_w07_closeout(route,
        check_publication('W07', adoption, adoption_sha, route, source_map)['publication']) if case == 'W08' else None
    context = {'case': case, 'run_name': RUN_NAME, 'run': run, 'destination': destination,
            'output': output, 'private': private, 'attempt_marker': attempt_marker,
            'initializer': init, 'workload': workload,
            'initializer_ref': init_ref, 'workload_ref': workload_ref,
            'adoption': adoption, 'adoption_sha256': adoption_sha,
            'producer': build, 'producer_sha256': producer_sha,
            'route': route, 'source_snapshot': source_snapshot, 'source_map': source_map,
            'publisher_sha256': publisher_sha, 'publisher_receipt': publisher_receipt,
            'independent_artifact_review': review_ref,
            'guard_candidate': route['guard_candidate'], 'actual_freeze': actual_freeze,
            'w07_closeout': w07_closeout, 'descriptor': descriptors}
    context['preparer_module'] = preflight_plan_shape(context)
    helper_path, helper_sha = context['preparer_module'].TOOLS['unshare']
    namespace = namespace_probe(Path(helper_path), helper_sha)
    context['namespace_probe'] = namespace
    validate_service_contract(context)
    return context


def initializer_command(context: dict, command_receipt: Path) -> list[str]:
    network = context['descriptor']['network_descriptor']
    images = network['binaries']
    name = context['run_name']
    argv = wrapper(name + '-init', 32, '0-3') + [
        'env', 'CEC_LAB_REPOSITORY=' + str(R), 'RAYON_NUM_THREADS=2', 'GOMAXPROCS=1',
        images['generator']['path'], 'init', '--run-dir', str(context['run']),
        '--input', context['initializer_ref']['path']]
    for role in ('generator', 'node', 'wallet', 'engine', 'helper'):
        argv += ['--' + role, images[role]['path']]
    argv += ['--engine-guard-candidate', context['guard_candidate']['path']]
    return argv


def check_initialized_run(context: dict) -> tuple[dict, str]:
    run = context['run']
    manifest_path = run / 'manifest.json'
    manifest_raw = read_bytes(manifest_path, maximum=4 * 1024**2)
    manifest_hash = sha(manifest_raw)
    manifest = object_json(manifest_raw)
    need(manifest.get('schema') == 'cec-lab-manifest-v0'
         and manifest.get('mode') == 'cec' and manifest.get('canonical_path') == str(run)
         and manifest.get('code_commit') == context['route']['source_commit'], 'INITIALIZED_MANIFEST_JOIN')
    files = manifest.get('immutable_files_sha256')
    need(type(files) is dict and re.fullmatch(r'[a-f0-9]{64}', files.get('generated-public.json', '')),
         'GENERATED_PUBLIC_PIN')
    generated_path = run / 'generated-public.json'
    generated_raw = read_bytes(generated_path, files['generated-public.json'], 1024**2)
    generated = object_json(generated_raw)
    network_id = generated.get('network_id_hex')
    need(type(network_id) is str and re.fullmatch(r'[0-9a-f]{64}', network_id)
         and manifest.get('network_id_hex') == network_id
         and generated.get('mode') == manifest.get('mode')
         and generated.get('config_hash_hex') == manifest.get('config_hash_hex')
         and generated.get('profile_id_hex') == manifest.get('profile_id_hex'),
         'GENERATED_NETWORK_IDENTITY_JOIN')
    need(context['route']['source_commit'] == manifest.get('code_commit'), 'INITIALIZED_SOURCE_COMMIT')
    expected_images = context['descriptor']['network_descriptor']['binaries']
    for role in ('node', 'wallet', 'generator', 'engine', 'helper', 'engine_guard', 'driver'):
        row = manifest.get('binaries', {}).get(role)
        expected = expected_images[role]
        need(type(row) is dict and row.get('sha256') == expected['sha256'], 'INITIALIZED_IMAGE_JOIN')
    return manifest, manifest_hash


def make_plan(context: dict, manifest: dict, manifest_hash: str, init_receipt: dict) -> dict:
    case, name = context['case'], context['run_name']
    d = context['descriptor']
    refs = {
        'initializer': init_receipt,
        'initializer_plan': context['initializer_ref'],
        'freeze_command': context['publisher_receipt']['receipt'],
        'freeze_producer': ref(PUBLISHER),
        'freeze_route': {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256},
        'freeze_adoption': {'path': str(ADOPTION), 'sha256': context['adoption_sha256']},
        'guard_candidate': context['guard_candidate'],
        'build_freeze': d['runtime'],
        'driver_freeze': d['driver'],
        'network_freeze': d['network'],
        'workload': context['workload_ref'],
    }
    if case == 'W08':
        refs['w08_node_build'] = d['w08_node_build']
    return {'schema': ('cec-namespace-native-validation-w08-preparation-plan-v1' if case == 'W08'
                       else 'cec-namespace-native-validation-preparation-plan-v1'),
        'execution': 'concurrent', 'kind': 'real_wallet', 'mode': 'cec',
        'run': str(context['run']), 'run_id': manifest['run_id'],
        'manifest_sha256': manifest_hash, 'source_commit': context['route']['source_commit'],
        'controller_sha256': d['controller_sha256'], 'self_sha256': d['preparer_sha256'],
        'name': name, 'destination': str(context['destination']),
        'prepared_output': str(context['output'] / 'prepared.json'),
        'initializer_label': name + '-init', 'initializer_cpus': '0-3',
        'freeze_label': 'nv-descriptor-freeze', 'freeze_timeout': 600, 'freeze_cpus': '20-23',
        'freeze_output': str(BASE),
        'references': refs}


def preflight_plan_shape(context: dict):
    """Run the pinned preparer's read-only plan, image, source and loader joins."""
    path = R / 'scripts/cec-namespace-benchmark-prepare.py'
    pin = context['descriptor']['preparer_sha256']
    raw = read_bytes(path, pin, 1024 * 1024)
    module = types.ModuleType('cec_smoke_preparation_shape')
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    dummy_receipt = {'path': str(context['output'] / 'initializer-command.json'),
                     'sha256': '0' * 64}
    plan = make_plan(context, {'run_id': '0' * 32}, '0' * 64, dummy_receipt)
    try:
        run, dest, output = module.plan_shape(plan)
        need((run, dest, output) == (context['run'], context['destination'], context['output'] / 'prepared.json'),
             'PREPARER_PATH_PLAN_JOIN')
        reads = module.Reads()
        try:
            reads.read(path, 512 * 1024, pin)
            refs = {key: reads.read(Path(row['path']), 4 * 1024**2, row['sha256'])
                    for key, row in plan['references'].items() if key != 'initializer'}
            publisher_record = module.parsed(refs['freeze_command'])
            publisher_log = reads.read(Path(plan['references']['freeze_command']['path']).with_suffix('.log'),
                16 * 1024**2, publisher_record.get('log_sha256'))
            closed = module.closed(refs['freeze_command'], publisher_log,
                                   plan['freeze_cpus'], 4)
            expected_freeze = module.freeze_argv(plan)
            need(closed.get('command') == expected_freeze, 'PREPARER_FREEZE_COMMAND_JOIN')
            build, driver, network, workload = [module.parsed(refs[key]) for key in
                ('build_freeze', 'driver_freeze', 'network_freeze', 'workload')]
            module.validate_initializer_plan(plan, module.parsed(refs['initializer_plan']))
            controller, loaded_contract = module.load_runtime(reads, plan)
            need(loaded_contract is not None, 'PREPARER_RUNTIME_CONTRACT')
            B = controller.B
            module.image_layout(plan, build, driver, network)
            module.source_join(plan, build, driver, network, reads)
            module.validation_publication(plan, build, driver, network, refs)
            reads.read(Path(build['source_archive']), 64 * 1024**2,
                       build['source_archive_sha256'], True)
            B.validate_driver_build(driver)
            schedule = B.validate_workload(workload)
            expected_schema = ('cec-concurrent-load-plan-v3' if context['case'] == 'W07'
                               else 'cec-concurrent-load-plan-v4')
            need(schedule.get('schema') == expected_schema, 'PREPARER_WORKLOAD_SELECTION')
            if context['case'] == 'W08':
                B.validate_w08_node_build(module.parsed(refs['w08_node_build']), driver, network)
            need(module.initializer_argv(plan, network) == initializer_command(
                context, context['output'] / 'initializer-command.json'),
                'PREPARER_INITIALIZER_COMMAND_JOIN')
            reads.recheck()
        finally:
            reads.close()
    except Exception as error:
        code = str(error)
        if not re.fullmatch(r'[A-Z0-9_]{1,96}', code):
            code = 'REFUSED'
        raise Refused('PREPARER_PLAN_SHAPE_' + code) from None
    need(sha(raw) == pin, 'PREPARER_CHANGED_DURING_PREFLIGHT')
    return module


def check_parent_directory(path: Path, existing_parent: Path) -> None:
    if path.exists():
        st = path.stat()
        need(path.is_dir() and path.resolve(strict=True) == path and st.st_uid == os.getuid()
             and stat.S_IMODE(st.st_mode) == 0o700, 'OUTPUT_PARENT_MODE')
    else:
        need(existing_parent.is_dir() and existing_parent.resolve(strict=True) == existing_parent,
             'OUTPUT_PARENT_MISSING')


def expected_prepared_command(context: dict, prepared: dict) -> tuple[str, list[str]]:
    name, dest = context['run_name'], context['destination']
    unit = 'cec-bench-concurrent-' + name + '.service'
    expected = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '--quiet', '--unit=' + unit,
        '--working-directory=' + str(R), '--property=CPUAccounting=yes', '--property=MemoryAccounting=yes',
        '--property=IOAccounting=yes', '--property=MemoryMax=34359738368', '--property=MemorySwapMax=0',
        '--property=TasksMax=256', '--property=CPUQuota=1200%',
        '--property=CPUAffinity=0 1 2 3 4 5 6 7 8 9 10 11', '--property=RuntimeMaxSec=1250',
        '--property=TimeoutStopSec=45', '--property=KillMode=control-group', '--property=SendSIGKILL=yes',
        '--setenv=CEC_LAB_REPOSITORY=' + str(R), '--setenv=RAYON_NUM_THREADS=2',
        '--setenv=GOMAXPROCS=1', str(dest / 'bin/python'), '-I', '-B',
        str(R / 'scripts/ironwood-concurrent-namespace.py'), '--input', str(dest / 'input.json'),
        '--input-sha256', prepared['input_sha256'], '--source-sha256', context['descriptor']['controller_sha256'],
        '--benchmark', str(dest / 'benchmark.json'), '--benchmark-sha256', prepared['benchmark_sha256']]
    return unit, expected


def validate_service_contract(context: dict) -> dict:
    """Preflight the bounded native service and its owned accounting path."""
    unit, argv = expected_prepared_command(context, {
        'input_sha256': '0' * 64, 'benchmark_sha256': '0' * 64})
    required = {
        '--property=CPUAccounting=yes', '--property=MemoryAccounting=yes',
        '--property=IOAccounting=yes', '--property=MemoryMax=34359738368',
        '--property=MemorySwapMax=0', '--property=TasksMax=256',
        '--property=CPUQuota=1200%',
        '--property=CPUAffinity=0 1 2 3 4 5 6 7 8 9 10 11',
        '--property=RuntimeMaxSec=1250', '--property=TimeoutStopSec=45',
        '--property=KillMode=control-group', '--property=SendSIGKILL=yes'}
    need(argv[0:2] == ['systemd-run', '--user'] and set(required).issubset(argv)
         and argv.count('--property=MemorySwapMax=0') == 1
         and unit == 'cec-bench-concurrent-' + context['run_name'] + '.service'
         and 'scripts/cec-ram-only.py' not in argv
         and type(1320) is int and 1250 + 45 < 1320,
         'NATIVE_SERVICE_RESOURCE_CONTRACT')
    return {'unit': unit, 'argv_sha256': sha(encode(argv)),
        'runtime_max_seconds': 1250, 'runner_timeout_seconds': 1320,
        'stop_timeout_seconds': 45, 'memory_max_bytes': 32 * 1024**3,
        'memory_swap_max_bytes': 0, 'cpu_accounting': True,
        'memory_accounting': True, 'io_accounting': True,
        'owned_process_route': 'systemd-user-control-group'}


def checked_prepared(context: dict, plan_path: Path, plan: dict) -> dict:
    prepared_path = context['output'] / 'prepared.json'
    raw = read_bytes(prepared_path, maximum=4 * 1024**2)
    prepared = object_json(raw)
    plan_hash = file_sha(plan_path)
    need(prepared.get('schema') == 'cec-namespace-benchmark-preparation-result-v1'
         and prepared.get('status') == 'PREPARED_NATIVE_NOT_RUN'
         and prepared.get('plan_sha256') == plan_hash
         and prepared.get('run_id') == plan['run_id']
         and prepared.get('mode') == 'cec' and prepared.get('execution') == 'concurrent'
         and prepared.get('kind') == 'real_wallet', 'PREPARATION_RESULT_SCHEMA')
    need(prepared.get('references') == plan['references']
         and prepared.get('controller_sha256') == plan['controller_sha256']
         and prepared.get('initializer_command_sha256') == plan['references']['initializer']['sha256'],
         'PREPARATION_PLAN_JOIN')
    need(file_sha(Path(prepared['input']), 4 * 1024**2) == prepared['input_sha256']
         and file_sha(Path(prepared['benchmark']), 4 * 1024**2) == prepared['benchmark_sha256'],
         'PREPARATION_INPUT_HASHES')
    unit, expected = expected_prepared_command(context, prepared)
    need(prepared.get('unit') == unit and prepared.get('argv') == expected,
         'PREPARED_SERVICE_COMMAND_CONTRACT')
    return prepared


def identity_absent(pid: int, ticks: int) -> bool | None:
    path = Path('/proc') / str(pid) / 'stat'
    try:
        tail = path.read_text().rsplit(')', 1)[1].split()
        return int(tail[19]) != ticks
    except FileNotFoundError:
        return True
    except (OSError, ValueError, IndexError):
        return None


def service_readback(unit: str) -> dict:
    result = subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'LoadState',
        '-p', 'ActiveState', '-p', 'MainPID'], cwd=R, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=15, check=False)
    if result.returncode != 0:
        return {'available': False, 'load_state': None, 'active_state': None, 'main_pid_zero': False}
    fields = {}
    for line in result.stdout.decode('ascii', 'ignore').splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            if key in {'LoadState', 'ActiveState', 'MainPID'}:
                fields[key] = value
    return {'available': set(fields) == {'LoadState', 'ActiveState', 'MainPID'},
        'load_state': fields.get('LoadState'), 'active_state': fields.get('ActiveState'),
        'main_pid_zero': fields.get('MainPID') == '0'}


def selected_driver_counts(result: dict) -> dict:
    driver = result.get('driver')
    if type(driver) is not dict or type(driver.get('counts')) is not dict:
        return {}
    return {key: driver['counts'][key] for key in ACTION_COUNTS
            if type(driver['counts'].get(key)) is int and driver['counts'][key] >= 0}


def native_run_trace_identity_join(result: dict, manifest: dict,
                                   manifest_hash: str, trace: dict) -> bool:
    return (type(result) is dict and type(manifest) is dict and type(trace) is dict
        and result.get('run_id') == manifest.get('run_id')
        and result.get('manifest_sha256') == manifest_hash
        and result.get('mode') == manifest.get('mode') == 'cec'
        and result.get('kind') == 'real_wallet'
        and trace.get('run_id') == result.get('run_id')
        and trace.get('run_manifest_sha256') == result.get('manifest_sha256')
        and trace.get('mode') == result.get('mode') == 'cec'
        and trace.get('kind') == result.get('kind') == 'real_wallet')


def recipient_setup_contract(case: str, setup: dict) -> dict:
    """Enforce the producer's distinct W07 and W08 setup serialization contracts."""
    need(type(setup) is dict and setup.get('state') == 'PASS'
         and setup.get('bounds') == {'warmup': 1, 'measured': 6, 'setup_is_measured': False},
         'RECIPIENT_SETUP_BOUNDS')
    if case == 'W07':
        expected = ([{'phase': 'before_warmup', 'representative_index': i} for i in range(7)]
                    + [{'phase': 'after_warmup', 'representative_index': i} for i in range(1, 7)])
        need(setup.get('schema') == 'cec-concurrent-load-setup-v2'
             and setup.get('recipient_empty_checks') == expected
             and 'initial_empty_wallet_checks' not in setup,
             'W07_RECIPIENT_CHECK_CONTRACT')
        return {'before_warmup': 7, 'after_warmup': 6, 'total': 13}
    need(case == 'W08' and setup.get('schema') == 'cec-concurrent-load-setup-v1'
         and setup.get('initial_empty_wallet_checks') == list(range(7))
         and 'recipient_empty_checks' not in setup,
         'W08_RECIPIENT_CHECK_CONTRACT')
    return {'legacy_initial': 7, 'phased': 0, 'total': 7}


def validate_w07_recovery_join(context: dict, result: dict, evidence: Path,
                               trace: dict, driver: dict) -> dict:
    expected_events = ('STOP_INTENT', 'PROCESS_STOPPED', 'PROCESS_STOPPED',
        'MEASUREMENT_READY', 'MEASURED_EVIDENCE_CLOSED', 'RESTART_INTENT',
        'PROCESS_RESTARTED', 'PROCESS_RESTARTED', 'RESTART_READY')
    run_id, mode = result.get('run_id'), result.get('mode')
    generation_path = evidence / 'w07-generations.json'
    generation = read_json(generation_path, maximum=8 * 1024**2)
    fault_path = evidence / 'fault-events.json'
    fault_file = read_json(fault_path, maximum=8 * 1024**2)
    fault = result.get('w07_fault_events')
    need(type(run_id) is str and re.fullmatch(r'[0-9a-f]{32}', run_id)
         and mode in ('cec', 'bft-control') and type(fault) is dict and fault == fault_file
         and fault.get('schema') == 'cec-w07-fault-events-v1'
         and fault.get('status') == 'COLLECTION_COMPLETE'
         and fault.get('run_id') == run_id and fault.get('mode') == mode,
         'W07_FAULT_EVENT_RESULT_JOIN')
    start, cutoff = generation.get('measurement_start_ns'), generation.get('measurement_cutoff_ns')
    need(generation.get('schema') == 'cec-w07-generations-v1'
         and generation.get('run_id') == run_id and generation.get('mode') == mode
         and type(start) is int and type(cutoff) is int and cutoff == start + 150_000_000_000
         and fault.get('measurement_start_ns') == start
         and fault.get('measurement_cutoff_ns') == cutoff,
         'W07_GENERATION_WINDOW_JOIN')
    events = generation.get('events')
    fault_events = fault.get('events')
    need(type(events) is list and len(events) == 9 and type(fault_events) is list
         and len(fault_events) == 9 and generation.get('generations') is not None
         and type(generation['generations']) is list and len(generation['generations']) == 10,
         'W07_FAULT_GENERATION_COUNTS')
    previous = -1
    for index, (wrapped, direct, name) in enumerate(zip(events, fault_events, expected_events)):
        need(type(wrapped) is dict and set(wrapped) == {'event', 'sha256'}
             and type(wrapped.get('event')) is dict, 'W07_EVENT_PROJECTION_SHAPE')
        event = wrapped['event']
        need(event == direct and event.get('sequence') == index and event.get('event') == name
             and event.get('run_id') == run_id and event.get('mode') == mode
             and type(event.get('at_ns')) is int and event['at_ns'] >= previous,
             'W07_EVENT_ORDER_OR_IDENTITY')
        previous = event['at_ns']
        source_event = evidence / f'w07-fault-event-{index:02d}.json'
        need(read_json(source_event, wrapped['sha256'], 65536) == event,
             'W07_EVENT_FILE_JOIN')
    need(events[3]['event'].get('start_ns') == start
         and events[3]['event'].get('cutoff_ns') == cutoff
         and events[4]['event'].get('cutoff_ns') == cutoff
         and all(events[index]['event'].get('excluded_from_measurement') is True
                 for index in (5, 6, 7, 8)), 'W07_RELEASE_CUTOFF_ORACLE')
    v3 = driver.get('v3') if type(driver.get('v3')) is dict else {}
    dispatch = v3.get('w07') if type(v3.get('w07')) is dict else {}
    digest_fields = ('ready_sha256', 'release_sha256', 'dispatch_sha256')
    need(all(type(dispatch.get(key)) is str and re.fullmatch(r'[0-9a-f]{64}', dispatch[key])
             for key in digest_fields), 'W07_READY_RELEASE_DISPATCH_DIGESTS')
    ready_path = evidence / 'driver/warmup-terminal.json'
    release_path = evidence / 'driver/w07-release.json'
    dispatch_path = evidence / 'w07-dispatch.json'
    ready = read_json(ready_path, dispatch['ready_sha256'], 65536)
    release = read_json(release_path, dispatch['release_sha256'], 65536)
    dispatch_doc = read_json(dispatch_path, dispatch['dispatch_sha256'], 65536)
    trace_doc = read_json(evidence / 'driver/trace.json', maximum=32 * 1024**2)
    summary_doc = read_json(evidence / 'driver/summary.json', maximum=8 * 1024**2)
    release_summary = dispatch.get('release')
    need(ready.get('run_id') == run_id and ready.get('mode') == mode
         and release.get('schema') == 'cec-w07-driver-release-v1'
         and release == release_summary == trace_doc.get('w07_release')
         and release == summary_doc.get('w07_release')
         and release.get('start_monotonic_ns') == start
         and release.get('arrival_end_monotonic_ns') == start + 30_000_000_000
         and release.get('cutoff_monotonic_ns') == cutoff
         and dispatch_doc.get('schema') == 'cec-w07-dispatch-v1'
         and dispatch_doc.get('run_id') == run_id and dispatch_doc.get('mode') == mode
         and dispatch_doc.get('ready_sha256') == dispatch['ready_sha256'],
         'W07_READY_RELEASE_DISPATCH_JOIN')
    return {'joined': True, 'fault_event_count': 9, 'generation_event_count': 9,
        'generation_record_count': 10, 'measurement_start_ns': start,
        'measurement_cutoff_ns': cutoff, 'offered_interval_ns': 30_000_000_000,
        'drain_ns': 120_000_000_000, 'ready_sha256': dispatch['ready_sha256'],
        'release_sha256': dispatch['release_sha256'], 'dispatch_sha256': dispatch['dispatch_sha256']}


def validate_w08_hold_release_join(context: dict, result: dict, evidence: Path,
                                   driver: dict) -> dict:
    trace_path = evidence / 'driver/trace.json'
    setup_path = evidence / 'driver/setup/trace.json'
    summary_path = evidence / 'driver/summary.json'
    reference_path = evidence / 'private/reference-plan.json'
    trace = read_json(trace_path, maximum=32 * 1024**2)
    summary = read_json(summary_path, maximum=16 * 1024**2)
    reference = read_json(reference_path, maximum=2 * 1024**2)
    w08 = driver.get('w08') if type(driver.get('w08')) is dict else {}
    node_context = trace.get('w08_context')
    node_hash = node_context.get('node_context_sha256') if type(node_context) is dict else None
    need(trace.get('schema') == 'cec-concurrent-load-trace-v4'
         and trace.get('state') == 'PASS' and trace.get('run_id') == result.get('run_id')
         and trace.get('mode') == 'cec' and trace.get('kind') == 'real_wallet'
         and type(node_context) is dict
         and node_context.get('schema') == 'cec-w08-driver-context-v1'
         and node_context.get('slot_capacity') == 3
         and node_context.get('hold_ns') == 30_000_000_000
         and node_context.get('max_attempts') == 3
         and node_context.get('slot_occupancy_is_actual_work_stopped') is False
         and node_context.get('dispatch_boundary') == 'ordinary request invocation, not first wire byte'
         and type(node_hash) is str and re.fullmatch(r'[0-9a-f]{64}', node_hash),
         'W08_CONTEXT_POLICY_JOIN')
    expected_reference_keys = {'schema', 'run_directory', 'run_id', 'run_manifest_sha256',
        'output_directory', 'poll_interval_ms', 'max_polls_per_action', 'artifact_timeout_ms',
        'max_exact_retries', 'actions'}
    need(set(reference) == expected_reference_keys
         and reference.get('schema') == 'cec-wallet-end-to-end-plan-v1'
         and reference.get('run_directory') == str(context['run'])
         and reference.get('run_id') == trace.get('run_id')
         and reference.get('run_manifest_sha256') == trace.get('run_manifest_sha256')
         and reference.get('output_directory') == str(evidence / 'driver')
         and (reference.get('poll_interval_ms'), reference.get('max_polls_per_action'),
              reference.get('artifact_timeout_ms'), reference.get('max_exact_retries')) == (1000, 120, 2000, 2)
         and type(reference.get('actions')) is list and len(reference['actions']) == 7,
         'W08_REFERENCE_CONTRACT')
    run_directory = context['run']
    for index, action in enumerate(reference['actions']):
        need(type(action) is dict and set(action) == {'sample', 'sender_config', 'recipient_config',
             'request_file', 'deadline_seconds', 'depends_on'}
             and action.get('sample') == ('warmup' if index == 0 else 'measured')
             and action.get('deadline_seconds') == 120 and action.get('depends_on') is None
             and Path(action['sender_config']) == run_directory / f'wallet-configs/s{index:02}.json'
             and Path(action['recipient_config']) == run_directory / f'wallet-configs/r{index:02}.json'
             and Path(action['request_file']) == evidence / f'private/request-{index}.json',
             'W08_INDEPENDENT_WALLET_REFERENCE')
    setup = read_json(setup_path, maximum=8 * 1024**2)
    recipient_setup_contract('W08', setup)
    need(setup.get('run_id') == trace.get('run_id')
         and setup.get('run_manifest_sha256') == trace.get('run_manifest_sha256')
         and setup.get('mode') == 'cec' and setup.get('actions')[0].get('outcome') == 'PASS',
         'W08_SETUP_TRACE_JOIN')
    need(w08.get('reference_sha256') == file_sha(reference_path)
         and w08.get('setup_sha256') == file_sha(setup_path)
         and w08.get('node_context_sha256') == node_hash
         and w08.get('node_events_observed') == sum(
             1 for item in trace.get('w08_observations', [])
             if type(item) is dict and item.get('kind') == 'node')
         and summary.get('w08_context') == node_context
         and summary.get('w08_observations') == trace.get('w08_observations'),
         'W08_TRACE_SUMMARY_REFERENCE_JOIN')
    observations = trace.get('w08_observations')
    need(type(observations) is list, 'W08_OBSERVATION_SET')
    ready = {}
    node_events = []
    for row in observations:
        if type(row) is dict and row.get('kind') == 'ready_observed':
            value = row.get('ready')
            need(type(value) is dict and type(value.get('action')) is int
                 and value.get('context_sha256') == node_hash and value.get('action') not in ready,
                 'W08_READY_CONTEXT')
            ready[value.get('action')] = value
        elif type(row) is dict and row.get('kind') == 'node':
            value = row.get('event')
            need(type(value) is dict and value.get('context_sha256') == node_hash,
                 'W08_NODE_EVENT_CONTEXT')
            node_events.append(value)
    need(set(ready) == set(range(1, 7)), 'W08_READY_ACTIONS')
    for action, row in ready.items():
        need(row.get('target_mono_ns') == row.get('ready_mono_ns') + 30_000_000_000,
             'W08_HOLD_TARGET')
    releases = [row for row in node_events if row.get('kind') == 'RELEASE_REQUEST']
    calls = [row for row in node_events if row.get('kind') == 'PUBLISH_CALL']
    results = [row for row in node_events if row.get('kind') == 'PUBLISH_RESULT']
    sequences = [row.get('sequence') for row in node_events]
    need(all(type(sequence) is int and sequence >= 0 for sequence in sequences)
         and len(set(sequences)) == len(sequences), 'W08_NODE_EVENT_SEQUENCE')
    releases.sort(key=lambda row: row['sequence'])
    need([row.get('action') for row in releases] == list(range(1, 7)),
         'W08_RELEASE_ACTION_ORDER')
    release_by_action = {row['action']: row for row in releases}
    for label, rows in (('release', releases), ('call', calls), ('result', results)):
        covered = {row.get('action') for row in rows}
        need(set(range(1, 7)).issubset(covered), 'W08_' + label.upper() + '_ACTIONS')
    # The authenticated node journal also contains the completed setup warmup.
    # Action zero has no measured hold; keep its identity and call/result joins.
    for row in calls + results:
        action = row.get('action')
        need(type(action) is int and 0 <= action <= 6, 'W08_PUBLICATION_ACTION')
        txid = (setup['actions'][0].get('tx_id_hex') if action == 0
                else ready[action].get('tx_id_hex'))
        need(type(txid) is str and re.fullmatch('[0-9a-f]{64}', txid)
             and row.get('tx_id_hex') == txid
             and type(row.get('invocation_mono_ns')) is int
             and type(row.get('monotonic_ns')) is int
             and 0 <= row['invocation_mono_ns'] <= row['monotonic_ns'],
             'W08_PUBLICATION_CONTEXT')
    for row in releases:
        action = row.get('action')
        need(action in ready and type(row.get('monotonic_ns')) is int
             and row.get('tx_id_hex') == ready[action].get('tx_id_hex')
             and row['monotonic_ns'] >= ready[action]['target_mono_ns'], 'W08_RELEASE_AFTER_HOLD')
    call_keys = set()
    for row in calls:
        action = row.get('action')
        need(action == 0 or (row['monotonic_ns'] >= ready[action]['target_mono_ns']
             and row['invocation_mono_ns'] >= ready[action]['target_mono_ns']),
             'W08_PUBLICATION_AFTER_HOLD')
        need(action == 0 or (row['sequence'] > release_by_action[action]['sequence']
             and row['invocation_mono_ns'] >= release_by_action[action]['monotonic_ns']),
             'W08_PUBLICATION_AFTER_RELEASE')
        key = (action, row.get('tx_id_hex'), row.get('phase_attempt'), row.get('peer_index'),
               row.get('local'), row.get('invocation_mono_ns'))
        need(key not in call_keys, 'W08_DUPLICATE_PUBLICATION_CALL')
        call_keys.add(key)
    result_keys = set()
    for row in results:
        action = row.get('action')
        need(action == 0 or row['monotonic_ns'] >= ready[action]['target_mono_ns'],
             'W08_PUBLICATION_RESULT_AFTER_HOLD')
        key = (action, row.get('tx_id_hex'), row.get('phase_attempt'), row.get('peer_index'),
               row.get('local'), row.get('invocation_mono_ns'))
        need(key in call_keys and key not in result_keys, 'W08_PUBLICATION_RESULT_JOIN')
        result_keys.add(key)
    need(result_keys == call_keys, 'W08_PUBLICATION_CALL_RESULT_SET')
    need(trace.get('producer_recipient_census') == summary.get('producer_recipient_census')
         and type(w08.get('producer_recipient_counts')) is dict
         and w08['producer_recipient_counts'].get('assigned_indices') == 6,
         'W08_MEASURED_CENSUS_JOIN')
    return {'joined': True, 'reference_sha256': w08['reference_sha256'],
        'setup_sha256': w08['setup_sha256'], 'node_context_sha256': node_hash,
        'node_events_observed': w08['node_events_observed'], 'ready_actions': sorted(ready),
        'release_actions': sorted({row['action'] for row in releases}),
        'publication_actions': sorted({row['action'] for row in calls if row['action'] != 0}),
        'expected_recipient_checks': 7, 'slot_capacity': 3,
        'hold_ns': 30_000_000_000, 'max_attempts': 3}


def inspect_functional_evidence(context: dict, result: dict, native_result_path: Path,
                                 manifest: dict | None = None,
                                 manifest_hash: str | None = None) -> dict:
    name = context['run_name']
    evidence = context['run'] / 'evidence' / ('concurrent-' + name)
    setup_path = evidence / 'driver/setup/trace.json'
    try:
        setup = read_json(setup_path, maximum=8 * 1024**2) if setup_path.is_file() else {}
    except (OSError, ValueError, TypeError, Refused):
        setup = {}
    try:
        check_counts = recipient_setup_contract(context['case'], setup)
        check_match = True
    except Refused:
        check_counts = {}
        check_match = False
    driver = result.get('driver') if type(result.get('driver')) is dict else {}
    counts = selected_driver_counts(result)
    outcomes = {key: counts.get(key) for key in ACTION_COUNTS}
    bounds = setup.get('bounds', {})
    measured_count = bounds.get('measured') if type(bounds) is dict else None
    warmup_count = bounds.get('warmup') if type(bounds) is dict else None
    trace_path = evidence / 'driver/trace.json'
    try:
        trace_hash = file_sha(trace_path) if trace_path.is_file() else None
    except (OSError, ValueError, TypeError, Refused):
        trace_hash = None
    try:
        trace_doc = read_json(trace_path, maximum=32 * 1024**2) if trace_hash is not None else {}
    except (OSError, ValueError, TypeError, Refused):
        trace_doc = {}
    trace_join = trace_hash is not None and trace_hash == driver.get('trace_sha256')
    run_identity_join = native_run_trace_identity_join(
        result, manifest, manifest_hash, trace_doc)
    counts_complete = set(counts) == set(ACTION_COUNTS)
    complete = driver.get('all_measured_complete')
    warmup_outcome = None
    if type(setup.get('actions')) is list and setup['actions']:
        warmup_outcome = setup['actions'][0].get('outcome')
    replay = result.get('verified_replay')
    controller_collection = result.get('status') == 'PASS'
    replay_ok = (type(replay) is dict and replay.get('status') == 'PASS'
        and replay.get('validators') == 4 and type(replay.get('verified')) is dict
        and replay['verified'].get('status') == 'VERIFIED_SIGNED_FULL_REPLAY')
    collection_ok = (controller_collection and result.get('driver_exit_code') == 0
        and trace_join and run_identity_join and counts_complete and check_match)
    w07 = w08 = None
    if context['case'] == 'W07':
        try:
            w07 = validate_w07_recovery_join(context, result, evidence, trace_doc,
                driver if type(driver) is dict else {})
        except (Refused, OSError, ValueError, TypeError, KeyError, IndexError) as error:
            code = str(error) if isinstance(error, Refused) else 'W07_EVIDENCE_INVALID'
            w07 = {'joined': False, 'failure_code': code}
    else:
        try:
            w08 = validate_w08_hold_release_join(context, result,
                evidence, driver if type(driver) is dict else {})
        except (Refused, OSError, ValueError, TypeError, KeyError, IndexError) as error:
            code = str(error) if isinstance(error, Refused) else 'W08_EVIDENCE_INVALID'
            w08 = {'joined': False, 'failure_code': code}
    workload_counts_ok = (counts.get('offers_recorded') == 6
        and counts.get('known_logical_submissions') == 6
        and counts.get('final') == 6 and counts.get('checkpointed') == 6
        and counts.get('spendable') == 6
        and all(counts.get(key) == 0 for key in
            ('invalid_evidence', 'locally_rejected', 'timed_out', 'stalled_poll_limit',
             'known_unresolved_submitted')))
    oracle_joined = (w07.get('joined') is True if context['case'] == 'W07'
                     else w08.get('joined') is True)
    functional_ok = (collection_ok and result.get('driver_exit_code') == 0
        and warmup_outcome == 'PASS' and measured_count == 6 and complete is True
        and warmup_count == 1 and counts_complete and counts.get('offers_recorded') == 6
        and trace_join and run_identity_join and check_match and replay_ok
        and workload_counts_ok and oracle_joined)
    functional = 'PASS_NATIVE_PRE_EXPORT' if functional_ok else (
        'FAIL_MEASURED_OUTCOMES' if complete is False or any(counts.get(k, 0) for k in
            ('invalid_evidence', 'locally_rejected', 'timed_out', 'stalled_poll_limit'))
        else 'NOT_ESTABLISHED')
    return {'functional_status': functional,
        'collection_status': 'PASS' if collection_ok else result.get('status', 'MISSING'),
        'replay_status': 'PASS_CONTROLLER_SIGNED_FULL_REPLAY' if replay_ok else 'NOT_ESTABLISHED',
        'export_status': 'NOT_RUN_PRIMARY_OWNS_PRIVATE_CANDIDATE',
        'driver_exit_code': result.get('driver_exit_code'), 'warmup_outcome': warmup_outcome,
        'planned_actions': len(context['workload']['actions']), 'warmup_actions': warmup_count,
        'measured_actions': measured_count, 'all_measured_complete': complete,
        'measured_outcome_counts': outcomes, 'recipient_empty_check_counts': check_counts,
        'recipient_empty_checks_match_contract': check_match,
        'signed_full_replay_verified': replay_ok, 'driver_trace_joined': trace_join,
        'native_run_trace_identity_joined': run_identity_join,
        'functional_oracle_joined': oracle_joined,
        'measured_workload_counts_match_contract': workload_counts_ok,
        'native_result': {'path': str(native_result_path), 'sha256': file_sha(native_result_path)},
        'driver_trace': {'path': str(evidence / 'driver/trace.json'),
                         'sha256': file_sha(evidence / 'driver/trace.json')
                         if (evidence / 'driver/trace.json').is_file() else None},
        'w07': w07, 'w08': w08}


def closeout(result: dict, unit: str) -> dict:
    codes = result.get('cleanup_failure_codes')
    namespace_ok = result.get('namespace_lease_released') is True and codes == []
    census = result.get('namespace_census')
    identities = census.get('identities') if type(census) is dict else None
    observations = []
    if type(identities) is list:
        for row in identities:
            if type(row) is not dict or type(row.get('pid')) is not int or type(row.get('start_ticks')) is not int:
                observations.append(None)
            else:
                observations.append(identity_absent(row['pid'], row['start_ticks']))
    identities_closed = (type(identities) is list and len(identities) > 0
                         and all(value is True for value in observations))
    service = service_readback(unit)
    service_closed = service['available'] and service['main_pid_zero'] and service['load_state'] == 'not-found'
    before = result.get('resource_contract_before', {}).get('swap') == ZERO
    after = result.get('swap_after') == ZERO
    controller_status = 'PASS' if namespace_ok else 'FAIL_OR_INCOMPLETE'
    status = 'PASS' if namespace_ok and identities_closed and service_closed and before and after else 'FAIL_OR_INCOMPLETE'
    return {'status': status, 'controller_namespace_cleanup': controller_status,
        'namespace_lease_released': result.get('namespace_lease_released'),
        'cleanup_failure_count': len(codes) if type(codes) is list else None,
        'owned_identity_count': len(identities) if type(identities) is list else None,
        'owned_identities_absent': identities_closed,
        'external_unit_readback': service, 'external_service_closed': service_closed,
        'zero_swap_before': before, 'zero_swap_after': after}


def terminal_result(context: dict, values: dict) -> dict:
    d = context['descriptor']
    return {'schema': 'cec-current-source-native-smoke-result-v1',
        'case': context['case'], 'run_name': context['run_name'],
        'source': {'commit': context['route']['source_commit'], 'tree': context['route']['source_tree'],
            'route': {'path': str(context['producer'].ROUTE), 'sha256': context['producer'].ROUTE_SHA256},
            'producer': {'path': str(PRODUCER), 'sha256': context['producer_sha256']},
            'source_map_sha256': context['route']['source_map_sha256'],
            'operational_map_sha256': context['source_snapshot']['operational_map_sha256']},
        'descriptors': {key: d[key] for key in
            ('publication', 'runtime', 'network', 'driver', 'w08_node_build')},
        'workload': context['workload_ref'], 'initializer_plan': context['initializer_ref'],
        'attempt': {'path': str(context['output'] / 'ATTEMPT.json'),
                    'sha256': file_sha(context['output'] / 'ATTEMPT.json')},
        **values,
        'replay_status': values.get('replay_status', 'NOT_ESTABLISHED'),
        'physical_cleanup_status': values.get('physical_cleanup_status',
            'NOT_RUN_PRIMARY_OWNS_FULL_PHYSICAL_CLEANUP'),
        'export_status': 'NOT_RUN_PRIMARY_OWNS_PRIVATE_CANDIDATE',
        'a4_a5_acceptance_promoted': False}


def consume_attempt(context: dict) -> dict:
    need(validate_attempt_budget(context['case']) == context['attempt_marker'],
         'ATTEMPT_MARKER_PATH')
    directory = ATTEMPT_DIR
    if not directory.exists():
        directory.mkdir(mode=0o700)
    need(directory.is_dir() and not directory.is_symlink()
         and directory.resolve(strict=True) == directory
         and stat.S_IMODE(directory.stat().st_mode) == 0o700,
         'ATTEMPT_DIRECTORY_PRIVATE_REQUIRED')
    marker = {'schema': 'cec-native-validation-attempt-marker-v1',
        'case': context['case'], 'attempt_number': ATTEMPT_NUMBER,
        'attempt_limit': ATTEMPT_LIMIT,
        'attempt_consumed_before_initialization': True,
        'run_name': context['run_name'],
        'recorded_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'attempt_record_path': str(context['output'] / 'ATTEMPT.json'),
        'source_commit': context['route']['source_commit'],
        'source_tree': context['route']['source_tree'],
        'route': {'path': str(ROUTE_PATH), 'sha256': ROUTE_SHA256},
        'adoption': {'path': str(ADOPTION), 'sha256': context['adoption_sha256']},
        'publication': context['descriptor']['publication'],
        'workload': context['workload_ref'], 'initializer_plan': context['initializer_ref']}
    write_json(context['attempt_marker'], marker)
    return marker


def run_case(context: dict) -> int:
    output = context['output']
    private = context['private']
    output_parent = output.parent
    need(output_parent.is_dir() and output_parent.resolve(strict=True) == output_parent
         and not output_parent.is_symlink() and output_parent.is_relative_to(S / 'evidence')
         and output_parent.stat().st_uid == os.getuid(), 'OUTPUT_PARENT_IDENTITY')
    check_parent_directory(private.parent, R / '.local')
    output.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    os.umask(0o077)
    attempt = {'schema': 'cec-current-source-smoke-attempt-v1',
        'case': context['case'], 'run_name': context['run_name'],
        'attempt_number': ATTEMPT_NUMBER,
        'attempt_limit': ATTEMPT_LIMIT,
        'attempt_marker': str(context['attempt_marker']),
        'attempt_consumed_before_initialization': True,
        'recorded_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'source_commit': context['route']['source_commit'], 'source_tree': context['route']['source_tree'],
        'route_sha256': context['producer'].ROUTE_SHA256,
        'producer_sha256': context['producer_sha256'], 'publisher_sha256': context['publisher_sha256'],
        'adoption_sha256': context['adoption_sha256'],
        'descriptor_publication': context['descriptor']['publication'],
        'network_freeze': context['descriptor']['network'],
        'driver_freeze': context['descriptor']['driver'],
        'w08_node_build': context['descriptor']['w08_node_build'],
        'workload': context['workload_ref'], 'initializer_plan': context['initializer_ref'],
        'run_directory': str(context['run']), 'prepared_destination': str(context['destination']),
        'raw_logs_local': str(private)}
    stages = {'initializer': 'NOT_RUN', 'preparation': 'NOT_RUN', 'native': 'NOT_RUN'}
    attempted_stage = 'attempt_bookkeeping'
    init_path = output / 'initializer-command.json'
    try:
        marker = consume_attempt(context)
        attempt['attempt_marker_sha256'] = file_sha(context['attempt_marker'])
        write_json(output / 'ATTEMPT.json', attempt)
        init_argv = initializer_command(context, init_path)
        attempted_stage = 'initializer'
        stages['initializer'] = 'RUNNING'
        raw = run_private('initializer', init_argv, 660, private)
        stages['initializer'] = 'PASS' if command_passed(raw) else 'FAIL'
        if stages['initializer'] != 'PASS':
            write_json(output / 'RESULT.json', terminal_result(context, {
                'stage_status': stages, 'initializer_command': init_argv, 'initializer_outcome': raw,
                'functional_status': 'NOT_ESTABLISHED', 'collection_status': 'NOT_RUN',
                'cleanup': {'status': 'REQUIRES_PRIMARY_REVIEW'}}))
            return 1
        init_receipt = sanitized_receipt(init_path, Path(raw['raw_log']), init_argv, 660,
            raw['started_utc'], raw['duration_seconds'], raw['exit_code'], raw['timed_out'], '0-3', 32)
        stages['initializer'] = 'PASS' if command_passed(raw) else 'FAIL'
        if stages['initializer'] != 'PASS':
            value = terminal_result(context, {'stage_status': stages,
                'initializer_receipt': init_receipt, 'run_id': None, 'manifest_sha256': None,
                'functional_status': 'NOT_ESTABLISHED', 'collection_status': 'NOT_RUN',
                'cleanup': {'status': 'NOT_APPLICABLE_INITIALIZER_FAILED'},
                'private_run': str(context['run']), 'raw_initializer_log':
                    {'path': raw['raw_log'], 'sha256': raw['raw_log_sha256']}})
            write_json(output / 'RESULT.json', value)
            return 1
        manifest, manifest_hash = check_initialized_run(context)
        plan = make_plan(context, manifest, manifest_hash, init_receipt)
        plan_path = output / 'preparation-plan.json'
        write_json(plan_path, plan)
        prep_argv = wrapper(context['run_name'] + '-prepare', 4, '20-23') + [
            'python3', '-I', '-B', str(R / 'scripts/cec-namespace-benchmark-prepare.py'),
            '--plan', str(plan_path), '--plan-sha256', file_sha(plan_path)]
        attempted_stage = 'preparation'
        stages['preparation'] = 'RUNNING'
        prep_raw = run_private('preparation', prep_argv, 660, private)
        prep_receipt = {'path': str(private / 'preparation.raw.log'), 'sha256': prep_raw['raw_log_sha256'],
                        'exit_code': prep_raw['exit_code'], 'timed_out': prep_raw['timed_out'],
                        'output_limit_exceeded': prep_raw['output_limit_exceeded'],
                        'owned_service_cleanup': prep_raw['owned_service_cleanup'],
                        'owned_process_cleanup': prep_raw['owned_process_cleanup']}
        stages['preparation'] = 'PASS' if command_passed(prep_raw) else 'FAIL'
        if stages['preparation'] != 'PASS':
            value = terminal_result(context, {'stage_status': stages,
                'initializer_receipt': init_receipt, 'preparation_receipt_private': prep_receipt,
                'run_id': manifest['run_id'], 'manifest_sha256': manifest_hash,
                'functional_status': 'NOT_ESTABLISHED', 'collection_status': 'NOT_RUN',
                'cleanup': {'status': 'NOT_APPLICABLE_PREPARATION_FAILED'},
                'private_run': str(context['run'])})
            write_json(output / 'RESULT.json', value)
            return 1
        prepared = checked_prepared(context, plan_path, plan)
        native_path = context['run'] / 'evidence' / ('concurrent-' + context['run_name']) / 'result.json'
        unit = prepared['unit']
        attempted_stage = 'native'
        stages['native'] = 'RUNNING'
        native_raw = run_private('native', prepared['argv'], 1320, private)
        stages['native'] = 'PASS' if command_passed(native_raw) else 'FAIL'
        native_record = {'path': str(private / 'native.raw.log'), 'sha256': native_raw['raw_log_sha256'],
                         'exit_code': native_raw['exit_code'], 'timed_out': native_raw['timed_out'],
                         'output_limit_exceeded': native_raw['output_limit_exceeded'],
                         'owned_service_cleanup': native_raw['owned_service_cleanup'],
                         'owned_process_cleanup': native_raw['owned_process_cleanup'],
                         'prepared_argv_sha256': sha(encode(prepared['argv']))}
        if not native_path.is_file():
            value = terminal_result(context, {'stage_status': stages,
                'initializer_receipt': init_receipt, 'preparation_receipt_private': prep_receipt,
                'native_receipt_private': native_record, 'run_id': manifest['run_id'],
                'manifest_sha256': manifest_hash, 'functional_status': 'NOT_ESTABLISHED',
                'collection_status': 'MISSING',
                'cleanup': {'status': 'RESULT_MISSING', 'external_unit_readback': service_readback(unit)},
                'private_run': str(context['run'])})
            write_json(output / 'RESULT.json', value)
            return 1
        result = read_json(native_path, maximum=32 * 1024**2)
        functional = combine_native_functional(
            inspect_functional_evidence(context, result, native_path, manifest, manifest_hash),
            stages['native'])
        cleanup_value = closeout(result, unit)
        value = terminal_result(context, {'stage_status': stages,
            'initializer_receipt': init_receipt, 'preparation_receipt_private': prep_receipt,
            'native_receipt_private': native_record,
            'run_id': manifest['run_id'], 'manifest_sha256': manifest_hash,
            'private_run': str(context['run']), 'functional': functional,
            'functional_status': functional['functional_status'],
            'collection_status': functional['collection_status'], 'cleanup': cleanup_value,
            'replay_status': functional['replay_status'],
            'native_process_cleanup_status': cleanup_value['status'],
            'raw_logs_local': str(private)})
        write_json(output / 'RESULT.json', value)
        return 0 if native_smoke_succeeded(stages['native'], functional['functional_status'],
                                            cleanup_value['status']) else 1
    except Exception as error:
        code = str(error) if isinstance(error, Refused) else 'SMOKE_RUNNER_INTERNAL_FAILURE'
        if not os.path.lexists(output / 'RESULT.json') and (output / 'ATTEMPT.json').is_file():
            runner_cleanup = getattr(error, 'cleanup', None)
            if runner_cleanup is None:
                runner_cleanup = getattr(error, 'runner_cleanup', None)
            write_json(output / 'RESULT.json', terminal_result(context, {
                'stage_status': {**stages, 'aborted_at': attempted_stage}, 'failure_code': code,
                'functional_status': 'NOT_ESTABLISHED', 'collection_status': 'NOT_ESTABLISHED',
                'cleanup': {'status': 'REQUIRES_PRIMARY_REVIEW'},
                'runner_cleanup': runner_cleanup,
                'private_run': str(context['run']), 'raw_logs_local': str(private)}))
        return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True, choices=('W07', 'W08'))
    parser.add_argument('--checkout', required=True)
    parser.add_argument('--support', required=True)
    parser.add_argument('--descriptors', required=True)
    parser.add_argument('--adoption', required=True)
    parser.add_argument('--adoption-sha256', required=True)
    parser.add_argument('--route', required=True)
    parser.add_argument('--route-sha256', required=True)
    parser.add_argument('--publish-receipt', required=True)
    parser.add_argument('--run', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--private-output', required=True)
    parser.add_argument('--attempt-dir', required=True)
    parser.add_argument('--attempt-number', type=int, required=True)
    parser.add_argument('--attempt-limit', type=int, default=2,
        help='Explicit task-authorized case budget (default 2; ceilings W07=6, W08=4). '
             'Fixed by the first consumed marker; does not itself grant retry authority.')
    parser.add_argument('--w07-closeout')
    parser.add_argument('--w07-closeout-sha256')
    parser.add_argument('--preflight-only', action='store_true', help='Read-only joins; no initialization or output creation.')
    args = parser.parse_args(argv)
    try:
        configure_arguments(args)
        context = preflight(args.case)
        if args.preflight_only:
            print(json.dumps({'case': args.case, 'status': 'PREFLIGHT_PASS_NATIVE_NOT_RUN',
                              'source_commit': context['route']['source_commit']}))
            return 0
        return run_case(context)
    except Refused as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print('SMOKE_RUNNER_REFUSED', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
