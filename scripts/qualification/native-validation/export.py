#!/usr/bin/env python3
"""Qualify the separate wallet scanner and close out stopped-run export scans.

This file is an explicit export prerequisite, outside build.STAGES. It never
starts a run, opens wallet files itself, or changes the immutable combined
export. Wallet bytes are opened only by the separately frozen Rust test image
when the operator dispatches the exact ignored scan entry.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import sys
import types

ARTIFACT_HELPER_SHA256 = 'b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e'

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPPORT = None
SUPPORT_EVIDENCE = None
ENTRY = 'privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan'
SCANNER_SCHEMA = 'cec-native-validation-wallet-scanner-freeze-v1'
RESULT_SCHEMA = 'cec-native-validation-wallet-privacy-export-v1'
MAX_JSON = 16 * 1024 * 1024
MAX_IMAGE = 1024 * 1024 * 1024
SCAN_TIMEOUT = 600


class Refused(Exception):
    """A fixed, secret-safe qualification failure."""


def need(condition: bool, code: str) -> None:
    if not condition:
        raise Refused(code)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def digest(value) -> bool:
    return type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def canonical(value, *, exists=True) -> Path:
    path = Path(value).expanduser()
    need(path.is_absolute() and '..' not in path.parts, 'ABSOLUTE_CANONICAL_PATH_REQUIRED')
    try:
        resolved = path.resolve(strict=exists)
    except OSError as error:
        raise Refused('PATH_RESOLUTION_FAILED') from error
    need(path == resolved, 'SYMLINK_OR_NONCANONICAL_PATH')
    return path


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_bytes(path: Path, *, maximum=MAX_JSON, private=False) -> bytes:
    path = canonical(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise Refused('INPUT_OPEN_FAILED') from error
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid in (os.getuid(), 0)
             and before.st_nlink == 1 and 0 < before.st_size <= maximum,
             'INPUT_FILE_IDENTITY')
        if private:
            need(before.st_uid == os.getuid() and before.st_mode & 0o077 == 0,
                 'PRIVATE_INPUT_MODE')
        pieces, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            need(chunk, 'INPUT_TRUNCATED')
            pieces.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(pieces)
        need(not os.read(fd, 1) and _identity(before) == _identity(os.fstat(fd))
             and _identity(before) == _identity(path.stat(follow_symlinks=False)),
             'INPUT_CHANGED_DURING_READ')
        return raw
    finally:
        os.close(fd)


def read_json(path: Path, *, maximum=MAX_JSON, private=False) -> dict:
    try:
        value = json.loads(read_bytes(path, maximum=maximum, private=private))
    except (ValueError, UnicodeDecodeError) as error:
        raise Refused('INPUT_JSON_INVALID') from error
    need(type(value) is dict, 'INPUT_JSON_OBJECT_REQUIRED')
    return value


def hash_file(path: Path, *, maximum=MAX_IMAGE, private=False, image_sha256=None) -> tuple[str, int]:
    path = canonical(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise Refused('INPUT_OPEN_FAILED') from error
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid in (os.getuid(), 0)
             and (before.st_nlink == 1 or image_sha256 is not None) and 0 <= before.st_size <= maximum,
             'INPUT_FILE_IDENTITY')
        if before.st_nlink != 1:
            store = artifact_store(create=False)
            obj = store.verify(image_sha256, size=before.st_size)
            need(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o500
                 and os.path.samestat(before, obj.stat(follow_symlinks=False)), 'SHARED_IMAGE_BINDING')
        if private:
            need(before.st_uid == os.getuid() and before.st_mode & 0o077 == 0,
                 'PRIVATE_INPUT_MODE')
        h = hashlib.sha256()
        size = 0
        while True:
            part = os.read(fd, 1024 * 1024)
            if not part:
                break
            size += len(part)
            need(size <= maximum, 'INPUT_FILE_LIMIT')
            h.update(part)
        need(size == before.st_size and _identity(before) == _identity(os.fstat(fd))
             and _identity(before) == _identity(path.stat(follow_symlinks=False)),
             'INPUT_CHANGED_DURING_HASH')
        return h.hexdigest(), size
    finally:
        os.close(fd)


def private_directory(path: Path) -> Path:
    path = canonical(path)
    try:
        info = path.stat(follow_symlinks=False)
    except OSError as error:
        raise Refused('PRIVATE_DIRECTORY_MISSING') from error
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and info.st_mode & 0o077 == 0 and not path.is_symlink(),
         'PRIVATE_DIRECTORY_IDENTITY')
    return path


def create_private_directory(parent: Path, name: str) -> Path:
    parent = private_directory(parent)
    need(re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,95}', name) is not None,
         'BOUNDED_DIRECTORY_NAME')
    result = parent / name
    need(not result.exists() and not result.is_symlink(), 'CREATE_ONLY_DIRECTORY')
    try:
        os.mkdir(result, 0o700)
    except OSError as error:
        raise Refused('CREATE_PRIVATE_DIRECTORY_FAILED') from error
    return private_directory(result)


def create_support_private_child(parent: Path, name: str) -> Path:
    """Create a private child under a canonical support evidence directory.

    The shared evidence root can be group-readable/writable; the retained child
    is created atomically and is owner-only before any files are placed in it.
    """
    parent = canonical(parent)
    info = parent.stat(follow_symlinks=False)
    need(parent.is_relative_to(SUPPORT_EVIDENCE) and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and not parent.is_symlink(),
         'SUPPORT_OUTPUT_PARENT')
    need(re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,95}', name) is not None,
         'BOUNDED_DIRECTORY_NAME')
    result = parent / name
    need(not result.exists() and not result.is_symlink(), 'CREATE_ONLY_DIRECTORY')
    try:
        os.mkdir(result, 0o700)
    except OSError as error:
        raise Refused('CREATE_PRIVATE_DIRECTORY_FAILED') from error
    created = private_directory(result)
    after = parent.stat(follow_symlinks=False)
    need((info.st_dev, info.st_ino, info.st_mode, info.st_uid)
         == (after.st_dev, after.st_ino, after.st_mode, after.st_uid),
         'SUPPORT_OUTPUT_PARENT_CHANGED')
    return created


def support_output_parent(path: Path) -> Path:
    path = canonical(path)
    info = path.stat(follow_symlinks=False)
    need(path.is_relative_to(SUPPORT_EVIDENCE) and stat.S_ISDIR(info.st_mode)
         and info.st_uid == os.getuid() and not path.is_symlink(),
         'SUPPORT_OUTPUT_PARENT')
    return path


def write_new(path: Path, raw: bytes, *, mode=0o400) -> dict:
    path = canonical(path, exists=False)
    private_directory(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as error:
        raise Refused('CREATE_ONLY_WRITE_FAILED') from error
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        os.fchmod(fd, mode)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1
             and info.st_size == len(raw), 'CREATE_ONLY_WRITE_IDENTITY')
    finally:
        os.close(fd)
    found, size = hash_file(path, maximum=max(1, len(raw)), private=True)
    need(found == sha(raw) and size == len(raw), 'CREATE_ONLY_READBACK')
    return {'path': str(path), 'sha256': found, 'bytes': size}


def import_source(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, 'MODULE_IMPORT_SETUP')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def route_context(route_path: Path, route_sha256: str, support_path: Path):
    """Load the exact build route through build.py's source/artifact readers."""
    global SUPPORT, SUPPORT_EVIDENCE
    route_path = canonical(route_path)
    SUPPORT = canonical(support_path)
    need(SUPPORT.name == 'cec-support' and SUPPORT.is_dir(), 'SUPPORT_PATH_REQUIRED')
    SUPPORT_EVIDENCE = SUPPORT / 'evidence'
    need(SUPPORT_EVIDENCE.is_dir() and SUPPORT_EVIDENCE.resolve(strict=True) == SUPPORT_EVIDENCE,
         'SUPPORT_EVIDENCE_ROOT')
    need(route_path.name == 'ROUTE.json' and route_path.is_relative_to(SUPPORT_EVIDENCE),
         'ROUTE_PATH_SCOPE')
    need(digest(route_sha256), 'ROUTE_SHA256_REQUIRED')
    B = import_source('native_validation_build', HERE / 'build.py')
    route_value = read_json(route_path)
    need(sha(encoded(route_value)) == route_sha256 or sha(read_bytes(route_path)) == route_sha256,
         'ROUTE_HASH_MISMATCH')
    B.configure(route_value['source_root'], SUPPORT, route_path.parent,
        route_value['target'], route_value['artifact_root_w07'], route_value['artifact_root'],
        route_value['candidate_root_w07'], route_value['candidate_root'],
        route_path=route_path, route_sha256=route_sha256,
        source_review=route_value['source_review']['path'],
        source_review_sha256=route_value['source_review']['sha256'],
        external_manifest=route_value['external_manifest']['path'],
        external_manifest_sha256=route_value['external_manifest']['sha256'],
        guard_candidate=route_value['guard_candidate']['path'],
        guard_candidate_sha256=route_value['guard_candidate']['sha256'],
        cargo=route_value['toolchain']['cargo'],
        **({'source_view_binding':route_value['source_view']['path'],
            'source_view_binding_sha256':route_value['source_view']['sha256']}
           if route_value['schema']=='cec-w07-w08-successor-route-v2' else {}))
    loaded = B.load_route()
    B.need(loaded == route_value, 'ROUTE_CONTENT_CHANGED')
    return B, route_value, B.source_check(route_value), B.tool_snapshot(route_value)


def command_environment(B, route: dict) -> dict[str, str]:
    sample = B.cargo_argv(route, 'examples-public')
    cargo_index = sample.index(str(B.CARGO))
    need(sample[0] == 'env', 'SCANNER_CARGO_ENV_PREFIX')
    result = {}
    for assignment in sample[1:cargo_index]:
        need('=' in assignment, 'SCANNER_CARGO_ENV_ASSIGNMENT')
        key, value = assignment.split('=', 1)
        need(re.fullmatch(r'[A-Z][A-Z0-9_]*', key) is not None and key not in result,
             'SCANNER_CARGO_ENV_KEY')
        result[key] = value
    return result


def scanner_cargo_command(B, route: dict) -> list[str]:
    return [str(B.CARGO), 'test', '--release', '--locked', '--offline',
        '--message-format=json-render-diagnostics', '-p', 'cec-wallet', '--lib', '--',
        '--test-threads=1']


def pinned_bounded_command(route: dict):
    """Load only the exact route-pinned bounded process owner from cec-dev.py."""
    relative = 'scripts/cec-dev.py'
    path = ROOT / relative
    raw = read_bytes(path, maximum=1024 * 1024)
    expected = route.get('source_sha256', {}).get(relative)
    need(digest(expected) and sha(raw) == expected, 'BOUNDED_RUNNER_SOURCE_BINDING')
    namespace = {'__name__': 'cec_dev_route_pinned_bounded', '__file__': str(path)}
    try:
        exec(compile(raw, str(path), 'exec'), namespace)
    except Exception as error:
        raise Refused('BOUNDED_RUNNER_LOAD_FAILED') from error
    bounded = namespace.get('bounded_command')
    need(callable(bounded), 'BOUNDED_RUNNER_ENTRY_MISSING')
    return bounded, {'path': str(path), 'sha256': expected,
        'entrypoint': 'bounded_command', 'record_schema': 'cec-dev-bounded-command-record-v1'}


def run_bounded(bounded, argv: list[str], cwd: Path, output: Path, label: str,
                timeout: int, env: dict[str, str]) -> dict:
    """Let cec-dev reap on cancellation; make SIGTERM/SIGHUP catchable once."""
    need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', label) is not None,
         'BOUNDED_RUN_LABEL')
    previous = {}
    interrupted = False

    def cancel_once(_signum, _frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt

    try:
        for signum in (signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, cancel_once)
        return bounded(argv, cwd, output, label, timeout, env)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def parse_test_evidence(log: bytes, route: dict, target: Path) -> tuple[dict, tuple[int, ...]]:
    text = log.decode('utf-8', errors='replace')
    artifacts = []
    for line in text.splitlines():
        if not line.startswith('{'):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if type(row) is dict and row.get('reason') == 'compiler-artifact':
            target_row = row.get('target')
            profile = row.get('profile')
            if (type(target_row) is dict and target_row.get('name') == 'cec_wallet'
                    and target_row.get('kind') == ['lib'] and row.get('profile', {}).get('test') is True):
                artifacts.append(row)
    need(len(artifacts) == 1, 'SCANNER_CARGO_ARTIFACT_CENSUS')
    row = artifacts[0]
    target_row, profile = row['target'], row['profile']
    source_path = ROOT / 'crates/cec-wallet/src/lib.rs'
    manifest_path = ROOT / 'crates/cec-wallet/Cargo.toml'
    need(target_row.get('src_path') == str(source_path)
         and row.get('manifest_path') == str(manifest_path)
         and row.get('features') == [] and profile.get('opt_level') == '3'
         and type(row.get('fresh')) is bool, 'SCANNER_CARGO_ORIGIN')
    image = Path(row.get('executable') or '')
    need(image.is_absolute() and image.is_relative_to(target / 'release' / 'deps')
         and image.resolve(strict=True) == image, 'SCANNER_CARGO_IMAGE_PATH')
    image_info = image.stat(follow_symlinks=False)
    need(stat.S_ISREG(image_info.st_mode) and image_info.st_uid == os.getuid()
         and image_info.st_nlink == 1 and image_info.st_mode & 0o111
         and 4 <= image_info.st_size <= MAX_IMAGE, 'SCANNER_CARGO_IMAGE_IDENTITY')
    image_hash, image_size = hash_file(image, maximum=MAX_IMAGE)
    matches = re.findall(rb'^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;', log, re.M)
    ignored = re.findall(rb'^test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan \.\.\. ignored(?:,.*)?$', log, re.M)
    ran = re.findall(rb'^test privacy_scan_tests::actual_stopped_synthetic_run_wallet_privacy_scan \.\.\. ok$', log, re.M)
    need(len(matches) == 1 and len(ignored) == 1 and not ran and b'CEC_WALLET_PRIVACY_SCAN_PLAN' not in log,
         'SCANNER_TEST_ENTRY_NOT_ISOLATED')
    counts = tuple(map(int, matches[0]))
    need(counts[0] > 0 and counts[1] == 0 and counts[2] >= 1,
         'SCANNER_PUBLIC_TESTS_NOT_PASS')
    running = re.findall(rb'^\s*Running unittests src/lib\.rs \(([^)]+)\)$', log, re.M)
    running_path = Path(os.fsdecode(running[0])) if len(running) == 1 else Path('.')
    if not running_path.is_absolute():
        running_path = ROOT / running_path
    try:
        canonical_running = running_path.resolve(strict=True)
    except OSError as error:
        raise Refused('SCANNER_EXECUTED_IMAGE_JOIN') from error
    need(len(running) == 1 and canonical_running == image,
         'SCANNER_EXECUTED_IMAGE_JOIN')
    artifact = {'target': target_row, 'profile': profile, 'features': row['features'],
        'manifest_path': row['manifest_path'], 'executable': row['executable'],
        'fresh': row['fresh'], 'image_sha256': image_hash, 'image_bytes': image_size}
    return artifact, counts


def artifact_store(*, create=True):
    """Execute only the source-pinned helper bytes held by this reader."""
    path = ROOT / 'scripts/cec_artifacts.py'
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

def copy_retained_image(source: Path, destination: Path) -> dict:
    source = canonical(source)
    destination = canonical(destination, exists=False)
    private_directory(destination.parent)
    source_hash, source_size = hash_file(source, maximum=MAX_IMAGE)
    need(source_size >= 4, 'SCANNER_SOURCE_IMAGE_SIZE')
    store = artifact_store()
    pin = store.import_file(source, expected=source_hash)
    store.materialize(pin, destination, size=source_size)
    result_hash, result_size = hash_file(destination, maximum=MAX_IMAGE, private=True,
                                         image_sha256=source_hash)
    source_hash_after, source_size_after = hash_file(source, maximum=MAX_IMAGE)
    need(result_hash == source_hash == source_hash_after and result_size == source_size == source_size_after,
         'SCANNER_IMAGE_COPY_HASH')
    P = import_source('native_validation_publish', HERE / 'publish.py')
    P.hash_retained_image({'path': str(destination), 'sha256': result_hash, 'bytes': result_size})
    return {'path': str(destination), 'sha256': result_hash, 'bytes': result_size}


def scanner_build(args) -> dict:
    os.umask(0o077)
    B, route, before_source, before_tools = route_context(args.route, args.route_sha256, args.support)
    need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,47}', args.attempt) is not None, 'ATTEMPT_NAME')
    need(type(args.timeout) is int and 1 <= args.timeout <= 7200, 'SCANNER_TIMEOUT_BOUND')
    need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', args.label) is not None,
         'EVIDENCE_LABEL_INVALID')
    resource_policy = B.load_policy(support=args.support)
    # This is a fresh compiler/test workload, unlike descriptor-only export.
    # Preserve its pinned four-job/two-Rayon/serial-test recipe.
    B.require_fixed_budget(resource_policy, cargo_jobs=4, rayon_threads=2, cpu_threads=4)
    envelope = B.cpu_envelope(resource_policy)
    B.apply_cpu_envelope(envelope, resource_policy)
    image_root = ROOT / '.local' / 'native-validation-wallet-scanners'
    if not image_root.exists():
        image_root = create_private_directory(ROOT / '.local', 'native-validation-wallet-scanners')
    else:
        image_root = private_directory(image_root)
    output_parent = create_private_directory(image_root, route['source_commit'][:12] + '-' + args.attempt)
    image_path = output_parent / 'cec-wallet-privacy-tests'
    descriptor_path = (canonical(args.descriptor_output, exists=False) if args.descriptor_output else
                       canonical(args.route).parent / ('wallet-scanner-' + args.attempt + '.json'))
    private_directory(descriptor_path.parent)
    need(descriptor_path.is_relative_to(SUPPORT_EVIDENCE), 'SCANNER_DESCRIPTOR_SUPPORT_SCOPE')
    need(not descriptor_path.exists() and not descriptor_path.is_symlink(), 'SCANNER_DESCRIPTOR_CREATE_ONLY')
    command = scanner_cargo_command(B, route)
    cargo_environment = command_environment(B, route)
    env = os.environ.copy()
    env.update(cargo_environment)
    bounded, runner_ref = pinned_bounded_command(route)
    record_path = output_parent / (args.label + '.json')
    log_path = output_parent / (args.label + '.log')
    need(not record_path.exists() and not log_path.exists(), 'EVIDENCE_CREATE_ONLY')
    command_record = run_bounded(bounded, command, ROOT, output_parent, args.label, args.timeout, env)
    need(record_path.exists() and log_path.exists(), 'SCANNER_EVIDENCE_RECORD_MISSING')
    record_raw = read_bytes(record_path, maximum=1024 * 1024, private=True)
    record = read_json(record_path, maximum=1024 * 1024, private=True)
    log = read_bytes(log_path, maximum=64 * 1024 * 1024, private=True)
    log_sha = sha(log)
    need(record == command_record and record.get('cwd') == str(ROOT)
         and record.get('command') == command and record.get('timeout_seconds') == args.timeout
         and record.get('timed_out_or_interrupted') is False
         and record.get('output_limit_exceeded') is False and record.get('exit_code') == 0
         and record.get('result') == 'PASS'
         and record.get('log') == str(log_path) and record.get('output_limit_bytes') == 64 * 1024**2,
         'SCANNER_CARGO_EVIDENCE_FAILED')
    artifact, counts = parse_test_evidence(log, route, Path(route['target']))
    after_source = B.source_check(route)
    after_tools = B.tool_snapshot(route)
    need(before_source == after_source and before_tools == after_tools, 'SCANNER_SOURCE_TOOL_DRIFT')
    original = Path(artifact['executable'])
    image = copy_retained_image(original, image_path)
    source_file = 'crates/cec-wallet/src/privacy_scan_tests.rs'
    runner_file = 'scripts/cec-dev.py'
    need(source_file in route['source_sha256'] and runner_file in route['source_sha256'],
         'SCANNER_SOURCE_NOT_IN_ROUTE')
    record_ref = {'path': str(record_path), 'sha256': sha(record_raw), 'bytes': len(record_raw)}
    log_ref = {'path': str(log_path), 'sha256': log_sha, 'bytes': len(log)}
    descriptor = {'schema': SCANNER_SCHEMA,
        'status': 'QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN',
        'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'route': {'path': str(B.ROUTE), 'sha256': args.route_sha256},
        'source_commit': route['source_commit'], 'source_tree': route['source_tree'],
        'source_map_sha256': route['source_map_sha256'],
        'source_sha256': {source_file: route['source_sha256'][source_file],
            runner_file: route['source_sha256'][runner_file]},
        'source_archive_sha256': route['source_archive']['sha256'],
        'cargo': {'executable': str(B.CARGO), 'version': before_tools['cargo']['version'],
            'resource_policy': resource_policy, 'cpu_envelope': envelope,
            'command': command, 'environment_override_keys': sorted(cargo_environment),
            'environment_overrides_sha256': sha(encoded(cargo_environment)),
            'fresh': artifact['fresh'], 'compiler_artifact': artifact},
        'test_evidence': {'schema': 'cec-native-validation-wallet-test-evidence-v1',
            'runner': runner_ref, 'record_schema': runner_ref['record_schema'],
            'record': record_ref, 'log': log_ref,
            'result': record['result'], 'exit_code': record['exit_code'],
            'elapsed_seconds': record['elapsed_seconds'],
            'timeout_seconds': record['timeout_seconds'],
            'timed_out_or_interrupted': record['timed_out_or_interrupted'],
            'output_limit_exceeded': record['output_limit_exceeded'],
            'output_limit_bytes': record['output_limit_bytes'],
            'public_test_result': {'passed': counts[0], 'failed': counts[1], 'ignored': counts[2],
                                   'measured': counts[3], 'filtered_out': counts[4]},
            'scanner_entry': ENTRY, 'scanner_entry_state': 'IGNORED_NOT_RUN'},
        'image': image,
        'original_executed_image': {'path': artifact['executable'],
            'sha256': artifact['image_sha256'], 'bytes': artifact['image_bytes']},
        'tool_snapshot_sha256': sha(encoded(before_tools)),
        'qualification_graph': {'schema': 'cec-w07-w08-combined-qualification-v1',
            'stage_count': 19, 'scanner_is_graph_stage': False},
        'limitations': ['Wallet public unit tests passed and the actual scan test was explicitly ignored.',
            'No wallet-derived privacy scan occurred in this qualification command.',
            'This supplemental image is bound to the current route source and is an export prerequisite only.']}
    write_new(descriptor_path, encoded(descriptor), mode=0o400)
    return {'status': descriptor['status'], 'source_commit': route['source_commit'],
        'cargo_fresh': artifact['fresh'], 'public_tests_passed': counts[0],
        'scanner_image_sha256': image['sha256'], 'descriptor': str(descriptor_path),
        'descriptor_sha256': sha(encoded(descriptor)), 'evidence_record_sha256': record_ref['sha256'],
        'evidence_log_sha256': log_sha}


def parse_sha_ref(path: Path, expected: str, *, maximum=MAX_JSON, private=False) -> tuple[dict, bytes]:
    need(digest(expected), 'REFERENCE_SHA256_REQUIRED')
    raw = read_bytes(path, maximum=maximum, private=private)
    need(sha(raw) == expected, 'REFERENCE_HASH_MISMATCH')
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as error:
        raise Refused('REFERENCE_JSON_INVALID') from error
    need(type(value) is dict, 'REFERENCE_JSON_OBJECT')
    return value, raw


def checked_descriptor(path: Path, expected: str, route: dict, B, runner_ref: dict) -> tuple[dict, dict]:
    descriptor, raw = parse_sha_ref(path, expected, maximum=4 * 1024 * 1024, private=True)
    need(descriptor.get('schema') == SCANNER_SCHEMA
         and descriptor.get('status') == 'QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN'
         and descriptor.get('source_commit') == route['source_commit']
         and descriptor.get('source_tree') == route['source_tree']
         and descriptor.get('source_map_sha256') == route['source_map_sha256']
         and descriptor.get('source_sha256') == {
             'crates/cec-wallet/src/privacy_scan_tests.rs': route['source_sha256'].get('crates/cec-wallet/src/privacy_scan_tests.rs'),
             'scripts/cec-dev.py': route['source_sha256'].get('scripts/cec-dev.py')},
         'SCANNER_DESCRIPTOR_SOURCE_JOIN')
    need(descriptor.get('qualification_graph') == {'schema': 'cec-w07-w08-combined-qualification-v1',
        'stage_count': 19, 'scanner_is_graph_stage': False}, 'SCANNER_GRAPH_SCOPE')
    image = descriptor.get('image')
    need(type(image) is dict and set(image) == {'path', 'sha256', 'bytes'}, 'SCANNER_IMAGE_REF')
    P = import_source('native_validation_publish', HERE / 'publish.py')
    P.hash_retained_image(image)
    cargo = descriptor.get('cargo')
    evidence = descriptor.get('test_evidence')
    expected_environment = command_environment(B, route)
    need(type(cargo) is dict and cargo.get('executable') == str(B.CARGO)
         and cargo.get('command') == scanner_cargo_command(B, route)
         and cargo.get('environment_override_keys') == sorted(expected_environment)
         and cargo.get('environment_overrides_sha256') == sha(encoded(expected_environment))
         and type(evidence) is dict
         and evidence.get('schema') == 'cec-native-validation-wallet-test-evidence-v1'
         and evidence.get('runner') == runner_ref
         and evidence.get('record_schema') == runner_ref['record_schema']
         and evidence.get('scanner_entry') == ENTRY
         and evidence.get('scanner_entry_state') == 'IGNORED_NOT_RUN',
         'SCANNER_DESCRIPTOR_QUALIFICATION')
    artifact = cargo.get('compiler_artifact')
    original = descriptor.get('original_executed_image')
    need(type(artifact) is dict and type(original) is dict
         and artifact.get('fresh') is cargo.get('fresh')
         and original == {'path': artifact.get('executable'),
             'sha256': artifact.get('image_sha256'), 'bytes': artifact.get('image_bytes')}
         and image.get('sha256') == original.get('sha256')
         and image.get('bytes') == original.get('bytes'), 'SCANNER_EXECUTED_IMAGE_BINDING')
    record_ref, log_ref = evidence.get('record'), evidence.get('log')
    need(type(record_ref) is dict and set(record_ref) == {'path', 'sha256', 'bytes'}
         and type(log_ref) is dict and set(log_ref) == {'path', 'sha256', 'bytes'}
         and digest(record_ref.get('sha256')) and type(record_ref.get('bytes')) is int
         and digest(log_ref.get('sha256')) and type(log_ref.get('bytes')) is int,
         'SCANNER_TEST_EVIDENCE_REFS')
    record_path, log_path = canonical(record_ref['path']), canonical(log_ref['path'])
    private_root = ROOT / '.local' / 'native-validation-wallet-scanners'
    need(record_path.parent == log_path.parent and image['path'] == str(record_path.parent / 'cec-wallet-privacy-tests')
         and record_path.parent.is_relative_to(private_root), 'SCANNER_TEST_EVIDENCE_SCOPE')
    record_raw = read_bytes(record_path, maximum=1024 * 1024, private=True)
    need(sha(record_raw) == record_ref['sha256'] and len(record_raw) == record_ref['bytes'],
         'SCANNER_TEST_RECORD_HASH')
    record = read_json(record_path, maximum=1024 * 1024, private=True)
    log_hash, log_bytes = hash_file(log_path, maximum=64 * 1024**2, private=True)
    need(log_hash == log_ref['sha256'] and log_bytes == log_ref['bytes'], 'SCANNER_TEST_LOG_HASH')
    need(record.get('command') == cargo['command'] and record.get('cwd') == str(ROOT)
         and record.get('log') == str(log_path) and record.get('result') == 'PASS'
         and record.get('exit_code') == 0 and record.get('timed_out_or_interrupted') is False
         and record.get('output_limit_exceeded') is False
         and record.get('output_limit_bytes') == 64 * 1024**2
         and record.get('timeout_seconds') == evidence.get('timeout_seconds')
         and record.get('elapsed_seconds') == evidence.get('elapsed_seconds'),
         'SCANNER_TEST_RECORD_JOIN')
    return descriptor, {'path': str(canonical(path)), 'sha256': sha(raw), 'bytes': len(raw)}


def safe_public_name(value) -> bool:
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', value) is not None


def public_wallet_groups(identity: dict, roster: list, exporter) -> list[tuple[str, list[str]]]:
    schema = identity.get('schema')
    if (identity.get('performance_population') is True and schema != 'cec-a5-w09-measured-identity-v1'
            and schema in {row[0] for row in MEASURED_IDENTITIES.values()}):
        case = measured_identity_contract(identity)
        if case == 'W01':
            expected = [name for i in range(7) for name in (f'sender{i}', f'recipient{i}')]
            groups = [('senders', [f'sender{i}' for i in range(7)]),
                      ('recipients', [f'recipient{i}' for i in range(7)])]
        elif case in ('W02', 'W03-W04'):
            expected = ['warm_sender', 'warm_receiver', 'alice', 'bob', 'carol', 'dana', 'erin', 'frank']
            groups = [('all', expected)]
        elif case in ('W05', 'W06'):
            expected = ([f's{i:02}' for i in range(61)] + ['r00', 'r-measured'] if case == 'W05'
                        else ['r00', 'r-measured'] + [f's{i:02}' for i in range(61)])
            groups = [(f'group-{i // 16 + 1:02}', expected[i:i + 16]) for i in range(0, 63, 16)]
        else:
            # Measured W07/W08 retain their original explicit group contracts.
            return public_wallet_groups({**identity, 'performance_population': False}, roster, exporter)
        need(roster == expected and identity.get('required_wallet_scan_groups') == [len(names) for _, names in groups],
             'MEASURED_WALLET_ROSTER')
        return groups
    if schema=='cec-a4-privacy-memo-identity-v1':
        need(identity.get('kind')=='real_wallet' and identity.get('mode')=='cec'
            and identity.get('performance_population') is False and identity.get('required_wallet_scan_groups')==[4]
            and roster==['s00','r00','s01','r01'],'PRIVACY_WALLET_IDENTITY')
        return [('original',list(roster))]
    if schema == 'cec-a4-recovery-identity-v1':
        need(identity.get('kind') == 'real_wallet' and identity.get('mode') == 'cec'
             and identity.get('performance_population') is False
             and identity.get('required_wallet_scan_groups') == [4, 1]
             and roster == ['s00', 'r00', 's01', 'r01'], 'RECOVERY_WALLET_IDENTITY')
        return [('original', list(roster)), ('restored', ['restored'])]
    if schema in ('cec-a5-w09-readiness-identity-v1', 'cec-a5-w09-measured-identity-v1'):
        w09_identity_contract(identity)
        need(roster == ['s00', 'r00', 'g01', 'g01a', 'g01b', 'g02', 'g02a', 'g02b']
             and identity.get('required_wallet_scan_groups') == [8], 'W09_WALLET_IDENTITY')
        return [('all', list(roster))]
    if schema == 'cec-a5-w06-readiness-identity-v1':
        w06_readiness_identity_contract(identity)
        expected = ['r00', 'r-measured', 's00', 's01', 's02']
        need(roster == expected and identity.get('required_wallet_scan_groups') == [5],
             'W06_READINESS_WALLET_IDENTITY')
        return [('all', list(roster))]
    if schema == 'cec-w05-readiness-identity-v1':
        need(identity.get('kind') == 'consensus_only'
             and identity.get('performance_population') is False
             and identity.get('workload_schema') == 'cec-w05-readiness-workload-v1'
             and identity.get('required_wallet_scan_groups') == [5]
             and type(roster) is list and len(roster) == 5
             and all(safe_public_name(name) for name in roster)
             and len(set(roster)) == 5
             and set(roster) == {'s00', 's01', 's02', 'r00', 'r-measured'},
             'W05_READINESS_WALLET_IDENTITY')
        return [('all', list(roster))]
    if schema == 'cec-w07-experiment-identity-v1':
        groups = exporter.w07_wallet_scan_groups(roster, 6)
        need(groups == identity.get('required_wallet_scan_groups') and sum(groups) == len(roster)
             and max(groups) <= 16, 'W07_WALLET_GROUP_IDENTITY')
        result, offset = [], 0
        for index, count in enumerate(groups):
            result.append(('all' if len(groups) == 1 else f'group-{index + 1:02}', roster[offset:offset + count]))
            offset += count
        return result
    need(schema == 'cec-w08-experiment-identity-v1', 'WALLET_IDENTITY_KIND')
    expected_senders = {f's{i:02}' for i in range(7)}
    expected_recipients = {f'r{i:02}' for i in range(7)}
    need(type(roster) is list and all(safe_public_name(name) for name in roster)
         and len(roster) == len(set(roster)) and set(roster) == expected_senders | expected_recipients,
         'W08_WALLET_ROSTER')
    senders = [name for name in roster if name in expected_senders]
    recipients = [name for name in roster if name in expected_recipients]
    need([len(senders), len(recipients)] == identity.get('required_wallet_scan_groups') == [7, 7],
         'W08_WALLET_GROUP_IDENTITY')
    return [('senders', senders), ('recipients', recipients)]


def w09_identity_contract(identity: dict) -> str:
    measured = identity.get('schema') == 'cec-a5-w09-measured-identity-v1'
    purpose = 'A5_MEASURED_POPULATION' if measured else 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'
    workload = 'cec-a5-w09-measured-workload-v1' if measured else 'cec-a5-w09-readiness-workload-v1'
    need(identity.get('schema') in ('cec-a5-w09-readiness-identity-v1', 'cec-a5-w09-measured-identity-v1')
         and identity.get('purpose') == purpose and identity.get('workload_schema') == workload
         and identity.get('performance_population') is measured
         and identity.get('mode') in ('cec', 'bft-control')
         and identity.get('kind') in ('real_wallet', 'consensus_only')
         and digest(identity.get('workload_sha256'))
         and type(identity.get('input_sha256')) is dict
         and identity['input_sha256'].get('w09_workload') == identity['workload_sha256']
         and digest(identity['input_sha256'].get('w09_benchmark')), 'W09_IDENTITY_CONTRACT')
    return purpose


def w06_readiness_identity_contract(identity: dict) -> str:
    purpose = 'READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'
    hashes = identity.get('input_sha256')
    need(identity.get('schema') == 'cec-a5-w06-readiness-identity-v1'
         and identity.get('purpose') == purpose
         and identity.get('performance_population') is False
         and identity.get('workload_id') == 'W06'
         and identity.get('workload_schema') == 'cec-a5-w06-readiness-workload-v2'
         and identity.get('mode') in ('cec', 'bft-control')
         and identity.get('kind') == 'consensus_only'
         and type(identity.get('source_sha256')) is dict
         and all(type(name) is str and name and not Path(name).is_absolute()
                 and '..' not in Path(name).parts and digest(pin)
                 for name, pin in identity['source_sha256'].items())
         and digest(identity.get('workload_sha256')) and type(hashes) is dict
         and hashes.get('w06_workload') == identity['workload_sha256']
         and all(digest(hashes.get(name)) for name in ('w06_benchmark', 'w06_result',
             'w06_authority', 'w06_helper_plan', 'w06_helper_report', 'w06_proof_report',
             'w06_malformed_payment', 'w06_honest_trace', 'generated_public')),
         'W06_READINESS_IDENTITY_CONTRACT')
    return purpose


MEASURED_IDENTITIES = {
    'W01': ('cec-concurrent-experiment-identity-v2', 'cec-concurrent-workload-v1', 'concurrent'),
    'W02': ('cec-sequential-namespace-identity-v2', 'cec-closed-loop-workload-v1', 'sequential'),
    'W03-W04': ('cec-sequential-namespace-identity-v2', 'cec-closed-loop-workload-v1', 'sequential'),
    'W05': ('cec-concurrent-experiment-identity-v3', 'cec-sustained-admission-workload-v1', 'concurrent'),
    'W06': ('cec-a5-w06-measured-identity-v1', 'cec-a5-w06-measured-workload-v1', 'concurrent'),
    'W07': ('cec-w07-experiment-identity-v1', 'cec-w07-workload-v1', 'concurrent'),
    'W08': ('cec-w08-experiment-identity-v1', 'cec-w08-workload-v1', 'concurrent'),
    'W09': ('cec-a5-w09-measured-identity-v1', 'cec-a5-w09-measured-workload-v1', 'concurrent'),
}


def measured_identity_contract(identity: dict) -> str:
    case = identity.get('workload_id')
    need(case in MEASURED_IDENTITIES, 'MEASURED_IDENTITY_CASE')
    schema, workload, _ = MEASURED_IDENTITIES[case]
    need(identity.get('schema') == schema and identity.get('workload_schema') == workload
         and identity.get('purpose') == 'A5_MEASURED_POPULATION'
         and identity.get('performance_population') is True
         and identity.get('mode') in ('cec', 'bft-control')
         and identity.get('kind') in (('real_wallet',) if case in ('W02', 'W03-W04') else ('real_wallet', 'consensus_only'))
         and digest(identity.get('workload_sha256')) and type(identity.get('input_sha256')) is dict
         and identity['input_sha256'].get(f'{case.lower()}_workload' if case in ('W06', 'W09') else 'measured_workload') == identity['workload_sha256']
         and digest(identity['input_sha256'].get(f'{case.lower()}_benchmark' if case in ('W06', 'W09') else 'measured_benchmark')),
         'MEASURED_IDENTITY_CONTRACT')
    return case


def checked_relative(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    need(not path.is_absolute() and str(path) == name and name
         and all(part not in ('', '.', '..') for part in path.parts), 'EXPORT_ALLOWLIST_PATH')
    return path


def read_bound_run_manifest(run, route: dict) -> tuple[dict, bytes]:
    """Read the exact stopped run manifest and bind its source to the route."""
    run_path = canonical(run.path)
    manifest, raw = parse_sha_ref(run_path / 'manifest.json', run.manifest_hash,
        maximum=4 * 1024 * 1024, private=True)
    need(manifest.get('schema') == 'cec-lab-manifest-v0'
         and manifest.get('run_id') == run.manifest['run_id']
         and manifest.get('code_commit') == route.get('source_commit'),
         'RUN_MANIFEST_IDENTITY')
    return manifest, raw


def run_checked_inputs(run, candidate_dir: Path, core_dir: Path, export_dir: Path,
                       driver_ref: tuple[str, str], network_ref: tuple[str, str], route: dict,
                       scanner: dict, exporter):
    run_path = canonical(run.path)
    manifest, manifest_raw = read_bound_run_manifest(run, route)
    need(manifest.get('mode') in ('cec', 'bft-control'), 'W07_W08_RUN_MODE_REQUIRED')
    candidate_dir = canonical(candidate_dir)
    core_dir = canonical(core_dir)
    export_dir = canonical(export_dir)
    need(candidate_dir.is_relative_to(run_path / 'evidence')
         and re.fullmatch(r'(?:concurrent|sequential)-[a-z0-9][a-z0-9-]{0,47}', candidate_dir.parent.name) is not None,
         'CANDIDATE_RUN_SCOPE')
    need(candidate_dir.name.startswith('candidate-summary-') and candidate_dir.parent.is_relative_to(run_path / 'evidence'),
         'CANDIDATE_PATH_SCOPE')
    run_id = run.manifest['run_id']
    measured_core = (core_dir.name == 'core-export'
        and core_dir.parent.parent == SUPPORT_EVIDENCE / 'a5-measured-successor-plan-20260930'
        and re.fullmatch(r'order-(?:0[1-9]|[1-4][0-9]|5[0-6])', core_dir.parent.name) is not None)
    need((core_dir.parent == SUPPORT_EVIDENCE / 'lab' / run_id or measured_core)
         and export_dir.parent == SUPPORT_EVIDENCE / 'lab' / run_id,
         'CORE_AND_EXPORT_RUN_SCOPE')
    core_path = core_dir / 'report.json'
    core, core_raw = parse_sha_ref(core_path, hash_file(core_path)[0], maximum=MAX_JSON)
    need(core.get('status') == core.get('private_key_scan') == 'PASS'
         and core.get('run_id') == run_id and core.get('output') == str(core_dir),
         'CORE_REPORT_NOT_PASS')
    report_path = export_dir / 'report.json'
    report, report_raw = parse_sha_ref(report_path, hash_file(report_path)[0], maximum=MAX_JSON)
    need(report.get('status') == report.get('private_key_scan') == 'PASS'
         and report.get('wallet_derived_scan') == 'NOT_RUN_FOR_THIS_EXPORT'
         and report.get('run_id') == run_id and report.get('output') == str(export_dir)
         and report.get('replay_binding') == 'EXACT_SUPERVISOR_REPLAY_AND_COMPLETE_HISTORY_ALLOWLIST',
         'COMBINED_EXPORT_NOT_QUALIFIED')
    table_path = candidate_dir / 'files-sha256.json'
    table_hash, _ = hash_file(table_path, maximum=MAX_JSON, private=True)
    table = read_json(table_path, maximum=MAX_JSON, private=True)
    need(table.get('schema') in ('cec-private-concurrent-files-v1', 'cec-private-w09-files-v1',
                                'cec-private-sequential-files-v1', 'cec-private-w06-files-v1',
                                'cec-private-a4-recovery-files-v1', 'cec-private-a4-privacy-memo-files-v1')
         and table.get('privacy_export_status') == 'NOT_SCANNED_PRIVATE_STAGING'
         and type(table.get('files_sha256')) is dict
         and report.get('source_candidate_manifest_sha256') == table_hash
         and report.get('source_core_report_sha256') == sha(core_raw), 'CANDIDATE_CORE_HASH_JOIN')
    candidate_files = table['files_sha256']
    need({path.name for path in candidate_dir.iterdir()} == set(candidate_files) | {'files-sha256.json'},
         'CANDIDATE_DIRECTORY_ALLOWLIST')
    for name, expected in candidate_files.items():
        need(type(name) is str and checked_relative(name).parent == PurePosixPath('.')
             and digest(expected), 'CANDIDATE_FILE_NAME')
        candidate_hash, _ = hash_file(candidate_dir / name, maximum=MAX_IMAGE, private=True)
        need(candidate_hash == expected, 'CANDIDATE_FILE_CHANGED')
    identity_raw = read_bytes(candidate_dir / 'identity.json', maximum=MAX_JSON, private=True)
    identity = json.loads(identity_raw)
    readiness = identity.get('schema') == 'cec-w05-readiness-identity-v1'
    w06_readiness = identity.get('schema') == 'cec-a5-w06-readiness-identity-v1'
    recovery = identity.get('schema') == 'cec-a4-recovery-identity-v1'
    privacy = identity.get('schema') == 'cec-a4-privacy-memo-identity-v1'
    w09 = identity.get('schema') in ('cec-a5-w09-readiness-identity-v1', 'cec-a5-w09-measured-identity-v1')
    measured = identity.get('performance_population') is True and not w09
    measured_case = measured_identity_contract(identity) if measured else None
    need(not measured_core or measured or w09 and identity.get('performance_population') is True,
         'MEASURED_CORE_SCOPE')
    sequential = measured_case in ('W02', 'W03-W04')
    need(candidate_dir.parent.name.startswith('sequential-' if sequential else 'concurrent-'),
         'CANDIDATE_EXECUTION_SCOPE')
    if measured:
        need(identity.get('source_sha256') == route.get('source_sha256')
             and identity.get('source_commit') == route['source_commit'], 'MEASURED_SOURCE_MAP_BINDING')
        if measured_case == 'W06':
            public = read_json(candidate_dir / 'w06.json', maximum=MAX_JSON, private=True)
            need(public.get('schema') == 'cec-a5-w06-measured-result-v1'
                 and public.get('state') == 'PASS' and public.get('purpose') == 'A5_MEASURED_POPULATION'
                 and public.get('case') == 'W06' and public.get('run_id') == run_id
                 and public.get('mode') == manifest['mode'] and public.get('kind') == identity['kind'],
                 'W06_PUBLIC_POPULATION_BINDING')
    if w06_readiness:
        purpose = w06_readiness_identity_contract(identity)
        need(identity.get('source_sha256') == route.get('source_sha256')
             and identity.get('source_commit') == route['source_commit'],
             'W06_READINESS_SOURCE_MAP_BINDING')
        public = read_json(candidate_dir / 'w06.json', maximum=MAX_JSON, private=True)
        need(public.get('schema') == 'cec-a5-w06-readiness-result-v1'
             and public.get('state') == 'PASS' and public.get('purpose') == purpose
             and public.get('case') == 'W06' and public.get('run_id') == run_id
             and public.get('manifest_sha256') == run.manifest_hash
             and public.get('mode') == manifest['mode'] and public.get('kind') == 'consensus_only',
             'W06_READINESS_PUBLIC_BINDING')
    if w09:
        purpose = w09_identity_contract(identity)
        need(identity.get('source_sha256') == route.get('source_sha256')
             and identity.get('source_commit') == route['source_commit'], 'W09_SOURCE_MAP_BINDING')
        public = read_json(candidate_dir / 'w09.json', maximum=MAX_JSON, private=True)
        expected_public = ('cec-a5-w09-measured-observations-v1' if identity['performance_population']
                           else 'cec-a5-w09-public-observations-v1')
        need(public.get('schema') == expected_public
             and public.get('purpose') == purpose and public.get('run_id') == run_id
             and public.get('mode') == manifest['mode'] and public.get('kind') == identity.get('kind'),
             'W09_PUBLIC_POPULATION_BINDING')
    if recovery or privacy:
        need(identity.get('mode') == 'cec' and identity.get('kind') == 'real_wallet'
             and identity.get('performance_population') is False
             and identity.get('source_commit') == route['source_commit']
             and identity.get('source_sha256') == route.get('source_sha256')
             and digest(identity.get('workload_sha256'))
             and identity.get('input_sha256', {}).get('workload') == identity['workload_sha256'],
             'RECOVERY_IDENTITY_CONTRACT')
    expected_table = ('cec-private-a4-privacy-memo-files-v1' if privacy else 'cec-private-a4-recovery-files-v1' if recovery else
                      'cec-private-w09-files-v1' if w09 else 'cec-private-w06-files-v1' if measured_case == 'W06' else
                      'cec-private-w06-files-v1' if w06_readiness else
                      'cec-private-sequential-files-v1' if sequential else 'cec-private-concurrent-files-v1')
    need(table.get('schema') == expected_table,
         'CANDIDATE_TABLE_KIND')
    need((measured or identity.get('schema') in {'cec-w07-experiment-identity-v1', 'cec-w08-experiment-identity-v1',
                                  'cec-w05-readiness-identity-v1', 'cec-a5-w09-readiness-identity-v1',
                                  'cec-a5-w09-measured-identity-v1', 'cec-a5-w06-readiness-identity-v1',
                                  'cec-a4-recovery-identity-v1', 'cec-a4-privacy-memo-identity-v1'})
         and (measured or w09 or w06_readiness
              or identity.get('kind') == ('consensus_only' if readiness else 'real_wallet'))
         and (not readiness or (identity.get('performance_population') is False
              and identity.get('workload_schema') == 'cec-w05-readiness-workload-v1'))
         and identity.get('privacy_export_status') == 'NOT_SCANNED_PRIVATE_STAGING'
         and identity.get('source_tree_dirty') is False and identity.get('run_id') == run_id
         and identity.get('mode') == manifest.get('mode')
         and identity.get('config_hash_hex') == manifest.get('config_hash_hex')
         and identity.get('profile_id_hex') == manifest.get('profile_id_hex')
         and identity.get('engine_genesis_sha256') == manifest.get('engine_genesis_sha256'),
         'CANDIDATE_RUN_BINDING')
    need(identity.get('input_sha256', {}).get('run_manifest') == run.manifest_hash
         and identity.get('input_sha256', {}).get('driver_freeze') == driver_ref[1]
         and identity.get('input_sha256', {}).get('network_freeze') == network_ref[1],
         'MATCHING_BUILD_DESCRIPTORS_REQUIRED')
    need(driver_ref[0].is_relative_to(SUPPORT_EVIDENCE) and network_ref[0].is_relative_to(SUPPORT_EVIDENCE)
         and hash_file(driver_ref[0], maximum=MAX_JSON)[0] == driver_ref[1]
         and hash_file(network_ref[0], maximum=MAX_JSON)[0] == network_ref[1],
         'BUILD_DESCRIPTOR_REFERENCE')
    exporter_path = ROOT / ('scripts/cec-a4-privacy-inputs.py' if privacy else 'scripts/cec-a4-recovery-inputs.py' if recovery else 'scripts/cec-concurrent-export.py')
    exporter_hash, _ = hash_file(exporter_path, maximum=MAX_JSON)
    scanner_hash = (hash_file(ROOT / 'scripts/cec-concurrent-export.py', maximum=MAX_JSON)[0]
                    if recovery or privacy else exporter_hash)
    need(identity.get('exporter_sha256') == exporter_hash and report.get('scanner_sha256') == scanner_hash,
         'EXPORTER_SOURCE_BINDING')
    required = (exporter.export_payloads('privacy-memo') if privacy else {'identity.json', 'recovery.json', 'stopped-replay.json', 'companion.json', 'experiment-report.md'}
        if recovery else exporter.export_payloads('sequential', drain=True) if sequential else
        exporter.export_payloads('w06' if measured_case == 'W06' or w06_readiness else 'w09' if w09 else 'concurrent',
            w07=identity.get('schema') == 'cec-w07-experiment-identity-v1'))
    need(set(candidate_files) == required and type(report.get('required_wallet_scan_groups')) is list
         and report.get('required_wallet_scan_groups') == identity.get('required_wallet_scan_groups'),
         'CANDIDATE_PAYLOAD_SCHEMA')
    prefix = 'benchmarks/' + candidate_dir.parent.name + '/'
    allowlist = report.get('files_sha256')
    need(type(allowlist) is dict and report['source_candidate_manifest_sha256'] == table_hash,
         'COMBINED_ALLOWLIST_REQUIRED')
    need(allowlist.get(prefix + 'files-sha256.json') == table_hash, 'COMBINED_CANDIDATE_TABLE_JOIN')
    for relative, expected in candidate_files.items():
        need(digest(expected) and allowlist.get(prefix + relative) == expected,
             'COMBINED_CANDIDATE_PAYLOAD_JOIN')
    need(allowlist.get(prefix + 'identity.json') == sha(identity_raw), 'COMBINED_IDENTITY_JOIN')
    need(identity.get('source_commit') in (None, route['source_commit'])
         and identity.get('exporter_sha256') == exporter_hash, 'CANDIDATE_SOURCE_BINDING')
    history_hashes = {name: value for name, value in allowlist.items() if name.startswith('verified-history/')}
    need('verified-history/result.json' in history_hashes and all(digest(value) for value in history_hashes.values()),
         'SIGNED_HISTORY_ALLOWLIST_REQUIRED')
    expected_validator_ids = [row['operator_id'] for row in manifest.get('validators', [])]
    need(len(expected_validator_ids) == 4 and len(set(expected_validator_ids)) == 4,
         'FOUR_VALIDATOR_RUN_REQUIRED')
    replay_path = export_dir / 'verified-history/result.json'
    replay_hash, _ = hash_file(replay_path, maximum=MAX_JSON)
    need(replay_hash == history_hashes['verified-history/result.json'], 'SIGNED_REPLAY_REPORT_HASH')
    replay = read_json(replay_path, maximum=MAX_JSON)
    verified = replay.get('verified', {})
    height = replay.get('height')
    need(replay.get('status') == 'PASS' and replay.get('validators') == 4
         and type(height) is int and 1 <= height <= 4096
         and verified.get('status') == 'VERIFIED_SIGNED_FULL_REPLAY'
         and verified.get('height') == height, 'SIGNED_FULL_REPLAY_REQUIRED')
    needed_history = {'verified-history/result.json'}
    for operator in expected_validator_ids:
        needed_history.add(f'verified-history/{operator}-observer.log')
        for current in range(1, height + 1):
            needed_history.add(f'verified-history/{operator}/block-{current}.json')
            needed_history.add(f'verified-history/{operator}/commit-{current}.json')
    need(needed_history <= set(history_hashes), 'COMPLETE_SIGNED_HISTORY_FILES_REQUIRED')
    export_file_sizes = {}
    for relative, expected in sorted(allowlist.items()):
        rel = checked_relative(relative)
        path = export_dir.joinpath(*rel.parts)
        found, size = hash_file(path, maximum=MAX_IMAGE)
        need(found == expected, 'COMBINED_EXPORT_PAYLOAD_CHANGED')
        export_file_sizes[relative] = size
    need(type(report.get('bytes_scanned')) is int
         and report['bytes_scanned'] == sum(export_file_sizes.values())
         and type(report.get('matcher_count')) is int and report['matcher_count'] > 0
         and report.get('scan_scope') == 'files_sha256 payload bytes counted; report separately scanned before placement',
         'ACTUAL_NONWALLET_SCAN_CENSUS')
    supervisor_path = candidate_dir.parent / 'result.json'
    closeout_path = candidate_dir.parent / 'closeout.json'
    supervisor_hash, _ = hash_file(supervisor_path, maximum=MAX_JSON, private=True)
    closeout_hash, _ = hash_file(closeout_path, maximum=MAX_JSON, private=True)
    need(identity['input_sha256'].get('supervisor_result') == supervisor_hash
         and identity['input_sha256'].get('closeout') == closeout_hash, 'SUPERVISOR_CONTEXT_HASH_JOIN')
    supervisor = read_json(supervisor_path, maximum=MAX_JSON, private=True)
    closeout = read_json(closeout_path, maximum=MAX_JSON, private=True)
    need(supervisor.get('status') == closeout.get('status') == 'PASS'
         and supervisor.get('run_id') == closeout.get('run_id') == run_id
         and supervisor.get('stopped', {}).get('status') == 'STOPPED'
         and supervisor.get('stopped', {}).get('history_preserved') is True
         and supervisor.get('verified_replay') == replay,
         'INDEPENDENT_SUPERVISOR_REPLAY_JOIN')
    if w09:
        w09_scan_inputs(run_path, candidate_dir.parent, supervisor, identity, run.manifest_hash)
    measured_groups = (measured_scan_inputs(run_path, candidate_dir.parent, supervisor,
        {**identity, 'workload_id': 'W09'} if w09 else identity,
        run.manifest_hash, route, driver_ref, network_ref, exporter, core_dir)
        if measured or measured_core else None)
    if recovery:
        exporter.stopped_context(supervisor, closeout, manifest, run.manifest_hash, supervisor_hash, execution='recovery')
        native_hash, _ = hash_file(candidate_dir.parent/'a4-recovery/result.json', maximum=MAX_JSON, private=True)
        need(closeout.get('recovery_native_result_sha256') == native_hash, 'RECOVERY_CLOSEOUT_NATIVE_DIGEST')
        workload_path = run_path / 'evidence/a4-recovery-inputs/workload.json'
        workload_hash, _ = hash_file(workload_path, maximum=MAX_JSON, private=True)
        need(workload_hash == identity['workload_sha256'] == supervisor.get('workload_sha256'),
             'RECOVERY_RETAINED_WORKLOAD_BINDING')
    need(report.get('required_wallet_scan_groups') == identity.get('required_wallet_scan_groups'),
         'REQUIRED_WALLET_GROUP_JOIN')
    w06_groups = (w06_readiness_scan_inputs(run_path, candidate_dir, supervisor,
        identity, manifest, run.manifest_hash, route, replay, exporter) if w06_readiness else None)
    if privacy:
        exporter.stopped_context(supervisor,closeout,manifest,run.manifest_hash,supervisor_hash,execution='privacy-memo')
        case=exporter.privacy_builder({'source_sha256':identity['source_sha256']})
        native_path=candidate_dir.parent/'privacy-native.json'
        native_hash,_=hash_file(native_path,maximum=MAX_JSON,private=True)
        native=read_json(native_path,maximum=MAX_JSON,private=True)
        need(native==supervisor.get('a4_privacy') and identity['input_sha256'].get('privacy_native_result')==native_hash
            and closeout.get('privacy_native_result_sha256')==native_hash,'PRIVACY_CLOSEOUT_NATIVE_DIGEST')
        public=case.projection(native,replay);public['run_id']=run_id
        need(read_json(candidate_dir/'privacy.json',maximum=MAX_JSON,private=True)==public,'PRIVACY_PUBLIC_CAPTURE_BINDING')
        workload_path=run_path/'evidence/privacy-memo-inputs/workload.json'
        workload_hash,_=hash_file(workload_path,maximum=MAX_JSON,private=True)
        need(workload_hash==identity['workload_sha256']==supervisor.get('workload_sha256'),'PRIVACY_RETAINED_WORKLOAD_BINDING')
    extra = recovery_scan_inputs(run_path, candidate_dir.parent, supervisor, identity, height) if recovery else {}
    if recovery:
        public = read_json(candidate_dir / 'recovery.json', maximum=MAX_JSON, private=True)
        stopped_public = read_json(candidate_dir / 'stopped-replay.json', maximum=MAX_JSON, private=True)
        need(public.get('schema') == 'cec-a4-recovery-public-result-v1' and public.get('status') == 'PASS'
             and public.get('run_id') == run_id and public.get('mode') == 'cec'
             and public.get('tx_id_hex') == extra['recovery_tx_id_hex']
             and type(public.get('verified_height')) is int and public['verified_height'] == height
             and public.get('backup_mode') == '0600' and public.get('performance_population') is False
             and public.get('resource_measurements') == 'NOT_RUN_FOR_THIS_CASE'
             and all(public.get(key) is True for key in ('actual_pending_unknown', 'sender_reaped_after_publication',
                'independent_receipt_after_sender_disappearance',
                'authenticated_checkpoint_inclusion_after_sender_disappearance', 'fresh_encrypted_backup_full_scan',
                'owned_values_match', 'seed_recovery_guard_preserved')), 'RECOVERY_PUBLIC_RESULT_BINDING')
        need(stopped_public.get('schema') == 'cec-a4-recovery-stopped-replay-v1'
             and stopped_public.get('status') == 'PASS' and stopped_public.get('run_id') == run_id
             and stopped_public.get('mode') == 'cec' and stopped_public.get('validators') == 4
             and type(stopped_public.get('height')) is int and stopped_public['height'] == height
             and stopped_public.get('verified_signed_full_replay') is True, 'RECOVERY_PUBLIC_REPLAY_BINDING')
    return {**extra, 'measured_wallet_groups': w06_groups or measured_groups,
        'manifest': manifest, 'manifest_sha256': sha(manifest_raw), 'identity': identity,
        'identity_sha256': sha(identity_raw), 'candidate_files': candidate_files,
        'candidate_manifest_sha256': table_hash, 'report': report, 'report_sha256': sha(report_raw),
        'core_sha256': sha(core_raw), 'history_hashes': dict(sorted(history_hashes.items())),
        'history_hashes_sha256': sha(encoded(dict(sorted(history_hashes.items())))),
        'replay': replay, 'height': height, 'supervisor_sha256': supervisor_hash,
        'closeout_sha256': closeout_hash, 'export_allowlist': allowlist,
        'exporter_sha256': exporter_hash, 'export_file_sizes': export_file_sizes}


def measured_scan_inputs(run_path: Path, case_directory: Path, supervisor: dict,
                         identity: dict, manifest_hash: str, route: dict,
                         driver_ref, network_ref, exporter, core_dir: Path):
    """Bind measured scans to the actual fixed campaign plan and initialization."""
    case = measured_identity_contract(identity)
    _, workload_schema, execution = MEASURED_IDENTITIES[case]
    hashes = identity['input_sha256']
    benchmark_key = f'{case.lower()}_benchmark' if case in ('W06', 'W09') else 'measured_benchmark'
    benchmark, _ = parse_sha_ref(run_path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json',
        hashes[benchmark_key], private=True)
    benchmark_schema = ('cec-ironwood-sequential-namespace-benchmark-v1' if execution == 'sequential' else
        'cec-ironwood-w06-successor-namespace-benchmark-v1' if case == 'W06' else
        'cec-ironwood-w09-successor-namespace-benchmark-v1' if case == 'W09' else
        'cec-ironwood-w07-namespace-benchmark-v1' if case == 'W07' else
        'cec-ironwood-w08-namespace-benchmark-v1' if case == 'W08' else 'cec-ironwood-namespace-benchmark-v1')
    need(benchmark.get('schema') == benchmark_schema
         and benchmark.get('run_id') == identity['run_id'] and benchmark.get('manifest_sha256') == manifest_hash
         and benchmark.get('kind') == identity['kind']
         and benchmark.get('name') == case_directory.name.removeprefix(execution + '-')
         and benchmark.get('workload_sha256') == identity['workload_sha256'] == supervisor.get('workload_sha256'),
         'MEASURED_BENCHMARK_BINDING')
    if case == 'W06':
        need(type(benchmark.get('w06_authority')) is dict
             and benchmark['w06_authority'] == supervisor.get('w06_authority'), 'W06_RETAINED_AUTHORITY_BINDING')
    reference = benchmark.get('measured_preparation_plan')
    need(type(reference) is dict and set(reference) == {'path', 'sha256'}
         and reference['sha256'] == hashes.get('measured_preparation_plan'), 'MEASURED_PREPARATION_REFERENCE')
    future = SUPPORT_EVIDENCE / 'a5-measured-successor-plan-20260930'
    preparation_path = canonical(Path(reference['path']))
    need(preparation_path.parent.parent == future
         and re.fullmatch(r'order-(?:0[1-9]|[1-4][0-9]|5[0-6])', preparation_path.parent.name)
         and preparation_path.name == 'preparation-plan.json', 'MEASURED_PREPARATION_SCOPE')
    need(core_dir == preparation_path.parent / 'core-export', 'MEASURED_CORE_PREPARATION_JOIN')
    plan, _ = parse_sha_ref(preparation_path, reference['sha256'], private=True)
    need(plan.get('schema') == 'cec-namespace-a5-measured-preparation-plan-v1'
         and plan.get('case') == case and plan.get('execution') == execution
         and plan.get('run') == str(run_path) and plan.get('run_id') == identity['run_id']
         and plan.get('manifest_sha256') == manifest_hash and plan.get('name') == benchmark['name']
         and plan.get('mode') == identity['mode'] and plan.get('kind') == identity['kind']
         and plan.get('source_commit') == route['source_commit'], 'MEASURED_PREPARATION_BINDING')
    refs = plan.get('references', {})
    need(refs.get('driver_freeze') == {'path': str(driver_ref[0]), 'sha256': driver_ref[1]}
         and refs.get('network_freeze') == {'path': str(network_ref[0]), 'sha256': network_ref[1]},
         'MEASURED_PREPARATION_FREEZES')
    def public_ref(label):
        ref = refs.get(label)
        need(type(ref) is dict and set(ref) == {'path', 'sha256'}, 'MEASURED_PUBLIC_REFERENCE')
        path = canonical(Path(ref['path']))
        need(path.is_relative_to(SUPPORT_EVIDENCE), 'MEASURED_PUBLIC_REFERENCE_SCOPE')
        return parse_sha_ref(path, ref['sha256'])[0]
    frozen_route = public_ref('freeze_route')
    adoption = public_ref('freeze_adoption')
    need(frozen_route == route, 'MEASURED_ADOPTION_ROUTE')
    planner_path = ROOT / 'scripts/cec-a5-campaign-plan.py'
    publisher_path = ROOT / 'scripts/qualification/native-validation/publish.py'
    build_path = HERE / 'build.py'
    need(hash_file(planner_path, maximum=MAX_JSON)[0] == route['source_sha256'].get('scripts/cec-a5-campaign-plan.py')
         and hash_file(publisher_path, maximum=MAX_JSON)[0] == route['source_sha256'].get('scripts/qualification/native-validation/publish.py')
         and hash_file(build_path, maximum=MAX_JSON)[0] == route['source_sha256'].get('scripts/qualification/native-validation/build.py'),
         'MEASURED_FIXED_SOURCE_BINDING')
    planner = import_source('native_validation_measured_planner', planner_path)
    publisher = import_source('native_validation_measured_publisher', publisher_path)
    publisher.B = import_source('native_validation_measured_build', build_path)
    need(adoption.get('state') == 'APPROVED_BUILD_FOR_A5_MEASURED_SUCCESSOR'
         and adoption.get('campaign_scope') == planner.SCOPE, 'MEASURED_ADOPTION_SCOPE')
    publisher.validate_adoption_scope(adoption, route, refs['freeze_route'], refs.get('freeze_producer'))
    review_ref = adoption.get('independent_artifact_review', {})
    need(type(review_ref) is dict and set(review_ref) == {'path', 'sha256'}, 'MEASURED_REVIEW_REFERENCE')
    review_path = canonical(Path(review_ref['path']))
    need(review_path.is_relative_to(SUPPORT_EVIDENCE), 'MEASURED_REVIEW_SCOPE')
    review, _ = parse_sha_ref(review_path, review_ref['sha256'])
    publisher.validate_independent_review(review, adoption, route, refs['freeze_route'], refs.get('freeze_producer'))
    workload = public_ref('workload')
    initializer = public_ref('initializer_plan')
    expected_workload, expected_initializers, _ = planner.definitions()[case]
    need(workload == expected_workload and initializer == expected_initializers[identity['mode']]
         and workload.get('schema') == workload_schema
         and refs['workload']['sha256'] == identity['workload_sha256'], 'MEASURED_FIXED_INPUTS')
    retained_path = canonical(Path(benchmark.get('workload', '')))
    need(retained_path.is_relative_to(ROOT / '.local'), 'MEASURED_RETAINED_WORKLOAD_SCOPE')
    retained, _ = parse_sha_ref(retained_path, identity['workload_sha256'], private=True)
    need(retained == workload, 'MEASURED_RETAINED_WORKLOAD_BINDING')
    manifest, _ = parse_sha_ref(run_path / 'manifest.json', manifest_hash, private=True)
    immutable = manifest.get('immutable_files_sha256', {})
    request, _ = parse_sha_ref(run_path / 'generation-request.json', immutable.get('generation-request.json'), private=True)
    generated, _ = parse_sha_ref(run_path / 'generated-public.json', immutable.get('generated-public.json'), private=True)
    names = [row['name'] for row in initializer['wallets']]
    need(request.get('plan') == initializer and generated.get('wallet_names') == names
         and hashes.get('generated_public') == immutable['generated-public.json']
         and {name for name in immutable if name.startswith('wallet-configs/')} ==
             {f'wallet-configs/{name}.json' for name in names}, 'MEASURED_IMMUTABLE_INITIALIZER')
    for name in names:
        relative = f'wallet-configs/{name}.json'
        config, _ = parse_sha_ref(run_path / relative, immutable[relative], private=True)
        need(config.get('wallet_dir') == str(run_path / 'wallets' / name)
             and config.get('keyring_dir') == str(run_path / 'keyrings' / name),
             'MEASURED_WALLET_CONFIG_PATHS')
    return public_wallet_groups(identity, names, exporter)


def w06_readiness_scan_inputs(run_path: Path, candidate_dir: Path, supervisor: dict,
                              identity: dict, manifest: dict, manifest_hash: str,
                              route: dict, replay: dict, exporter):
    """Rejoin readiness output to its fixed source, authority and fresh initializer."""
    w06_readiness_identity_contract(identity)
    case_directory = candidate_dir.parent
    need(case_directory.parent == run_path / 'evidence'
         and re.fullmatch(r'concurrent-[a-z0-9][a-z0-9-]{0,47}', case_directory.name) is not None,
         'W06_READINESS_CASE_SCOPE')
    sources = identity['source_sha256']
    required_sources = ('scripts/cec-a5-w06-malformed-inputs.py',
        'crates/cec-lab/tests/a5_malformed_native.py',
        'crates/cec-node/examples/n02_malformed_pressure.rs',
        'crates/cec-crypto/examples/a4_malformed_proof.rs',
        'crates/cec-wallet/examples/concurrent_load.rs')
    need(sources == route.get('source_sha256')
         and all(sources.get(name) == hash_file(ROOT / name, maximum=MAX_JSON)[0]
                 for name in required_sources), 'W06_READINESS_FIXED_SOURCE_BINDING')
    builder = import_source('native_validation_w06_readiness_builder',
        ROOT / 'scripts/cec-a5-w06-malformed-inputs.py')
    controller = import_source('native_validation_w06_readiness_controller',
        ROOT / 'crates/cec-lab/tests/a5_malformed_native.py')
    benchmark_path = canonical(Path(run_path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json'))
    benchmark, _ = parse_sha_ref(benchmark_path, identity['input_sha256']['w06_benchmark'], private=True)
    need(benchmark.get('schema') == 'cec-ironwood-w06-successor-namespace-benchmark-v1'
         and benchmark.get('workload_id') == 'W06' and benchmark.get('run_id') == identity['run_id']
         and benchmark.get('manifest_sha256') == manifest_hash
         and benchmark.get('name') == case_directory.name.removeprefix('concurrent-')
         and benchmark.get('kind') == 'consensus_only'
         and benchmark.get('workload_sha256') == identity['workload_sha256']
         == supervisor.get('workload_sha256')
         and benchmark.get('w06_authority') == supervisor.get('w06_authority'),
         'W06_READINESS_BENCHMARK_BINDING')
    retained_path = canonical(Path(benchmark.get('workload', '')))
    need(retained_path.is_relative_to(ROOT / '.local'), 'W06_READINESS_WORKLOAD_SCOPE')
    retained, _ = parse_sha_ref(retained_path, identity['input_sha256']['w06_workload'], private=True)
    need(retained == builder.workload('readiness')
         and retained.get('schema') == identity['workload_schema']
         and retained.get('purpose') == identity['purpose'], 'W06_READINESS_WORKLOAD_BINDING')
    authority_ref = supervisor.get('w06_authority')
    need(type(authority_ref) is dict and set(authority_ref) == {'path', 'sha256'}
         and authority_ref.get('sha256') == identity['input_sha256']['w06_authority'],
         'W06_READINESS_AUTHORITY_REFERENCE')
    authority_path = canonical(Path(authority_ref['path']))
    need(authority_path.is_relative_to(SUPPORT_EVIDENCE), 'W06_READINESS_AUTHORITY_SCOPE')
    authority, _ = parse_sha_ref(authority_path, authority_ref['sha256'])
    authority_fields = {'schema', 'state', 'source_commit', 'source_sha256', 'build_freeze',
        'driver_freeze', 'network_freeze', 'roles', 'qualification', 'independent_review'}
    need(set(authority) == authority_fields
         and authority.get('schema') == controller.AUTHORITY
         and authority.get('state') == 'REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN'
         and authority.get('source_commit') == identity['source_commit'] == manifest['code_commit']
         and authority.get('source_sha256') == sources
         and type(authority.get('roles')) is dict and set(authority['roles']) == set(controller.ROLES)
         and all(type(authority['roles'][role]) is dict
                 and set(authority['roles'][role]) == {'path', 'sha256', 'bytes', 'source'}
                 and authority['roles'][role].get('source') == source
                 and digest(authority['roles'][role].get('sha256'))
                 and type(authority['roles'][role].get('bytes')) is int
                 and 1 <= authority['roles'][role]['bytes'] <= 1024**3
                 for role, source in controller.ROLES.items()), 'W06_READINESS_AUTHORITY_BINDING')
    result_path = case_directory / 'w06-result.json'
    native, _ = parse_sha_ref(result_path, identity['input_sha256']['w06_result'], private=True)
    public = read_json(candidate_dir / 'w06.json', maximum=MAX_JSON, private=True)
    try:
        controller.validate_result(public, purpose='readiness')
    except Exception as error:
        raise Refused('W06_READINESS_RESULT_CONTRACT') from error
    need(native == public == supervisor.get('driver')
         and public['source']['authority_sha256'] == sha(controller.encoded(authority))
         and public['replay'] == {'status': replay['verified']['status'], 'height': replay['height']},
         'W06_READINESS_RESULT_BINDING')
    immutable = manifest.get('immutable_files_sha256')
    need(type(immutable) is dict, 'W06_READINESS_INITIALIZER_BINDING')
    request, _ = parse_sha_ref(run_path / 'generation-request.json',
        immutable.get('generation-request.json'), private=True)
    generated, _ = parse_sha_ref(run_path / 'generated-public.json',
        immutable.get('generated-public.json'), private=True)
    initializer = builder.initializer('readiness', identity['mode'])
    names = [row['name'] for row in initializer['wallets']]
    need(request.get('plan') == initializer
         and generated.get('wallet_names') == names == ['r00', 'r-measured', 's00', 's01', 's02']
         and identity['input_sha256']['generated_public'] == immutable.get('generated-public.json')
         and {name for name in immutable if name.startswith('wallet-configs/')} ==
             {f'wallet-configs/{name}.json' for name in names}, 'W06_READINESS_INITIALIZER_BINDING')
    for name in names:
        relative = f'wallet-configs/{name}.json'
        config, _ = parse_sha_ref(run_path / relative, immutable[relative], private=True)
        need(config.get('wallet_dir') == str(run_path / 'wallets' / name)
             and config.get('keyring_dir') == str(run_path / 'keyrings' / name),
             'W06_READINESS_WALLET_CONFIG_BINDING')
    return public_wallet_groups(identity, names, exporter)


def w09_scan_inputs(run_path: Path, case_directory: Path, supervisor: dict,
                    identity: dict, manifest_hash: str):
    benchmark_path = run_path / 'evidence/ironwood-concurrent-namespace-01/benchmark-input.json'
    benchmark_hash, _ = hash_file(benchmark_path, maximum=MAX_JSON, private=True)
    benchmark = read_json(benchmark_path, maximum=MAX_JSON, private=True)
    need(benchmark_hash == identity['input_sha256']['w09_benchmark']
         and benchmark.get('schema') == 'cec-ironwood-w09-successor-namespace-benchmark-v1'
         and benchmark.get('workload_id') == 'W09' and benchmark.get('run_id') == identity['run_id']
         and benchmark.get('manifest_sha256') == manifest_hash
         and benchmark.get('name') == case_directory.name.removeprefix('concurrent-')
         and benchmark.get('kind') == identity['kind']
         and type(benchmark.get('w09_authority')) is dict
         and benchmark['w09_authority'] == supervisor.get('w09_authority')
         and benchmark.get('workload_sha256') == supervisor.get('workload_sha256') == identity['workload_sha256'],
         'W09_RETAINED_BENCHMARK_BINDING')
    workload_path = canonical(benchmark.get('workload', ''))
    need(workload_path.is_relative_to(ROOT / '.local'), 'W09_RETAINED_WORKLOAD_SCOPE')
    workload_hash, _ = hash_file(workload_path, maximum=MAX_JSON, private=True)
    workload = read_json(workload_path, maximum=MAX_JSON, private=True)
    need(workload_hash == identity['input_sha256']['w09_workload'] == identity['workload_sha256']
         and workload.get('schema') == identity['workload_schema']
         and workload.get('purpose') == identity['purpose'], 'W09_RETAINED_WORKLOAD_BINDING')


def recovery_scan_inputs(run_path: Path, case_directory: Path, supervisor: dict,
                         identity: dict, height: int) -> dict:
    need(case_directory.parent == run_path / 'evidence'
         and re.fullmatch(r'concurrent-a4-recovery-0[1-4]', case_directory.name) is not None,
         'RECOVERY_CASE_SCOPE')
    native_path = case_directory / 'a4-recovery/result.json'
    native_hash, _ = hash_file(native_path, maximum=MAX_JSON, private=True)
    native = read_json(native_path, maximum=MAX_JSON, private=True)
    stage = native.get('stages', {}).get('fresh_encrypted_secret_backup_rescan', {})
    need(identity.get('input_sha256', {}).get('recovery_native_result') == native_hash
         and supervisor.get('a4_recovery') == native
         and native.get('schema') == 'cec-a4-successor-recovery-native-result-v1'
         and native.get('status') == 'PASS' and digest(native.get('tx_id_hex'))
         and stage.get('schema') == 'cec-a4-successor-wallet-backup-rescan-v1'
         and stage.get('outcome') == 'PASS' and stage.get('tx_id_hex') == native['tx_id_hex']
         and type(stage.get('verified_height')) is int and stage['verified_height'] == height
         and stage.get('backup_mode') == '0600' and stage.get('backup_plaintext_exported') is False
         and all(stage.get(key) is True for key in ('fresh_wallet_directory', 'full_history_from_trusted_genesis',
            'checkpointed_payment_independently_owned', 'owned_values_match', 'seed_recovery_guard_preserved')),
         'RECOVERY_NATIVE_SCANNER_BINDING')
    stages = native.get('stages', {})
    first = stages.get('publication_before_disconnect', {})
    closed = stages.get('sender_after_publication_closed', {})
    second = stages.get('receipt_after_sender_disappearance', {})
    included = stages.get('checkpoint_inclusion_after_sender_disappearance', {})
    need(all(type(event.get('observed_ns')) is int and event['observed_ns'] >= 0
             for event in (first, closed, second, included))
         and first['observed_ns'] < closed['observed_ns'] < second['observed_ns'] <= included['observed_ns']
         and all(event.get('child', {}).get('exit_code') == 0
                 and event.get('child', {}).get('reaped') is True
                 and event.get('child', {}).get('identity_absent') is True
                 for event in (first, closed, second, included))
         and all(event.get('result', {}).get('tx_id_hex') == native['tx_id_hex']
                 and event.get('result', {}).get('receipt_independently_verified') is True
                 and event.get('receipt_fetched_from_validator') is True
                 and event.get('native_proof_and_receipt_verified') is True
                 for event in (first, second, included))
         and included.get('result', {}).get('state') == 'CHECKPOINTED'
         and type(included['result'].get('checkpoint_height_verified')) is int
         and type(second.get('result', {}).get('checkpoint_height_verified')) is int
         and 1 <= second['result']['checkpoint_height_verified']
             <= included['result']['checkpoint_height_verified'] <= height,
         'RECOVERY_CHECKPOINT_INCLUSION_SCANNER_BINDING')
    parent = case_directory / 'a4-recovery/backup-rescan'
    wallets = [{'wallet_directory': str(private_directory(parent / 'restored-wallet')),
                'keyring_directory': str(private_directory(parent / 'restored-keyring'))}]
    return {'recovery_wallet_sources': wallets, 'recovery_native_result_sha256': native_hash,
            'recovery_tx_id_hex': native['tx_id_hex']}


def scan_result_valid(result: dict, *, run_id: str, report_sha256: str, height: int,
                      scanned_files: int, scanned_bytes: int, wallet_count: int) -> bool:
    coverage = result.get('coverage_counts')
    required_coverage = {'wallet_zip32_seed': wallet_count,
        'native_spending_key': wallet_count,
        'native_full_viewing_key': wallet_count,
        'native_incoming_viewing_key': 2 * wallet_count}
    return (result.get('schema') == 'cec-wallet-privacy-scan-result-v1'
        and type(wallet_count) is int and 1 <= wallet_count <= 16
        and result.get('status') == 'PASS' and result.get('run_id') == run_id
        and result.get('export_report_sha256') == report_sha256
        and type(result.get('scanned_files')) is int and result['scanned_files'] == scanned_files
        and type(result.get('scanned_bytes')) is int and result['scanned_bytes'] == scanned_bytes
        and result.get('failed_public_file_index') is None and result.get('matched') is False
        and result.get('history_kind') == 'native_signed_history'
        and result.get('verified_height') == height
        and type(result.get('unique_matchers')) is int and result['unique_matchers'] > 0
        and type(coverage) is dict
        and all(type(coverage.get(name)) is int and coverage[name] == count
                for name, count in required_coverage.items())
        and result.get('wallet_histories_unchanged') is True)


def scan_one(args, B, route, run, context, scanner, scanner_ref, group_label, wallet_names,
             history_directory, history_height, output_root, plan_directory, bounded):
    run_path = Path(run.path)
    group_safe = re.fullmatch(r'[a-z0-9][a-z0-9-]{0,31}', group_label)
    need(group_safe is not None and 1 <= len(wallet_names) <= 16, 'SCAN_GROUP_BOUND')
    plan_path = plan_directory / (group_label + '-plan.json')
    result_path = output_root / (group_label + '.json')
    need(not plan_path.exists() and not result_path.exists(), 'SCAN_OUTPUT_CREATE_ONLY')
    if context['identity'].get('schema') == 'cec-a4-recovery-identity-v1' and group_label == 'restored':
        need(wallet_names == ['restored'] and len(context.get('recovery_wallet_sources', [])) == 1,
             'RECOVERY_RESTORED_GROUP_REQUIRED')
        wallets = context['recovery_wallet_sources']
    else:
        wallets = [{'wallet_directory': str(run_path / 'wallets' / name),
                    'keyring_directory': str(run_path / 'keyrings' / name)} for name in wallet_names]
    plan = {'schema': 'cec-wallet-privacy-scan-plan-v1', 'run_directory': str(run_path),
        'run_manifest_sha256': run.manifest_hash, 'export_directory': str(args.export_dir),
        'export_report_sha256': context['report_sha256'], 'wallets': wallets,
        'history': {'kind': 'signed', 'directory': str(history_directory), 'height': history_height},
        'output_file': str(result_path)}
    plan_ref = write_new(plan_path, encoded(plan), mode=0o600)
    label = 'wallet-scan-command-' + group_label
    record_path = output_root / (label + '.json')
    log_path = output_root / (label + '.log')
    need(not record_path.exists() and not log_path.exists(), 'SCAN_EVIDENCE_CREATE_ONLY')
    image = scanner['image']['path']
    command = [image,
        '--ignored', '--exact', ENTRY, '--test-threads=1']
    env = os.environ.copy()
    env.update({'CEC_WALLET_PRIVACY_SCAN_PLAN': str(plan_path),
        'CEC_LAB_REPOSITORY': str(ROOT), 'RAYON_NUM_THREADS': '2'})
    command_record, record_raw, log_hash, log_bytes = None, None, None, None
    record = {}
    try:
        command_record = run_bounded(bounded, command, ROOT, output_root,
            label, SCAN_TIMEOUT, env)
        if record_path.exists():
            record_raw = read_bytes(record_path, maximum=1024 * 1024, private=True)
            record = json.loads(record_raw)
        if log_path.exists():
            log_hash, log_bytes = hash_file(log_path, maximum=64 * 1024 * 1024, private=True)
    except Exception:
        # Preserve the bounded helper's log/record and let later declared groups run.
        pass
    evidence_ok = (type(record) is dict and record == command_record
        and record.get('cwd') == str(ROOT) and record.get('command') == command
        and record.get('timeout_seconds') == SCAN_TIMEOUT
        and record.get('timed_out_or_interrupted') is False
        and record.get('output_limit_exceeded') is False
        and record.get('output_limit_bytes') == 64 * 1024**2
        and record.get('result') == 'PASS' and record.get('exit_code') == 0
        and record.get('log') == str(log_path) and log_hash is not None)
    result = None
    result_hash = None
    result_bytes = None
    try:
        if result_path.exists():
            result_raw = read_bytes(result_path, maximum=4 * 1024 * 1024, private=True)
            result = json.loads(result_raw)
            result_hash, result_bytes = sha(result_raw), len(result_raw)
    except Exception:
        result = None
    allowlist_bytes = sum(context['export_file_sizes'].values())
    valid = (evidence_ok and type(result) is dict and scan_result_valid(result,
        run_id=context['manifest']['run_id'], report_sha256=context['report_sha256'],
        height=history_height, scanned_files=len(context['export_allowlist']),
        scanned_bytes=allowlist_bytes, wallet_count=len(wallet_names)))
    row = {'group': group_label, 'wallet_count': len(wallet_names),
        'status': 'PASS' if valid else 'FAIL', 'plan': plan_ref,
        'plan_sha256': plan_ref['sha256'],
        'result_sha256': result_hash, 'result_bytes': result_bytes,
        'command_record_sha256': sha(record_raw) if record_raw is not None else None,
        'command_log_sha256': log_hash,
        'command_log_bytes': log_bytes, 'exit_code': record.get('exit_code'),
        'timed_out_or_interrupted': record.get('timed_out_or_interrupted'),
        'output_limit_exceeded': record.get('output_limit_exceeded'),
        'scanner_result': ({'scanned_files': result.get('scanned_files'),
            'scanned_bytes': result.get('scanned_bytes'), 'matched': result.get('matched'),
            'history_kind': result.get('history_kind'), 'verified_height': result.get('verified_height'),
            'wallet_histories_unchanged': result.get('wallet_histories_unchanged')}
            if type(result) is dict else None)}
    return row


def privacy_scan(args) -> dict:
    os.umask(0o077)
    B, route, before_source, before_tools = route_context(args.route, args.route_sha256, args.support)
    need(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,47}', args.attempt) is not None, 'ATTEMPT_NAME')
    args.run_dir = canonical(args.run_dir)
    args.core_report = canonical(args.core_report)
    if args.core_report.name == 'report.json' and args.core_report.is_file():
        args.core_report = args.core_report.parent
    args.candidate_dir = canonical(args.candidate_dir)
    args.export_dir = canonical(args.export_dir)
    args.driver_freeze = canonical(args.driver_freeze)
    args.network_freeze = canonical(args.network_freeze)
    bounded, runner_ref = pinned_bounded_command(route)
    scanner, scanner_ref = checked_descriptor(args.scanner_descriptor,
        args.scanner_descriptor_sha256, route, B, runner_ref)
    need(scanner.get('tool_snapshot_sha256') == sha(encoded(before_tools)), 'SCANNER_TOOLCHAIN_CHANGED')
    exporter = import_source('native_validation_concurrent_export', ROOT / 'scripts/cec-concurrent-export.py')
    supervisor = import_source('native_validation_concurrent_supervisor', ROOT / 'scripts/cec-bench-concurrent.py')
    lab, run = supervisor.load_reviewed_run(supervisor.load_lifecycle(), args.run_dir)
    need(run.path == canonical(args.run_dir), 'RUN_PATH_IDENTITY')
    driver_ref = (canonical(args.driver_freeze), args.driver_freeze_sha256)
    network_ref = (canonical(args.network_freeze), args.network_freeze_sha256)
    groups_results = []
    with run.lock(False):
        need(not any(run.check_process(record) for record in run.processes()), 'RUN_NOT_STOPPED')
        context = run_checked_inputs(run, args.candidate_dir, args.core_report, args.export_dir,
            driver_ref, network_ref, route, scanner, exporter)
        roster_path = run.path / 'generated-public.json'
        roster_hash, _ = hash_file(roster_path, maximum=MAX_JSON, private=True)
        need(roster_hash == run.manifest['immutable_files_sha256'].get('generated-public.json'),
             'GENERATED_PUBLIC_HASH')
        generated = read_json(roster_path, maximum=MAX_JSON, private=True)
        roster = generated.get('wallet_names')
        groups = context['measured_wallet_groups'] or public_wallet_groups(context['identity'], roster, exporter)
        need([len(wallets) for _, wallets in groups] == context['identity']['required_wallet_scan_groups'],
             'WALLET_GROUP_CENSUS')
        output_parent = SUPPORT_EVIDENCE / 'p5-wallet-privacy'
        if not output_parent.exists():
            output_parent = create_support_private_child(SUPPORT_EVIDENCE, 'p5-wallet-privacy')
        else:
            output_parent = support_output_parent(output_parent)
        output_root = create_support_private_child(output_parent,
            f"native-validation-{context['manifest']['run_id']}-{args.attempt}")
        run_evidence = private_directory(run.path / 'evidence')
        plan_directory = create_private_directory(run_evidence, 'privacy-scan-' + args.attempt)
        history_directory = args.export_dir / 'verified-history' / 'v000'
        history_height = context['height']
        for group_label, wallet_names in groups:
            row = scan_one(args, B, route, run, context, scanner, scanner_ref, group_label,
                wallet_names, history_directory, history_height, output_root, plan_directory, bounded)
            groups_results.append(row)
            need(not any(run.check_process(record) for record in run.processes()), 'RUN_RESTARTED_DURING_PRIVACY_SCAN')
        after = run_checked_inputs(run, args.candidate_dir, args.core_report, args.export_dir,
            driver_ref, network_ref, route, scanner, exporter)
        need(after['report_sha256'] == context['report_sha256']
             and after['history_hashes'] == context['history_hashes']
             and after['history_hashes_sha256'] == context['history_hashes_sha256']
             and after['export_file_sizes'] == context['export_file_sizes']
             and after['replay'] == context['replay'], 'HISTORY_OR_EXPORT_CHANGED_DURING_SCAN')

    after_source = B.source_check(route)
    after_tools = B.tool_snapshot(route)
    need(before_source == after_source and before_tools == after_tools, 'PRIVACY_SCAN_SOURCE_TOOL_DRIFT')
    all_pass = (len(groups_results) == len(context['identity']['required_wallet_scan_groups'])
                and [row['wallet_count'] for row in groups_results] == context['identity']['required_wallet_scan_groups']
                and all(row['status'] == 'PASS' for row in groups_results))
    history_hashes = context['history_hashes']
    closeout = {'schema': RESULT_SCHEMA, 'status': 'PASS' if all_pass else 'FAIL',
        'scope': 'Actual stopped declared combined export wallet scans only; no A4/A5 promotion.',
        'source_commit': route['source_commit'], 'source_tree': route['source_tree'],
        'source_map_sha256': route['source_map_sha256'],
        'route_sha256': args.route_sha256,
        'run_id': context['manifest']['run_id'], 'mode': context['manifest']['mode'],
        'run_manifest_sha256': context['manifest_sha256'],
        'core_report_sha256': context['core_sha256'],
        'candidate_manifest_sha256': context['candidate_manifest_sha256'],
        'candidate_identity_sha256': context['identity_sha256'],
        'driver_freeze_sha256': driver_ref[1], 'network_freeze_sha256': network_ref[1],
        'combined_export_report_sha256': context['report_sha256'],
        'nonwallet_scan': {'status': 'PASS', 'private_key_scan': 'PASS',
            'wallet_derived_scan_at_combine': 'NOT_RUN_FOR_THIS_EXPORT'},
        'signed_replay': {'status': 'PASS', 'verification': 'VERIFIED_SIGNED_FULL_REPLAY',
            'validators': 4, 'height': context['height'],
            'verified_history_file_count': len(history_hashes),
            'verified_history_files_sha256': history_hashes,
            'verified_history_map_sha256': context['history_hashes_sha256']},
        'wallet_scanner': {'descriptor': scanner_ref,
            'descriptor_sha256': scanner_ref['sha256'],
            'image_sha256': scanner['image']['sha256'],
            'cargo_fresh': scanner['cargo']['fresh'], 'scan_entry': ENTRY,
            'bounded_runner_source_sha256': runner_ref['sha256']},
        'wallet_derived_scan': {'status': 'PASS' if all_pass else 'FAIL',
            'required_group_sizes': context['identity']['required_wallet_scan_groups'],
            'groups': groups_results},
        'wallet_histories_unchanged': all(row['status'] == 'PASS'
            and row['scanner_result']['wallet_histories_unchanged'] is True
            for row in groups_results),
        'private_values_exported': False,
        'limitations': ['This closeout does not alter the combined export report or its NOT_RUN marker.',
            'The scan covers only wallet-derived canaries defined by the exact frozen scanner.',
            'No A0-A5 or broader goal status is promoted by this export result.']}
    output_ref = write_new(output_root / 'wallet-privacy-export.json', encoded(closeout), mode=0o400)
    return {'status': closeout['status'], 'run_id': closeout['run_id'],
        'groups': len(groups_results), 'group_sizes': closeout['wallet_derived_scan']['required_group_sizes'],
        'combined_export_report_sha256': closeout['combined_export_report_sha256'],
        'history_map_sha256': context['history_hashes_sha256'],
        'output': output_ref['path'], 'output_sha256': output_ref['sha256']}


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest='action', required=True)
    build = commands.add_parser('scanner-build', help='run public wallet lib tests and freeze the exact test image')
    build.add_argument('--support', type=Path, required=True)
    build.add_argument('--route', type=Path, required=True)
    build.add_argument('--route-sha256', required=True)
    build.add_argument('--attempt', required=True)
    build.add_argument('--label', required=True,
        help='new lower-case basename for the owner-only bounded Cargo record and log')
    build.add_argument('--descriptor-output', type=Path)
    build.add_argument('--timeout', type=int, default=1800)
    scan = commands.add_parser('privacy-scan', help='scan every candidate-declared wallet group and write hash-bound closeout')
    scan.add_argument('--support', type=Path, required=True)
    scan.add_argument('--route', type=Path, required=True)
    scan.add_argument('--route-sha256', required=True)
    scan.add_argument('--scanner-descriptor', type=Path, required=True)
    scan.add_argument('--scanner-descriptor-sha256', required=True)
    scan.add_argument('--run-dir', type=Path, required=True)
    scan.add_argument('--core-report', type=Path, required=True)
    scan.add_argument('--candidate-dir', type=Path, required=True)
    scan.add_argument('--export-dir', type=Path, required=True)
    scan.add_argument('--driver-freeze', type=Path, required=True)
    scan.add_argument('--driver-freeze-sha256', required=True)
    scan.add_argument('--network-freeze', type=Path, required=True)
    scan.add_argument('--network-freeze-sha256', required=True)
    scan.add_argument('--attempt', required=True)
    return root


def main() -> int:
    args = parser().parse_args()
    try:
        result = scanner_build(args) if args.action == 'scanner-build' else privacy_scan(args)
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get('status', '').startswith('QUALIFIED') or result.get('status') == 'PASS' else 1
    except Exception as error:
        code = str(error) if isinstance(error, Refused) else 'EXPORT_QUALIFICATION_ERROR'
        print(json.dumps({'status': 'FAIL', 'code': code}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
