#!/usr/bin/env python3
"""Finite real-CLI profile refusals using public, keyless disposable fixtures.

Preparation imports only the exact current driver to construct its public input
shapes. Execution uses unmodified frozen binaries under strace; no mocks, native
keys, observer, wallet, database, proof generation, or historical driver launch.
Run both modes under the RAM-only wrapper. A failed attempt is retained.

The September 17 freeze, corpus and driver pins are historical qualification
inputs. They are not renewed by updating a current fixture executable path;
changed current sources still fail the qualification gate until independently
qualified compatible inputs are supplied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import types

ROOT = Path(__file__).resolve().parents[3]
Q = ROOT.parent / 'cec-support/evidence/ironwood-migration/qualification-01'
CORPUS = ROOT / '.local/ironwood-profile-public-corpus-01'
FREEZE = Q / 'smoke-build-freeze-02.json'
FREEZE_SHA = '0761f150b55a1459bcc4ef6c14b1200d56ba9784a823129c22fed8174fc7e114'
DRIVER_SHA = '34c465fd660e4bab2040861c2dc61267f210bfc29de7a3ed48dacca60c9ffe12'
OLD_DRIVER_SHA = '1fdc67d537b70b74c171429e8f733a3fa3fb4f7cc07b2c85640d789c4b89776c'
PROFILE_FILES = ('crypto-profile.json', 'crypto-lock.json', 'verification-key.bin', 'Cargo.lock')
CASES = tuple('missing-' + name for name in PROFILE_FILES) + (
    'all-historical', 'historical-profile', 'historical-lock', 'historical-key',
    'unverified-lock', 'cargo-byte-mismatch')
WORK_SECONDS = 120
CLI_SECONDS = 5
STOP = []
WORK_DEADLINE = None
CORPUS_RECORD_SHA = '769bb9f904e95cfa8a328c618c72b211833fadcd8e68800a19b1a0079bdd3efb'


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def checkpoint():
    require(not STOP and (WORK_DEADLINE is None or time.monotonic() < WORK_DEADLINE), 'ORIGINAL_WORK_DEADLINE_OR_STOP')


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def bounded_file(path, maximum=1024**3, *, retain=False, destination=None):
    checkpoint()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= maximum
                and identity(info) == identity(path.lstat()), 'REGULAR_BOUNDED_INPUT')
        result, raw, count = hashlib.sha256(), bytearray(), 0
        while count <= info.st_size:
            checkpoint()
            part = os.read(fd, min(1024**2, info.st_size + 1 - count))
            if not part:
                break
            count += len(part)
            require(count <= info.st_size, 'INPUT_GREW')
            result.update(part)
            if retain:
                raw.extend(part)
            if destination is not None:
                destination.write(part)
        require(count == info.st_size and identity(info) == identity(os.fstat(fd)) == identity(path.lstat()),
                'HELD_INPUT_CHANGED')
        checkpoint()
        return result.hexdigest(), bytes(raw)
    finally:
        os.close(fd)


def digest(path):
    return bounded_file(path)[0]


def small(path, maximum=1024**2):
    return bounded_file(path, maximum, retain=True)[1]


def document(path, expected=None):
    raw = small(path, 4 * 1024**2)
    require(expected is None or hashlib.sha256(raw).hexdigest() == expected, 'PINNED_DOCUMENT')
    return json.loads(raw)


def copy_image(source, destination, expected):
    with destination.open('xb') as stream:
        observed, _ = bounded_file(source, destination=stream)
        stream.flush(); os.fsync(stream.fileno())
    require(observed == expected, 'COPIED_SOURCE_IMAGE')
    destination.chmod(0o500)
    require(digest(destination) == expected, 'COPIED_IMAGE_CHANGED')


def write(path, value):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o400)


def snapshot(root):
    result = {}
    for path in sorted(root.rglob('*')):
        checkpoint()
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), 'NO_FIXTURE_SYMLINKS')
        if path.is_file():
            result[str(path.relative_to(root))] = {
                'kind': 'file', 'sha256': digest(path), 'device': info.st_dev, 'inode': info.st_ino,
                'bytes': info.st_size, 'mode': info.st_mode, 'mtime_ns': info.st_mtime_ns}
        else:
            require(stat.S_ISDIR(info.st_mode), 'ONLY_FILES_OR_DIRECTORIES')
            result[str(path.relative_to(root))] = {'kind': 'directory', 'device': info.st_dev,
                'inode': info.st_ino, 'mode': info.st_mode, 'mtime_ns': info.st_mtime_ns}
    return result


def swap():
    group = Path('/proc/self/cgroup').read_text().strip()
    require(group.startswith('0::/') and '\n' not in group, 'UNIFIED_CGROUP')
    root = Path('/sys/fs/cgroup') / group[3:].lstrip('/')
    result = {name: (root / ('memory.swap.' + name)).read_text().strip()
              for name in ['max', 'current', 'peak', 'events']}
    require(result['max'] == result['current'] == result['peak'] == '0', 'ZERO_SWAP_REQUIRED')
    require(all(line.split()[1] == '0' for line in result['events'].splitlines()), 'ZERO_SWAP_EVENTS')
    return {'cgroup': str(root), **result}


def node_config(directory, profile, config_hash, run_id='91' * 16):
    return {'schema': 'cec-node-config-v1', 'engine_genesis': str(directory / 'absent-genesis.json'),
            'engine_genesis_sha256_hex': '45' * 32, 'config_hash_hex': config_hash,
            'native_observer': str(directory / 'absent-observer'), 'profile_dir': str(profile),
            'database': str(directory / 'absent-database'), 'identity': str(directory / 'absent-identity'),
            'transport_key': str(directory / 'absent-transport'), 'metrics_token': str(directory / 'absent-token'),
            'abci_address': '127.0.0.1:38421', 'api_address': '127.0.0.1:38422',
            'engine_rpc': '127.0.0.1:38423', 'engine_node_id': '62' * 20,
            'anchor_sync': {'run_id': run_id, 'guard_directory': str(directory / 'absent-guard'), 'sources': []},
            'routes': [], 'verification_workers': 1, 'proof_threads': 1, 'collector_workers': 1,
            'max_pending': 4, 'max_per_peer': 1, 'request_timeout_ms': 2000,
            'minimum_free_disk_bytes': 1024**3}


def checked_freeze():
    value = document(FREEZE, FREEZE_SHA)
    for name, expected in value['public_files'].items():
        require(digest(ROOT / name) == expected, 'QUALIFIED_PUBLIC_ARTIFACT')
    for name in ['cec-node', 'cec-lab']:
        item = value['binary_files'][name]
        require(digest(Path(item['retained'])) == item['sha256'], 'QUALIFIED_IMAGE')
    require(digest(ROOT / 'scripts/cec-lab') == DRIVER_SHA, 'QUALIFIED_DRIVER')
    require(digest(CORPUS / 'historical/cec-lab-driver.py') == OLD_DRIVER_SHA, 'HISTORICAL_DRIVER_BYTES')
    corpus_record = document(Q / 'profile-public-corpus-01.json', CORPUS_RECORD_SHA)
    for kind, files in corpus_record['files'].items():
        for name, item in files.items():
            require(digest(CORPUS / kind / name) == item['sha256'], 'PUBLIC_CORPUS_CHANGED')
    return value


def prepare(directory):
    require(directory.parent == ROOT / '.local' and re.fullmatch(r'ironwood-profile-cli-[0-9]{2}', directory.name),
            'FRESH_PRIVATE_FIXTURE_PATH')
    require(not directory.exists(), 'DO_NOT_RETRY_OR_REWRITE_FIXTURE')
    before_swap = swap()
    freeze = checked_freeze()
    directory.mkdir(mode=0o700)
    fixed = directory / 'fixtures'
    fixed.mkdir(mode=0o700)
    config_hash = document(ROOT / 'artifacts/ledger-vectors/checkpoint-state.json',
                           freeze['public_files']['artifacts/ledger-vectors/checkpoint-state.json'])['config_hash_hex']
    for name in CASES:
        path = fixed / 'node' / name
        profile = path / 'profile'
        for artifact in PROFILE_FILES:
            if name == 'missing-' + artifact:
                continue
            historical = name == 'all-historical' or (name, artifact) in {
                ('historical-profile', 'crypto-profile.json'), ('historical-lock', 'crypto-lock.json'),
                ('historical-key', 'verification-key.bin')}
            raw = small(CORPUS / ('historical' if historical else 'current') / artifact)
            if name == 'unverified-lock' and artifact == 'crypto-lock.json':
                lock = json.loads(raw); lock['status'] = 'UNVERIFIED'; raw = (json.dumps(lock) + '\n').encode()
            if name == 'cargo-byte-mismatch' and artifact == 'Cargo.lock':
                raw += b'\n'
            write(profile / artifact, raw)
        write(path / 'node.json', node_config(path, profile, config_hash))

    # Pure functions only; later actual constructor and commands are unpatched.
    driver = types.ModuleType('ironwood_profile_fixture_driver')
    driver.__file__ = str(ROOT / 'scripts/cec-lab')
    raw = small(ROOT / 'scripts/cec-lab')
    require(hashlib.sha256(raw).hexdigest() == DRIVER_SHA, 'HELD_DRIVER_SOURCE')
    exec(compile(raw, driver.__file__, 'exec'), driver.__dict__)
    run = fixed / 'keyless-old-profile-run'
    run.mkdir(mode=0o700)
    run_id = '92' * 16
    for artifact in PROFILE_FILES:
        write(run / 'profile' / artifact, small(CORPUS / 'historical' / artifact))
    write(run / 'engine-genesis.json', {'classification': 'public keyless structural gate fixture; not valid monetary genesis'})
    genesis_hash = digest(run / 'engine-genesis.json')
    write(run / 'RUN-SENTINEL.json', {'schema': 'cec-lab-run-v0', 'canonical_path': str(run), 'run_id': run_id})
    write(run / 'operation.lock', b'')
    guard_directory = run / 'validators/v000/native-guard'
    guard_directory.mkdir(mode=0o700, parents=True)
    operator = {'operator_id': 'v000', 'engine_node_id': '62' * 20, 'engine_rpc': '127.0.0.1:38423',
                'api_address': '127.0.0.1:38422', 'abci_address': '127.0.0.1:38421',
                'native_guard_directory': 'validators/v000/native-guard',
                'node_config': 'validators/v000/node.json', 'engine_home': 'validators/v000/comet-home'}
    cfg = node_config(run / 'validators/v000', run / 'profile', config_hash, run_id)
    cfg.update(engine_genesis=str(run / 'engine-genesis.json'), engine_genesis_sha256_hex=genesis_hash,
               anchor_sync=driver.anchor_sync_config(run, run_id, 'v000', [operator]))
    write(run / operator['node_config'], cfg)
    write(run / 'generated-public.json', {'validators': [{'operator_id': 'v000'}]})
    write(run / 'validators/v000/native-provisioning.json', {'schema': 'cec-lab-native-provisioning-v0',
          'run_id': run_id, 'operator_id': 'v000', 'genesis_sha256': genesis_hash,
          'public_identity': {'schema': 'cec-native-guard-provision-v0', 'node_id': '62' * 20}})
    write(run / 'validators/v000/comet-home/config/config.toml', b'[rpc]\nladdr = "tcp://127.0.0.1:38423"\n')
    write(run / 'guarded-engine-provenance.json', driver.guarded_engine_provenance())
    write(run / 'engine-guard-candidate.json', small(driver.DEFAULT_GUARD_CANDIDATE))
    write(run / 'original-engine-lock.json', small(ROOT / 'artifacts/abci-engine-lock.json'))
    images = {
        'generator': (Path(freeze['binary_files']['cec-lab']['retained']), 'cec-lab', freeze['binary_files']['cec-lab']['sha256']),
        'driver': (ROOT / 'scripts/cec-lab', 'cec-lab-driver.py', DRIVER_SHA),
        'engine': (ROOT / '.local/bin/cometbft-v0.38.26-cec-p0-deps', 'cometbft', driver.GUARD_ORIGINAL_BINARY_SHA256),
        'engine_guard': (ROOT / '.local/engine-guard-builds/nsr-logging-candidate-01/bin/cec-engine-guard', 'cec-engine-guard', driver.GUARD_BINARY_SHA256),
    }
    binaries = {}
    (run / 'bin').mkdir(mode=0o700)
    for role, (source, name, expected) in images.items():
        require(digest(source) == expected, 'QUALIFIED_FIXTURE_IMAGE')
        destination = run / 'bin' / name
        copy_image(source, destination, expected)
        binaries[role] = {'file': 'bin/' + name, 'sha256': expected}
    manifest = {'schema': 'cec-lab-manifest-v0', 'run_id': run_id,
                'sentinel_sha256': digest(run / 'RUN-SENTINEL.json'),
                'profile_id_hex': '461f8d73b95d53ed83f90c8136307423f0788d2f88d48925d40acf85e1266a48',
                'config_hash_hex': config_hash, 'engine_genesis_sha256': genesis_hash,
                'validators': [operator], 'binaries': binaries,
                'guarded_engine': driver.guarded_engine_provenance(),
                'immutable_files_sha256': {name: item['sha256'] for name, item in snapshot(run).items() if item['kind'] == 'file'}}
    write(run / 'manifest.json', manifest)
    write(run / 'manifest.sha256', (digest(run / 'manifest.json') + '\n').encode())
    write(run / 'processes.json', {'run_id': run_id, 'manifest_sha256': digest(run / 'manifest.json'), 'processes': []})
    # No Run constructor/profile query is invoked during preparation.
    old_dispatch = fixed / 'old-sibling'
    old_dispatch.mkdir(mode=0o700)
    copy_image(Path(freeze['binary_files']['cec-lab']['retained']), old_dispatch / 'cec-lab',
               freeze['binary_files']['cec-lab']['sha256'])
    write(old_dispatch / 'cec-lab-driver.py', small(CORPUS / 'historical/cec-lab-driver.py'))
    require(digest(old_dispatch / 'cec-lab') == freeze['binary_files']['cec-lab']['sha256'], 'COPIED_DISPATCH_IMAGE')
    result = {'schema': 'cec-ironwood-profile-cli-input-v1', 'directory': str(directory),
              'fixture_snapshot': snapshot(fixed), 'source_sha256': digest(Path(__file__)),
              'build_record_sha256': FREEZE_SHA, 'cases': list(CASES),
              'strace_sha256': digest(Path('/usr/bin/strace')), 'swap_before': before_swap, 'swap_after': swap(),
              'classification': 'public keyless gate fixtures only; never a valid network or retained run'}
    write(directory / 'input.json', result)
    print(json.dumps({'status': 'PREPARED_NOT_TESTED', 'input': str(directory / 'input.json'),
                      'sha256': digest(directory / 'input.json'), 'cases': len(CASES)}))


def execute(input_path, expected):
    require(re.fullmatch(r'[0-9a-f]{64}', expected or ''), 'INPUT_SHA256_REQUIRED')
    inputs = document(input_path, expected)
    directory = Path(inputs['directory'])
    require(input_path == directory / 'input.json' and directory.parent == ROOT / '.local', 'INPUT_PATH')
    require(inputs['schema'] == 'cec-ironwood-profile-cli-input-v1'
            and inputs['cases'] == list(CASES) and inputs['source_sha256'] == digest(Path(__file__))
            and inputs['build_record_sha256'] == FREEZE_SHA, 'EXACT_INPUT_CONTRACT')
    started = time.monotonic()
    inherited_home = os.environ.get('HOME')
    require(type(inherited_home) is str and bool(inherited_home) and Path(inherited_home).is_absolute(),
            'INHERITED_ABSOLUTE_HOME_REQUIRED')
    freeze = checked_freeze()
    before_swap = swap()
    require(digest(Path('/usr/bin/strace')) == inputs['strace_sha256'], 'TRACER_CHANGED')
    fixed = directory / 'fixtures'
    require(snapshot(fixed) == inputs['fixture_snapshot'], 'FIXTURE_CHANGED_BEFORE')
    evidence = directory / 'execution'
    evidence.mkdir(mode=0o700)
    records = []
    result = {'schema': 'cec-ironwood-profile-cli-result-v1', 'status': 'FAIL', 'input_sha256': expected,
              'commands': records, 'swap_before': before_swap, 'received_signals': STOP}
    for number in [signal.SIGINT, signal.SIGTERM]:
        signal.signal(number, lambda number, _frame: STOP.append(number) if len(STOP) < 32 else None)

    def run(name, argv, code, stdout=None, stderr=None, python_child=False):
        require(not STOP and time.monotonic() - started < WORK_SECONDS, 'ORIGINAL_WORK_DEADLINE_OR_STOP')
        until = min(WORK_DEADLINE, time.monotonic() + CLI_SECONDS)
        out, err, trace = [evidence / (name + suffix) for suffix in ['.stdout', '.stderr', '.trace']]
        record = {'name': name, 'argv': [str(a) for a in argv], 'expected_exit': code, 'trace_prefix': str(trace)}
        records.append(record)
        process = None
        fd = None
        try:
            with out.open('xb') as output, err.open('xb') as errors:
                # Signals only latch; Popen through retained handle/pidfd cannot be interrupted by our handlers.
                process = subprocess.Popen(['/usr/bin/strace', '-ff', '-q', '-s', '1024', '-e',
                    'trace=process,network,file', '-o', str(trace), '--', *record['argv']], cwd=ROOT,
                    stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True,
                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
                         'HOME': inherited_home, 'PYTHONNOUSERSITE': '1',
                         'CEC_LAB_REPOSITORY': str(ROOT), 'RAYON_NUM_THREADS': '1', 'GOMAXPROCS': '1'})
                record['tracer_pid'] = process.pid
                fd = os.pidfd_open(process.pid)
                record['tracer_start_ticks'] = Path('/proc', str(process.pid), 'stat').read_text().rsplit(')', 1)[1].split()[19]
                record['boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                while process.poll() is None:
                    require(not STOP and time.monotonic() < until, 'CLI_DEADLINE_OR_STOP')
                    require(out.stat().st_size + err.stat().st_size <= 65536, 'CLI_OUTPUT_BOUND')
                    require(sum(p.stat().st_size for p in evidence.glob(name + '.trace.*')) <= 1024**2, 'TRACE_BOUND')
                    time.sleep(0.01)
                record['exit_code'] = process.returncode
            require(time.monotonic() < until and not STOP, 'TERMINAL_CLI_DEADLINE_OR_STOP')
            require(process.returncode == code, 'EXACT_CLI_EXIT')
            output, errors = small(out, 65536), small(err, 65536)
            require(len(output) + len(errors) <= 65536, 'CLI_OUTPUT_BOUND')
            if stdout is not None:
                require(output == stdout, 'EXACT_CLI_STDOUT')
            if stderr is not None:
                require(errors == stderr, 'EXACT_CLI_STDERR')
            traces = sorted(evidence.glob(name + '.trace.*'))
            require(1 <= len(traces) <= 16, 'BOUNDED_TRACE_PROCESS_CENSUS')
            require(sum(p.stat().st_size for p in traces) <= 1024**2, 'TERMINAL_TRACE_BOUND')
            executions, attempts, census, runtime_ipc = [], [], [], []
            for path in traces:
                raw = small(path).decode()
                pid = int(path.name.rsplit('.', 1)[1])
                require(not Path('/proc', str(pid)).exists(), 'TRACED_CHILD_STILL_PRESENT')
                exits = re.findall(r'^\+\+\+ exited with ([0-9]+) \+\+\+$', raw, re.MULTILINE)
                require(len(exits) == 1 and int(exits[0]) in {0, code}, 'TRACE_TERMINAL_EXIT')
                successful = re.findall(r'^execve\("([^"\n]+)".*\)\s+= 0$', raw, re.MULTILINE)
                network_calls = ('socket|socketpair|bind|listen|connect|accept|accept4|sendto|sendmsg|sendmmsg|'
                                 'recvfrom|recvmsg|recvmmsg|shutdown|setsockopt|getsockopt|getsockname|getpeername|socketcall')
                for line in raw.splitlines():
                    if re.match(r'^(?:' + network_calls + r')\(', line):
                        # Locked Tokio creates one unnamed signal-driver pair
                        # before loading the profile. It opens no peer/listener.
                        pair = re.fullmatch(r'socketpair\(AF_UNIX, SOCK_STREAM\|SOCK_CLOEXEC\|SOCK_NONBLOCK, 0, \[([0-9]+), ([0-9]+)\]\) = 0', line)
                        require(str(argv[0]) == freeze['binary_files']['cec-node']['retained']
                                and successful == [str(argv[0])] and pair is not None,
                                'UNEXPECTED_NETWORK_CALL')
                        fds = [int(pair[1]), int(pair[2])]
                        require(min(fds) > 2 and fds[0] != fds[1], 'UNNAMED_RUNTIME_IPC_FDS')
                        runtime_ipc.append({'pid': pid, 'fds': fds, 'kind': 'unnamed_AF_UNIX_signal_pair',
                                            'release_evidence': 'normal complete traced process termination; no explicit close claim'})
                require(not any(token in raw for token in ['absent-observer', 'absent-genesis.json',
                    'absent-database', 'absent-identity', 'absent-transport', 'absent-token', 'absent-guard']),
                    'DOWNSTREAM_PATH_ACCESSED_BEFORE_PROFILE_REJECTION')
                require('execveat(' not in raw and '<... execve resumed>' not in raw, 'UNSUPPORTED_EXEC_TRACE_FORM')
                attempted = re.findall(r'^execve\("([^"\\\n]+)"', raw, re.MULTILINE)
                require(len(attempted) == len(re.findall(r'^execve\(', raw, re.MULTILINE)), 'AMBIGUOUS_EXEC_TRACE')
                attempts.extend(attempted)
                executions.extend(successful)
                census.append({'pid': pid, 'exit_code': int(exits[0]), 'trace_sha256': digest(path)})
            require(executions.count(str(argv[0])) == 1 and len(executions) == (2 if python_child else 1), 'EXACT_EXEC_CENSUS')
            require(all(item in {str(argv[0]), '/usr/bin/python3'} for item in executions), 'NO_NATIVE_OR_OLD_DRIVER_EXEC')
            require(sorted(attempts) == sorted(executions), 'UNEXPECTED_OR_FAILED_EXEC_ATTEMPT')
            require(len(runtime_ipc) == (1 if str(argv[0]) == freeze['binary_files']['cec-node']['retained'] else 0),
                    'EXACT_UNNAMED_RUNTIME_IPC_CENSUS')
            record.update(status='PASS', traced_children=census, executed_images=executions,
                          attempted_images=attempts, allowed_unnamed_runtime_ipc=runtime_ipc,
                          stdout_sha256=digest(out), stderr_sha256=digest(err))
            return output
        finally:
            if process is not None and process.poll() is None:
                # Positively owned fresh session only; cgroup supervisor remains the final bounded cleanup.
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL); process.wait(timeout=2)
                record['cleanup_exit_code'] = process.returncode
            if fd is not None:
                os.close(fd)

    try:
        node = freeze['binary_files']['cec-node']['retained']
        for name in CASES:
            run('node-' + name, [node, '--config', fixed / 'node' / name / 'node.json', '--create'],
                1, b'', b'SAFETY_HALT\n')
        lab = fixed / 'keyless-old-profile-run/bin/cec-lab'
        keyless = fixed / 'keyless-old-profile-run'
        raw = run('lab-status', [lab, 'status', '--run-dir', keyless], 0, stderr=b'', python_child=True)
        status = json.loads(raw)
        require(status == {'schema': 'cec-lab-status-v0', 'run_id': '92' * 16,
                'config_hash_hex': document(keyless / 'manifest.json')['config_hash_hex'],
                'ready': False, 'nodes': [{'operator_id': 'v000', 'processes': {'engine': False, 'node': False}, 'health': None}]},
                'NORMAL_UNPATCHED_STATUS_CONTROL')
        for command in ['start', 'scenario']:
            args = [lab, command, '--run-dir', keyless] + (['--name', 'vertical'] if command == 'scenario' else [])
            raw = run('lab-' + command, args, 1, stdout=b'', python_child=True)
            require(document(evidence / ('lab-' + command + '.stderr'))
                    == {'status': 'FAIL', 'error': 'RUN_ACTIVE_PROFILE_ARTIFACT_MISMATCH'}, 'EXACT_PROFILE_LAYER')
        old = fixed / 'old-sibling/cec-lab'
        for command in ['init', 'start', 'scenario']:
            args = [old, command, '--run-dir', directory / 'never-created']
            if command == 'init':
                args += ['--input', directory / 'absent-plan.json']
            elif command == 'scenario':
                args += ['--name', 'vertical']
            run('old-sibling-' + command, args, 1, b'', b'CEC_LAB_LAUNCH_FAILURE\n')
        run('current-sibling-control', [lab, 'init', '--help'], 0, stderr=b'', python_child=True)
        require(snapshot(fixed) == inputs['fixture_snapshot'], 'FIXTURE_MUTATED')
        require(not (directory / 'never-created').exists(), 'UNEXPECTED_INITIALIZATION')
        checkpoint()
        result.update(status='PASS', checked_cases=10, checked_commands=len(records),
                      fixture_unchanged=True, no_traced_ip_or_named_unix_operations=True,
                      allowed_unnamed_runtime_ipc_pairs=sum(len(r['allowed_unnamed_runtime_ipc']) for r in records),
                      no_native_signer_launched=True)
    except BaseException as error:
        result['failure'] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        raise
    finally:
        final_error = None
        try:
            result['swap_after'] = swap()
            if result['status'] == 'PASS':
                checkpoint()
        except BaseException as error:
            final_error = error
            result['status'] = 'FAIL'
            result['final_observation_failure'] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        result['duration_seconds'] = time.monotonic() - started
        write(directory / 'result.json', result)
        if final_error is not None:
            raise final_error


def main():
    global WORK_DEADLINE
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--input-sha256')
    args = parser.parse_args()
    WORK_DEADLINE = time.monotonic() + (180 if args.prepare is not None else WORK_SECONDS)
    for number in [signal.SIGINT, signal.SIGTERM]:
        signal.signal(number, lambda number, _frame: STOP.append(number) if len(STOP) < 32 else None)
    if args.prepare is not None:
        require(args.input is None and args.input_sha256 is None, 'EXCLUSIVE_PREPARE')
        prepare(args.prepare)
    else:
        require(args.input is not None, 'INPUT_REQUIRED')
        execute(args.input, args.input_sha256)


if __name__ == '__main__':
    main()
