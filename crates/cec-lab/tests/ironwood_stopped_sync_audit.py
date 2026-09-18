#!/usr/bin/env python3
"""Audit six retained Ironwood negative runs with their compatible frozen writer.

The existing ABCI --inspect path verifies the complete production writer event
history and database image. Pending-free framing is checked before opening and
the private continuity bytes must remain unchanged. No daemon, signing request,
history recovery, wallet or network operation is started. RocksDB open/close may
change physical metadata. Run only through the canonical RAM-only recorder.
"""
import fcntl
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

ROOT = Path('/media/echo/WD4TB1/privacy_coin/cec')
Q = ROOT.parent / 'cec-support/evidence/ironwood-migration/qualification-01'
PROFILE = '376223da6e86cc20289a02c369b8cbb1c3078fc95cf71d8a937a3da29b1e7abb'
BASE = 'b438dc44cf7774141451b499d3b65281484616aa'
ABCI_FREEZE = 'eafff71968f5b84868f1a852d9949c5d83b70aa7fb3f96e46b40709ece820259'
RUNTIME_FREEZE = '0761f150b55a1459bcc4ef6c14b1200d56ba9784a823129c22fed8174fc7e114'
CASES = {
    'cec-sources-unavailable': ('99b29407624dadbccec0865f494a121f30fd34e389414c84cc341aaf6cda0588', '6d0f95cfeec00490d290a2255f2cb26686459b3693b9dba73be23139725e64bd'),
    'cec-blocks-withheld': ('8e03cc2b600a87cc5ec45fbb00f456a3041c32162b1e54b5564ed060857ce7af', '26c78217c86f1f001783278702562304c78080ceed399f41609b0555cb704f0d'),
    'cec-uncommitted-anchor-probe': ('f1eac5eb45afe4da42771f50deba0a80bca2969243c3782dcf93529e5027d0b2', '18c0d78287bed2d03ffbbe5f910a1b30f4645958539201ee1ec4515a64ecd5a6'),
    'control-sources-unavailable': ('eec5ae5f32724bd11c153ab3825e4c56818f9b5b344ee96ca885a20d753ebe8a', '0741bbf8ef7c7ef2b0e331eb09f2acaf8b99169d8e27dc50a93b1a193ce91c70'),
    'control-blocks-withheld': ('d35d76852959c430c5a0a796ec9f29a92174093e4dbe015ee7d4586212d27b20', '515a2000e9974bf0029348cb49b11ddc6c32beb4c901e3ffbd6f9232fde60a69'),
    'control-uncommitted-anchor-probe': ('efdc11ebef13d74f8733c32f6ce0522682dd3679dd0ce94f2a689a3ccb5e3bed', '468879078018f3522dda1070084c32cbd006803b63bb3c667955ff5fc5af46af'),
}
SOURCES = {'cold_backup.py': '8f797eaeed98895c945c2214356028f3811a932a43355b0c7fd6f0c0e4f3ecbf',
           'mode_replay.py': '3b7d0613445fb4f04bd6664da091603153ef875a0fe07a0d606b9eea0076ff2b'}
READ_BYTES = 0
INPUTS = {}


def need(value, code):
    if not value:
        raise RuntimeError(code)


def version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read(path, expected=None, maximum=16 * 1024**2, retain=True):
    global READ_BYTES
    path = Path(path)
    need(path.is_absolute() and path == path.resolve(strict=True), 'INPUT_CANONICAL')
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
         and before.st_size <= maximum, 'INPUT_BOUND_OWNER')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(version(os.fstat(fd)) == version(before), 'INPUT_OPEN_CHANGED')
        digest, chunks, count = hashlib.sha256(), [], 0
        while True:
            part = os.read(fd, min(1024**2, before.st_size - count + 1))
            if not part:
                break
            count += len(part); READ_BYTES += len(part)
            need(count <= before.st_size and READ_BYTES <= 4 * 1024**3, 'INPUT_TOTAL_BOUND')
            digest.update(part)
            if retain:
                chunks.append(part)
        need(count == before.st_size and version(before) == version(os.fstat(fd)) == version(path.lstat()),
             'INPUT_CHANGED')
    finally:
        os.close(fd)
    actual = digest.hexdigest()
    need(expected is None or actual == expected, 'INPUT_HASH')
    INPUTS[str(path)] = {'sha256': actual, 'bytes': count}
    return b''.join(chunks)


def parsed(path, expected=None):
    return json.loads(read(path, expected))


def load(name):
    path = ROOT / 'crates/cec-lab/tests' / name
    source = read(path, SOURCES[name])
    module = types.ModuleType('stopped_sync_' + path.stem)
    module.__file__ = str(path)
    exec(compile(source, str(path), 'exec'), module.__dict__)
    return module


def absent(row):
    pid, ticks = row['pid'], int(row['start_ticks'])
    need(type(pid) is int and pid > 1 and ticks > 0, 'RETAINED_PROCESS_IDENTITY')
    try:
        current = Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return
    need(int(current[19]) != ticks, 'RETAINED_PROCESS_LIVE')


def main():
    need(len(sys.argv) == 3 and sys.argv[1] in CASES and re.fullmatch('[a-z0-9-]{1,24}', sys.argv[2]),
         'FIXED_CASE_AND_ATTEMPT_REQUIRED')
    case, attempt = sys.argv[1:]
    os.umask(0o077)
    cold, commands = load('cold_backup.py'), load('mode_replay.py')
    directory = ROOT / '.local' / ('ironwood-stopped-sync-' + case + '-' + attempt)
    directory.mkdir(mode=0o700)
    result = {'schema': 'cec-ironwood-stopped-sync-semantic-audit-v1', 'status': 'RUNNING', 'case': case,
              'scope': 'Four stopped complete CEC writer histories; no new native execution or gate promotion.'}
    runner = commands.Commands(cold, directory)
    lock = None
    started = time.monotonic()
    try:
        prefix = 'native-sync-' + case + '-01'
        public = parsed(Q / (prefix + '-result.json'), CASES[case][0])
        closed = parsed(Q / (prefix + '-closeout.json'), CASES[case][1])
        need(public['status'] == closed['status'] == 'PASS' and public['profile_id_hex'] == PROFILE
             and public['full_stopped_cec_semantic_audit'] == 'NOT_RUN', 'ORIGINAL_SCOPE')
        plan = parsed(public['input']['path'], public['input']['sha256'])
        run = Path(plan['run']); cold.private(run, True)
        need(run.is_relative_to(ROOT / '.local/runs') and plan['run_id'] == public['run_id'] == closed['run_id'],
             'RUN_CONTEXT')
        private = parsed(closed['private_result']['path'], closed['private_result']['sha256'])
        need(private['status'] == 'PASS' and private['run_id'] == public['run_id'], 'PRIVATE_RESULT_BINDING')
        for reference in (closed['public_result'], public['command'], public['command_log']):
            read(reference['path'], reference['sha256'])
        need(closed['exact_cgroup_absent'] is True, 'ORIGINAL_CLOSEOUT')
        for row in closed['recorded_child_census']:
            need(row['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'BOOT_BINDING')
            absent(row)
        unit = plan['unit']
        state = subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'LoadState', '-p', 'ActiveState',
                                '-p', 'SubState', '-p', 'MainPID'], capture_output=True, timeout=5)
        properties = dict(line.split('=', 1) for line in state.stdout.decode().splitlines())
        need(properties == {'LoadState': 'not-found', 'ActiveState': 'inactive', 'SubState': 'dead', 'MainPID': '0'},
             'EXPERIMENT_SERVICE_NOT_CLOSED')
        relative = closed['whole_service_resources']['properties']['ControlGroup']
        need(relative.startswith('/') and '..' not in Path(relative).parts and Path(relative).name == unit,
             'RETAINED_CGROUP_PATH')
        group = Path('/sys/fs/cgroup') / relative.lstrip('/')
        need(not group.exists(), 'EXPERIMENT_CGROUP_PRESENT')
        lock = os.open(run / 'operation.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        need(os.path.samestat(os.fstat(lock), cold.private(run / 'operation.lock')), 'OPERATION_LOCK_CHANGED')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = parsed(run / 'manifest.json', public['manifest_sha256'])
        need(manifest['run_id'] == public['run_id'] and manifest['profile_id_hex'] == PROFILE
             and manifest['mode'] == public['mode'], 'MANIFEST_CONTEXT')
        sentinel = parsed(run / 'RUN-SENTINEL.json', manifest['sentinel_sha256'])
        need(sentinel['canonical_path'] == str(run) and sentinel['run_id'] == public['run_id'], 'SENTINEL_BINDING')
        for relative, expected in manifest['immutable_files_sha256'].items():
            need(not Path(relative).is_absolute() and '..' not in Path(relative).parts, 'IMMUTABLE_PATH')
            read(run / relative, expected, maximum=64 * 1024**2, retain=False)
        process_rows = parsed(run / 'processes.json')
        need(process_rows['run_id'] == public['run_id'] and process_rows['manifest_sha256'] == public['manifest_sha256'],
             'PROCESS_CONTEXT')
        for row in process_rows['processes']:
            need(row.get('terminal') == 'OWNED_CHILD_REAPED' and row['exit_code'] == 0, 'ORIGINAL_NORMAL_STOP')
            absent(row)
        freeze = parsed(Q / 'abci-crash-build-freeze-02.json', ABCI_FREEZE)
        runtime = parsed(Q / 'smoke-build-freeze-02.json', RUNTIME_FREEZE)
        need(freeze['source_base_commit'] == runtime['source_commit'] == BASE
             and freeze['profile_identity']['profile_id_hex'] == PROFILE, 'MATCHED_WRITER_BUILD')
        for name, digest in freeze['source_sha256'].items():
            if name.startswith('crates/cec-abci/src/'):
                need(runtime['source_files'][name] == digest, 'MATCHED_ABCI_SOURCE')
        build = parsed(freeze['build_record']['path'], freeze['build_record']['sha256'])
        read(freeze['build_log']['path'], freeze['build_log']['sha256'])
        need(build['exit_code'] == 0 and build['state'] == 'TERMINAL' and not build['timed_out'], 'WRITER_BUILD_SUCCESS')
        executable = Path(freeze['binary_roles']['node']['path'])
        need(stat.S_IMODE(cold.private(executable).st_mode) == 0o500, 'FROZEN_INSPECT_IMAGE')
        read(executable, freeze['binary_roles']['node']['sha256'], maximum=512 * 1024**2, retain=False)
        helper = run / 'bin/cec-engine-observer'
        read(helper, freeze['binary_roles']['helper']['sha256'], maximum=64 * 1024**2, retain=False)
        # Bind IDs to the original hash-pinned result, including the genuine
        # second payment used for dry-run and the altered U-case probe.
        first_tx = bytes.fromhex(private['initial']['first']['tx_id_hex'])
        probes = {bytes.fromhex(private['negative']['initial']['tx_id_hex']),
                  bytes.fromhex(private['second_payment_prepared']['tx_id_hex'])}
        need(len(first_tx) == 32 and all(len(tx) == 32 and first_tx != tx for tx in probes),
             'TRANSACTION_IDENTITIES')
        rows = []
        need([r['operator_id'] for r in manifest['validators']] == ['v000', 'v001', 'v002', 'v003'], 'EXACT_ROSTER')
        for operator in manifest['validators']:
            name = operator['operator_id']
            identity = run / 'validators' / name / 'identity'
            journal = identity / 'cec-continuity.bin'
            before = cold.cec_journal(journal)  # Refuses pending/incomplete history; no recovery.
            image = before['image']
            probe_families = ('tx', 'reserve_votes', 'publish_votes', 'rc', 'receipts', 'checkpoint_tx')
            need(not any(family in probe_families and any(key.startswith(tx) for tx in probes)
                         for family, key in image),
                 'UNADMITTED_PROBE_HAS_DURABLE_ARTIFACT')
            target_lagging = public['scenario'] == 'sources-unavailable' and name == 'v003'
            need((('checkpoint_tx', first_tx) in image) is (not target_lagging), 'EXPECTED_T1_CHECKPOINT_STATE')
            baseline = private['signed_replay']['target' if target_lagging else 'first_payment'] \
                if public['scenario'] == 'sources-unavailable' else private['signed_replay']['verified']
            argv = [str(executable), '--inspect', '--profile', str(run / 'profile'),
                    '--genesis', str(run / 'engine-genesis.json'), '--genesis-sha256', manifest['engine_genesis_sha256'],
                    '--config-hash', manifest['config_hash_hex'], '--native-helper', str(helper),
                    '--store', str(run / 'validators' / name / 'cec-data'), '--identity', str(identity)]
            log = directory / (name + '.log')
            command = runner(argv, log, 45, 1)
            inspected = parsed(log)
            after = cold.cec_journal(journal)
            need(after['sha256'] == before['sha256'] and after['sequence'] == before['sequence'],
                 'INSPECTION_CHANGED_HISTORY')
            need(inspected['signing_halted'] is False and inspected['durable_sequence'] == before['sequence']
                 and inspected['reserve_count'] == before['counters']['reserve_count'], 'WRITER_STATUS_BINDING')
            expected = baseline['ledger']
            need(inspected['height'] >= expected['height'] and inspected['root'] == expected['root_hex']
                 and inspected['tree_size'] == expected['tree_size'], 'STOPPED_MONETARY_PREFIX')
            if inspected['height'] == expected['height']:
                need(inspected['state_hash'] == expected['state_hash_hex'], 'EXACT_SIGNED_HEAD')
            if target_lagging:
                need(before['sha256'] == private['settled_cec_baseline']['continuity_sha256']
                     and inspected['durable_sequence'] == private['settled_cec_baseline']['durable_sequence'],
                     'LAGGING_TARGET_HISTORY_CHANGED')
            rows.append({'operator': name, 'verified_complete_writer': True, 'continuity_unchanged': True,
                         'history_sha256': before['sha256'], 'history_sequence': before['sequence'],
                         'stopped_height': inspected['height'], 'signed_prefix_height': expected['height'],
                         'exact_signed_head_compared': inspected['height'] == expected['height'],
                         'monetary_root_and_tree_match': True, 'probe_durable_artifacts_absent': True,
                         'distinct_unadmitted_ids_checked': len(probes),
                         'target_deliberately_lagging': target_lagging, 'T1_checkpointed': not target_lagging,
                         'inspect_exit_code': command['exit_code'], 'private_inspect_log_sha256': command['log_sha256']})
        runner.cleanup()
        need(all(commands.absent(row) and not commands.group_members(row['pid']) for row in runner.rows),
             'INSPECT_HELPERS_NOT_CLOSED')
        for path, recorded in list(INPUTS.items()):
            read(path, recorded['sha256'], maximum=512 * 1024**2, retain=False)
        result.update(status='PASS', run_id=public['run_id'], profile_id_hex=PROFILE, validators=rows,
                      source_base_commit=BASE, inspector_sha256=freeze['binary_roles']['node']['sha256'],
                      source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                      inputs=INPUTS, helpers=[{k: row[k] for k in ('pid', 'start_ticks', 'boot_id', 'exit_code', 'terminal')}
                                              for row in runner.rows],
                      no_signing_or_admission=True, physical_database_metadata_may_change=True,
                      original_results_unchanged=True, private_directory=str(directory))
    except BaseException as error:
        result.update(status='FAIL', failure_code=str(error) if isinstance(error, RuntimeError)
                      and re.fullmatch('[A-Z][A-Z0-9_]{1,95}', str(error)) else type(error).__name__)
    finally:
        try:
            runner.cleanup()
        except BaseException:
            result['status'] = 'FAIL'
            result.setdefault('failure_code', 'INSPECT_HELPER_CLEANUP_FAILED')
        descriptor, lock = lock, None
        if descriptor is not None:
            try:
                os.close(descriptor)
            except BaseException:
                result['status'] = 'FAIL'
                result.setdefault('failure_code', 'AUDIT_LOCK_CLOSE_UNCERTAIN')
        result['duration_seconds'] = time.monotonic() - started
        cold.write_new(directory / 'audit.json', cold.encoded(result))
        if result['status'] == 'PASS':
            cold.write_new(Q / ('stopped-sync-' + case + '-' + attempt + '.json'), cold.encoded(result))
        print(json.dumps({k: result[k] for k in ('case', 'status', 'duration_seconds')}), flush=True)
    need(result['status'] == 'PASS', 'STOPPED_SYNC_AUDIT_FAILED')


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        print('STOPPED_SYNC_AUDIT_FAILED_PRIVATE_EVIDENCE_RETAINED', file=sys.stderr)
        raise SystemExit(1)
