"""B01-F1 retained slot-3 refusal only. No campaign entry points."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import time

ORIGINAL = '5a76cecec6c82a6c3fcb450749acd3d1f9e861f01cfb626b4af4adf0ad9d09ae'
CORRECTION = '3c9cd746d5bec6b8a86f4943e450a3ef0fa4b042cebd84919a6504ac0687d085'
REASON = 'native guard failed closed: B01_INELIGIBLE_IDENTITY: authenticated effective lifecycle exclusion'
WINDOW = 'b01-f1-window.json'
START = 'b01-f1-start-use.json'


def snapshot(m, root):
    # Preserve all historical evidence and survivors. Only slot-3 writable DB
    # housekeeping is excluded from byte equality; logical state is joined below.
    return {str(p.relative_to(root)): m.digest(p) for p in sorted(root.rglob('*'))
            if p.is_file() and not (p.parent == root and p.name in (WINDOW, START))
            and not str(p.relative_to(root)).startswith(('v3/writer/db/', 'v3/engine/data/'))} | {
                'v3/engine/data/priv_validator_state.json': m.digest(root/'v3/engine/data/priv_validator_state.json')}


def probes(m, root):
    # POSIX DB locks and production flock leases are different boundaries.
    for rel, posix in [('v3/guard/owner.lock', False), ('v3/engine/config/priv_validator_key.json', False),
                       ('v3/writer/identity/cec-continuity.bin', False), ('v3/writer/db/LOCK', True)]:
        with (root/rel).open('r+b') as f:
            lock = fcntl.lockf if posix else fcntl.flock
            lock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock(f, fcntl.LOCK_UN)
    for p in (root/'v3/engine/data').rglob('LOCK'):
        with p.open('r+b') as f:
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(f, fcntl.LOCK_UN)
    for node in m.read(root/'network.json')['nodes']:
        for address in (node['abci'], node['p2p'], node['rpc'].removeprefix('http://')):
            host, port = address.split(':')
            m.need(host == '127.0.0.1', 'F1_LOOPBACK')
            with socket.socket() as sock:
                sock.bind((host, int(port)))


def retained(m, root):
    m.need(root == m.CHECKOUT/'.local/dpos-b01/run-01' and root.resolve() == root, 'F1_ORIGINAL_ROOT')
    m.need(m.cut(root, 3) == m.read(root/'removed-cut-before.json'), 'F1_ORIGINAL_CUT')
    cut = m.cut(root, 3)
    m.need([cut[k] for k in ('floor_height', 'highest_private_height', 'journal_sequence', 'journal_bytes')] == [6, 4, 26, 25404], 'F1_EXPECTED_F6_L4')
    capture = m.read(root/'stopped-history/capture.json')
    job = m.read(root/'stopped-capture-job.json')
    public, network = m.read(root/'public.json'), m.read(root/'network.json')
    slot = capture['slots'][3]
    m.need(capture['sources_unchanged'] and slot['index'] == 3 and capture['run_id'] == network['run_id'] == job['run_id'], 'F1_RUN_JOIN')
    m.need(capture['config_hash'] == public['config_hash_hex'] == job['config_hash'] and
           capture['engine_genesis_sha256'] == job['engine_genesis_sha256'] == m.digest(root/'engine-genesis.json') and
           capture['selection_sha256'] == m.digest(root/'selection.json') == job['selection_sha256'], 'F1_INDEPENDENT_PINS')
    m.need(m.digest(root/'v3/engine/config/genesis.json') == job['engine_genesis_sha256'], 'F1_GENESIS')
    projection = m.read(root/'v3/engine/config/cec-native-authority.json')
    m.need(projection == slot['projection'] and projection['height'] == slot['floor']['height'] == 6 and projection['profile_hex'] == m.PROFILE, 'F1_CAPTURE_FLOOR')
    m.need(projection['app_hash_hex'] == slot['floor']['app_hash_hex'] == m.read(root/'financial.json')['writers'][3]['state_hash_hex'], 'F1_LOGICAL_S6')
    files = {str(Path(row['path']).relative_to('slot-3')): row for row in slot['files']}
    expected = {f'{kind}-{h}.json' for kind in ('block', 'commit') for h in range(1, 7)} | {f'validators-{h}.json' for h in range(1, 9)} | {'projection.json'}
    m.need(set(files) == expected, 'F1_COMPLETE_CLOSURE')
    for name, row in files.items():
        p = root/'stopped-history/slot-3'/name
        m.need(p.stat().st_size == row['bytes'] and m.digest(p) == row['sha256'], 'F1_CAPTURE_FILE_'+name)
    m.need(m.read(root/'result.json')['status'] == 'FAIL' and (root/'native-deadline.json').is_file(), 'F1_RETAIN_OLD_ALLOWANCES')
    return {'cut': cut, 'floor': slot['floor'], 'capture_sha256': m.digest(root/'stopped-history/capture.json'),
            'leases': {rel: [ (root/rel).stat().st_dev, (root/rel).stat().st_ino ] for rel in ('v3/guard/owner.lock', 'v3/engine/config/priv_validator_key.json', 'v3/writer/identity/cec-continuity.bin', 'v3/writer/identity/cec-signing-key.bin')},
            'run_id': network['run_id'], 'root_device': root.stat().st_dev, 'root_inode': root.stat().st_ino}


def preflight(m, selection):
    a = m.base.module('b01_f1_artifacts', m.CHECKOUT/'scripts/cec_artifacts.py')
    store = a.Store(create=False)
    build_id, build = store.select(selection)
    code = {'driver': 'scripts/dpos-b01-native-lifecycle.py', 'f1_driver': 'scripts/dpos_b01_f1.py',
            'supervisor': 'scripts/dpos-b01-f1-supervise.py', 'reap_driver': 'scripts/dpos-s11-retained-reopen.py',
            'service_driver': 'scripts/dpos-s11-local-service-entry.py', 'operational_driver': 'scripts/dpos-s08-operational-entry.py',
            'base_driver': 'scripts/dpos-s07-p3.py', 'artifact_helper': 'scripts/cec_artifacts.py'}
    m.need(set(build['roles']) == set(code) | {'node', 'guard', 'helper', 'inspector'}, 'F1_EXACT_ROLES')
    p = build['provenance']
    m.need(p['boundary'] == 'B01-F1' and p['profile'] == m.PROFILE and p['source_revision'] == m.s08.git('rev-parse', 'HEAD'), 'F1_CURRENT_SOURCE')
    for role, path in code.items(): m.need(m.digest(m.CHECKOUT/path) == build['roles'][role]['sha256'], 'F1_SOURCE_ROLE_'+role)
    for path, sha in p['input_source_sha256'].items(): m.need(m.digest(m.CHECKOUT/path) == sha, 'F1_SOURCE_'+path)
    _, original = store.select(ORIGINAL)
    _, correction = store.select(CORRECTION)
    for role in ('node', 'helper'):
        m.need(build['roles'][role] == original['roles'][role] and p['role_origins'][role] == ORIGINAL, 'F1_ORIGIN_'+role)
    for role in ('guard', 'inspector'):
        m.need(build['roles'][role] == correction['roles'][role] and p['role_origins'][role] == CORRECTION, 'F1_ORIGIN_'+role)
    # Check consumed Rust inputs, not all unrelated inputs of the old selection.
    for path, sha in original['provenance']['input_source_sha256'].items():
        if path.startswith('crates/') or path in ('Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml'):
            m.need(m.digest(m.CHECKOUT/path) == sha, 'F1_COMPILED_RUST_'+path)
    for name, folder, field in [('engine-guard-b01-native-lifecycle-lock.json', 'tools/engine-guard', 'source_sha256'),
                                ('abci-observer-b01-native-lifecycle-lock.json', '', 'sources_sha256')]:
        lock = m.read(m.CHECKOUT/'artifacts'/name)
        role = 'guard' if folder else 'helper'
        m.need(lock['binary_sha256'] == build['roles'][role]['sha256'], 'F1_PIN_'+role)
        for path, sha in lock[field].items(): m.need(m.digest(m.CHECKOUT/folder/path) == sha, 'F1_COMPILED_GO_'+path)
        for path, sha in lock.get('test_dependency_sha256', {}).items(): m.need(m.digest(m.CHECKOUT/path) == sha, 'F1_GO_DEP_'+path)
    return store, build_id, build


def pb_fields(raw):
    pos, result = 0, {}
    def number():
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(raw): raise ValueError('F1_PROTOBUF_TRUNCATED')
            b = raw[pos]; pos += 1; value |= (b & 127) << shift
            if b < 128: return value
        raise ValueError('F1_PROTOBUF_VARINT')
    while pos < len(raw):
        tag = number(); field, wire = tag >> 3, tag & 7
        if field == 0 or field in result: raise ValueError('F1_PROTOBUF_FIELD')
        if wire == 0: value = number()
        elif wire == 2:
            size = number(); value = raw[pos:pos+size]; pos += size
            if len(value) != size: raise ValueError('F1_PROTOBUF_LENGTH')
        else: raise ValueError('F1_PROTOBUF_WIRE')
        result[field] = value
    return result


def app_query(m, address, deadline):
    # Pinned v0.38 ABCI Info and /cec/state, length-delimited protobuf transport.
    def exchange(sock, request, response_tag):
        sock.settimeout(min(2, max(.01, deadline-time.monotonic())))
        sock.sendall(bytes([len(request)]) + request)
        size, shift = 0, 0
        while True:
            b = sock.recv(1)
            m.need(bool(b) and shift < 28, 'F1_ABCI_FRAME')
            size |= (b[0] & 127) << shift; shift += 7
            if b[0] < 128: break
        m.need(0 < size <= 65536, 'F1_ABCI_SIZE')
        raw = b''
        while len(raw) < size:
            part = sock.recv(size-len(raw)); m.need(bool(part), 'F1_ABCI_EOF'); raw += part
        envelope = pb_fields(raw)
        m.need(set(envelope) == {response_tag}, 'F1_ABCI_RESPONSE')
        return pb_fields(envelope[response_tag])
    host, port = address.split(':')
    with socket.create_connection((host, int(port)), timeout=min(2, max(.01, deadline-time.monotonic()))) as sock:
        info = exchange(sock, b'\x1a\x00', 4)
        query = exchange(sock, b'\x32\x0c\x12\x0a/cec/state', 7)
    m.need(query.get(1, 0) == 0, 'F1_QUERY_SUCCESS')
    state = json.loads(query[7])
    m.need(info[4] == query[9] == state['height'] == 6 and info[5].hex() == state['state_hash'], 'F1_LIVE_INFO_QUERY')
    return state


def mark(m, root, name, binding):
    m.need(name in (WINDOW, START), 'F1_FIXED_MARKER')
    m.save(root/name, binding)  # exclusive create, fsync; never overwrite/rename


def exact_refusal(m, code, stderr):
    m.need(code == 1 and stderr.rstrip('\r\n') == REASON, 'F1_EXACT_NATURAL_REFUSAL')


def guard_budget(m, deadline, now):
    m.need(deadline-now >= 135, 'F1_GUARD_FULL_RESERVE')
    return min(45, deadline-now-90)


def execute(m, root, out, store, build_id, build, readiness, review):
    ready, reviewed = m.read(readiness), m.read(review)
    m.need(out.resolve() == out and ready['root'] == str(root) and ready['output'] == str(out), 'F1_BOUND_OUTPUT')
    m.need(ready['build_id'] == reviewed['build_id'] == build_id and reviewed['readiness_sha256'] == m.digest(readiness), 'F1_REVIEW_BINDING')
    m.need(reviewed['independent_review'] == reviewed['focused_checks'] == 'PASS', 'F1_OFFLINE_REVIEW_FIRST')
    m.need(retained(m, root) == ready['retained'] and snapshot(m, root) == ready['historical_sha256'], 'F1_ORIGINAL_BYTES')
    m.need(not (root/WINDOW).exists() and not (root/START).exists(), 'F1_ALREADY_CONSUMED')
    probes(m, root)
    binaries = {role: out/'bin'/role for role in build['roles']}
    for role, path in binaries.items(): m.need(m.digest(path) == build['roles'][role]['sha256'], 'F1_MATERIALIZED_'+role)
    owner = m.Owned(out, {**os.environ, 'GOMAXPROCS': '2', 'RAYON_NUM_THREADS': '2'})
    # Persist exact groups immediately so the independent supervisor can adopt them.
    spawn = owner.spawn
    def tracked(label, args):
        process = spawn(label, args)
        stat = Path(f'/proc/{process.pid}/stat').read_text().rsplit(') ', 1)[1].split()
        m.save(out/(label+'-process.json'), {'label': label, 'pid': process.pid, 'start_ticks': stat[19], 'argv': list(map(str,args))})
        return process
    node = m.read(root/'network.json')['nodes'][3]
    public = m.read(root/'public.json')
    cmd = [binaries['node'], '--dpos-native-lifecycle', '--genesis', root/'v3/engine/config/genesis.json',
           '--genesis-sha256', ready['genesis_sha256'], '--config-hash', public['config_hash_hex'],
           '--native-helper', binaries['helper'], '--profile', root/'profile', '--store', root/'v3/writer/db',
           '--identity', root/'v3/writer/identity', '--listen', node['abci'], '--engine-rpc', node['rpc'],
           '--reopen-native-history', root/'stopped-history/slot-3']
    result = {'status': 'FAIL', 'build_id': build_id, 'budget_seconds': 300, 'cleanup_reserve_seconds': 90}
    app = guard = None
    started = time.monotonic(); deadline = started+300; work_end = started+210
    binding = {'root': str(root), 'run_id': ready['retained']['run_id'], 'output': str(out), 'build_id': build_id,
               'readiness_sha256': m.digest(readiness), 'started_monotonic': started, 'deadline_monotonic': deadline,
               'work_end_monotonic': work_end, 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    mark(m, root, WINDOW, binding)
    try:
        app = tracked('f1-app-slot-3', cmd)
        query = m.s11.wait_until(min(work_end, deadline-135), [app], lambda: app_query(m, node['abci'], work_end), 'F1_APP_READY_F6')
        m.need(query['state_hash'] == ready['retained']['floor']['app_hash_hex'] and query['config_hash'] == public['config_hash_hex'], 'F1_EXPECTED_LOGICAL_STATE')
        m.save(out/'live-readiness.json', {'query': query, 'elapsed_seconds': time.monotonic()-started, 'cut': m.cut(root,3),
                                         'projection_inode': (root/'v3/engine/config/cec-native-authority.json').stat().st_ino})
        m.need(snapshot(m,root) == ready['historical_sha256'] and retained(m,root) == ready['retained'], 'F1_AFTER_APP_CUT')
        seconds = guard_budget(m, deadline, time.monotonic())
        mark(m, root, START, {**binding, 'guard_started_monotonic': time.monotonic(), 'guard_limit_seconds': seconds,
                             'live_readiness_sha256': m.digest(out/'live-readiness.json')})
        command = m.original(root,'start',3); command[0] = binaries['guard']
        seconds = guard_budget(m, deadline, time.monotonic())
        guard_end = time.monotonic()+seconds
        guard = tracked('f1-guard-slot-3', command)
        code = guard.wait(timeout=max(.01,guard_end-time.monotonic()))
        m.need(time.monotonic() <= guard_end, 'F1_GUARD_45_SECOND_BOUND')
        exact_refusal(m,code,(out/'f1-guard-slot-3.stderr').read_text())
        row = m.reaper.reap_owned_group('f1-guard-slot-3',guard,min(deadline-45,time.monotonic()+45))
        m.save(out/'guard-reaped.json',row)
        m.need(row['group_empty'] and not row['forced'] and not row['signalled_during_cleanup'], 'F1_GUARD_NATURAL_GROUP_EXIT')
        m.need(app.poll() is None and app_query(m,node['abci'],work_end) == query, 'F1_APP_RETAINED_AFTER_REFUSAL')
        m.need(snapshot(m,root) == ready['historical_sha256'] and retained(m,root) == ready['retained'], 'F1_AFTER_GUARD_CUT')
        m.save(out/'after-guard.json', {'cut': m.cut(root,3), 'query':query, 'elapsed_seconds':time.monotonic()-started})
        m.need(time.monotonic() <= work_end, 'F1_WORK_BOUND')
        result.update(status='PASS_RUNTIME_REFUSAL', exit_code=code, reason=REASON, query=query)
    except BaseException as error:
        result['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        # Handles remain owned even if receipt persistence raises after Popen.
        app = next((p for label,p in owner.children if label == 'f1-app-slot-3'), app)
        guard = next((p for label,p in owner.children if label == 'f1-guard-slot-3'), guard)
        rows = []
        if guard is not None:
            rows.append(m.reaper.reap_owned_group('f1-guard-slot-3',guard,min(deadline-45,time.monotonic()+45)))
        if app is not None:
            if app.poll() is None: os.killpg(app.pid, signal.SIGTERM)
            rows.append(m.reaper.reap_owned_group('f1-app-slot-3',app,min(deadline,time.monotonic()+45)))
        result['after_cleanup_unchanged'] = snapshot(m,root) == ready['historical_sha256'] and retained(m,root) == ready['retained']
        if not result['after_cleanup_unchanged']: result['status'] = 'FAIL_STOPPED_COMPARISON'
        result.update(cleanup=rows, commands=owner.records, elapsed_seconds=time.monotonic()-started)
        result['within_300s'] = result['elapsed_seconds'] <= 300
        result['all_groups_empty'] = all(row['group_empty'] for row in rows)
        if not result['within_300s'] or not result['all_groups_empty'] or any(row['forced'] for row in rows) or (app is not None and app.returncode != -signal.SIGTERM):
            result['status'] = 'FAIL_CLEANUP'
        m.save(out/'f1-result.json', result)
