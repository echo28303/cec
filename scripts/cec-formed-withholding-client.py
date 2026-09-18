#!/usr/bin/env python3
"""F01 test-only fixed-action child. No signing, wallet access or generic RPC.

CLI: --directory ABS --plan-sha256 HEX --step u-0|u-1|u-2|u-3|release.
The reviewed controller creates the owner-only directory, canonical plan.json,
ledger/, U bytes and (separately) former evidence. It passes the plan hash through
its held executable adapter. A plan hash supplied by an untrusted caller is NOT
an authority. Historical former execution is authenticated controller evidence,
not independently reconstructible by this child. Full native/absence/stall/replay
and privacy oracles belong to the future separately tagged F01 controller.

Every attempt is consumed before network I/O. A partial/failed attempt poisons
all subsequent steps, including after child restart. WITHHOLD never opens the
former job, result, completion record or receipt. Only RELEASE opens those files.
Outputs contain hashes/context and admission status, never payment/receipt bytes.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import sys
import time

NS = 10**9
MAX_JSON = 65536
MAX_ARTIFACT = 65536
STEPS = ('u-0', 'u-1', 'u-2', 'u-3', 'release')
SLOTS = (185, 215, 245, 275, 300)
ROLES = ('v000', 'v001', 'v002', 'v003')
SELF = Path(__file__).absolute()
SCOPE = 'Fixed F01 admission only; no withholding, stall, inclusion, privacy or acceptance claim.'
FORMER_NATIVE = 'ApplicationGenesis::load complete parsed contract and ordinary child exit0; raw nested stdout and PID are private to existing API; external process trace required'
FORMER_SCOPE = 'Offline canonical formation and complete validation only. No live withholding, continued conflict, privacy, native-network or acceptance evidence. No votes created or receipt submitted.'


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(v):
    return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None


def fields(v, names, code='FIELDS'):
    need(type(v) is dict and set(v) == set(names.split()), code)


def number(v, low=0, high=2**63-1):
    return type(v) is int and low <= v <= high


def encoded(v):
    return (json.dumps(v, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def parsed(raw, canonical=False):
    need(type(raw) is bytes and len(raw) <= MAX_JSON, 'JSON_BOUND')
    def pairs(rows):
        out = {}
        for k, v in rows:
            need(k not in out, 'DUPLICATE_FIELD')
            out[k] = v
        return out
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Failure('JSON_NUMBER')))
    except (ValueError, UnicodeError, RecursionError):
        raise Failure('JSON_ENCODING') from None
    need(not canonical or encoded(value) == raw, 'CANONICAL_JSON')
    return value


def identity(s):
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def absolute(path):
    need(type(path) is str and path.startswith('/') and str(Path(path)) == path
         and '..' not in Path(path).parts, 'ABSOLUTE_PATH')
    return path


def directory(path):
    """Walk all components without following symlinks, then hold the directory."""
    absolute(str(path))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in Path(path).parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_directory(fd):
    s = os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700,
         'PRIVATE_DIRECTORY')


def read_at(fd, name, maximum=MAX_JSON, sealed=True):
    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_.-]+', name), 'FIXED_FILENAME')
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    try:
        s = os.fstat(f)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) == (0o400 if sealed else 0o600)
             and 0 < s.st_size <= maximum, 'SEALED_FILE')
        raw = os.read(f, maximum+1)
        need(len(raw) == s.st_size and identity(os.fstat(f)) == identity(s), 'FILE_CHANGED')
        return raw
    finally:
        os.close(f)


def file_hash(path, maximum=64*1024**2):
    absolute(path)
    fd = directory(str(Path(path).parent))
    f = None
    try:
        f = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
        s = os.fstat(f)
        need(stat.S_ISREG(s.st_mode) and s.st_uid in (0, os.getuid()) and not s.st_mode & 0o022
             and 0 < s.st_size <= maximum, 'SOURCE_FILE')
        h = hashlib.sha256()
        remaining = s.st_size
        while remaining:
            block = os.read(f, min(1024**2, remaining))
            need(bool(block), 'SOURCE_TRUNCATED')
            h.update(block)
            remaining -= len(block)
        need(identity(os.fstat(f)) == identity(s), 'SOURCE_CHANGED')
        return h.hexdigest()
    finally:
        if f is not None:
            os.close(f)
        os.close(fd)


def place(fd, name, raw):
    need(len(raw) <= MAX_JSON, 'OUTPUT_BOUND')
    f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400, dir_fd=fd)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(f, view)
            need(count > 0, 'OUTPUT_WRITE')
            view = view[count:]
        os.fsync(f)
    finally:
        os.close(f)
    os.fsync(fd)
    need(read_at(fd, name) == raw, 'OUTPUT_READBACK')


def tx_id(raw):
    return sha(b'CEC\0'+struct.pack('<H', 5)+b'TX-ID'+struct.pack('<H', 1)+struct.pack('<Q', len(raw))+raw)


def endpoint(v):
    need(type(v) is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', v)
         and int(v.rsplit(':', 1)[1]) <= 65535, 'LOOPBACK_ENDPOINT')


def plan_shape(p):
    fields(p, 'schema run_id manifest_sha256 config_hash_hex profile_id_hex genesis_sha256 runtime_plan_sha256 '
           'client_sha256 interpreter_sha256 directory parent namespace host_namespace clock cgroup arm_ns work_deadline_ns '
           'roster t u formation')
    need(p['schema'] == 'cec-formed-withholding-client-plan-v1'
         and type(p['run_id']) is str and re.fullmatch('[0-9a-f]{32}', p['run_id']), 'PLAN_TAG_RUN')
    for k in ('manifest_sha256', 'config_hash_hex', 'profile_id_hex', 'genesis_sha256',
              'runtime_plan_sha256', 'client_sha256', 'interpreter_sha256'):
        need(digest(p[k]), 'PLAN_DIGEST')
    fields(p['directory'], 'path device inode ledger_device ledger_inode lease_device lease_inode')
    absolute(p['directory']['path'])
    need(all(number(v, 1) for k, v in p['directory'].items() if k != 'path'), 'DIRECTORY_IDENTITY')
    fields(p['parent'], 'pid start_ticks argv_sha256 source_path source_sha256')
    parent = p['parent']
    need(number(parent['pid'], 2) and number(parent['start_ticks'], 1)
         and digest(parent['argv_sha256']) and digest(parent['source_sha256']), 'PARENT_SHAPE')
    absolute(parent['source_path'])
    need(Path(parent['source_path']).name == 'ironwood-publication-namespace.py', 'PARENT_SOURCE_NAME')
    for key in ('namespace', 'host_namespace'):
        fields(p[key], 'net user')
        need(all(number(v, 1) for v in p[key].values()), 'NAMESPACE_SHAPE')
    need(all(p['namespace'][k] != p['host_namespace'][k] for k in ('net', 'user')), 'HOST_NAMESPACE')
    fields(p['clock'], 'boot_id time_namespace')
    need(type(p['clock']['boot_id']) is str and re.fullmatch('[0-9a-f-]{36}', p['clock']['boot_id'])
         and number(p['clock']['time_namespace'], 1), 'CLOCK_SHAPE')
    need(type(p['cgroup']) is str and re.fullmatch(r'/user.slice/user-[0-9]+.slice/user@[0-9]+.service/app.slice/cec-ram-formed-withholding-[A-Za-z0-9_-]+\.service', p['cgroup']), 'CGROUP_SCOPE')
    need(number(p['arm_ns'], 1) and number(p['work_deadline_ns'], 1)
         and p['arm_ns']+820*NS <= p['work_deadline_ns'] <= p['arm_ns']+1000*NS, 'WORK_BOUND')
    need(type(p['roster']) is list and len(p['roster']) == 4, 'ROSTER')
    addresses = []
    for role, row in zip(ROLES, p['roster']):
        fields(row, 'operator_id api native_rpc')
        need(row['operator_id'] == role, 'ROSTER_ROLE')
        for k in ('api', 'native_rpc'):
            endpoint(row[k]); addresses.append(row[k])
    need(len(set(addresses)) == 8, 'ROSTER_DUPLICATE')
    for k in ('t', 'u'):
        fields(p[k], 'tx_id_hex payment_sha256')
        need(all(digest(v) for v in p[k].values()), 'PAYMENT_ID')
    need(p['t']['tx_id_hex'] != p['u']['tx_id_hex']
         and p['t']['payment_sha256'] != p['u']['payment_sha256'], 'DISTINCT_U')
    f = p['formation']
    fields(f, 'job_sha256 result_sha256 receipt_sha256 completion_sha256 helper_sha256 observer_sha256 rc_sha256 vote_sha256')
    need(all(digest(v) for k, v in f.items() if k != 'vote_sha256')
         and type(f['vote_sha256']) is list and len(f['vote_sha256']) == 3
         and all(digest(v) for v in f['vote_sha256']) and len(set(f['vote_sha256'])) == 3, 'FORMATION_PINS')
    return p


def process(pid):
    raw = Path(f'/proc/{pid}/stat').read_text()
    end = raw.rfind(')')
    rest = raw[end+2:].split()
    return {'pid': pid, 'start_ticks': int(rest[19]), 'state': rest[0], 'ppid': int(rest[1])}


def context(p):
    parent = process(os.getppid())
    need(parent['pid'] == p['parent']['pid'] and parent['start_ticks'] == p['parent']['start_ticks']
         and parent['state'] not in ('Z', 'X'), 'PARENT_IDENTITY')
    argv = Path(f'/proc/{parent["pid"]}/cmdline').read_bytes()
    need(len(argv) <= 65536 and sha(argv) == p['parent']['argv_sha256']
         and p['parent']['source_path'].encode() in argv.split(b'\0'), 'PARENT_COMMAND')
    need(file_hash(p['parent']['source_path'], 1024**2) == p['parent']['source_sha256']
         and file_hash(str(SELF), 1024**2) == p['client_sha256'], 'SOURCE_PIN')
    executable = str(Path('/proc/self/exe').resolve(strict=True))
    need(file_hash(executable) == p['interpreter_sha256']
         and str(Path(f'/proc/{parent["pid"]}/exe').resolve(strict=True)) == executable, 'INTERPRETER_PIN')
    need({k: Path('/proc/self/ns/'+k).stat().st_ino for k in ('net', 'user')} == p['namespace']
         and Path('/proc/self/ns/time').stat().st_ino == p['clock']['time_namespace']
         and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == p['clock']['boot_id'], 'NAMESPACE_CLOCK')
    for pid in ('self', str(parent['pid'])):
        need(Path(f'/proc/{pid}/cgroup').read_text() == '0::'+p['cgroup']+'\n', 'CGROUP_IDENTITY')
    for name, ident in (('uid', os.getuid()), ('gid', os.getgid())):
        need(Path('/proc/self/'+name+'_map').read_text().split() == [str(ident), str(ident), '1'], 'USER_MAPPING')
    cg = Path('/sys/fs/cgroup'+p['cgroup'])
    need((cg/'memory.swap.max').read_text().strip() == '0'
         and (cg/'memory.swap.current').read_text().strip() == '0'
         and (cg/'memory.swap.peak').read_text().strip() == '0', 'ZERO_SWAP')
    need(time.monotonic_ns() < p['work_deadline_ns'], 'WORK_DEADLINE')


def claim_shape(row, psha, step, p):
    fields(row, 'schema plan_sha256 step started_ns parent')
    need(row['schema'] == 'cec-formed-withholding-attempt-v1' and row['plan_sha256'] == psha
         and row['step'] == step and row['parent'] == p['parent'], 'CLAIM_CONTEXT')
    slot = p['arm_ns']+SLOTS[STEPS.index(step)]*NS
    need(number(row['started_ns']) and slot <= row['started_ns'] <= slot+NS, 'CLAIM_SLOT')


def result_shape(row, psha, step, claim, p):
    fields(row, 'schema plan_sha256 step claim_sha256 started_ns finished_ns request_sha256 response_sha256 '
           'response_bytes tx_id_hex status scope')
    index = STEPS.index(step)
    slot = p['arm_ns']+SLOTS[index]*NS
    need(row['schema'] == 'cec-formed-withholding-action-result-v1' and row['plan_sha256'] == psha
         and row['step'] == step and row['claim_sha256'] == sha(encoded(claim))
         and row['started_ns'] == claim['started_ns'] and number(row['finished_ns'])
         and row['started_ns'] <= row['finished_ns'] <= slot+(5 if step == 'release' else 10)*NS
         and digest(row['request_sha256']) and digest(row['response_sha256'])
         and number(row['response_bytes'], 1, MAX_JSON)
         and row['tx_id_hex'] == p['t' if step == 'release' else 'u']['tx_id_hex']
         and row['status'] == ('CHECKTX_ADMITTED_ONLY' if step == 'release' else 'U_ADMITTED_ONLY')
         and row['scope'] == SCOPE, 'RESULT_CONTEXT')


def prior_actions(ledger, p, psha, index):
    expected = {'lease'}
    retained = {}
    for i in range(index):
        step = STEPS[i]
        expected.update((step+'.claim.json', step+'.result.json', step+'.response.json', step+'.completion.json'))
        claim = parsed(read_at(ledger, step+'.claim.json'), True)
        result = parsed(read_at(ledger, step+'.result.json'), True)
        claim_shape(claim, psha, step, p)
        result_shape(result, psha, step, claim, p)
        response = read_at(ledger, step+'.response.json')
        need(sha(response) == result['response_sha256'] and len(response) == result['response_bytes'],
             'PRIOR_RESPONSE_JOIN')
        response_ok(response, p, step)
        completion = parsed(read_at(ledger, step+'.completion.json'), True)
        fields(completion, 'schema plan_sha256 step result_sha256 parent completed_ns child')
        need(completion['schema'] == 'cec-formed-withholding-child-completion-v1'
             and completion['plan_sha256'] == psha and completion['step'] == step
             and completion['result_sha256'] == sha(encoded(result)) and completion['parent'] == p['parent']
             and number(completion['completed_ns']) and result['finished_ns'] <= completion['completed_ns']
             <= p['arm_ns']+(SLOTS[i]+24)*NS, 'U_COMPLETION_CONTEXT')
        child = completion['child']
        fields(child, 'pid start_ticks parent_pid client_sha256 interpreter_sha256 argv exit_code reaped identity_absent')
        need(number(child['pid'], 2) and number(child['start_ticks'], 1)
             and child['parent_pid'] == p['parent']['pid'] and child['client_sha256'] == p['client_sha256']
             and child['interpreter_sha256'] == p['interpreter_sha256']
             and type(child['argv']) is list and len(child['argv']) == 9
             and type(child['argv'][0]) is str and child['argv'][0].startswith('/')
             and child['argv'][1:] == ['-B', str(SELF), '--directory', p['directory']['path'],
                                       '--plan-sha256', psha, '--step', step]
             and type(child['exit_code']) is int and child['exit_code'] == 0
             and child['reaped'] is True and child['identity_absent'] is True, 'U_ORDINARY_EXIT')
        try:
            actual = process(child['pid'])
        except FileNotFoundError:
            actual = None
        need(actual is None or actual['start_ticks'] != child['start_ticks'], 'U_CHILD_STILL_PRESENT')
        for suffix in ('claim.json', 'result.json', 'response.json', 'completion.json'):
            name = step+'.'+suffix
            retained[name] = read_at(ledger, name)
    need(set(os.listdir(ledger)) == expected, 'CONSUMED_OR_INCOMPLETE_SEQUENCE')
    return retained


def formation(root, p):
    """No call from U branch. All historical process fields are parent testimony."""
    f = p['formation']
    job_raw = read_at(root, 'former-job.json')
    result_raw = read_at(root, 'former-result.json')
    complete_raw = read_at(root, 'formation-completion.json')
    receipt = read_at(root, 'receipt.bin', MAX_ARTIFACT)
    need(tuple(map(sha, (job_raw, result_raw, complete_raw, receipt))) ==
         (f['job_sha256'], f['result_sha256'], f['completion_sha256'], f['receipt_sha256']), 'FORMATION_HASH_JOIN')
    job, result, complete = parsed(job_raw), parsed(result_raw), parsed(complete_raw, True)
    fields(job, 'schema run_id run_path config_hash_hex profile_id_hex input_directory manifest_sha256 '
           'genesis_sha256 helper_sha256 observer payment_sha256 rc_sha256 publish_votes output_directory')
    need(job['schema'] == 'cec-offline-formed-receipt-job-v1' and job['run_id'] == p['run_id']
         and job['config_hash_hex'] == p['config_hash_hex'] and job['profile_id_hex'] == p['profile_id_hex']
         and job['manifest_sha256'] == p['manifest_sha256'] and job['genesis_sha256'] == p['genesis_sha256']
         and job['helper_sha256'] == f['helper_sha256'] and job['payment_sha256'] == p['t']['payment_sha256']
         and job['rc_sha256'] == f['rc_sha256'], 'FORMER_JOB_CONTEXT')
    for key in ('run_path', 'input_directory', 'output_directory'):
        absolute(job[key])
    fields(job['observer'], 'path sha256 bytes')
    absolute(job['observer']['path'])
    need(job['observer']['sha256'] == f['observer_sha256'] and number(job['observer']['bytes'], 1), 'FORMER_OBSERVER')
    need(job['publish_votes'] == [{'file': f'vote-{i}.bin', 'sha256': h} for i, h in enumerate(f['vote_sha256'])], 'FORMER_VOTES')
    fields(result, 'schema status job_sha256 run_id manifest_sha256 engine_genesis_sha256 config_hash_hex '
           'profile_id_hex helper_sha256 observer_sha256 payment_sha256 rc_sha256 publish_vote_sha256 '
           'publish_signers tx_id_hex receipt_sha256 receipt_bytes genesis_anchor_only native_contract scope')
    expected = {'schema':'cec-offline-formed-receipt-result-v1', 'status':'PASS_FORMATION_ONLY',
        'job_sha256':f['job_sha256'], 'run_id':p['run_id'], 'manifest_sha256':p['manifest_sha256'],
        'engine_genesis_sha256':p['genesis_sha256'], 'config_hash_hex':p['config_hash_hex'],
        'profile_id_hex':p['profile_id_hex'], 'helper_sha256':f['helper_sha256'],
        'observer_sha256':f['observer_sha256'], 'payment_sha256':p['t']['payment_sha256'],
        'rc_sha256':f['rc_sha256'], 'publish_vote_sha256':f['vote_sha256'],
        'publish_signers':[0, 1, 2], 'tx_id_hex':p['t']['tx_id_hex'], 'receipt_sha256':f['receipt_sha256'],
        'receipt_bytes':len(receipt), 'genesis_anchor_only':True}
    expected.update(native_contract=FORMER_NATIVE, scope=FORMER_SCOPE)
    need(all(type(result[k]) is type(v) and result[k] == v for k, v in expected.items())
         and all(type(i) is int for i in result['publish_signers']), 'FORMER_RESULT_CONTEXT')
    fields(complete, 'schema parent run_id runtime_plan_sha256 clock cgroup started_ns finished_ns '
           'job_sha256 result_sha256 receipt_sha256 child observer_trace_sha256')
    need(complete['schema'] == 'cec-formed-withholding-formation-completion-v1'
         and complete['parent'] == p['parent'] and complete['run_id'] == p['run_id']
         and complete['runtime_plan_sha256'] == p['runtime_plan_sha256']
         and complete['clock'] == p['clock'] and complete['cgroup'] == p['cgroup']
         and all(complete[k] == f[k] for k in ('job_sha256', 'result_sha256', 'receipt_sha256'))
         and digest(complete['observer_trace_sha256'])
         and number(complete['started_ns']) and number(complete['finished_ns'])
         and p['arm_ns'] <= complete['started_ns'] <= complete['finished_ns'] <= p['arm_ns']+180*NS,
         'FORMER_COMPLETION_CONTEXT')
    child = complete['child']
    fields(child, 'pid start_ticks parent_pid image_path image_sha256 argv job_path exit_code reaped identity_absent')
    absolute(child['image_path']); absolute(child['job_path'])
    need(number(child['pid'], 2) and number(child['start_ticks'], 1)
         and child['parent_pid'] == p['parent']['pid'] and child['image_sha256'] == f['helper_sha256']
         and child['argv'] == [child['image_path'], '--job', child['job_path'], '--job-sha256', f['job_sha256']]
         and type(child['exit_code']) is int and child['exit_code'] == 0
         and child['reaped'] is True and child['identity_absent'] is True, 'FORMER_ORDINARY_EXIT')
    # An absent/reused PID cannot establish historical execution, but a matching
    # still-live former contradicts the sealed ordinary-completion record.
    try:
        actual = process(child['pid'])
    except FileNotFoundError:
        actual = None
    need(actual is None or actual['start_ticks'] != child['start_ticks'], 'FORMER_STILL_PRESENT')
    return receipt


def request_for(p, step, payload):
    if step == 'release':
        entry = struct.pack('<I', len(payload))+payload  # cec_core::wire::put_bytes
        return p['roster'][2]['native_rpc'], '/', encoded({'jsonrpc':'2.0', 'id':1,
            'method':'broadcast_tx_sync', 'params':{'tx':base64.b64encode(entry).decode()}})
    return p['roster'][STEPS.index(step)]['api'], '/v0', encoded({
        'operation':'submit_payment', 'payment_b64':base64.b64encode(payload).decode()})


def response_ok(raw, p, step):
    value = parsed(raw)
    if step != 'release':
        need(type(value) is dict and value.get('ok') is True
             and value == {'ok':True, 'code':None, 'data':{'tx_id_hex':p['u']['tx_id_hex'], 'status':'PENDING_UNKNOWN'}},
             'U_ADMISSION_REFUSED')
    else:
        fields(value, 'jsonrpc id result')
        need(value['jsonrpc'] == '2.0' and type(value['id']) is int and value['id'] == 1
             and type(value['result']) is dict and type(value['result'].get('code')) is int
             and value['result']['code'] == 0, 'RELEASE_CHECKTX_REFUSED')


def post(address, path, body, deadline):
    """Exactly one HTTP request; literal loopback, no DNS/proxy/redirect/retry."""
    endpoint(address)
    remaining = (deadline-time.monotonic_ns())/NS
    need(0 < remaining <= 10, 'REQUEST_DEADLINE')
    connection = http.client.HTTPConnection('127.0.0.1', int(address.split(':')[1]), timeout=remaining)
    try:
        connection.request('POST', path, body, {'Content-Type':'application/json', 'Connection':'close'})
        response = connection.getresponse()
        need(response.status == 200, 'HTTP_STATUS')
        raw = response.read(MAX_JSON+1)
        need(0 < len(raw) <= MAX_JSON, 'RESPONSE_BOUND')
        return raw
    finally:
        connection.close()


def run(directory_path, expected, step):
    need(digest(expected) and step in STEPS, 'CLI')
    root, ledger = None, None
    old_handler = None
    try:
        root = directory(directory_path)
        private_directory(root)
        root_id = identity(os.fstat(root))[:4]
        ledger = os.open('ledger', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
        private_directory(ledger)
        # Controller precreates an empty owner-only lease; never replace it.
        lease = os.open('lease', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=ledger)
        try:
            s = os.fstat(lease)
            need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                 and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == 0, 'LEASE_FILE')
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raw = read_at(root, 'plan.json')
            need(sha(raw) == expected, 'PLAN_PIN')
            p = plan_shape(parsed(raw, True))
            expected_directory = p['directory']
            need(directory_path == expected_directory['path']
                 and (os.fstat(root).st_dev, os.fstat(root).st_ino) ==
                     (expected_directory['device'], expected_directory['inode'])
                 and (os.fstat(ledger).st_dev, os.fstat(ledger).st_ino) ==
                     (expected_directory['ledger_device'], expected_directory['ledger_inode'])
                 and (s.st_dev, s.st_ino) ==
                     (expected_directory['lease_device'], expected_directory['lease_inode']), 'DIRECTORY_IDENTITY')
            context(p)
            index = STEPS.index(step)
            retained = prior_actions(ledger, p, expected, index)
            started = time.monotonic_ns()
            slot = p['arm_ns']+SLOTS[index]*NS
            need(slot <= started <= slot+NS, 'ACTION_SLOT')
            claim = {'schema':'cec-formed-withholding-attempt-v1', 'plan_sha256':expected,
                'step':step, 'started_ns':started, 'parent':p['parent']}
            place(ledger, step+'.claim.json', encoded(claim))
            deadline = slot+(5 if step == 'release' else 10)*NS
            def expired(_signum, _frame):
                raise Failure('ACTION_DEADLINE')
            old_handler = signal.signal(signal.SIGALRM, expired)
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, (deadline-time.monotonic_ns())/NS))
            if step == 'release':
                payload = formation(root, p)
            else:
                payload = read_at(root, 'u.bin', MAX_ARTIFACT)
                need(sha(payload) == p['u']['payment_sha256'] and tx_id(payload) == p['u']['tx_id_hex'], 'EXACT_U')
            address, path, body = request_for(p, step, payload)
            context(p)
            need(read_at(root, 'plan.json') == raw, 'PLAN_CHANGED')
            need(identity(os.stat('lease', dir_fd=ledger, follow_symlinks=False)) == identity(s), 'LEASE_CHANGED')
            need(set(os.listdir(ledger)) == {'lease', step+'.claim.json', *retained}, 'LEDGER_CHANGED')
            need(all(read_at(ledger, name) == value for name, value in retained.items()), 'PRIOR_CHANGED')
            response = post(address, path, body, deadline)
            # Retain even a refused response. A missing success record poisons
            # every later step; do not erase the failed exchange.
            place(ledger, step+'.response.json', response)
            response_ok(response, p, step)
            context(p)
            need(read_at(root, 'plan.json') == raw and identity(os.fstat(root))[:4] == root_id, 'INPUT_CHANGED')
            need(all(read_at(ledger, name) == value for name, value in retained.items()), 'PRIOR_CHANGED')
            finished = time.monotonic_ns()
            row = {'schema':'cec-formed-withholding-action-result-v1', 'plan_sha256':expected,
                'step':step, 'claim_sha256':sha(encoded(claim)), 'started_ns':started, 'finished_ns':finished,
                'request_sha256':sha(body), 'response_sha256':sha(response), 'response_bytes':len(response),
                'tx_id_hex':p['t' if step == 'release' else 'u']['tx_id_hex'],
                'status':'CHECKTX_ADMITTED_ONLY' if step == 'release' else 'U_ADMITTED_ONLY', 'scope':SCOPE}
            result_shape(row, expected, step, claim, p)
            place(ledger, step+'.result.json', encoded(row))
            return row
        finally:
            os.close(lease)
    finally:
        if old_handler is not None:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
        if ledger is not None:
            os.close(ledger)
        if root is not None:
            os.close(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--step', required=True, choices=STEPS)
    args = parser.parse_args()
    try:
        row = run(args.directory, args.plan_sha256, args.step)
        print(encoded(row).decode(), end='', flush=True)
        return 0
    except BaseException as error:
        code = str(error) if type(error) is Failure else 'CLIENT_IO_OR_CONTEXT_FAILURE'
        print(json.dumps({'schema':'cec-formed-withholding-client-failure-v1', 'code':code}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
