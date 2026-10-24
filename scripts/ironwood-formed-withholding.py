#!/usr/bin/env python3
"""Separate F01 same-PID fixed native coordinator; qualification fails closed.

This source does not modify or enter R0/R1/collector schemas. The genuine F01
stopped-state fixture and repaired fixed client are external prerequisites.
Until their reviewed qualification pins exist, native entry is deliberately
unavailable. Public component tests are not native formation/stall evidence.

The retained-command and phase/oracle logic below is executable independently
of the missing native admission interface. It never treats an admission result
as inclusion, reconstructs private votes or accepts arbitrary stage callbacks.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import threading
import types

NS = 10**9
ROLES = ('v000', 'v001', 'v002', 'v003')
STEPS = ('u-0', 'u-1', 'u-2', 'u-3', 'release')
SLOTS = (185, 215, 245, 275, 300)
MAX_RECORD = 65536
MAX_ARTIFACT_CALLS = 192
MAX_CONTROL_CALLS = 4*4096+4*120+4*40+4
MAX_CONTROL_BYTES = 2*1024**3
MAX_FORMER_TRACE_FILES = 128
MAX_FORMER_TRACE_BYTES = 8*1024**2
FORMER_FREEZE_SHA256 = '3ccd7950a1b57b1e29c15998a0b043b8765da37cf7a612398482cc8accebaff3'
FORMER_IMAGE_SHA256 = '7f1589b06ed2be22b431163fcbd9e8059b432629a7bcef5e34882a44ca272e6d'
FORMER_IMAGE_BYTES = 498993528
FORMER_OBSERVER_SHA256 = '3b3219ad0ceb314f2bb0823cfaf0000aebfae57c2621e084727bed252fb2cf79'
SELF = Path(__file__).resolve()
# Actual component evidence, accepted separately before this narrow pin delta.
# Receipts: cec-support/evidence/ironwood-migration/qualification-01/
# formed-inspector-qualification-03.json and formed-client-qualification-05.json.
# The inspector03 receipt corrects wording only; native F01 remains separate.
F01_INSPECTOR_QUALIFICATION_SHA256 = '04b98c8179dc9d96752518c824a6c5ce1da2e6eae8bca8c16cf8ece37ed23353'
F01_CLIENT_QUALIFICATION_SHA256 = '7a82c353299a6e90764bbe9d5e6b21723d408da506fdfc5e23b4028fd53bb3ec'
# Exact reviewed and tested source bytes; never learned from runtime input.
ENTRY_DEPENDENCIES = {
    'ironwood-native-namespace-smoke.py':'718cd72424f6665c11909ad7282ec66a3e6e91293fd89912cbed0ee202770408',
    'cec-formed-withholding-client.py':'ed460f82ef4cae495567fb40e59febb2ffd6f2e46e39405fb08169ed14a531f6',
}
S = None
FIXTURE_TAG = 'cec-publication-formed-withholding-fixture-v1'
FIXTURE_RESULT = 'cec-publication-formed-withholding-fixture-result-v1'
ACTIONS = ('seed', 'verify-live', 'verify-empty-prefixes', 'verify-inclusion', 'inspect-stopped')


class Failure(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Failure(code)


def fields(value, keys):
    need(type(value) is dict and set(value) == set(keys.split()), 'F01_FIELDS')


def integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def schedule(arm):
    need(integer(arm, 1), 'F01_ARM')
    return {name:arm+second*NS for name,second in {
        'arm':0, 'ready':45, 'artifacts':120, 'formed':180,
        'u-0':185, 'u-1':215, 'u-2':245, 'u-3':275,
        'pre_release':299, 'release':300, 'release_complete':305,
        'inclusion':425, 'recipient':485, 'replay':650,
        'native_stop':680, 'inspect':800, 'closed':820}.items()}


def qualification_required(freeze=None):
    """Never route F01 through an old no-receipt/takeover inspector."""
    need(digest(F01_INSPECTOR_QUALIFICATION_SHA256), 'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED')
    need(digest(F01_CLIENT_QUALIFICATION_SHA256), 'F01_REPAIRED_CLIENT_NOT_QUALIFIED')
    if freeze is None:
        return
    need(freeze['inspector_qualification_sha256'] == F01_INSPECTOR_QUALIFICATION_SHA256
         and freeze['client_qualification_sha256'] == F01_CLIENT_QUALIFICATION_SHA256,
         'F01_QUALIFICATION_PIN')


def freeze_shape(value):
    need(type(value) is dict, 'F01_FIELDS')
    version = value.get('schema')
    need(version in ('cec-formed-withholding-namespace-freeze-v2',
                     'cec-formed-withholding-namespace-freeze-v3'), 'F01_SEPARATE_TAG')
    fields(value, 'schema controller_sha256 runtime_sha256 client_sha256 source_commit runtime_plan_sha256 '
        'run_id manifest_sha256 config_hash_hex profile_id_hex genesis_sha256 network_id_hex '
        'former_image former_qualification_sha256 fixture_image inspector_qualification_sha256 '
        'client_qualification_sha256 seed_sha256 source_closure_sha256 tracer_image '+
        ('formation_job_sha256' if version.endswith('-v2') else 'formation_recipe formation_recipe_sha256'))
    need(type(value['source_commit']) is str and re.fullmatch('[0-9a-f]{40}',value['source_commit'])
         and type(value['run_id']) is str and re.fullmatch('[0-9a-f]{32}',value['run_id']), 'F01_SOURCE_RUN')
    for key, pin in value.items():
        if key.endswith(('sha256','_hex')):
            need(digest(pin), 'F01_FREEZE_DIGEST')
    for key in ('former_image','fixture_image','tracer_image'):
        fields(value[key], 'path sha256 bytes')
        row = value[key]
        need(type(row['path']) is str and Path(row['path']).is_absolute()
             and str(Path(row['path'])) == row['path'] and '..' not in Path(row['path']).parts
             and digest(row['sha256']) and integer(row['bytes'],1,1024**3), 'F01_IMAGE')
    if version.endswith('-v3'):
        recipe_shape(value['formation_recipe'],value)
        need(sha(encoded(value['formation_recipe'])) == value['formation_recipe_sha256'], 'F01_RECIPE_PIN')
    return value


def recipe_shape(value, freeze):
    fields(value,'schema run_path runtime_directory selected_operators observer seed_job_sha256')
    need(value['schema'] == 'cec-formed-withholding-formation-recipe-v1'
         and value['selected_operators'] == list(ROLES[:3])
         and value['seed_job_sha256'] == freeze['seed_sha256'], 'F01_RECIPE_CONTEXT')
    for key in ('run_path','runtime_directory'):
        path = value[key]
        need(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
             and '..' not in Path(path).parts, 'F01_RECIPE_PATH')
    fields(value['observer'],'path sha256 bytes')
    need(value['observer']['path'] == str(Path(value['run_path'])/'bin/cec-engine-observer')
         and value['observer']['sha256'] == FORMER_OBSERVER_SHA256
         and integer(value['observer']['bytes'],1,256*1024**2), 'F01_RECIPE_OBSERVER')
    return value


def fixed_u_request(payment):
    need(type(payment) is bytes and 0 < len(payment) <= 65536, 'F01_U_BOUND')
    return encoded({'operation':'submit_payment','payment_b64':base64.b64encode(payment).decode()})


def fixed_release_request(receipt):
    need(type(receipt) is bytes and 0 < len(receipt) <= 65536, 'F01_RECEIPT_BOUND')
    return encoded({'jsonrpc':'2.0','id':1,'method':'broadcast_tx_sync',
        'params':{'tx':base64.b64encode(len(receipt).to_bytes(4,'little')+receipt).decode()}})


def terminal_identity(item, parent_pid, argv):
    """Read actual retained Popen/record state; no caller-supplied success row."""
    need(type(item) is dict and 'child' in item and type(item.get('record')) is dict, 'F01_RETAINED_CHILD')
    child, record = item['child'], item['record']
    need(record.get('pid') == child.pid and integer(child.pid, 2)
         and integer(record.get('start_ticks'),1) and record.get('parent_pid') == parent_pid
         and record.get('actual_argv',record.get('argv')) == argv
         and type(record.get('exit_code')) is int and record['exit_code'] == 0
         and type(child.returncode) is int and child.returncode == 0
         and record.get('reaped') is True and record.get('identity_absent') is True
         and not Path('/proc',str(child.pid)).exists()
         and integer(record.get('terminal_observed_ns'),1)
         and not record.get('cleanup_error') and record.get('signals') == [], 'F01_ORDINARY_OWNED_EXIT')
    return (child.pid, record['start_ticks'])


def strict_admission(row, plan_sha, step, expected_request_sha, claim, child_identity, launch_sha):
    """Admission metadata is independently joined to fixed bytes and child ID.

    The repaired client must add child to both its claim and result;
    4b35c8f does not, and is intentionally not qualified for this controller.
    """
    fields(child_identity,'pid start_ticks')
    fields(claim.get('child'),'pid start_ticks')
    fields(row.get('child'),'pid start_ticks')
    need(all(integer(v,1) for r in (child_identity,claim['child'],row['child']) for v in r.values()),
         'F01_TYPED_CHILD_IDENTITY')
    need(type(row) is dict and row.get('schema') == 'cec-formed-withholding-action-result-v1'
         and row.get('plan_sha256') == plan_sha and row.get('step') == step
         and row.get('request_sha256') == expected_request_sha
         and row.get('claim_sha256') == sha(encoded(claim))
         and row.get('child') == claim.get('child') == child_identity
         and claim.get('launch_sha256') == launch_sha
         and row.get('status') == ('CHECKTX_ADMITTED_ONLY' if step == 'release' else 'U_ADMITTED_ONLY'),
         'F01_ADMISSION_CHILD_OR_REQUEST_JOIN')
    return row


def live_stall(value, role, tx, config, profile):
    """Exact API observations; no claim of individual peer rejection timing."""
    fields(value, 'health status observed_ns')
    health, status = value['health'],value['status']
    need(role in ROLES and integer(value['observed_ns'],1) and type(health) is dict
         and health.get('ready') is True and health.get('signing_halted') is False
         and health.get('config_hash_hex') == config and health.get('profile_id_hex') == profile
         and type(health.get('reserve_count')) is int and health['reserve_count'] == 1
         and type(health.get('backlog')) is int and health['backlog'] == 0,
         'F01_HEALTHY_STALLED_COUNTS')
    fields(status,'tx_id_hex status receipt_b64 checkpoint_height last_error')
    need(status['tx_id_hex'] == tx and status['receipt_b64'] is None and status['checkpoint_height'] is None
         and status['last_error'] == 'UNAVAILABLE'
         and status['status'] in ('UNKNOWN','PENDING_UNKNOWN'), 'F01_U_NONFINAL_STALL')
    return value


def absence(value):
    need(value == {'ok':False,'code':'NOT_FOUND','data':None}
         and value['ok'] is False, 'F01_RECEIPT_MUST_BE_ABSENT')


def result_capture(raw, value, expected):
    """Hash the helper's actual bytes, including its native JSON formatting."""
    need(type(raw) is bytes and 0 < len(raw) <= 1024**2 and digest(expected)
         and sha(raw) == expected, 'F01_RESULT_CAPTURE')
    def pairs(rows):
        result = {}
        for key, item in rows:
            need(key not in result, 'F01_RESULT_DUPLICATE_FIELD')
            result[key] = item
        return result
    try:
        parsed = json.loads(raw, object_pairs_hook=pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(Failure('F01_RESULT_JSON')))
    except (ValueError, UnicodeError):
        raise Failure('F01_RESULT_JSON') from None
    # JSON equality alone conflates true/1. Canonical reencoding is used only
    # for typed value equality; it never replaces the retained raw-byte digest.
    need(encoded(parsed) == encoded(value), 'F01_RESULT_VALUE_CHANGED')
    return value


def prefix_rows(rows, height, *, inclusion=False):
    need(type(rows) is list and len(rows) == 4 and integer(height, 1, 4096), 'F01_PREFIX_FOUR')
    common = None
    for role, row in zip(ROLES, rows):
        fields(row, 'operator height state_hash_hex native_tip_hex' +
               (' checkpoint_height checkpoint_index' if inclusion else ''))
        need(row['operator'] == role and type(row['height']) is int and row['height'] == height
             and digest(row['state_hash_hex']) and digest(row['native_tip_hex']), 'F01_PREFIX_ROW')
        pair = (row['state_hash_hex'], row['native_tip_hex'])
        need(common is None or common == pair, 'F01_PREFIX_DISAGREEMENT')
        common = pair
        if inclusion:
            need(integer(row['checkpoint_height'], 1, height)
                 and type(row['checkpoint_index']) is int and row['checkpoint_index'] == 0,
                 'F01_PREFIX_LOCATION')
    return rows


def fixture_job(action, run, directory, freeze, *, pre_state=None, observation=None,
                formation_height=None, signed_height=None, receipt_sha256=None):
    """One closed genuine-helper job. No caller-selected paths or wallet inputs."""
    need(action in ACTIONS and directory == S.DIRECTORY/'formed-artifacts'
         and run.path == Path(S.PLAN['input']['run'])
         and run.manifest_hash == freeze['manifest_sha256']
         and run.manifest['run_id'] == freeze['run_id'], 'F01_FIXTURE_JOB_CONTEXT')
    if action == 'seed':
        need(all(x is None for x in (pre_state, observation, formation_height, signed_height, receipt_sha256)),
             'F01_SEED_ONLY_FIELDS')
    else:
        need(digest(pre_state), 'F01_FIXTURE_PRE_STATE')
        if action == 'verify-live':
            need(observation in ('baseline', *STEPS[:4], 'pre-release')
                 and all(x is None for x in (formation_height, signed_height, receipt_sha256)),
                 'F01_LIVE_ONLY_FIELDS')
        else:
            need(observation is None and integer(signed_height, 1, 4096) and digest(receipt_sha256),
                 'F01_SIGNED_ONLY_FIELDS')
            need(integer(formation_height, 0, 4094) and signed_height >= formation_height+2
                 if action == 'verify-empty-prefixes' else formation_height is None,
                 'F01_FORMATION_HEIGHT_FIELDS')
    label = action if observation is None else action+'-'+observation
    return {'schema':FIXTURE_TAG, 'run':str(run.path), 'run_id':freeze['run_id'],
        'manifest_sha256':freeze['manifest_sha256'], 'config_hash_hex':freeze['config_hash_hex'],
        'profile_id_hex':freeze['profile_id_hex'], 'engine_genesis_sha256':freeze['genesis_sha256'],
        'action':action, 'output':str(directory/(label+'-result.json')), 'artifact_directory':str(directory),
        'sender':'alice' if action == 'seed' else None, 'recipient':'bob' if action == 'seed' else None,
        'amount':40 if action == 'seed' else None, 'conflicting_amount':150 if action == 'seed' else None,
        'expected_pre_state_sha256':pre_state, 'observation':observation, 'formation_height':formation_height,
        'signed_height':signed_height, 'receipt_sha256':receipt_sha256}


def seed_result(value, job, directory):
    """Join native verified seed metadata to its retained exact artifact bytes.

    Monetary/signature/store checks belong to the qualified genuine helper.
    This adapter neither reconstructs private wallet locks nor verifies proofs.
    """
    fields(value, 'schema status action run_id manifest_sha256 config_hash_hex tx_id_hex payment_sha256 payment_bytes '
        'conflicting_tx_id_hex conflicting_payment_sha256 conflicting_payment_bytes exactly_one_overlapping_nullifier '
        'real_input_overlap_seed_evidence rc_sha256 rc_bytes pre_state_sha256 operator_signer_indexes root_hex tree_size '
        'no_receipt_constructed scope seed_reserve_operators seed_conflicting_reserve_operator seed_publisher '
        'wallet_input_locks_and_exact_payments_persisted conflicting_nonoverlap_reservation_retained '
        'native_engine_started payment_request_sha256 wallets')
    need(value['schema'] == FIXTURE_RESULT and value['status'] == 'PASS' and value['action'] == 'seed'
         and all(value[k] == job[k] for k in ('run_id','manifest_sha256','config_hash_hex'))
         and all(digest(value[k]) for k in ('tx_id_hex','conflicting_tx_id_hex','root_hex','pre_state_sha256',
             'payment_sha256','conflicting_payment_sha256','rc_sha256','payment_request_sha256'))
         and value['tx_id_hex'] != value['conflicting_tx_id_hex']
         and all(value[k] is True for k in ('exactly_one_overlapping_nullifier','real_input_overlap_seed_evidence',
             'no_receipt_constructed','wallet_input_locks_and_exact_payments_persisted',
             'conflicting_nonoverlap_reservation_retained'))
         and value['native_engine_started'] is False and type(value['tree_size']) is int and value['tree_size'] == 2
         and value['scope'] == 'formed_receipt_withholding_f01_seed'
         and value['seed_reserve_operators'] == list(ROLES[:3])
         and value['seed_conflicting_reserve_operator'] == 'v003' and value['seed_publisher'] == 'v000',
         'F01_SEED_RESULT')
    indexes = value['operator_signer_indexes']
    need(type(indexes) is dict and set(indexes) == set(ROLES)
         and all(integer(x, 0, 3) for x in indexes.values()) and set(indexes.values()) == set(range(4)),
         'F01_SEED_SIGNERS')
    fields(value['wallets'], 'sender_pending_sha256 fork_pending_sha256 sender_state_sha256 fork_state_sha256')
    need(all(digest(v) for v in value['wallets'].values()), 'F01_SEED_WALLET_DIGESTS')
    for filename, key, maximum in (('exact-payment.bin','payment',65536),
            ('exact-conflicting-payment.bin','conflicting_payment',65536), ('exact-rc.bin','rc',65536)):
        raw = S.read(directory/filename, maximum)
        need(integer(value[key+'_bytes'], 1, maximum) and len(raw) == value[key+'_bytes']
             and sha(raw) == value[key+'_sha256'], 'F01_SEED_ARTIFACT_CHANGED')
    pre_raw = S.read(directory/'pre-state.json', 1024**2)
    pre = S.parsed(pre_raw, 1024**2)
    need(sha(pre_raw) == value['pre_state_sha256'] and pre.get('schema') == 'cec-formed-withholding-pre-state-v1'
         and all(pre.get(k) == value[k] for k in ('run_id','manifest_sha256','config_hash_hex','tx_id_hex',
             'conflicting_tx_id_hex','payment_sha256','conflicting_payment_sha256','rc_sha256',
             'payment_request_sha256','wallets')) and pre.get('sender') == 'alice', 'F01_SEED_PRE_STATE_CHANGED')
    request = S.read(directory/'formed-payment-request.json', 1024)
    need(sha(request) == value['payment_request_sha256'], 'F01_SEED_REQUEST_CHANGED')
    return value


def inspected(value, context, expected, signed):
    """Proposed strict genuine F01 helper interface, not implemented by old v0/v3.

    Expected digests are the original actual seed and verified live artifacts.
    A qualified retained helper must independently read and compare histories.
    These digests are not substitutes for executing that native inspection.
    """
    fields(value, 'schema action status run_id manifest_sha256 config_hash_hex pre_state_sha256 '
        'receipt_sha256 signed_height root_hex tree_size validators wallets')
    need(value['schema'] == FIXTURE_RESULT and value['action'] == 'inspect-stopped' and value['status'] == 'PASS'
         and all(value[k] == context[k] for k in ('run_id','manifest_sha256','config_hash_hex'))
         and value['pre_state_sha256'] == expected['pre_state_sha256']
         and value['receipt_sha256'] == expected['receipt_sha256']
         and value['signed_height'] == signed['height'] and value['root_hex'] == signed['root_hex']
         and type(value['tree_size']) is int and value['tree_size'] == signed['tree_size'] == 4,
         'F01_STOPPED_SIGNED_JOIN')
    need(type(value['validators']) is list and len(value['validators']) == 4, 'F01_STOPPED_FOUR')
    for role,row in zip(ROLES,value['validators']):
        fields(row, 'operator reserve_count height reserve_history_sha256 reserve_vote_sha256 '
            'publish_vote_sha256 rc_sha256 payment_sha256 certified_tx_id_hex u_only_reserved_to '
            'checkpoint_receipt_sha256 t_inclusions u_inclusions')
        before = expected['validators'][role]
        need(row['operator'] == role and type(row['reserve_count']) is int and row['reserve_count'] == 1
             and integer(row['height'], signed['height'],4096)
             and all(row[k] == before[k] for k in ('reserve_history_sha256','reserve_vote_sha256','publish_vote_sha256'))
             and row['rc_sha256'] == expected['rc_sha256'] and row['payment_sha256'] == expected['payment_sha256']
             and row['certified_tx_id_hex'] == expected['tx_id_hex']
             and row['u_only_reserved_to'] == (expected['u_tx_id_hex'] if role == 'v003' else None)
             and row['checkpoint_receipt_sha256'] == expected['receipt_sha256']
             and type(row['t_inclusions']) is int and row['t_inclusions'] == 1
             and type(row['u_inclusions']) is int and row['u_inclusions'] == 0, 'F01_NO_UNLOCK_OR_HISTORY_REWRITE')
    fields(value['wallets'],'sender_pending_sha256 fork_pending_sha256 sender_state_sha256 fork_state_sha256')
    need(value['wallets'] == expected['wallets'], 'F01_PENDING_ENCRYPTED_STATE_UNCHANGED')
    return value


def former_argv(freeze, root, *, sealed_job_sha256=None):
    root = Path(root)
    if freeze.get('schema') == 'cec-formed-withholding-namespace-freeze-v3':
        need(digest(sealed_job_sha256), 'F01_SEALED_JOB_REQUIRED')
        pin = sealed_job_sha256
    else:
        need(sealed_job_sha256 is None, 'F01_LEGACY_JOB_AUTHORITY')
        pin = freeze['formation_job_sha256']
    job = [freeze['former_image']['path'],'--job',str(root/'former-job.json'),
           '--job-sha256',pin]
    # Retain ordinary terminal records and disable column padding so the locked
    # trace grammar sees the exact process records it authenticates.
    tracer = [freeze['tracer_image']['path'],'-ff','-q','-a','0','-s','4096','-e','trace=process',
              '-o',str(root/'former-trace/process'),*job]
    return job,tracer


def former_new_file(runtime,path,raw):
    runtime.new_file(path,raw,0o400)
    fd = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)


def trace_records(raw):
    """Join only actual unfinished/resumed syscall pairs; retain original bytes.

    This is a deliberately closed process-only strace grammar. An unfamiliar
    encoding is a failed stage, never permission to omit a trace record.
    """
    need(type(raw) is bytes and 0 < len(raw) <= 1024**2 and raw.endswith(b'\n'), 'F01_TRACE_BOUND')
    try:
        lines = raw.decode('ascii').splitlines()
    except UnicodeError:
        raise Failure('F01_TRACE_ENCODING') from None
    records,pending = [],None
    for line in lines:
        need(len(line) <= 16384, 'F01_TRACE_LINE_BOUND')
        if line.startswith('--- '):
            need(re.fullmatch(r'--- SIG[A-Z0-9]+ \{.*\} ---',line) is not None, 'F01_TRACE_SIGNAL')
            continue
        if line.endswith(' <unfinished ...>'):
            need(pending is None and re.match(r'[a-z0-9_]+\(',line) is not None, 'F01_TRACE_UNFINISHED')
            pending = line
            continue
        if line.startswith('<... '):
            resumed = re.fullmatch(r'<\.\.\. ([a-z0-9_]+) resumed>(.*)',line)
            need(pending is not None and resumed is not None
                 and pending.startswith(resumed[1]+'('), 'F01_TRACE_RESUME')
            joined = pending[:-len(' <unfinished ...>')]+resumed[2]
            records.append((joined,(pending+'\n'+line+'\n').encode()))
            pending = None
            continue
        need(pending is None, 'F01_TRACE_INTERLEAVED')
        records.append((line,(line+'\n').encode()))
    need(pending is None, 'F01_TRACE_INCOMPLETE')
    return records


def trace_exec(line):
    need(line.startswith('execve('), 'F01_TRACE_EXEC_KIND')
    decoder = json.JSONDecoder()
    try:
        path,end = decoder.raw_decode(line,len('execve('))
        need(line[end:end+2] == ', ', 'F01_TRACE_EXEC_SHAPE')
        argv,end = decoder.raw_decode(line,end+2)
        need(type(path) is str and type(argv) is list and argv
             and all(type(x) is str for x in argv)
             and re.fullmatch(r', (?:0x[0-9a-f]+|NULL)(?: /\* [0-9]+ vars \*/)?\) = 0',line[end:]),
             'F01_TRACE_EXEC_SHAPE')
    except (ValueError,TypeError):
        raise Failure('F01_TRACE_EXEC_SHAPE') from None
    return path,argv


def formation_trace(traces, former_pid, argv, genesis_sha):
    """Authenticate complete process/thread graph, not a global grep for wait4.

    Only the former has a live start-time observation. The nested observer is
    bound by exact inherited-fd exec, former-parent creation and wait4, and its
    ordinary exit. No nested start ticks or captured native stdout are invented.
    """
    need(type(traces) is dict and 1 <= len(traces) <= MAX_FORMER_TRACE_FILES
         and all(integer(pid,2) for pid in traces) and former_pid in traces
         and sum(len(raw) for raw in traces.values()) <= MAX_FORMER_TRACE_BYTES,
         'F01_TRACE_CENSUS')
    records = {pid:trace_records(raw) for pid,raw in traces.items()}
    edges,execs,exits,waits,preemptions = {},{}, {},[],[]
    allowed = {'clone','clone3','fork','vfork','execve','wait4','exit','exit_group','tgkill'}
    for pid,rows in records.items():
        for line,raw in rows:
            if line.startswith('+++'):
                need(line == '+++ exited with 0 +++' and pid not in exits, 'F01_TRACE_ORDINARY_EXIT')
                exits[pid] = sha(raw)
                continue
            call = re.match(r'([a-z0-9_]+)\(',line)
            need(call is not None and call[1] in allowed, 'F01_TRACE_CALL')
            need(pid not in exits, 'F01_TRACE_AFTER_EXIT')
            if call[1] == 'execve':
                need(pid not in execs, 'F01_TRACE_DUPLICATE_EXEC')
                path,args = trace_exec(line)
                execs[pid] = (path,args,sha(raw))
            elif call[1] in ('clone','clone3','fork','vfork'):
                returned = re.search(r'\) = ([1-9][0-9]*)$',line)
                if returned:
                    child = int(returned[1])
                    need(child in traces and child not in edges and child != former_pid, 'F01_TRACE_CHILD_JOIN')
                    edges[child] = (pid,'CLONE_THREAD' in line)
                else:
                    need(re.search(r'\) = -1 [A-Z0-9_]+(?: \([^\n]*\))?$',line) is not None,
                         'F01_TRACE_FORK_RESULT')
            elif call[1] == 'wait4':
                # A successful wait must name the exact PID, ordinary status0,
                # and return that same PID. WNOHANG=0 and errors are not proof.
                waited = re.fullmatch(r'wait4\(([1-9][0-9]*), \[\{WIFEXITED\(s\) && WEXITSTATUS\(s\) == 0\}\], (?:0|WNOHANG), (?:NULL|\{.*\})\) = \1',line)
                if waited:
                    waits.append((pid,int(waited[1]),sha(raw)))
                else:
                    pending = re.fullmatch(r'wait4\([1-9][0-9]*, (?:NULL|0x[0-9a-f]+|\[\]), WNOHANG, (?:NULL|\{.*\})\) = 0',line)
                    interrupted = re.fullmatch(r'wait4\([1-9][0-9]*, (?:NULL|0x[0-9a-f]+|\[\]), (?:0|WNOHANG), (?:NULL|\{.*\})\) = -1 EINTR \(Interrupted system call\)',line)
                    need(pending is not None or interrupted is not None, 'F01_TRACE_OBSERVER_WAIT')
            elif call[1] in ('exit','exit_group'):
                need(re.fullmatch(r'exit(?:_group)?\(0\) = \?',line) is not None, 'F01_TRACE_EXIT_CALL')
            elif call[1] == 'tgkill':
                # The locked Go observer uses SIGURG for asynchronous thread
                # preemption. Authenticate its members after the complete
                # clone graph is known; this is never exit or wait evidence.
                preempt = re.fullmatch(r'tgkill\(([1-9][0-9]*), ([1-9][0-9]*), SIGURG\) = 0',line)
                need(preempt is not None, 'F01_TRACE_PREEMPTION')
                preemptions.append((pid,int(preempt[1]),int(preempt[2])))
    need(set(exits) == set(traces) and set(edges) == set(traces)-{former_pid}, 'F01_TRACE_COMPLETE_TREE')
    for pid in edges:
        seen = set()
        while pid != former_pid:
            need(pid not in seen and pid in edges, 'F01_TRACE_CYCLE')
            seen.add(pid);pid = edges[pid][0]
    need(former_pid in execs and execs[former_pid][:2] == (argv[0],argv)
         and len(execs) == 2, 'F01_TRACE_EXACT_EXEC_CENSUS')
    observer_pid = next(pid for pid in execs if pid != former_pid)
    path,args,_ = execs[observer_pid]
    need(re.fullmatch(r'/proc/self/fd/(?:[3-9]|[1-9][0-9]+)',path) is not None
         and len(args) == 6 and args[:3] == [path,'--inspect-genesis','--genesis']
         and re.fullmatch(r'/proc/'+str(former_pid)+r'/fd/(?:[3-9]|[1-9][0-9]+)',args[3]) is not None
         and args[4:] == ['--genesis-sha256',genesis_sha]
         and edges[observer_pid] == (former_pid,False), 'F01_TRACE_OBSERVER_LINEAGE')
    def thread_group(pid):
        while pid in edges and edges[pid][1]:
            pid = edges[pid][0]
        return pid
    observer_members = {pid for pid in traces if thread_group(pid) == observer_pid}
    need(all(group == observer_pid and sender in observer_members and target in observer_members
             for sender,group,target in preemptions), 'F01_TRACE_PREEMPTION_LINEAGE')
    observer_waits = [row for row in waits if row[:2] == (former_pid,observer_pid)]
    need(len(observer_waits) == 1, 'F01_TRACE_OBSERVER_WAIT')
    # All other descendants are threads in those two genuine process trees.
    need(all(thread or pid == observer_pid for pid,(_,thread) in edges.items()), 'F01_TRACE_EXTRA_PROCESS')
    projection = {'schema':'cec-formed-withholding-observer-trace-v1','former_pid':former_pid,
        'observer_pid':observer_pid,'observer_exec_sha256':execs[observer_pid][2],
        'observer_exit_sha256':exits[observer_pid],'observer_wait_sha256':observer_waits[0][2],
        'files':{str(pid):sha(raw) for pid,raw in sorted(traces.items())}}
    return {'exec_record_sha256':execs[former_pid][2],'exit_record_sha256':exits[former_pid],
            'observer_trace_sha256':sha(encoded(projection)),'projection':projection}


class ObservedDescendants:
    """Pidfds acquired from live ancestry only; never from trace-file PIDs.

    Signal authority survives PID reuse through the held pidfd. No wait4 or
    grandchild-reaped claim is made. Failure always requires outer whole-service
    stop/census too: a process could exit before its descendants were observed.
    """
    def __init__(self,runtime,tracer):
        self.S,self.tracer = runtime,tracer
        self.handles = {}
        self.closed = False

    def scan(self):
        need(not self.closed, 'F01_DESCENDANT_CLOSED')
        S = self.S;E = S.mod('exec')
        root = S.owned_identity(self.tracer)
        parents = [root]+[row['identity'] for row in self.handles.values()]
        for parent in parents:
            try:
                actual = S.process(parent['pid'])
                need(actual['start_ticks'] == parent['start_ticks'], 'F01_DESCENDANT_PARENT_CHANGED')
                if actual['state'] in ('Z','X'):
                    continue
                tasks = os.listdir('/proc/'+str(parent['pid'])+'/task')
                need(len(tasks) <= 64 and all(re.fullmatch('[1-9][0-9]*',x) for x in tasks), 'F01_DESCENDANT_TASK_BOUND')
                children = set()
                for tid in tasks:
                    raw = E.small('/proc/'+str(parent['pid'])+'/task/'+tid+'/children',4096)
                    need(re.fullmatch(rb'(?:[1-9][0-9]*\s*)*',raw) is not None, 'F01_DESCENDANT_CHILDREN')
                    children.update(map(int,raw.split()))
                for pid in sorted(children):
                    need(len(self.handles) < 16 or pid in self.handles, 'F01_DESCENDANT_BOUND')
                    if pid in self.handles:
                        continue
                    before = S.process(pid)
                    if before['state'] in ('Z','X'):
                        continue
                    need(before['parent_pid'] == parent['pid'], 'F01_DESCENDANT_ANCESTRY')
                    group = E.small('/proc/'+str(pid)+'/cgroup',4096).strip()
                    need(group == ('0::'+S.PLAN['resources']['cgroup']).encode(), 'F01_DESCENDANT_CGROUP')
                    fd = os.pidfd_open(pid)
                    try:
                        after = S.process(pid);again = S.process(parent['pid'])
                        need(all(after[k] == before[k] for k in ('pid','start_ticks','parent_pid'))
                             and after['state'] not in ('Z','X') and again['start_ticks'] == parent['start_ticks']
                             and E.small('/proc/'+str(pid)+'/cgroup',4096).strip() == group,
                             'F01_DESCENDANT_CHANGED')
                        self.handles[pid] = {'fd':fd,'identity':before,'observed_ns':S.now_ns(),'signals':[]}
                        fd = None
                        # Retain authority before fallible persistence. This is
                        # an observation, not a Popen/wait4 or reaping claim.
                        try:
                            former_new_file(S,S.DIRECTORY/('formed-descendant-'+str(pid)+'.json'),encoded({
                                'schema':'cec-formed-withholding-descendant-observation-v1','identity':before,
                                'parent_identity':parent,'observed_ns':self.handles[pid]['observed_ns'],
                                'clock':S.clock(),'cgroup':S.PLAN['resources']['cgroup'],
                                'authority':'LIVE_ANCESTRY_PIDFD_ONLY','reaped':False}))
                        except OSError:
                            raise Failure('F01_DESCENDANT_PERSISTENCE') from None
                    finally:
                        if fd is not None:os.close(fd)
            except FileNotFoundError:
                # Fast-exited processes can be joined by trace on success.
                # They confer no pidfd cleanup authority.
                continue

    def close(self,failed):
        if self.closed:return []
        self.closed = True  # descriptor failures cannot reopen the object
        failures = []
        for row in reversed(list(self.handles.values())):
            try:
                if failed:
                    try:
                        signal.pidfd_send_signal(row['fd'],signal.SIGKILL)
                        row['signals'].append(signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            except BaseException:
                failures.append('DESCENDANT_SIGNAL_FAILED')
            finally:
                try:os.close(row['fd'])
                except BaseException:failures.append('DESCENDANT_DESCRIPTOR_CLOSE_FAILED')
        return failures


class RetainedFormation:
    """One genuine offline former under an ordinary, directly retained tracer.

    Inputs must already be staged by the separately qualified native fixture
    orchestration. This adapter creates no votes, job, genesis, keys or fixture.
    A completed object can later seed the final client plan, avoiding hash cycles.
    """
    def __init__(self,runtime,run,lease,freeze,root,arm,parent,*,seal=None):
        need(type(runtime) is types.ModuleType and type(lease) is runtime.HeldRunLease
             and runtime.RUN is run and lease.path == run.path, 'F01_FORMER_REAL_LEASE')
        need(type(runtime.CONTRACT) is runtime.RuntimeContract
             and runtime.CONTRACT.kind == 'formed-withholding'
             and runtime.CONTRACT.entrypoint == SELF.name, 'F01_RUNTIME_KIND')
        self.S,self.run,self.lease = runtime,run,lease
        self.freeze,self.root = freeze_shape(freeze),Path(root)
        self.arm,self.parent = arm,parent
        self.deadline = schedule(arm)['formed']
        self.used,self.complete = False,None
        self.tracer,self.descendants = None,None
        self.owner = runtime.process(os.getpid())
        need(self.root == runtime.DIRECTORY/'formed-client', 'F01_FORMER_FIXED_DIRECTORY')
        self.seal = seal
        if freeze['schema'].endswith('-v3'):
            need(type(seal) is FormationRecipe and seal._issuing
                 and seal.freeze == freeze and seal.phases.active is lease
                 and seal.fixture.run is run and seal.arm_ns == arm and seal.parent == parent,
                 'F01_FORMER_SEALED_AUTHORITY')
            seal.check_sealed()
        else:
            need(seal is None, 'F01_LEGACY_JOB_AUTHORITY')

    @property
    def job_pin(self):
        return self.seal.job_sha256 if self.freeze.get('schema','').endswith('-v3') else self.freeze['formation_job_sha256']

    def argv(self):
        return former_argv(self.freeze,self.root,**({'sealed_job_sha256':self.job_pin}
            if self.freeze.get('schema','').endswith('-v3') else {}))

    def check(self, *, sealed_full=False):
        S = self.S
        if self.freeze.get('schema','').endswith('-v3'):
            self.seal.check_sealed(revalidate=sealed_full)
        self.lease.assert_held(self.run)
        now = S.process(os.getpid())
        need(all(now[k] == self.owner[k] for k in ('pid','parent_pid','start_ticks'))
             and self.arm <= S.now_ns() < self.deadline
             and S.clock() == S.PLAN['clock']
             and S.PLAN['plan_sha256'] == self.freeze['runtime_plan_sha256'], 'F01_FORMER_OWNER_DEADLINE')
        S.remaining()

    def preflight(self):
        S = self.S;E = S.mod('exec');freeze = self.freeze
        self.check(sealed_full=True);qualification_required(freeze);S.private_dir(self.root)
        raw = S.read(self.root/'former-job.json',MAX_RECORD)
        need(sha(raw) == self.job_pin, 'F01_FORMER_JOB_PIN')
        job = S.parsed(raw,MAX_RECORD)
        fields(job,'schema run_id run_path config_hash_hex profile_id_hex input_directory manifest_sha256 '
                   'genesis_sha256 helper_sha256 observer payment_sha256 rc_sha256 publish_votes output_directory')
        need(job['schema'] == 'cec-offline-formed-receipt-job-v1'
             and all(job[k] == freeze[k] for k in ('run_id','config_hash_hex','profile_id_hex','manifest_sha256','genesis_sha256'))
             and job['run_path'] == str(self.run.path)
             and job['input_directory'] == str(self.root/'former-input')
             and job['output_directory'] == str(self.root/'former-output')
             and job['helper_sha256'] == freeze['former_image']['sha256'] == FORMER_IMAGE_SHA256
             and freeze['former_image']['bytes'] == FORMER_IMAGE_BYTES
             and freeze['former_qualification_sha256'] == FORMER_FREEZE_SHA256,
             'F01_FORMER_JOB_CONTEXT')
        qualification = S.REPO.parent/'cec-support/evidence/ironwood-migration/qualification-01/formed-receipt-qualified-freeze-03.json'
        need(sha(S.read(qualification,2*1024**2,False)) == FORMER_FREEZE_SHA256, 'F01_FORMER_QUALIFICATION')
        fields(job['observer'],'path sha256 bytes')
        need(job['observer']['sha256'] == FORMER_OBSERVER_SHA256
             and integer(job['observer']['bytes'],1,256*1024**2)
             and Path(job['observer']['path']).is_absolute(), 'F01_FORMER_OBSERVER_PIN')
        need(digest(job['payment_sha256']) and digest(job['rc_sha256'])
             and type(job['publish_votes']) is list and len(job['publish_votes']) == 3, 'F01_FORMER_ARTIFACTS')
        for index,vote in enumerate(job['publish_votes']):
            fields(vote,'file sha256')
            need(vote['file'] == 'vote-'+str(index)+'.bin' and digest(vote['sha256']), 'F01_FORMER_VOTE_PIN')
        fields(self.parent,'pid start_ticks argv_sha256 source_path source_sha256 image')
        fields(self.parent['image'],'path sha256 bytes device inode')
        need(self.parent['pid'] == self.owner['pid'] and self.parent['start_ticks'] == self.owner['start_ticks']
             and self.parent['source_path'] == str(SELF)
             and self.parent['source_sha256'] == freeze['controller_sha256']
             and sha(S.read(SELF,S.SOURCE_LIMIT,False)) == freeze['controller_sha256']
             and sha(E.small('/proc/self/cmdline',65536)) == self.parent['argv_sha256'], 'F01_FORMER_PARENT')
        python = S.PLAN['input']['tool_images']['python']
        need(all(self.parent['image'][k] == python[k] for k in ('path','sha256','bytes')), 'F01_FORMER_PARENT_IMAGE')
        image = os.stat('/proc/self/exe')
        need((image.st_dev,image.st_ino,image.st_size) == tuple(self.parent['image'][k] for k in ('device','inode','bytes')),
             'F01_FORMER_PARENT_EXECUTABLE')
        S.private_dir(self.root/'former-input')
        need(not (self.root/'former-output').exists(), 'F01_FORMER_OUTPUT_EXISTS')
        self.job,self.job_raw = job,raw
        # All verification is genuine in the pinned former. These reads only
        # authenticate staging; they do not claim cryptographic validity.
        refs = {'manifest.json':job['manifest_sha256'],'engine-genesis.json':job['genesis_sha256'],
                'payment.bin':job['payment_sha256'],'rc.bin':job['rc_sha256'],
                **{v['file']:v['sha256'] for v in job['publish_votes']}}
        need(set(os.listdir(self.root/'former-input')) == set(refs), 'F01_FORMER_INPUT_CENSUS')
        self.inputs = {}
        for name,pin in refs.items():
            value = S.read(self.root/'former-input'/name,16*1024**2 if name == 'engine-genesis.json' else 1024**2)
            need(sha(value) == pin, 'F01_FORMER_INPUT_PIN');self.inputs[name] = value
        S.private_dir(self.root)
        return E

    def observe_former(self,image,argv):
        S = self.S;E = S.mod('exec')
        candidates = []
        for row in self.descendants.handles.values():
            identity = row['identity']
            if identity['parent_pid'] != self.tracer['child'].pid:continue
            try:
                pid = identity['pid'];before = S.process(pid)
                if before['state'] in ('Z','X'):continue
                info = os.stat('/proc/'+str(pid)+'/exe')
                if (info.st_dev,info.st_ino) != (image['device'],image['inode']):continue
                command = E.small('/proc/'+str(pid)+'/cmdline',16384)
                need(command == b'\0'.join(x.encode() for x in argv)+b'\0', 'F01_FORMER_EXEC_ARGV')
                status = E.small('/proc/'+str(pid)+'/status',65536).decode('ascii')
                for field,wanted in (('CapInh',0),('CapPrm',0),('CapEff',0),('CapBnd',0),('CapAmb',0),('NoNewPrivs',1)):
                    match = re.search(r'^'+field+r':\s*([0-9a-f]+)$',status,re.M)
                    need(match is not None and int(match[1],10 if field=='NoNewPrivs' else 16) == wanted,
                         'F01_FORMER_DROPPED_CAPABILITIES')
                after = S.process(pid)
                need(all(before[k] == after[k] == identity[k] for k in ('pid','start_ticks','parent_pid'))
                     and after['state'] not in ('Z','X')
                     and S.namespaces(pid) == S.namespaces(), 'F01_FORMER_LIVE_IDENTITY')
                candidates.append({'identity':{k:after[k] for k in ('pid','start_ticks','parent_pid')},
                    'observed_ns':S.now_ns(),'image':image,'argv':argv,
                    'cgroup':S.PLAN['resources']['cgroup'],'clock':S.clock()})
            except FileNotFoundError:
                continue
        need(len(candidates) <= 1, 'F01_FORMER_AMBIGUOUS')
        return candidates[0] if candidates else None

    def validate_result(self,raw,receipt):
        result = self.S.parsed(raw,MAX_RECORD);job = self.job
        fields(result,'schema status job_sha256 run_id manifest_sha256 engine_genesis_sha256 config_hash_hex '
            'profile_id_hex helper_sha256 observer_sha256 payment_sha256 rc_sha256 publish_vote_sha256 '
            'publish_signers tx_id_hex receipt_sha256 receipt_bytes genesis_anchor_only native_contract scope')
        need(result['schema'] == 'cec-offline-formed-receipt-result-v1' and result['status'] == 'PASS_FORMATION_ONLY'
             and result['job_sha256'] == self.job_pin
             and all(result[k] == job[k] for k in ('run_id','manifest_sha256','config_hash_hex','profile_id_hex',
                 'helper_sha256','payment_sha256','rc_sha256'))
             and result['engine_genesis_sha256'] == job['genesis_sha256']
             and result['observer_sha256'] == job['observer']['sha256']
             and result['publish_vote_sha256'] == [v['sha256'] for v in job['publish_votes']]
             and result['publish_signers'] == (self.seal.signers if self.freeze.get('schema','').endswith('-v3') else [0,1,2])
             and all(type(x) is int for x in result['publish_signers'])
             and result['tx_id_hex'] == sha(b'CEC\0'+(5).to_bytes(2,'little')+b'TX-ID'
                 +(1).to_bytes(2,'little')+len(self.inputs['payment.bin']).to_bytes(8,'little')+self.inputs['payment.bin'])
             and result['receipt_sha256'] == sha(receipt)
             and integer(result['receipt_bytes'],1,65536) and result['receipt_bytes'] == len(receipt)
             and result['genesis_anchor_only'] is True
             and result['native_contract'] == 'ApplicationGenesis::load complete parsed contract and ordinary child exit0; raw nested stdout and PID are private to existing API; external process trace required'
             and result['scope'] == 'Offline canonical formation and complete validation only. No live withholding, continued conflict, privacy, native-network or acceptance evidence. No votes created or receipt submitted.',
             'F01_FORMER_RESULT')
        return result

    def invoke(self):
        S = self.S;fds = [];primary = None;secondary_errors = []
        need(not self.used, 'F01_FORMER_ONCE');self.used = True
        started = S.now_ns()
        try:
            # The independently frozen job digest is bound in durable poison
            # before job/image/lease preflight or any launch. No retry on error.
            former_new_file(S,S.DIRECTORY/'formed-former-attempt.json',encoded({
                'schema':'cec-formed-withholding-former-attempt-v1','job_sha256':self.job_pin,
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],'owner':self.owner,'consumed_ns':started}))
            E = self.preflight()
            images,image_stats = {},{}
            for name in ('former_image','tracer_image'):
                ref = self.freeze[name]
                fd,image = E.verified_executable(ref['path'],ref['sha256'],self.deadline/NS)
                fds.append(fd)
                need(os.fstat(fd).st_size == ref['bytes'], 'F01_FORMER_IMAGE_SIZE')
                images[name] = image
                image_stats[name] = S.identity(os.fstat(fd))
            (self.root/'former-trace').mkdir(mode=0o700)
            argv,tracer_argv = self.argv()
            with S.deadline_scope(self.deadline):
                self.tracer = S.retain('formed-former-tracer',tracer_argv,image_fd=fds[1],pass_fds=(fds[1],),drop_caps=True,drop_bounding_caps=True,workers=1)
                self.descendants = ObservedDescendants(S,self.tracer)
                observed = None
                while not S.exit_observed(self.tracer):
                    self.check();self.descendants.scan()
                    if observed is None:
                        observed = self.observe_former(images['former_image'],argv)
                        if observed is not None:
                            former_new_file(S,self.root/'former-identity.json',encoded(observed))
                    S.check_logs()
                    names = os.listdir(self.root/'former-trace')
                    need(len(names) <= MAX_FORMER_TRACE_FILES
                         and all(re.fullmatch(r'process\.[1-9][0-9]*',name) for name in names), 'F01_TRACE_FILE_NAMES')
                    need(sum((self.root/'former-trace'/name).stat().st_size for name in names) <= MAX_FORMER_TRACE_BYTES,
                         'F01_TRACE_STORAGE_BOUND')
                    time.sleep(min(0.002,max(0,(self.deadline-S.now_ns())/NS)))
                S.reap(self.tracer,self.deadline/NS)
                tracer_pair = terminal_identity(self.tracer,os.getpid(),tracer_argv)
                need(observed is not None, 'F01_FORMER_LIVE_IDENTITY_MISSED')
                need(all(os.fstat(self.tracer[key].fileno()).st_size == 0 for key in ('stdout','stderr')),
                     'F01_FORMER_STDIO')
                traces = {int(name.split('.')[1]):S.read(self.root/'former-trace'/name,1024**2)
                          for name in os.listdir(self.root/'former-trace')}
                identity = observed['identity'];pid = identity['pid']
                projection = formation_trace(traces,pid,argv,self.job['genesis_sha256'])
                need(all(not Path('/proc/'+str(child)).exists() for child in self.descendants.handles)
                     and (pid,identity['start_ticks']) != tracer_pair,
                     'F01_FORMER_IDENTITY_ABSENT')
                need(S.read(self.root/'former-job.json',MAX_RECORD) == self.job_raw
                     and all(S.read(self.root/'former-input'/name,len(raw)) == raw for name,raw in self.inputs.items()),
                     'F01_FORMER_INPUT_CHANGED')
                for name,fd in zip(('former_image','tracer_image'),fds):
                    named = os.stat(self.freeze[name]['path'],follow_symlinks=False);held = os.fstat(fd)
                    need(S.identity(named) == S.identity(held) == image_stats[name], 'F01_FORMER_IMAGE_CHANGED')
                S.private_dir(self.root/'former-output')
                need(set(os.listdir(self.root/'former-output')) == {'receipt.bin','result.json'}, 'F01_FORMER_OUTPUT_CENSUS')
                raw = S.read(self.root/'former-output/result.json',MAX_RECORD)
                receipt = S.read(self.root/'former-output/receipt.bin',65536)
                self.result = self.validate_result(raw,receipt)
                self.check(sealed_full=True)
                complete = {'schema':'cec-formed-withholding-formation-completion-v1','parent':self.parent,
                    'run_id':self.freeze['run_id'],'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],
                    'clock':{k:S.clock()[k] for k in ('boot_id','time_namespace')},
                    'cgroup':S.PLAN['resources']['cgroup'],'started_ns':started,'finished_ns':S.now_ns(),
                    'job_sha256':self.job_pin,'result_sha256':sha(raw),'receipt_sha256':sha(receipt),
                    'tracer':{'pid':tracer_pair[0],'start_ticks':tracer_pair[1],'parent_pid':os.getpid(),
                        'image_path':self.freeze['tracer_image']['path'],'image_sha256':self.freeze['tracer_image']['sha256'],
                        'argv':tracer_argv,'exit_code':0,'reaped':True,'identity_absent':True},
                    'former':{**identity,'image_path':argv[0],'image_sha256':self.freeze['former_image']['sha256'],
                        'argv':argv,'job_path':argv[2],'exit_code':0,'identity_absent':True,'terminal_source':'process_trace',
                        'observed_ns':observed['observed_ns'],'identity_observation_sha256':sha(encoded(observed)),
                        'exec_record_sha256':projection['exec_record_sha256'],'exit_record_sha256':projection['exit_record_sha256']},
                    'observer_trace_sha256':projection['observer_trace_sha256']}
                former_new_file(S,self.root/'observer-trace.json',encoded(projection['projection']))
                former_new_file(S,self.root/'former-result.json',raw)
                former_new_file(S,self.root/'receipt.bin',receipt)
                former_new_file(S,self.root/'formation-completion.json',encoded(complete))
                self.check()  # late placement is failure, not an extended deadline
                self.complete = complete
        except BaseException as error:
            primary = error
        finally:
            if self.descendants is not None:
                secondary_errors.extend(self.descendants.close(primary is not None))
            if primary is not None and self.tracer is not None:
                # Stop only our direct tracer here. This does not change the
                # outer engine-before-node shutdown order. Its real Popen stays
                # in S.OWNED even if this bounded attempt cannot close it.
                try:
                    S.begin_cleanup()
                    S.send_signal(self.tracer,signal.SIGKILL)
                    S.reap(self.tracer,time.monotonic()+S.remaining(1,True))
                except BaseException:
                    secondary_errors.append('FORMER_TRACER_CLOSE_FAILED')
            for fd in reversed(fds):
                try:os.close(fd)
                except BaseException:secondary_errors.append('FORMER_IMAGE_DESCRIPTOR_CLOSE_FAILED')
            if primary is not None:
                # Direct tracer remains S.OWNED; outer failure cleanup preserves
                # engine-before-node order. Unobserved descendants require the
                # existing exact-unit service stop/census, never guessed kills.
                self.complete = None
                try:
                    S.new_file(S.DIRECTORY/'formed-former-cleanup.json',encoded({
                        'schema':'cec-formed-withholding-former-cleanup-v1','status':'INCOMPLETE',
                        'whole_service_stop_and_census_required':True,'secondary_failures':secondary_errors}),0o400)
                except BaseException:pass
        if primary is not None:raise primary
        if secondary_errors:self.complete = None
        need(not secondary_errors, 'F01_FORMER_DESCRIPTOR_CLEANUP')
        return self.complete


class RetainedActions:
    """Actual ordinary wait4 lifecycle via the unchanged retained runtime.

    Durably consume the controller attempt BEFORE any child launch or preflight.
    Failure is terminal, including a child whose own internal claim is absent.
    Completion records are minted only from this instance's retained Popen.
    """
    def __init__(self, runtime, client, freeze, root, plan, plan_sha, holder, net_fd, user_fd, formation):
        need(type(runtime) is types.ModuleType and type(client) is types.ModuleType, 'F01_MODULES')
        self.S,self.C = runtime,client
        self.freeze = freeze_shape(freeze)
        need(type(runtime.CONTRACT) is runtime.RuntimeContract
             and runtime.CONTRACT.kind == 'formed-withholding'
             and runtime.CONTRACT.entrypoint == SELF.name, 'F01_RUNTIME_KIND')
        self.root,self.plan,self.plan_sha = Path(root),plan,plan_sha
        self.holder,self.net_fd,self.user_fd = holder,net_fd,user_fd
        self.owner_pid = os.getpid()
        self.owner_start = runtime.process(self.owner_pid)['start_ticks']
        self.sequence,self.failed = 0,False
        need(type(formation) is RetainedFormation and formation.S is runtime
             and formation.root == self.root and formation.freeze == self.freeze
             and formation.complete is not None and formation.parent == plan['parent']
             and formation.arm == plan['arm_ns'] and formation.complete['clock'] == plan['clock']
             and formation.complete['cgroup'] == plan['cgroup']
             and all(plan[k] == freeze[k] for k in ('run_id','manifest_sha256','config_hash_hex',
                 'profile_id_hex','genesis_sha256','runtime_plan_sha256'))
             and any(x is formation.tracer for x in runtime.OWNED), 'F01_RETAINED_FORMER_REQUIRED')
        _,tracer_argv = formation.argv()
        tracer_pair = terminal_identity(formation.tracer,self.owner_pid,tracer_argv)
        self.former_identity = tuple(formation.complete['former'][k] for k in ('pid','start_ticks'))
        self.identities = {tracer_pair,self.former_identity}
        need(len(self.identities) == 2
             and runtime.read(self.root/'formation-completion.json',MAX_RECORD) == encoded(formation.complete)
             and sha(encoded(formation.complete)) == plan['formation']['completion_sha256']
             and all(plan['formation'][k] == formation.complete[k] for k in ('job_sha256','result_sha256','receipt_sha256'))
             and plan['formation']['tracer'] == freeze['tracer_image']
             and plan['formation']['helper_sha256'] == freeze['former_image']['sha256']
             and plan['formation']['observer_sha256'] == formation.job['observer']['sha256']
             and plan['formation']['rc_sha256'] == formation.job['rc_sha256']
             and plan['formation']['vote_sha256'] == [v['sha256'] for v in formation.job['publish_votes']]
             and plan['schema'] == 'cec-formed-withholding-client-plan-v2'
             and type(formation.seal) is FormationRecipe
             and plan['formation']['publish_signers'] == formation.seal.signers == formation.result['publish_signers']
             and plan['t'] == {k:formation.result[k] for k in ('tx_id_hex','payment_sha256')},
             'F01_SEALED_FORMATION_REQUIRED')
        self.attempt_directory = self.root/'controller-attempts'
        self.attempt_directory.mkdir(mode=0o700)
        need(sha(encoded(plan)) == plan_sha and plan['client_sha256'] == freeze['client_sha256'], 'F01_ACTION_PLAN')

    def check(self):
        S = self.S
        need(not self.failed and os.getpid() == self.owner_pid
             and S.process(self.owner_pid)['start_ticks'] == self.owner_start, 'F01_ACTION_OWNER')
        need(S.sha(S.read(Path(self.C.__file__),S.SOURCE_LIMIT,False)) == self.freeze['client_sha256'], 'F01_CLIENT_SOURCE')
        need(S.read(self.root/'plan.json',65536) == encoded(self.plan), 'F01_PLAN_CHANGED')
        S.owned_identity(self.holder,True)
        need(S.namespaces(self.holder['child'].pid) == self.holder['namespace'] == self.plan['namespace'], 'F01_CLIENT_HOLDER')
        S.mod('exec').namespace_identity(self.net_fd,'net',self.plan['namespace']['net'])
        S.mod('exec').namespace_identity(self.user_fd,'user',self.plan['namespace']['user'])
        S.remaining()

    def invoke(self,step):
        S,C = self.S,self.C
        # The object also poisons on invalid/out-of-order invocation; no reset.
        try:
            need(not self.failed and self.sequence < len(STEPS) and step == STEPS[self.sequence], 'F01_ACTION_ORDER')
            ordinal = self.sequence
            self.sequence += 1
            attempt = {'schema':'cec-formed-withholding-controller-attempt-v1','step':step,
                'ordinal':ordinal,'plan_sha256':self.plan_sha,'owner_pid':self.owner_pid,
                'owner_start_ticks':self.owner_start,'consumed_ns':S.now_ns()}
            S.new_file(self.attempt_directory/(step+'.json'),encoded(attempt),0o400)
            self.check()
            slot = self.plan['arm_ns']+SLOTS[ordinal]*NS
            need(slot <= S.now_ns() <= slot+NS, 'F01_ACTION_SLOT')
            deadline = slot+(5 if step == 'release' else 10)*NS
            python = S.PLAN['input']['tool_images']['python']
            argv = [python['path'],'-B',str(Path(C.__file__)),'--directory',str(self.root),
                    '--plan-sha256',self.plan_sha,'--step',step]
            need(python['path'] == self.plan['parent']['image']['path']
                 and python['sha256'] == self.plan['parent']['image']['sha256'], 'F01_PARENT_IMAGE_AUTHORITY')
            launch = {'schema':'cec-formed-withholding-launch-v1','plan_sha256':self.plan_sha,
                'step':step,'parent':self.plan['parent'],'created_ns':S.now_ns(),'argv':argv}
            launch_raw = encoded(launch)
            # Serialize create-only authorization on the same pinned lease used
            # by the leaf. Release this flock before spawning the leaf so it
            # can acquire the lease; retained launch bytes remain consumed.
            lease = os.open(self.root/'ledger/lease',os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                stat = os.fstat(lease)
                need((stat.st_dev,stat.st_ino) == (self.plan['directory']['lease_device'],
                     self.plan['directory']['lease_inode']), 'F01_LAUNCH_LEASE')
                fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
                S.new_file(self.root/'ledger'/(step+'.launch.json'),launch_raw,0o400)
            finally:
                os.close(lease)
            original_count = len(S.OWNED)
            with S.deadline_scope(deadline):
                item = S.start_exec('formed-'+step,self.net_fd,self.user_fd,argv,python['sha256'],workers=1)
                need(len(S.OWNED) == original_count+1 and S.OWNED[-1] is item, 'F01_RETAINED_APPEND')
                S.reap(item,deadline/NS)
                identity = terminal_identity(item,self.owner_pid,argv)
                need(identity not in self.identities and identity != self.former_identity, 'F01_DISTINCT_CHILD_IDENTITY')
                self.identities.add(identity)
                need(os.fstat(item['stderr'].fileno()).st_size == 0, 'F01_CLIENT_STDERR')
                raw = S.read_output(item,MAX_RECORD)
                row = S.parsed(raw,MAX_RECORD)
                result_raw = S.read(self.root/'ledger'/(step+'.result.json'),MAX_RECORD)
                need(result_raw == raw, 'F01_CHILD_RESULT_READBACK')
                claim = S.parsed(S.read(self.root/'ledger'/(step+'.claim.json'),MAX_RECORD),MAX_RECORD)
                # The parent independently reconstructs the exact authorized
                # body, even if an otherwise valid child's result is corrupted.
                payload = S.read(self.root/('receipt.bin' if step == 'release' else 'u.bin'),65536)
                request = fixed_release_request(payload) if step == 'release' else fixed_u_request(payload)
                need(sha(payload) == (self.plan['formation']['receipt_sha256'] if step == 'release'
                                     else self.plan['u']['payment_sha256']), 'F01_EXACT_ACTION_BYTES')
                child_id = {'pid':identity[0],'start_ticks':identity[1]}
                strict_admission(row,self.plan_sha,step,sha(request),claim,child_id,sha(launch_raw))
                C.result_shape(row,self.plan_sha,step,claim,self.plan)
                self.check()
            if step != 'release':
                completion = {'schema':'cec-formed-withholding-child-completion-v1',
                    'plan_sha256':self.plan_sha,'step':step,'result_sha256':sha(result_raw),'launch_sha256':sha(launch_raw),
                    'parent':self.plan['parent'],'completed_ns':S.now_ns(),
                    'child':{'pid':identity[0],'start_ticks':identity[1],'parent_pid':self.owner_pid,
                        'client_sha256':self.freeze['client_sha256'],'interpreter_sha256':python['sha256'],
                        'argv':argv,'exit_code':item['record']['exit_code'],
                        'reaped':item['record']['reaped'],'identity_absent':item['record']['identity_absent']}}
                S.new_file(self.root/'ledger'/(step+'.completion.json'),encoded(completion),0o400)
            return row
        except BaseException:
            self.failed = True
            # S.OWNED remains the unconditional failure-closeout authority,
            # including failures after start_exec retained but did not return.
            raise

    @staticmethod
    def formation_completion():
        """No unbound completion constructor. Use actual RetainedFormation."""
        raise Failure('F01_TRACER_FORMER_GRAPH_ADAPTER_REQUIRED')


@contextlib.contextmanager
def formed_lease(run, phase=None):
    need(phase in (None, 'fresh', 'live', 'stopped'), 'F01_LEASE_PHASE')
    primary = None
    try:
        with S.lease(run) as held_lease:
            yield held_lease
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            S.new_file(S.DIRECTORY / ('formed-lease-terminal' + ('' if phase is None else '-' + phase) + '.json'), S.encoded({
                'schema': 'cec-formed-lease-terminal-v1',
                'status': 'CLOSED' if primary is None else 'FAIL',
                'stage_or_close_exception': primary is not None,
                'lease_close_exception': bool(getattr(primary, 'cec_lease_close_errors', ())) if primary else False}))
        except BaseException as error:
            if primary is None:
                raise
            secondary(primary, error)


class FormedPhases:
    """Retained controller ownership across explicit offline-helper lock handoff.

    The separate run/lock descriptors are identity witnesses, never flocked or
    duplicated from the operational lease. Each operational acquisition creates
    a fresh HeldRunLease; each live RunContext is bound once to that new lease.
    """
    def __init__(self, path):
        self.path, self.pid, self.thread, self.clock = path, os.getpid(), threading.get_ident(), S.clock()
        self.active = self.context = None
        self.controller_fd = self.directory_fd = self.lock_fd = None
        self.state, self.marker_raw, self.process_raw = 'NEW', None, None
        self.close_failures = []

    def __enter__(self):
        need(self.state == 'NEW' and S.CONTRACT.kind == 'formed-withholding'
             and self.path == Path(S.PLAN['input']['run']), 'F01_PHASE_ENTRY')
        try:
            self.controller_path = S.DIRECTORY / 'formed-controller.lock'
            self.controller_raw = S.encoded({'schema': 'cec-formed-controller-owner-v1',
                'process': {k: S.process(self.pid)[k] for k in ('pid', 'start_ticks', 'parent_pid')},
                'clock': self.clock, 'runtime_plan_sha256': S.PLAN['plan_sha256'],
                'run_id': S.PLAN['input']['run_id'], 'manifest_sha256': S.PLAN['input']['manifest_sha256']})
            S.new_file(self.controller_path, self.controller_raw)
            self.controller_fd = os.open(self.controller_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            fcntl.flock(self.controller_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.controller_info = os.fstat(self.controller_fd)
            self.directory_fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.directory_info = os.fstat(self.directory_fd)
            self.lock_fd = os.open('operation.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directory_fd)
            self.lock_info = os.fstat(self.lock_fd)
            self.state = 'OWNED'
            self.check()
            self.acquire('fresh')
            return self
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise

    def check(self):
        need(self.state not in ('NEW', 'CLOSED') and self.pid == os.getpid()
             and self.thread == threading.get_ident() and self.clock == S.clock()
             and S.mod('exec').cgroup() == S.PLAN['resources']['cgroup'], 'F01_PHASE_OWNER')
        need(S.identity(self.controller_info) == S.identity(os.fstat(self.controller_fd))
             == S.identity(self.controller_path.lstat()) and S.read(self.controller_path, 65536) == self.controller_raw,
             'F01_CONTROLLER_OWNER_CHANGED')
        need(os.path.samestat(self.directory_info, os.fstat(self.directory_fd))
             and os.path.samestat(self.directory_info, self.path.lstat()), 'F01_PHASE_RUN_REPLACED')
        need(S.identity(self.lock_info) == S.identity(os.fstat(self.lock_fd))
             == S.identity(os.stat('operation.lock', dir_fd=self.directory_fd, follow_symlinks=False)),
             'F01_PHASE_LOCK_REPLACED')
        need(S.sha(S.read(self.path / 'manifest.json', 4 * 1024**2)) == S.PLAN['input']['manifest_sha256'],
             'F01_PHASE_MANIFEST_CHANGED')
        if self.marker_raw is not None:
            need(S.read(self.path / 'FORMED-WITHHOLDING-TEST.json', 65536) == self.marker_raw,
                 'F01_PHASE_MARKER_CHANGED')

    def acquire(self, phase):
        self.check()
        need(self.active is None and self.context is None
             and (self.state, phase) in (('OWNED', 'fresh'), ('helper-seed', 'live'), ('helper-inspect', 'stopped')),
             'F01_PHASE_ALREADY_HELD')
        context = formed_lease(types.SimpleNamespace(path=self.path), phase)
        self.state = 'acquiring-' + phase
        try:
            held = context.__enter__()
        except BaseException:
            self.state = 'FAILED'
            raise
        self.context, self.active, self.state = context, held, phase
        return held

    def create_marker(self, run):
        self.check()
        need(self.state == 'fresh' and self.marker_raw is None and self.active is not None,
             'F01_MARKER_ONCE')
        self.active.assert_held(run)
        need(run.processes() == [] and not (self.path / 'LOCAL-APP-TEST.json').exists(), 'F01_MARKER_FRESH_NATIVE')
        marker = {'schema': 'cec-formed-withholding-test-v1', 'run_id': run.manifest['run_id'],
                  'manifest_sha256': run.manifest_hash}
        self.marker_raw = S.encoded(marker)
        S.new_file(self.path / 'FORMED-WITHHOLDING-TEST.json', self.marker_raw)
        self.check()

    def release_for_helper(self, action, run):
        self.check()
        need((action, self.state) in (('seed', 'fresh'), ('inspect', 'live'))
             and self.marker_raw is not None and self.active is not None, 'F01_OFFLINE_PHASE_ORDER')
        self.active.assert_held(run)
        rows = run.processes()
        need((not rows if action == 'seed' else len(rows) == 8 and all(
            r.get('terminal') == 'EXIT_OBSERVED' and r.get('exit_code') == 0 for r in rows)),
            'F01_OFFLINE_PROCESS_HISTORY')
        if action == 'inspect':
            need(type(rows) is list and all(type(r) is dict
                 and type(r.get('exit_code')) is int and r['exit_code'] == 0
                 and integer(r.get('pid'), 2, 2**31-1)
                 and type(r.get('start_ticks')) is str and re.fullmatch('[1-9][0-9]{0,19}', r['start_ticks'])
                 and int(r['start_ticks']) < 2**64 and r.get('boot_id') == S.PLAN['clock']['boot_id']
                 for r in rows), 'F01_TYPED_TERMINALS')
            need({(r.get('operator'), r.get('kind')) for r in rows}
                 == {(role, kind) for role in ROLES for kind in ('node', 'engine')}
                 and len({(r['pid'], r['start_ticks']) for r in rows}) == 8, 'F01_EIGHT_RETAINED_IDENTITIES')
            retained = [item for item in S.OWNED if 'native_record' in item]
            need(len(retained) == 8 and [i['native_record'] for i in retained] == rows,
                 'F01_OWNED_NATIVE_HISTORY')
            for item, row in zip(retained, rows):
                pair = native_terminal(item)
                need(pair == (row['pid'], int(row['start_ticks']))
                     and item['record'].get('label') == row['operator']+'-'+row['kind']
                     and item['record'].get('boot_id') == row['boot_id'], 'F01_OWNED_NATIVE_TERMINAL')
        self.process_raw = S.read(self.path / 'processes.json', S.RESULT_LIMIT)
        need(S.parsed(self.process_raw,S.RESULT_LIMIT).get('processes') == rows,
             'F01_HISTORY_READBACK')
        context, self.context, self.active = self.context, None, None
        self.state = 'helper-' + action
        try:
            context.__exit__(None, None, None)
        except BaseException:
            self.state = 'FAILED'
            raise
        self.check()
        S.new_file(S.DIRECTORY / ('formed-handoff-' + action + '.json'), S.encoded({
            'schema': 'cec-formed-offline-handoff-v1', 'action': action, 'observed_ns': S.now_ns(),
            'controller_owner_sha256': S.sha(self.controller_raw), 'marker_sha256': S.sha(self.marker_raw),
            'process_history_sha256': S.sha(self.process_raw), 'operational_lease': 'RELEASED_FOR_HELPER'}))

    def reacquire(self, action):
        self.check()
        need(action in ('seed', 'inspect') and self.state == 'helper-' + action, 'F01_REACQUIRE_ORDER')
        try:
            held = self.acquire('live' if action == 'seed' else 'stopped')
            self.check()
            need(S.read(self.path / 'processes.json', S.RESULT_LIMIT) == self.process_raw,
                 'F01_OFFLINE_PROCESS_HISTORY_CHANGED')
            S.new_file(S.DIRECTORY / ('formed-reacquired-' + action + '.json'), S.encoded({
                'schema': 'cec-formed-lease-reacquired-v1', 'action': action, 'observed_ns': S.now_ns(),
                'controller_owner_sha256': S.sha(self.controller_raw), 'marker_sha256': S.sha(self.marker_raw),
                'process_history_sha256': S.sha(self.process_raw), 'new_held_run_lease': True}))
            return held
        except BaseException:
            self.state = 'FAILED'
            raise

    def __exit__(self, kind, error, traceback):
        primary = error
        if self.state not in ('NEW', 'CLOSED'):
            try:
                self.check()
            except BaseException as close_error:
                self.close_failures.append('PHASE_IDENTITY_CLOSE_FAILED')
                primary = secondary(primary, close_error)
        context, self.context, self.active = self.context, None, None
        self.state = 'CLOSED'
        if context is not None:
            try:
                context.__exit__(type(primary) if primary is not None else kind, primary,
                                 primary.__traceback__ if primary is not None else traceback)
            except BaseException as close_error:
                self.close_failures.append('OPERATION_LEASE_CLOSE_FAILED')
                primary = secondary(primary, close_error)
        for name in ('lock_fd', 'directory_fd', 'controller_fd'):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as close_error:
                    self.close_failures.append('PHASE_DESCRIPTOR_CLOSE_FAILED')
                    primary = secondary(primary, close_error)
        if error is None and primary is not None:
            raise primary


class FixtureStages:
    """Retained, one-use genuine-helper calls under the F01 phase lease.

    The current executable composition reaches seed only. Later methods expose
    the closed helper interface for the forthcoming reviewed transport/recipe
    coordinator; their results alone are never aggregate native acceptance.
    """
    def __init__(self, freeze, phases):
        qualification_required(freeze)
        self.freeze = freeze_shape(freeze)
        need(type(phases) is FormedPhases and phases.state == 'fresh', 'F01_FIXTURE_PHASE_TYPE')
        phases.check()
        self.phases, self.used, self.failed = phases, set(), False
        self.seed = None
        self.completed = {}
        self.directory = S.DIRECTORY/'formed-artifacts'
        self.directory.mkdir(mode=0o700)
        self.bind_run()

    def bind_run(self):
        """Never rebind a RunContext to a replaced operational descriptor."""
        held = self.phases.active
        need(type(held) is S.HeldRunLease, 'F01_FIXTURE_HELD_LEASE')
        held.assert_held()
        ops = S.RetainedRunOperations(held)
        lab = S.mod('lab')
        run = lab.Run(held.path, context=lab.RunContext(ops))
        if hasattr(self, 'run'):
            need(run.manifest_hash == self.run.manifest_hash and run.manifest == self.run.manifest,
                 'F01_FIXTURE_RUN_CHANGED')
        self.run, self.ops, self.held, S.RUN = run, ops, held, run

    def check(self):
        qualification_required(self.freeze)
        self.phases.check()
        need(self.phases.active is self.held and S.RUN is self.run, 'F01_FIXTURE_LEASE_REPLACED')
        self.held.assert_held(self.run)
        self.ops.check(self.run)

    def invoke(self, action, deadline, *, observation=None, formation_height=None,
               signed_height=None, receipt_sha256=None):
        need(not self.failed and action in ACTIONS, 'F01_FIXTURE_TERMINAL')
        if action in ('verify-inclusion','inspect-stopped'):
            need(type(getattr(self,'coordinator',None)) is NativeCoordinator
                 and self.coordinator.fixture is self, 'F01_INCLUSION_STOPPED_TRANSPORT_JOIN_REQUIRED')
            self.coordinator.fixture_inputs(action,signed_height,receipt_sha256)
        key = action if observation is None else action+'-'+observation
        need(key not in self.used, 'F01_FIXTURE_ONCE')
        self.used.add(key)  # All subsequent errors poison this stage/session.
        try:
            self.check()
            need(integer(deadline, 1) and S.now_ns() < deadline <= S.PLAN['work_deadline_ns'],
                 'F01_FIXTURE_DEADLINE')
            need((action == 'seed' and self.seed is None and self.phases.state == 'fresh')
                 or (action != 'seed' and self.seed is not None and self.phases.state == 'live'),
                 'F01_FIXTURE_ORDER')
            job = fixture_job(action, self.run, self.directory, self.freeze,
                pre_state=None if self.seed is None else self.seed['pre_state_sha256'],
                observation=observation, formation_height=formation_height,
                signed_height=signed_height, receipt_sha256=receipt_sha256)
            raw = encoded(job)
            if action == 'seed':
                need(sha(raw) == self.freeze['seed_sha256'], 'F01_PREDECLARED_SEED_JOB')
            path = self.directory/(key+'-job.json')
            S.new_file(self.directory/(key+'-attempt.json'), encoded({
                'schema':'cec-formed-fixture-attempt-v1', 'action':action, 'observation':observation,
                'input_sha256':sha(raw), 'deadline_ns':deadline, 'consumed_ns':S.now_ns(),
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256']}), 0o400)
            S.new_file(path, raw, 0o400)
            output = Path(job['output'])
            need(not os.path.lexists(output), 'F01_FIXTURE_OUTPUT_EXISTS')
            offline = 'seed' if action == 'seed' else 'inspect' if action == 'inspect-stopped' else None
            with S.deadline_scope(deadline):
                if offline is not None:
                    self.phases.release_for_helper(offline, self.run)
                argv = [self.freeze['fixture_image']['path'], '--input', str(path), '--input-sha256', sha(raw)]
                started_ns = S.now_ns()
                log, item = S.command('formed-fixture-'+key, argv, self.freeze['fixture_image']['sha256'],
                    min(120, max(1, int(S.remaining(120)))), maximum=MAX_RECORD, workers=1)
                pair = terminal_identity(item, os.getpid(), argv)
                need(any(owned is item for owned in S.OWNED), 'F01_FIXTURE_RETAINED_COMMAND')
                need(log == b'FORMED_WITHHOLDING_FIXTURE_PASS\n', 'F01_FIXTURE_LOG')
                S.new_file(self.directory/(key+'-helper.log'), log, 0o600)
                if offline is not None:
                    self.phases.reacquire(offline)
                    self.bind_run()
                self.check()
                need(S.read(path, MAX_RECORD) == raw, 'F01_FIXTURE_JOB_CHANGED')
                result_raw = S.read(output, 1024**2)
                value = S.parsed(result_raw, 1024**2)
                result_capture(result_raw, value, sha(result_raw))
                self.validate(value, job)
                need(S.read(output, 1024**2) == result_raw and S.now_ns() < deadline,
                     'F01_FIXTURE_LATE_OR_CHANGED_RESULT')
                record = {'schema':'cec-formed-fixture-command-v1', 'input_sha256':sha(raw),
                    'result_sha256':sha(result_raw), 'image_sha256':self.freeze['fixture_image']['sha256'],
                    'child':{'pid':pair[0], 'start_ticks':pair[1]}, 'observed_ns':S.now_ns(),
                    'action':action, 'observation':observation, 'deadline_ns':deadline}
                S.new_file(self.directory/(key+'-command.json'), encoded(record), 0o400)
                self.check()
                if not hasattr(self,'completed'):
                    self.completed = {}
                self.completed[key] = {'item':item,'argv':argv,'job':raw,'result':result_raw,
                    'record':encoded(record),'started_ns':started_ns}
            if action == 'seed':
                self.seed = value
            return value, result_raw, record
        except BaseException:
            self.failed = True
            raise

    def validate(self, value, job):
        action = job['action']
        need(type(value) is dict and value.get('schema') == FIXTURE_RESULT and value.get('status') == 'PASS'
             and value.get('action') == action and all(value.get(k) == job[k]
                 for k in ('run_id','manifest_sha256','config_hash_hex')), 'F01_FIXTURE_RESULT_CONTEXT')
        if action == 'seed':
            return seed_result(value, job, self.directory)
        need(sha(S.read(self.directory/'pre-state.json', 1024**2)) == self.seed['pre_state_sha256'],
             'F01_FIXTURE_SEED_CHANGED')
        if action == 'verify-live':
            fields(value, 'schema status action run_id manifest_sha256 config_hash_hex pre_state_sha256 '
                'observation validators t_receipts u_receipts')
            need(value['pre_state_sha256'] == self.seed['pre_state_sha256']
                 and value['observation'] == job['observation']
                 and all(type(value[k]) is int and value[k] == 0 for k in ('t_receipts','u_receipts'))
                 and type(value['validators']) is list and len(value['validators']) == 4, 'F01_LIVE_RESULT')
            for role, row in zip(ROLES, value['validators']):
                fields(row, 'operator signer_index payment_sha256 rc_sha256 publish_vote_sha256 '
                    'publish_vote_bytes strict_own_publish_signature')
                need(row['operator'] == role and type(row['signer_index']) is int
                     and row['signer_index'] == self.seed['operator_signer_indexes'][role]
                     and row['payment_sha256'] == self.seed['payment_sha256'] and row['rc_sha256'] == self.seed['rc_sha256']
                     and row['strict_own_publish_signature'] == 'PASS' and digest(row['publish_vote_sha256'])
                     and integer(row['publish_vote_bytes'], 1, 65536), 'F01_LIVE_ARTIFACT_RESULT')
        elif action == 'verify-empty-prefixes':
            fields(value, 'schema status action run_id manifest_sha256 config_hash_hex input_sha256 '
                'receipt_sha256 t_entries u_entries height validators')
            need(value['input_sha256'] == sha(encoded(job)) and value['receipt_sha256'] == job['receipt_sha256']
                 and type(value['height']) is int and value['height'] == job['signed_height']
                 and all(type(value[k]) is int and value[k] == 0 for k in ('t_entries','u_entries')),
                 'F01_EMPTY_RESULT')
            prefix_rows(value['validators'], value['height'])
        else:
            need(type(getattr(self,'coordinator',None)) is NativeCoordinator
                 and self.coordinator.fixture is self, 'F01_INCLUSION_STOPPED_TRANSPORT_JOIN_REQUIRED')
            self.coordinator.fixture_result(value,job)
        return value


class FormationRecipe:
    """Prelaunch recipe -> retained baseline -> durable job -> one former.

    This object issues no network requests and performs no cryptography. The
    native seed/live inspectors and former remain independently qualified. A
    failed transition is terminal, including a partial durable write.
    """
    def __init__(self, freeze, phases):
        freeze_shape(freeze);qualification_required(freeze)
        need(freeze['schema'].endswith('-v3') and type(phases) is FormedPhases
             and phases.state == 'fresh', 'F01_RECIPE_FRESH_AUTHORITY')
        phases.check()
        self.freeze_raw = encoded(freeze)
        self.freeze = S.parsed(self.freeze_raw,MAX_RECORD)
        self.recipe = self.freeze['formation_recipe']
        self.phases,self.owner = phases,S.process(os.getpid())
        self.used,self.failed,self._issuing = set(),False,False
        self.fixture,self.client,self.arm_ns = None,None,None
        self.root = S.DIRECTORY/'formed-client'
        self.held,self.native,self.staged = {},None,None
        self.parent,self.job_sha256,self.signers = None,None,None
        runtime = S.PLAN['input']
        need(S.CONTRACT.kind == 'formed-withholding'
             and self.freeze['controller_sha256'] == S.CONTRACT.extra_sources[SELF.name]
             and self.freeze['runtime_sha256'] == runtime['source_sha256']['ironwood-native-namespace-smoke.py']
             and self.freeze['client_sha256'] == runtime['source_sha256']['cec-formed-withholding-client.py']
             and self.freeze['source_closure_sha256'] == sha(encoded(runtime['source_sha256']))
             and all(self.freeze[k] == runtime[k] for k in ('run_id','manifest_sha256','config_hash_hex'))
             and self.freeze['profile_id_hex'] == runtime['profile_identity']['profile_id_hex']
             and self.freeze['genesis_sha256'] == runtime['engine_genesis_sha256'], 'F01_RECIPE_FROZEN_INPUT')
        self.check()
        self.capture(S.DIRECTORY/'formed-freeze.json',self.freeze_raw)
        self.write(S.DIRECTORY/'formed-recipe.json',encoded(self.recipe))

    def check(self, *, recheck_bytes=True):
        need(not self.failed, 'F01_RECIPE_TERMINAL')
        qualification_required(self.freeze);self.phases.check()
        need(encoded(self.freeze) == self.freeze_raw
             and encoded(self.recipe) == encoded(self.freeze['formation_recipe'])
             and S.PLAN['plan_sha256'] == self.freeze['runtime_plan_sha256']
             and S.PLAN['input']['run'] == self.recipe['run_path'] == str(self.phases.path)
             and str(S.DIRECTORY) == self.recipe['runtime_directory']
             and S.clock() == S.PLAN['clock'], 'F01_RECIPE_CONTEXT_CHANGED')
        now = S.process(os.getpid())
        need(all(now[k] == self.owner[k] for k in ('pid','parent_pid','start_ticks')), 'F01_RECIPE_OWNER')
        S.remaining()
        if self.fixture is not None:
            need(not self.fixture.failed, 'F01_RECIPE_FIXTURE_TERMINAL')
            self.fixture.check()
            need(self.fixture.phases is self.phases and self.fixture.freeze == self.freeze,
                 'F01_RECIPE_FIXTURE_CHANGED')
        if self.arm_ns is not None:
            need(self.arm_ns <= S.now_ns() < schedule(self.arm_ns)['formed'], 'F01_RECIPE_DEADLINE')
        if self.native is not None:
            need(all(any(item is held for held in S.OWNED) for item in self.native), 'F01_RECIPE_NATIVE_OWNER')
            S.daemons_live(self.fixture.run,self.native)
            need(self.native_pairs() == self.pairs, 'F01_RECIPE_NATIVE_CHANGED')
        if self.client is not None:
            self.client.check()
        if recheck_bytes:
            for path,raw in self.held.items():
                need(S.read(path,max(1,len(raw))) == raw, 'F01_RECIPE_RETAINED_BYTES_CHANGED')

    def capture(self, path, raw):
        need(type(raw) is bytes and S.read(path,max(1,len(raw))) == raw, 'F01_RECIPE_CAPTURE')
        need(path not in self.held or self.held[path] == raw, 'F01_RECIPE_CAPTURE_CHANGED')
        self.held[path] = raw

    def write(self, path, raw):
        former_new_file(S,path,raw)
        self.capture(path,raw)

    @contextlib.contextmanager
    def transition(self, name):
        need(not self.failed and name not in self.used, 'F01_RECIPE_ONCE')
        self.used.add(name)
        try:
            # Poison precedes owner, lease, input and deadline rechecks.
            former_new_file(S,S.DIRECTORY/('formed-recipe-'+name+'-attempt.json'),encoded({
                'schema':'cec-formed-recipe-attempt-v1','stage':name,
                'recipe_sha256':self.freeze['formation_recipe_sha256'],
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],'consumed_ns':S.now_ns()}))
            self.check()
            yield
            self.check()
        except BaseException:
            self.failed = True
            raise

    def completion(self, key):
        fixture = self.fixture
        need(type(fixture) is FixtureStages and key in fixture.completed, 'F01_RECIPE_RETAINED_FIXTURE')
        need(not fixture.failed, 'F01_RECIPE_FIXTURE_TERMINAL')
        row = fixture.completed[key]
        need(any(row['item'] is item for item in S.OWNED), 'F01_RECIPE_FIXTURE_CHILD')
        pair = terminal_identity(row['item'],os.getpid(),row['argv'])
        job = S.parsed(row['job'],MAX_RECORD);result = S.parsed(row['result'],1024**2)
        record = S.parsed(row['record'],MAX_RECORD)
        fields(record,'schema input_sha256 result_sha256 image_sha256 child observed_ns action observation deadline_ns')
        need(record['schema'] == 'cec-formed-fixture-command-v1'
             and record['child'] == {'pid':pair[0],'start_ticks':pair[1]}
             and record['input_sha256'] == sha(row['job']) and record['result_sha256'] == sha(row['result'])
             and record['image_sha256'] == self.freeze['fixture_image']['sha256']
             and record['action'] == job['action'] and record['observation'] == job['observation']
             and integer(row['started_ns'],1) and integer(record['observed_ns'],row['started_ns'])
             and record['observed_ns'] < record['deadline_ns'] <= S.PLAN['work_deadline_ns'],
             'F01_RECIPE_FIXTURE_COMMAND')
        need(row['argv'] == [self.freeze['fixture_image']['path'],'--input',
             str(fixture.directory/(key+'-job.json')),'--input-sha256',sha(row['job'])], 'F01_RECIPE_FIXTURE_ARGV')
        expected = fixture_job(job['action'],fixture.run,fixture.directory,self.freeze,
            pre_state=None if key == 'seed' else fixture.seed['pre_state_sha256'],
            observation=None if key == 'seed' else 'baseline')
        need(encoded(job) == encoded(expected), 'F01_RECIPE_FIXTURE_JOB')
        result_capture(row['result'],result,record['result_sha256']);fixture.validate(result,job)
        for path,raw in ((fixture.directory/(key+'-job.json'),row['job']),
                (Path(job['output']),row['result']),(fixture.directory/(key+'-command.json'),row['record']),
                (fixture.directory/(key+'-helper.log'),b'FORMED_WITHHOLDING_FIXTURE_PASS\n')):
            self.capture(path,raw)
        return result,record,row['started_ns']

    def arm(self, fixture):
        with self.transition('arm'):
            need(type(fixture) is FixtureStages and fixture.phases is self.phases
                 and fixture.freeze == self.freeze and self.phases.state == 'live', 'F01_RECIPE_SEED_AUTHORITY')
            self.fixture = fixture
            seed,record,_ = self.completion('seed')
            need(encoded(seed) == encoded(fixture.seed) and record['input_sha256'] == self.freeze['seed_sha256']
                 and fixture.run.processes() == [] and not any('native_record' in item for item in S.OWNED),
                 'F01_RECIPE_PRESTART_SEED')
            self.arm_ns = S.now_ns()
            need(schedule(self.arm_ns)['closed'] <= S.PLAN['work_deadline_ns'], 'F01_RECIPE_OUTER_DEADLINE')
            self.write(S.DIRECTORY/'formed-recipe-arm.json',encoded({'schema':'cec-formed-recipe-arm-v1',
                'recipe_sha256':self.freeze['formation_recipe_sha256'],'arm_ns':self.arm_ns,
                'seed_command_sha256':sha(fixture.completed['seed']['record'])}))
        return self.arm_ns

    def native_pairs(self):
        return {item['record']['label']:{k:item['record'][k] for k in ('pid','start_ticks')} for item in self.native}

    def begin_live(self, client):
        with self.transition('live'):
            need(self.arm_ns is not None and type(client) is ReadOnlyClient and client.phases is self.phases,
                 'F01_RECIPE_LIVE_CLIENT')
            client.check()
            self.native = [item for item in S.OWNED if 'native_record' in item]
            need(len(self.native) == 8 and {item['record']['label'] for item in self.native} ==
                 {role+'-'+kind for role in ROLES for kind in ('node','engine')}
                 and all(item['record']['label'] == item['native_record']['operator']+'-'+item['native_record']['kind']
                         for item in self.native), 'F01_RECIPE_NATIVE_CENSUS')
            self.pairs = self.native_pairs()
            need(len({(row['pid'],row['start_ticks']) for row in self.pairs.values()}) == 8, 'F01_RECIPE_NATIVE_PAIRS')
            self.client,self.first,self.live_ns = client,client.sequence,S.now_ns()
            need(client.recipe_capture is None and not client.observations, 'F01_RECIPE_CAPTURE_ONCE')
            client.recipe_capture = (self,self.first,self.first+24)
            need(self.live_ns < schedule(self.arm_ns)['ready'], 'F01_RECIPE_READY_DEADLINE')
            roster = S.PLAN['routes']['roster']
            need(len(roster) == 4 and {row['operator_id'] for row in roster} == set(ROLES), 'F01_RECIPE_ROSTER')
            endpoints = {row['operator_id']:row['api'] for row in roster}
            need(len(set(endpoints.values())) == 4, 'F01_RECIPE_ENDPOINTS')
            self.requests = [(role,endpoints[role],{'operation':'get_health'}) for role in ROLES]
            seed = self.fixture.seed
            for role in ROLES:
                for tx,kind in ((seed['tx_id_hex'],'payment'),(seed['tx_id_hex'],'reservation_certificate'),
                        (seed['tx_id_hex'],'publish_vote'),(seed['tx_id_hex'],'receipt'),(seed['conflicting_tx_id_hex'],'receipt')):
                    self.requests.append((role,endpoints[role],{'operation':'get_artifact','tx_id_hex':tx,'kind':kind}))
            self.write(S.DIRECTORY/'formed-recipe-live.json',encoded({'schema':'cec-formed-recipe-live-v1',
                'arm_ns':self.arm_ns,'observed_ns':self.live_ns,'native':self.pairs,'first_sequence':self.first,
                'requests':[{'operator':r,'address':a,'body':b} for r,a,b in self.requests]}))
        return [(address,dict(body)) for _,address,body in self.requests]

    def baseline_observations(self):
        client = self.client
        need(type(client) is ReadOnlyClient and client.sequence == self.first+24
             and set(client.observations) == set(range(self.first,self.first+24)), 'F01_RECIPE_OBSERVATION_CENSUS')
        own = client.check();actual = S.owned_identity(client.item,True)
        previous,output,heights = self.live_ns,{},{}
        for offset,(role,address,body) in enumerate(self.requests):
            sequence = self.first+offset
            raw,response,meta_raw = client.observations[sequence]
            request = S.parsed(raw,2048);meta = S.parsed(meta_raw,MAX_RECORD)
            fields(request,'schema sequence runtime_plan_sha256 input_sha256 deadline_ns created_ns address body info parent namespace')
            fields(meta,'schema sequence input_sha256 bytes sha256 reason started_ns finished_ns child authority_sha256')
            limit = schedule(self.arm_ns)['ready' if offset < 4 else 'artifacts']
            need(request['schema'] == 'cec-formed-readonly-request-v1' and meta['schema'] == 'cec-formed-readonly-response-v1'
                 and type(request['sequence']) is int and type(meta['sequence']) is int
                 and request['sequence'] == meta['sequence'] == sequence
                 and request['runtime_plan_sha256'] == self.freeze['runtime_plan_sha256']
                 and request['input_sha256'] == S.PLAN['input_sha256'] and request['address'] == address
                 and encoded(request['body']) == encoded(body) and request['info'] is False
                 and request['parent'] == {k:self.owner[k] for k in ('pid','start_ticks')}
                 and request['namespace'] == own['namespace']
                 and meta['child'] == {k:actual[k] for k in ('pid','start_ticks')}
                 and meta['authority_sha256'] == client.item['record']['formed_client_authority_sha256']
                 and meta['input_sha256'] == sha(raw) and meta['sha256'] == sha(response)
                 and type(meta['bytes']) is int and meta['bytes'] == len(response) <= MAX_RECORD
                 and meta['reason'] is None
                 and all(integer(n,1) for n in (request['created_ns'],request['deadline_ns'],meta['started_ns'],meta['finished_ns']))
                 and previous <= request['created_ns'] <= meta['started_ns'] <= meta['finished_ns']
                 < request['deadline_ns'] <= min(limit,client.server_deadline_ns)
                 and request['deadline_ns']-request['created_ns'] <= 2*NS, 'F01_RECIPE_OBSERVATION_JOIN')
            previous = meta['finished_ns']
            for suffix,data in (('.json',raw),('.response',response),('.observation.json',meta_raw)):
                self.capture(S.DIRECTORY/f'formed-readonly-{sequence:05}{suffix}',data)
            envelope = S.parsed(response,MAX_RECORD);fields(envelope,'ok code data')
            if offset < 4:
                need(envelope['ok'] is True and envelope['code'] is None and type(envelope['data']) is dict,
                     'F01_RECIPE_HEALTH_RESPONSE')
                data = envelope['data']
                need(S.health_context(data,self.fixture.run.manifest,S.PLAN['input']['profile_identity'])
                     and type(data.get('reserve_count')) is int and data['reserve_count'] == 1
                     and type(data.get('backlog')) is int and data['backlog'] == 0, 'F01_RECIPE_HEALTH')
                heights[role] = data['height']
            elif body['kind'] == 'receipt':
                absence(envelope)
                kind = 't' if body['tx_id_hex'] == self.fixture.seed['tx_id_hex'] else 'u'
                output[f'api-{role}-{kind}-receipt-query.json'] = encoded(body)
                output[f'api-{role}-{kind}-receipt-response.json'] = response
            else:
                need(envelope['ok'] is True and envelope['code'] is None, 'F01_RECIPE_ARTIFACT_RESPONSE')
                data = envelope['data'];fields(data,'tx_id_hex kind artifact_b64')
                need(data['tx_id_hex'] == body['tx_id_hex'] and data['kind'] == body['kind']
                     and type(data['artifact_b64']) is str, 'F01_RECIPE_ARTIFACT_CONTEXT')
                try:artifact = base64.b64decode(data['artifact_b64'],validate=True)
                except (ValueError,TypeError):raise Failure('F01_RECIPE_ARTIFACT_ENCODING') from None
                need(0 < len(artifact) <= 65536 and base64.b64encode(artifact).decode() == data['artifact_b64'],
                     'F01_RECIPE_ARTIFACT_ENCODING')
                key = {'payment':'payment','reservation_certificate':'rc'}.get(body['kind'])
                if key is not None:
                    need(sha(artifact) == self.fixture.seed[key+'_sha256'] and len(artifact) == self.fixture.seed[key+'_bytes'],
                         'F01_RECIPE_SEEDED_ARTIFACT')
                output[f"api-{role}-{body['kind']}.bin"] = artifact
        need(len(output) == 28, 'F01_RECIPE_BASELINE_CENSUS')
        return output,heights,previous

    def stage_baseline(self):
        with self.transition('baseline'):
            need(self.client is not None, 'F01_RECIPE_LIVE_REQUIRED')
            output,self.heights,self.last_observation_ns = self.baseline_observations()
            directory = self.fixture.directory/'baseline';directory.mkdir(mode=0o700)
            for name,raw in output.items():self.write(directory/name,raw)
            self.staged = output
            self.baseline_ns = S.now_ns()
            need(self.baseline_ns < schedule(self.arm_ns)['artifacts'], 'F01_RECIPE_BASELINE_DEADLINE')
        return dict(self.heights)

    def seal(self, parent):
        with self.transition('seal'):
            need(self.staged is not None, 'F01_RECIPE_BASELINE_REQUIRED')
            output,heights,last = self.baseline_observations()
            need(output == self.staged and heights == self.heights and last == self.last_observation_ns,
                 'F01_RECIPE_BASELINE_CHANGED')
            live,record,started = self.completion('verify-live-baseline')
            self.completion('seed')
            need(self.last_observation_ns <= self.baseline_ns <= started <= record['observed_ns']
                 < record['deadline_ns'] <= schedule(self.arm_ns)['artifacts'], 'F01_RECIPE_LIVE_ORACLE_TIME')
            for row in live['validators']:
                vote = self.staged['api-'+row['operator']+'-publish_vote.bin']
                need(sha(vote) == row['publish_vote_sha256'] and len(vote) == row['publish_vote_bytes'],
                     'F01_RECIPE_GENUINE_VOTE_JOIN')
            self.signers = sorted(self.fixture.seed['operator_signer_indexes'][role] for role in ROLES[:3])
            manifest = S.read(self.fixture.run.path/'manifest.json',1024**2)
            genesis = S.read(self.fixture.run.path/'engine-genesis.json',16*1024**2)
            need(sha(manifest) == self.freeze['manifest_sha256'] and sha(genesis) == self.freeze['genesis_sha256']
                 and S.parsed(manifest,1024**2)['binaries']['helper']['sha256'] == self.recipe['observer']['sha256'],
                 'F01_RECIPE_GENESIS_MANIFEST')
            self.capture(self.fixture.run.path/'manifest.json',manifest)
            self.capture(self.fixture.run.path/'engine-genesis.json',genesis)
            self.parent = S.parsed(encoded(parent),MAX_RECORD)
            fields(self.parent,'pid start_ticks argv_sha256 source_path source_sha256 image')
            need(self.parent['pid'] == self.owner['pid'] and self.parent['start_ticks'] == self.owner['start_ticks']
                 and self.parent['source_path'] == str(SELF) and self.parent['source_sha256'] == self.freeze['controller_sha256'],
                 'F01_RECIPE_PARENT')
            self.root.mkdir(mode=0o700);inputs = self.root/'former-input';inputs.mkdir(mode=0o700)
            payloads = {'manifest.json':manifest,'engine-genesis.json':genesis,
                'payment.bin':self.staged['api-v000-payment.bin'],'rc.bin':self.staged['api-v000-reservation_certificate.bin'],
                **{f'vote-{n}.bin':self.staged[f'api-{role}-publish_vote.bin'] for n,role in enumerate(ROLES[:3])}}
            for name,raw in payloads.items():self.write(inputs/name,raw)
            job = {k:self.freeze[k] for k in ('run_id','config_hash_hex','profile_id_hex','manifest_sha256','genesis_sha256')}
            job.update(schema='cec-offline-formed-receipt-job-v1',run_path=self.recipe['run_path'],
                input_directory=str(inputs),output_directory=str(self.root/'former-output'),
                helper_sha256=self.freeze['former_image']['sha256'],observer=self.recipe['observer'],
                payment_sha256=sha(payloads['payment.bin']),rc_sha256=sha(payloads['rc.bin']),
                publish_votes=[{'file':f'vote-{n}.bin','sha256':sha(payloads[f'vote-{n}.bin'])} for n in range(3)])
            self.job_sha256 = sha(encoded(job));self.write(self.root/'former-job.json',encoded(job))
            self.write(self.root/'formation-stage-seal.json',encoded({'schema':'cec-formed-stage-seal-v1',
                'recipe_sha256':self.freeze['formation_recipe_sha256'],'job_sha256':self.job_sha256,
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],'arm_ns':self.arm_ns,'sealed_ns':S.now_ns(),
                'parent':self.parent,'publish_signers':self.signers,'native':self.pairs,
                'seed_command_sha256':sha(self.fixture.completed['seed']['record']),
                'live_command_sha256':sha(self.fixture.completed['verify-live-baseline']['record']),
                'observation_sha256':[sha(self.client.observations[n][2]) for n in range(self.first,self.first+24)],
                'input_sha256':{name:sha(raw) for name,raw in payloads.items()}}))
        return self.job_sha256

    def check_sealed(self, *, revalidate=True):
        # Full retained-byte/oracle rechecks bracket the actual former. The
        # frequent live-process poll retains lease/deadline/identity checks;
        # it does not reread megabytes of baseline files every two milliseconds.
        self.check(recheck_bytes=revalidate)
        need(self.job_sha256 is not None and 'seal' in self.used
             and sha(self.held[self.root/'former-job.json']) == self.job_sha256,
             'F01_RECIPE_SEAL_REQUIRED')
        stage = S.parsed(self.held[self.root/'formation-stage-seal.json'],MAX_RECORD)
        need(stage['job_sha256'] == self.job_sha256 and encoded(stage['parent']) == encoded(self.parent)
             and stage['publish_signers'] == self.signers
             == sorted(self.fixture.seed['operator_signer_indexes'][role] for role in ROLES[:3])
             and set(os.listdir(self.root/'former-input')) == set(stage['input_sha256'])
             and set(os.listdir(self.fixture.directory/'baseline')) == set(self.staged), 'F01_RECIPE_SEAL_CHANGED')
        if revalidate:
            self.completion('seed');self.completion('verify-live-baseline')

    def formation(self, parent):
        with self.transition('grant'):
            self.check_sealed()
            need(encoded(parent) == encoded(self.parent), 'F01_RECIPE_PARENT_CHANGED')
            self._issuing = True
            try:
                result = RetainedFormation(S,self.fixture.run,self.phases.active,self.freeze,self.root,
                    self.arm_ns,self.parent,seal=self)
            finally:self._issuing = False
        return result


class OracleLedger:
    """Finite phase joins. Every native assertion requires a retained command.

    This ledger is not a replacement for the absent fixture/transport/entry
    composition. It cannot itself generate a PASS or launch any native process.
    """
    def __init__(self,freeze,arm):
        self.freeze = freeze_shape(freeze)
        self.times = schedule(arm)
        self.rows = {}
        self.failed = False
        self.next_u = 0
        self.native_identities = None
        self.formation_height = None

    def assert_live(self,identities):
        need(type(identities) is list and len(identities) == 8
             and all(type(row) is tuple and len(row) == 2 and all(integer(v,1) for v in row) for row in identities)
             and len(set(identities)) == 8,
             'F01_EIGHT_DISTINCT_LIVE')
        if self.native_identities is None:
            self.native_identities = tuple(identities)
        need(tuple(identities) == self.native_identities, 'F01_LIVE_IDENTITY_DRIFT')

    def formed(self,completion,result,receipt_sha,observed_heights,observed_ns,*,result_raw):
        result_capture(result_raw,result,completion['result_sha256'])
        need('formed' not in self.rows and completion['finished_ns'] <= self.times['formed']
             and result['schema'] == 'cec-offline-formed-receipt-result-v1'
             and result['status'] == 'PASS_FORMATION_ONLY' and result['receipt_sha256'] == receipt_sha
             and digest(completion['result_sha256'])
             and completion['receipt_sha256'] == receipt_sha
             and completion['finished_ns'] <= observed_ns < self.times['u-0']
             and type(observed_heights) is dict and set(observed_heights) == set(ROLES)
             and all(integer(h,2,4094) for h in observed_heights.values()), 'F01_FORMED_HEIGHT_BOUNDARY')
        self.formation_height = max(observed_heights.values())
        self.rows['formed'] = {'completion':completion,'result':result,'height_observation_ns':observed_ns,
                               'heights':dict(observed_heights),'receipt_sha256':receipt_sha}

    def u_observed(self,index,admission,observations,absences,observed_ns):
        need(not self.failed and index == self.next_u and index < 4 and 'formed' in self.rows,
             'F01_U_STAGE_ORDER')
        self.next_u += 1  # A rejected observation is terminal, not retryable.
        try:
            role = ROLES[index]
            need(admission['status'] == 'U_ADMITTED_ONLY' and admission['step'] == STEPS[index]
                 and admission['finished_ns'] <= observed_ns <= self.times[STEPS[index]]+24*NS,
                 'F01_U_STAGE_DEADLINE')
            need(type(observations) is dict and set(observations) == set(ROLES)
                 and type(absences) is dict and set(absences) == {r+'-'+tx for r in ROLES for tx in ('t','u')},
                 'F01_ALL_NODES_OBSERVED')
            for response in absences.values():
                absence(response)
            live_stall(observations[role],role,admission['tx_id_hex'],self.freeze['config_hash_hex'],self.freeze['profile_id_hex'])
            for other in ROLES:
                health = observations[other]['health']
                need(health['ready'] is True and health['signing_halted'] is False
                     and type(health['reserve_count']) is int and health['reserve_count'] == 1
                     and health['config_hash_hex'] == self.freeze['config_hash_hex']
                     and health['profile_id_hex'] == self.freeze['profile_id_hex'], 'F01_ALL_HEALTHY_NO_UNLOCK')
            self.rows[STEPS[index]] = {'admission':admission,'observations':observations,
                                     'absences':absences,'observed_ns':observed_ns}
        except BaseException:
            self.failed = True
            raise

    def pre_release(self,verified,retained_command,observed_ns,*,result_raw):
        result_capture(result_raw,verified,retained_command['result_sha256'])
        need(not self.failed and self.next_u == 4 and 'empty-prefixes' not in self.rows
             and observed_ns <= self.times['pre_release'], 'F01_PRE_RELEASE_ORDER')
        fields(verified,'schema action status run_id manifest_sha256 config_hash_hex input_sha256 '
            'receipt_sha256 t_entries u_entries height validators')
        need(verified['schema'] == FIXTURE_RESULT and verified['action'] == 'verify-empty-prefixes'
             and verified['status'] == 'PASS' and all(verified[k] == self.freeze[k]
                for k in ('run_id','manifest_sha256','config_hash_hex'))
             and type(verified['t_entries']) is int and verified['t_entries'] == 0
             and type(verified['u_entries']) is int and verified['u_entries'] == 0
             and verified['receipt_sha256'] == self.rows['formed']['receipt_sha256']
             and integer(verified['height'],self.formation_height+2,4096)
             and verified['input_sha256'] == retained_command['input_sha256']
             and retained_command['image_sha256'] == self.freeze['fixture_image']['sha256'],
             'F01_SIGNED_EMPTY_PROGRESS_REQUIRED')
        prefix_rows(verified['validators'],verified['height'])
        self.rows['empty-prefixes'] = {'verified':verified,'command':retained_command,'observed_ns':observed_ns}

    def release_allowed(self,now):
        need(not self.failed and 'empty-prefixes' in self.rows and 'released' not in self.rows
             and self.times['release'] <= now <= self.times['release']+NS, 'F01_RELEASE_GUARD')
        return self.rows['formed']['receipt_sha256']

    def released(self,admission):
        need(not self.failed and 'empty-prefixes' in self.rows and 'released' not in self.rows
             and admission['status'] == 'CHECKTX_ADMITTED_ONLY'
             and admission['step'] == 'release'
             and self.times['release'] <= admission['started_ns'] <= admission['finished_ns'] <= self.times['release_complete'],
             'F01_RELEASE_ADMISSION_ONLY')
        self.rows['released'] = admission

    def complete(self):
        # Explicit missing live integration rather than a fabricated success.
        raise Failure('F01_INCLUSION_RECIPIENT_REPLAY_STOPPED_PRIVACY_NOT_EXECUTED')


def captured(path, expected, maximum=512*1024):
    """Load one pinned byte string; compile that capture, never import/pyc reread."""
    need(type(path) is Path or isinstance(path, Path), 'F01_SOURCE_PATH')
    need(path.is_absolute() and path.resolve(strict=True) == path and (expected is None or digest(expected)), 'F01_SOURCE_PIN')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= maximum, 'F01_SOURCE_BOUND')
        raw = bytearray()
        while len(raw) < before.st_size:
            part = os.read(fd, min(65536, before.st_size-len(raw)))
            need(part, 'F01_SOURCE_TRUNCATED')
            raw.extend(part)
        identity = lambda row:(row.st_dev,row.st_ino,row.st_mode,row.st_uid,row.st_nlink,
                               row.st_size,row.st_mtime_ns,row.st_ctime_ns)
        need(not os.read(fd,1) and identity(before) == identity(os.fstat(fd)) == identity(path.lstat())
             and (expected is None or sha(raw) == expected), 'F01_SOURCE_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)


def bootstrap(controller_sha):
    global S
    pins = ENTRY_DEPENDENCIES
    need(type(pins) is dict and set(pins) == {'ironwood-native-namespace-smoke.py','cec-formed-withholding-client.py'}
         and all(digest(v) for v in pins.values()), 'F01_ENTRY_SOURCES_NOT_QUALIFIED')
    captured(SELF,controller_sha)
    path = SELF.parent/'ironwood-native-namespace-smoke.py'
    raw = captured(path,pins[path.name])
    need(S is None, 'F01_BOOTSTRAP_ONCE')
    runtime = types.ModuleType('cec_formed_runtime')
    runtime.__file__ = str(path)
    exec(compile(raw,str(path),'exec'),runtime.__dict__)
    captured(SELF.parent/'cec-formed-withholding-client.py',pins['cec-formed-withholding-client.py'])
    S = runtime
    return S.RuntimeContract('formed-withholding',extra_sources={SELF.name:controller_sha,
        'cec-formed-withholding-client.py':pins['cec-formed-withholding-client.py']})


def template(raw, expected, input_sha, controller_sha):
    need(type(raw) is bytes and digest(expected) and sha(raw) == expected, 'F01_TEMPLATE_PIN')
    value = S.parsed(raw,MAX_RECORD)
    need(type(value) is dict and value.get('schema') in ('cec-formed-withholding-namespace-template-v2',
        'cec-formed-withholding-namespace-template-v3'), 'F01_TEMPLATE_TAG')
    need('runtime_plan_sha256' not in value and set(value) >= {'runtime_input_sha256','unit'}, 'F01_TEMPLATE_FIELDS')
    projected = {k:v for k,v in value.items() if k not in ('runtime_input_sha256','unit')}
    projected.update(schema=value['schema'].replace('-template-','-freeze-'),runtime_plan_sha256=S.PLAN['plan_sha256'])
    freeze_shape(projected)
    need(value['runtime_input_sha256'] == input_sha == S.PLAN['input_sha256']
         and value['controller_sha256'] == controller_sha == S.CONTRACT.extra_sources[SELF.name]
         and value['runtime_sha256'] == ENTRY_DEPENDENCIES['ironwood-native-namespace-smoke.py']
         and value['client_sha256'] == ENTRY_DEPENDENCIES['cec-formed-withholding-client.py'], 'F01_TEMPLATE_SOURCE_JOIN')
    input_value = S.PLAN['input']
    need(input_value['mode'] == 'cec' and all(value[k] == input_value[k] for k in
         ('run_id','manifest_sha256','config_hash_hex'))
         and value['genesis_sha256'] == input_value['engine_genesis_sha256']
         and value['profile_id_hex'] == input_value['profile_identity']['profile_id_hex']
         and value['source_closure_sha256'] == sha(encoded(input_value['source_sha256'])), 'F01_TEMPLATE_RUN_JOIN')
    build_ref = input_value['build_freeze']
    build_raw = S.read(Path(build_ref['path']),2*1024**2,False)
    need(sha(build_raw) == build_ref['sha256'], 'F01_BUILD_PIN')
    build = S.parsed(build_raw,2*1024**2)
    need(build.get('source_commit') == value['source_commit'] and type(build.get('source_files')) is dict
         and all(build['source_files'].get('scripts/'+name) == pin
                 for name,pin in input_value['source_sha256'].items()), 'F01_BUILD_SOURCE_JOIN')
    generated_raw = S.read(Path(input_value['run'])/'generated-public.json',S.FILE_LIMIT)
    need(sha(generated_raw) == input_value['generated_public_sha256']
         and S.parsed(generated_raw,S.FILE_LIMIT)['network_id_hex'] == value['network_id_hex'], 'F01_NETWORK_ID_JOIN')
    need(type(value['unit']) is str and re.fullmatch(r'cec-ram-formed-withholding-[a-z0-9][a-z0-9-]{0,47}\.service',value['unit']), 'F01_TEMPLATE_UNIT')
    qualification_required(projected)
    return value,projected


def secondary(primary, error):
    if primary is None:
        return error
    # No exception messages or payloads enter diagnostics; preserve a bounded
    # indication even when secondary evidence persistence itself failed.
    try:
        previous = getattr(primary,'cec_formed_secondary_failures',())
        previous = previous if type(previous) is tuple else ()
        primary.cec_formed_secondary_failures = (*previous,'CLEANUP_OR_EVIDENCE_FAILED')[:16]
    except BaseException:
        # Exception metadata is optional; a hostile/read-only attribute must
        # never replace the original failure during cleanup.
        pass
    return primary


def failure_diagnostic(error):
    """Retain fixed failure metadata without formatting payloads or paths."""
    known = frozenset(('F01_FORMER_DROPPED_CAPABILITIES', 'F01_FORMER_EXEC_ARGV',
        'F01_FORMER_LIVE_IDENTITY',
        'F01_COORDINATOR_CLOSE_DEADLINE', 'F01_ENTRY_CANNOT_CLAIM_NATIVE_SUCCESS',
        'F01_ENTRY_CHILD_CLOSEOUT', 'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED',
        'F01_REPAIRED_CLIENT_NOT_QUALIFIED', 'F01_ENTRY_SOURCES_NOT_QUALIFIED'))
    code, number = 'F01_INTERNAL_FAILURE', None
    if type(error) is Failure:
        code = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str \
            and error.args[0] in known else 'F01_CHECK_FAILED'
    elif type(error) is getattr(S, 'Failure', None):
        code = 'F01_RUNTIME_REFUSED'
    elif isinstance(error, OSError):
        code = 'F01_OS_FAILURE'
        number = error.errno if type(error.errno) is int and 1 <= error.errno <= 4095 else None
    elif isinstance(error, (KeyboardInterrupt, SystemExit)):
        code = 'F01_INTERRUPTED'
    location, trace = None, error.__traceback__
    runtime_globals = getattr(S, '__dict__', None)
    # Only this module and the pinned runtime are named. No traceback text,
    # function names, filenames, locals, exception strings or child output.
    for _ in range(64):
        if trace is None:
            break
        frame = trace.tb_frame
        label = 'formed-controller' if frame.f_globals is globals() else \
            'namespace-runtime' if frame.f_globals is runtime_globals else None
        if label is not None and frame.f_code is not need.__code__ \
                and frame.f_code is not getattr(getattr(S, 'need', None), '__code__', None):
            location = {'module':label, 'line':trace.tb_lineno}
        trace = trace.tb_next
    secondary_codes = getattr(error, 'cec_formed_secondary_failures', ())
    return {'schema':'cec-formed-failure-diagnostic-v1', 'code':code,
        'location':location, 'errno':number,
        'secondary_count':min(len(secondary_codes),16) if type(secondary_codes) is tuple else 0}


def service_identity(unit):
    """Retain/reap a bounded exact systemd probe; do not infer MainPID from PPID."""
    need(Path(S.PLAN['resources']['cgroup']).name == unit
         and S.hexdigest(os.environ.get('INVOCATION_ID'),32), 'F01_DEDICATED_SERVICE')
    names = ('Id','ActiveState','SubState','MainPID','ControlGroup','InvocationID',
             'MemoryMax','MemorySwapMax','TasksMax','KillMode','SendSIGKILL','RuntimeMaxUSec','TimeoutStopUSec')
    child,record,primary = None,None,None
    try:
        blocked = signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGTERM,signal.SIGINT,signal.SIGALRM})
        try:
            child = subprocess.Popen(['/usr/bin/systemctl','--user','show',unit,'--property='+','.join(names)],
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            record = {'pid':child.pid,'start_ticks':S.process(child.pid)['start_ticks'],'parent_pid':os.getpid()}
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK,blocked)
        out,err = child.communicate(timeout=min(3,S.remaining(3)))
        need(child.returncode == 0 and len(out) <= 8192 and not err, 'F01_SERVICE_PROBE')
        values = {}
        for line in out.decode('ascii').splitlines():
            key,sep,value = line.partition('=')
            need(sep and key in names and key not in values, 'F01_SERVICE_FIELDS')
            values[key] = value
        need(set(values) == set(names) and values['Id'] == unit and values['ActiveState'] == 'active'
             and values['SubState'] == 'running' and values['MainPID'] == str(os.getpid())
             and values['ControlGroup'] == S.PLAN['resources']['cgroup']
             and values['InvocationID'] == os.environ['INVOCATION_ID']
             and values['MemoryMax'] == str(S.PLAN['resources']['memory_max_bytes'])
             and values['MemorySwapMax'] == '0' and values['TasksMax'] == str(S.PLAN['resources']['tasks_max'])
             and values['KillMode'] == 'control-group' and values['SendSIGKILL'] == 'yes'
             and values['RuntimeMaxUSec'] in ('16min 40s','1000s') and values['TimeoutStopUSec'] == '45s',
             'F01_SERVICE_IDENTITY_OR_BOUND')
        return {'properties':values,'probe':record}
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            if child is not None:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=1)
                if record is None:
                    record = {'pid':child.pid,'start_ticks':None,'parent_pid':os.getpid()}
                record.update(exit_code=child.returncode,reaped=child.returncode is not None,
                              identity_absent=not Path('/proc',str(child.pid)).exists())
                for stream in (child.stdout,child.stderr):
                    stream.close()
                S.new_file(S.DIRECTORY/'formed-service-probe.json',encoded(record),0o400)
        except BaseException as error:
            if primary is None:
                raise
            secondary(primary,error)


def enter(args, contract):
    need(SELF == S.REPO/'scripts'/SELF.name, 'F01_CANONICAL_ENTRY')
    captured(SELF,args.source_sha256)
    before = S.prepare(Path(args.input),args.input_sha256,ENTRY_DEPENDENCIES['ironwood-native-namespace-smoke.py'],contract=contract)
    S.new_file(S.DIRECTORY/'formed-entry-resources.json',encoded({'schema':'cec-formed-entry-resources-v1',
        'resources':S.PLAN['resources'],'swap':before,'observed_ns':S.now_ns()}),0o400)
    raw = S.read(Path(args.formed),MAX_RECORD)
    value,_ = template(raw,args.formed_sha256,args.input_sha256,args.source_sha256)
    service = service_identity(value['unit'])
    S.new_file(S.DIRECTORY/'formed-template.json',raw,0o400)
    need(not Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip(), 'F01_ENTRY_CHILD_CENSUS')
    unshare,python = (S.PLAN['input']['tool_images'][name] for name in ('unshare','python'))
    unshare_fd, _ = S.mod('exec').verified_executable(Path(unshare['path']),unshare['sha256'],time.monotonic()+S.remaining(5))
    python_fd = None
    try:
        python_fd,image = S.mod('exec').verified_executable(Path(python['path']),python['sha256'],time.monotonic()+S.remaining(5))
        need(os.fstat(python_fd).st_size == python['bytes'], 'F01_ENTRY_IMAGE_SIZE')
        entry = {'schema':'cec-formed-same-pid-entry-v1',
            'process':{k:S.process(os.getpid())[k] for k in ('pid','start_ticks','parent_pid')},
            'clock':S.clock(),'cgroup':S.PLAN['resources']['cgroup'],'runtime_plan_sha256':S.PLAN['plan_sha256'],
            'controller_sha256':args.source_sha256,'template_sha256':args.formed_sha256,
            'invocation_id':os.environ['INVOCATION_ID'],'python_fd':python_fd,'python_image':image,'service':service}
        raw_entry = encoded(entry)
        S.new_file(S.DIRECTORY/'formed-same-pid-entry.json',raw_entry,0o400)
        os.set_inheritable(python_fd,True)
        argv = [unshare['path'],'--user','--net','--map-current-user','--keep-caps',
            f'/proc/self/fd/{python_fd}','-I','-B',str(S.DIRECTORY/'source'/SELF.name),
            '--bridge',str(S.DIRECTORY),S.PLAN['plan_sha256'],args.formed_sha256,sha(raw_entry),str(python_fd)]
        os.execve(unshare_fd,argv,dict(os.environ))
        raise Failure('F01_NAMESPACE_EXEC_RETURNED')
    finally:
        os.close(unshare_fd)
        if python_fd is not None:
            os.close(python_fd)


def authenticate_bridge(arguments):
    need(len(arguments) == 3 and all(digest(v) for v in arguments[:2])
         and re.fullmatch('[1-9][0-9]{0,9}',arguments[2]), 'F01_BRIDGE_ARGUMENTS')
    template_sha,entry_sha,number = arguments
    fd = int(number)
    raw = S.read(S.DIRECTORY/'formed-same-pid-entry.json',MAX_RECORD)
    need(sha(raw) == entry_sha, 'F01_SAME_PID_ENTRY_PIN')
    entry = S.parsed(raw,MAX_RECORD)
    fields(entry,'schema process clock cgroup runtime_plan_sha256 controller_sha256 template_sha256 invocation_id python_fd python_image service')
    actual = S.process(os.getpid())
    need(entry['schema'] == 'cec-formed-same-pid-entry-v1'
         and entry['process'] == {k:actual[k] for k in ('pid','start_ticks','parent_pid')}
         and all(integer(entry['process'][k],1) for k in ('pid','start_ticks','parent_pid'))
         and entry['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and entry['controller_sha256'] == S.CONTRACT.extra_sources[SELF.name]
         and entry['template_sha256'] == template_sha and entry['clock'] == S.clock()
         and entry['cgroup'] == S.PLAN['resources']['cgroup']
         and entry['invocation_id'] == os.environ.get('INVOCATION_ID')
         and integer(entry['python_fd'],3,2**31-1) and entry['python_fd'] == fd, 'F01_SAME_SERVICE_MAINPID')
    image = entry['python_image']
    fields(image,'device inode sha256')
    need(integer(image['device']) and integer(image['inode'],1) and digest(image['sha256']), 'F01_ENTRY_IMAGE_FIELDS')
    python = S.PLAN['input']['tool_images']['python']
    executable = os.stat('/proc/self/exe')
    need(os.path.samestat(executable,os.fstat(fd))
         and (executable.st_dev,executable.st_ino) == (image['device'],image['inode'])
         and image['sha256'] == python['sha256']
         and executable.st_size == python['bytes'], 'F01_ENTRY_IMAGE_IDENTITY')
    # Reauthenticate retained bytes, not merely a descriptor number or same inode.
    check_fd,checked = S.mod('exec').verified_executable(Path(python['path']),python['sha256'],time.monotonic()+S.remaining(5))
    try:
        need(os.path.samestat(os.fstat(fd),os.fstat(check_fd)) and checked == image, 'F01_ENTRY_IMAGE_CHANGED')
    finally:
        os.close(check_fd)
    wanted = [f'/proc/self/fd/{fd}','-I','-B',str(SELF),'--bridge',str(S.DIRECTORY),
              S.PLAN['plan_sha256'],template_sha,entry_sha,number]
    need(S.mod('exec').small('/proc/self/cmdline') == b'\0'.join(v.encode() for v in wanted)+b'\0', 'F01_ENTRY_ARGV')
    namespace = S.isolated()
    need(not Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip(), 'F01_BRIDGE_CHILD_CENSUS')
    value,freeze = template(S.read(S.DIRECTORY/'formed-template.json',MAX_RECORD),template_sha,
                          S.PLAN['input_sha256'],entry['controller_sha256'])
    need(entry['service']['properties']['Id'] == value['unit']
         and entry['service']['properties']['MainPID'] == str(os.getpid())
         and entry['service']['probe']['reaped'] is True and entry['service']['probe']['identity_absent'] is True
         and type(entry['service']['probe']['exit_code']) is int and entry['service']['probe']['exit_code'] == 0,
         'F01_SERVICE_PROBE_CLOSED')
    os.close(fd)
    return entry,namespace,freeze


def topology(holders, descriptors):
    """Qualified fixed five-holder topology; retain ownership before readiness."""
    own = S.isolated()
    need(socket.if_nameindex() == [(1,'lo')], 'F01_FRESH_BRIDGE_NAMESPACE')
    S.context_record('bridge',own,S.process(os.getpid()))
    user_fd = os.open('/proc/self/ns/user',os.O_RDONLY|os.O_CLOEXEC)
    descriptors.append(user_fd)
    net_fds = {}
    for role in S.ROLES:
        image = S.PLAN['input']['tool_images']['python']
        fd,pinned = S.mod('exec').verified_executable(Path(image['path']),image['sha256'],time.monotonic()+S.remaining(5))
        try:
            item = S.retain('holder-'+role,S.inner_args('--holder',role),interactive=True,image_fd=fd,pass_fds=(fd,))
        finally:
            os.close(fd)
        holders[role] = item
        ready = item['line'].receive(S.remaining(10))
        actual = S.owned_identity(item,True)
        need(type(ready) is dict and set(ready) == {'status','process','namespace'} and ready['status'] == 'READY'
             and ready['process']['pid'] == item['child'].pid and ready['process']['start_ticks'] == actual['start_ticks']
             and ready['namespace'] == S.namespaces(item['child'].pid)
             and ready['namespace']['user'] == own['user'] and ready['namespace']['net'] != own['net'], 'F01_HOLDER_EXEC_CONTEXT')
        actual_image = os.stat(f'/proc/{item["child"].pid}/exe')
        need((actual_image.st_dev,actual_image.st_ino) == (pinned['device'],pinned['inode'])
             and S.mod('exec').small(f'/proc/{item["child"].pid}/cmdline')
             == b'\0'.join(v.encode() for v in S.inner_args('--holder',role))+b'\0', 'F01_HOLDER_EXEC_IMAGE')
        fd = os.open(f'/proc/{item["child"].pid}/ns/net',os.O_RDONLY|os.O_CLOEXEC)
        descriptors.append(fd)
        net_fds[role] = fd
        S.mod('exec').namespace_identity(fd,'net',ready['namespace']['net'])
        item['namespace'] = ready['namespace']
        S.context_record(role,ready['namespace'],actual)
    need(len({own['net'],*(item['namespace']['net'] for item in holders.values())}) == 6, 'F01_SIX_DISTINCT_NAMESPACES')
    S.save('topology-peers.json',{role:{'pid':item['child'].pid,'start_ticks':item['record']['start_ticks'],
        'namespace':item['namespace']} for role,item in holders.items()})
    S.configure('bridge')
    for role in S.ROLES:
        need(S.call(holders[role],'configure',S.remaining(30)) == {'status':'CONFIGURED'}, 'F01_HOLDER_CONFIGURE')
    return net_fds,user_fd


# Raw response bodies stay owner-only. A transport observation is never an oracle.
READONLY_RESPONSE_MAX = 32 * 1024**2
READONLY_REASONS = frozenset({
    'API_CONNECTION_REFUSED', 'API_PREMATURE_EOF', 'API_DEADLINE', 'API_CONNECTION_RESET',
    'API_CONNECTION_ABORTED', 'API_TRANSPORT_TIMEOUT',
    'INFO_CONNECTION_REFUSED', 'INFO_PREMATURE_EOF', 'INFO_REQUEST_DEADLINE',
    'INFO_CONNECTION_RESET', 'INFO_CONNECTION_ABORTED', 'INFO_TRANSPORT_TIMEOUT'})


def readonly_operation(body, info):
    need(type(info) is bool, 'F01_READONLY_INFO_TYPE')
    if info:
        need(type(body) is dict and body == {'operation':'abci_info'}, 'F01_READONLY_INFO_ONLY')
    else:
        S.formed_request_operation(body, S.CONTRACT.checkpoint_limit)
    artifact = not info and body['operation'] == 'get_artifact'
    maximum = READONLY_RESPONSE_MAX if not info and body['operation'] == 'get_checkpoint' else MAX_RECORD
    return artifact, maximum


def readonly_close(item, until_ns, primary=None):
    """Exact retained direct child only; outer entry still owns incomplete cleanup."""
    try:
        if primary is not None:
            S.send_signal(item, signal.SIGKILL)
        with S.deadline_scope(until_ns):
            code = S.reap(item, until_ns / NS)
            need(primary is not None or code == 0, 'F01_READONLY_EXIT')
            if primary is None:
                need(not item['line'].raw and not os.read(item['line'].reader, MAX_RECORD+1),
                     'F01_READONLY_TRAILING_OUTPUT')
    except BaseException as error:
        primary = secondary(primary, error)
    finally:
        streams = (item['stdout'], item['stderr'], item['child'].stdin, item['child'].stdout, item['child'].stderr)
        for stream in streams:
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except BaseException as error:
                primary = secondary(primary, error)
        if item['pidfd'] is not None:
            fd, item['pidfd'] = item['pidfd'], None
            try:
                os.close(fd)
            except BaseException as error:
                primary = secondary(primary, error)
    return primary


class ReadOnlyClient:
    """One typed, retained F01 child; callers receive exact response body bytes.

    This authority cannot submit a payment, release a receipt, run a former or
    infer artifact absence. Each observation consumes its own ordinal, including
    transient failures. Stage scheduling and genuine validation remain separate.
    """
    def __init__(self, phases, holder, net_fd, user_fd):
        need(type(phases) is FormedPhases and S.CONTRACT.kind == 'formed-withholding', 'F01_READONLY_PHASE_TYPE')
        self.phases, self.holder, self.net_fd, self.user_fd = phases, holder, net_fd, user_fd
        self.sequence, self.artifacts, self.controls, self.retained = 0, 0, 0, 0
        self.item, self.closed = None, False
        self.observations = {}
        self.recipe_capture = None
        # Capture the enclosing lifetime before any temporary request scope.
        self.server_deadline_ns = min(S.PLAN['work_deadline_ns'],
            S.CALL_DEADLINE_NS if S.CALL_DEADLINE_NS is not None else S.PLAN['work_deadline_ns'])
        need(integer(self.server_deadline_ns, 1) and S.now_ns() < self.server_deadline_ns,
             'F01_READONLY_SERVER_DEADLINE')
        self.check()

    def check(self):
        need(not self.closed, 'F01_READONLY_CLOSED')
        self.phases.check()
        need(self.phases.state == 'live' and type(self.phases.active) is S.HeldRunLease,
             'F01_READONLY_LIVE_LEASE')
        self.phases.active.assert_held(S.RUN)
        return S._namespace_holder('client', self.holder, self.net_fd, self.user_fd)

    def request(self, address, body, *, deadline_ns, info=False):
        need(not self.closed, 'F01_READONLY_CLOSED')
        start, primary, until, response, reply = len(S.OWNED), None, deadline_ns, None, None
        try:
            own = self.check()
            artifact, maximum = readonly_operation(body, info)
            need(address in [r['abci' if info else 'api'] for r in S.PLAN['routes']['roster']], 'F01_READONLY_ENDPOINT')
            need(integer(until, 1, 2**64-1) and S.now_ns()+200_000_000 < until <= self.server_deadline_ns
                 and (S.CALL_DEADLINE_NS is None or until <= S.CALL_DEADLINE_NS), 'F01_READONLY_DEADLINE')
            need((self.artifacts < MAX_ARTIFACT_CALLS if artifact else self.controls < MAX_CONTROL_CALLS)
                 and self.retained + maximum <= MAX_CONTROL_BYTES, 'F01_READONLY_BOUND')
            until = min(until, S.now_ns()+(30 if maximum == READONLY_RESPONSE_MAX else 2)*NS)
            sequence = self.sequence
            self.sequence += 1
            self.artifacts += int(artifact)
            self.controls += int(not artifact)
            value = {'schema':'cec-formed-readonly-request-v1','sequence':sequence,
                'runtime_plan_sha256':S.PLAN['plan_sha256'],'input_sha256':S.PLAN['input_sha256'],
                'deadline_ns':until,'created_ns':S.now_ns(),'address':address,'body':body,'info':info,
                'parent':{k:S.process(os.getpid())[k] for k in ('pid','start_ticks')},'namespace':own['namespace']}
            raw = S.encoded(value, 2048)
            path = S.DIRECTORY/f'formed-readonly-{sequence:05}.json'
            # Create-only file plus directory fsync precedes any child request.
            former_new_file(S, path, raw)
            with S.deadline_scope(until-150_000_000):
                if self.item is None:
                    self.item = S.start_formed_client(self.holder, self.net_fd, self.user_fd,
                        server_deadline_ns=self.server_deadline_ns)
                    ready = self.item['line'].receive(S.remaining(2))
                    actual = S.owned_identity(self.item, True)
                    need(ready == {'schema':'cec-formed-readonly-ready-v1',
                        'child':{k:actual[k] for k in ('pid','start_ticks')},
                        'authority_sha256':self.item['record']['formed_client_authority_sha256']}, 'F01_READONLY_READY')
                actual = S.owned_identity(self.item, True)
                self.item['line'].send({'op':'request','path':str(path),'sha256':S.sha(raw),'deadline_ns':until})
                reply = self.item['line'].receive(S.remaining(30))
                fields(reply,'schema sequence input_sha256 bytes sha256 reason started_ns finished_ns child authority_sha256')
                need(reply['schema'] == 'cec-formed-readonly-response-v1'
                     and type(reply['sequence']) is int and reply['sequence'] == sequence
                     and reply['input_sha256'] == S.sha(raw) and integer(reply['bytes'],0,maximum)
                     and digest(reply['sha256']) and reply['reason'] in (None,*READONLY_REASONS)
                     and reply['child'] == {k:actual[k] for k in ('pid','start_ticks')}
                     and reply['authority_sha256'] == self.item['record']['formed_client_authority_sha256']
                     and integer(reply['started_ns'],1) and integer(reply['finished_ns'],1)
                     and value['created_ns'] <= reply['started_ns'] <= reply['finished_ns'] <= S.now_ns() < until,
                     'F01_READONLY_RESPONSE')
                response = S.read(S.DIRECTORY/f'formed-readonly-{sequence:05}.response', maximum)
                need(len(response) == reply['bytes'] and S.sha(response) == reply['sha256']
                     and (reply['reason'] is None or not response), 'F01_READONLY_RESPONSE_PIN')
                self.retained += len(response)
                S.new_file(S.DIRECTORY/f'formed-readonly-{sequence:05}.observation.json', S.encoded(reply))
                self.check()
                S.owned_identity(self.item, True)
                if self.recipe_capture is not None:
                    recipe,first,end = self.recipe_capture
                    if first <= sequence < end:
                        need(type(recipe) is FormationRecipe and recipe.client is self
                             and not recipe.failed and end-first == 24 and len(response) <= MAX_RECORD,
                             'F01_READONLY_RECIPE_CAPTURE')
                        self.observations[sequence] = (raw,response,S.encoded(reply))
        except BaseException as error:
            primary = error
            self.closed = True
        finally:
            if primary is not None:
                # Includes a launch retained in OWNED before start_exec raised.
                for item in ([self.item] if self.item is not None else S.OWNED[start:]):
                    primary = readonly_close(item, until, primary)
        if primary is not None:
            raise primary
        if reply['reason'] is not None:
            raise S.Failure(reply['reason'])
        return response

    def info(self, address, deadline_ns):
        return S.parsed(self.request(address, {'operation':'abci_info'}, deadline_ns=deadline_ns, info=True), MAX_RECORD)

    def close(self, until_ns):
        # Closing an unused instance is terminal; no later request can start work.
        if self.closed:
            return
        self.closed = True
        if self.item is None:
            return
        primary = None
        try:
            with S.deadline_scope(until_ns):
                S.owned_identity(self.item, True)
                self.item['line'].send({'op':'stop'})
                need(self.item['line'].receive(S.remaining(2)) == {'schema':'cec-formed-readonly-stopped-v1'},
                     'F01_READONLY_STOP')
        except BaseException as error:
            primary = error
        primary = readonly_close(self.item, until_ns, primary)
        if primary is not None:
            raise primary


def readonly_child(path, expected, authority):
    need(type(authority) is S.FormedClientAuthority, 'F01_READONLY_TYPED_AUTHORITY')
    own = S.formed_client_authority(authority)
    need(path.parent == S.DIRECTORY and re.fullmatch(r'formed-readonly-[0-9]{5}\.json',path.name), 'F01_READONLY_PATH')
    raw = S.read(path,2048)
    need(digest(expected) and S.sha(raw) == expected, 'F01_READONLY_INPUT_PIN')
    value = S.parsed(raw,2048)
    fields(value,'schema sequence runtime_plan_sha256 input_sha256 deadline_ns created_ns address body info parent namespace')
    need(value['schema'] == 'cec-formed-readonly-request-v1'
         and integer(value['sequence'],0,MAX_CONTROL_CALLS+MAX_ARTIFACT_CALLS-1)
         and path.name == f"formed-readonly-{value['sequence']:05}.json"
         and value['runtime_plan_sha256'] == S.PLAN['plan_sha256']
         and value['input_sha256'] == S.PLAN['input_sha256'], 'F01_READONLY_CONTEXT')
    parent = S.process(os.getppid())
    need(value['parent'] == {k:parent[k] for k in ('pid','start_ticks')}
         and parent['state'] not in ('Z','X') and value['namespace'] == own['namespace'], 'F01_READONLY_PARENT')
    artifact,maximum = readonly_operation(value['body'],value['info'])
    need(value['address'] in [r['abci' if value['info'] else 'api'] for r in S.PLAN['routes']['roster']], 'F01_READONLY_ENDPOINT')
    started = S.now_ns()
    need(integer(value['created_ns'],1) and value['created_ns'] <= started
         and integer(value['deadline_ns'],1) and started < value['deadline_ns']
         and value['deadline_ns']-value['created_ns'] <= (30 if maximum == READONLY_RESPONSE_MAX else 2)*NS,
         'F01_READONLY_REQUEST_TIME')
    with S.deadline_scope(value['deadline_ns']-150_000_000):
        result,reason = b'',None
        try:
            until = (value['deadline_ns']-150_000_000)/NS
            result = S.encoded(S.formed_request_info(value['address'],until,authority=authority),MAX_RECORD) if value['info'] else S.formed_request(value['address'],value['body'],until,authority=authority)
        except (S.Failure,OSError) as error:
            reason = S.transient_info(error) if value['info'] else S.transient_api(error)
            if reason not in READONLY_REASONS:
                raise
        S.formed_client_authority(authority)
        S.new_file(S.DIRECTORY/f"formed-readonly-{value['sequence']:05}.response",result,maximum=maximum)
        child = S.process(os.getpid())
        reply = {'schema':'cec-formed-readonly-response-v1','sequence':value['sequence'],'input_sha256':expected,
            'bytes':len(result),'sha256':S.sha(result),'reason':reason,'started_ns':started,'finished_ns':S.now_ns(),
            'child':{k:child[k] for k in ('pid','start_ticks')},'authority_sha256':authority._sha}
        return reply, artifact


def readonly_server(authority):
    S.formed_client_authority(authority)
    channel = S.Line(0,1)
    child = S.process(os.getpid())
    channel.send({'schema':'cec-formed-readonly-ready-v1','child':{k:child[k] for k in ('pid','start_ticks')},
                  'authority_sha256':authority._sha})
    total,artifacts,controls = 0,0,0
    for sequence in range(MAX_CONTROL_CALLS+MAX_ARTIFACT_CALLS+1):
        request = channel.receive(S.remaining(1000))
        S.formed_client_authority(authority)
        if request == {'op':'stop'}:
            channel.send({'schema':'cec-formed-readonly-stopped-v1'})
            return
        fields(request,'op path sha256 deadline_ns')
        path = S.DIRECTORY/f'formed-readonly-{sequence:05}.json'
        need(request['op'] == 'request' and request['path'] == str(path) and digest(request['sha256']), 'F01_READONLY_SEQUENCE')
        raw = S.read(path,2048)
        need(S.sha(raw) == request['sha256'], 'F01_READONLY_INPUT_PIN')
        value = S.parsed(raw,2048)
        need(type(value.get('sequence')) is int and value['sequence'] == sequence
             and value.get('deadline_ns') == request['deadline_ns'], 'F01_READONLY_REQUEST_JOIN')
        artifact,maximum = readonly_operation(value.get('body'),value.get('info'))
        need((artifacts < MAX_ARTIFACT_CALLS if artifact else controls < MAX_CONTROL_CALLS)
             and total+maximum <= MAX_CONTROL_BYTES, 'F01_READONLY_BOUND')
        artifacts += int(artifact)
        controls += int(not artifact)
        reply,_ = readonly_child(path,request['sha256'],authority)
        total += reply['bytes']
        channel.send(reply)
    raise Failure('F01_READONLY_CALL_BOUND')


class NativeCoordinator:
    """Fixed F01 schedule, retained processes and genuine offline oracles.

    No injected transport/oracle/stage callbacks. Every observation is obtained
    through the one typed retained client, and every oracle is an actual helper.
    Export and wallet secret scanning remain separate offline acceptance gates.
    """
    def __init__(self, freeze, phases, holders, descriptors):
        qualification_required(freeze)
        need(type(phases) is FormedPhases and phases.state == 'fresh'
             and freeze['schema'].endswith('-v3'), 'F01_COORDINATOR_AUTHORITY')
        self.freeze, self.phases = freeze_shape(freeze), phases
        self.holders,self.descriptors = holders,descriptors
        self.fixture = FixtureStages(freeze,phases)
        self.recipe = FormationRecipe(freeze,phases)
        self.run = self.fixture.run
        self.items,self.forwarders,self.client = [],{},None
        self.used,self.failed,self.stopped = set(),False,False
        self.history,self.history_bytes,self.history_staged_bytes = {},0,0
        self.stages = {}
        self.arm,self.times = None,None
        self.fixture.coordinator = self

    def check(self, *, live=True):
        need(not self.failed, 'F01_COORDINATOR_TERMINAL')
        self.fixture.check()
        need(self.phases is self.fixture.phases and self.freeze == self.fixture.freeze,
             'F01_COORDINATOR_CONTEXT')
        if live and self.items:
            S.daemons_live(self.run,self.items)
            self.ledger.assert_live([(i['record']['pid'],i['record']['start_ticks']) for i in self.items])

    @contextlib.contextmanager
    def stage(self, name, until):
        need(not self.failed and name not in self.used, 'F01_COORDINATOR_ONCE')
        self.used.add(name)
        try:
            former_new_file(S,S.DIRECTORY/('formed-stage-'+name+'-attempt.json'),encoded({
                'schema':'cec-formed-native-stage-attempt-v1','stage':name,
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],
                'deadline_ns':until,'consumed_ns':S.now_ns()}))
            need(integer(until,1) and S.now_ns() < until <= S.PLAN['work_deadline_ns'],
                 'F01_COORDINATOR_STAGE_DEADLINE')
            self.check(live=False)
            with S.deadline_scope(until):
                yield
                need(S.now_ns() < until, 'F01_COORDINATOR_STAGE_DEADLINE')
                self.check(live=False)
            former_new_file(S,S.DIRECTORY/('formed-stage-'+name+'-complete.json'),encoded({
                'schema':'cec-formed-native-stage-complete-v1','stage':name,
                'runtime_plan_sha256':self.freeze['runtime_plan_sha256'],
                'deadline_ns':until,'finished_ns':S.now_ns()}))
        except BaseException:
            self.failed = True
            raise

    def wait(self, target, until, *, live=True):
        need(integer(target,1) and target < until, 'F01_COORDINATOR_WAIT')
        while S.now_ns() < target:
            self.check(live=live)
            need(S.now_ns() < until, 'F01_COORDINATOR_WAIT_DEADLINE')
            time.sleep(min(.05,max(0,(target-S.now_ns())/NS)))
        need(S.now_ns() < until, 'F01_COORDINATOR_WAIT_DEADLINE')

    def query(self, role, body, until):
        need(role in ROLES and type(self.client) is ReadOnlyClient, 'F01_COORDINATOR_CLIENT')
        self.phases.active.assert_held(self.run)
        raw = self.client.request(self.endpoints[role]['api'],body,deadline_ns=until)
        if body.get('operation') == 'get_checkpoint':
            return S.mod('lab').checkpoints.decode_frame(raw,body),raw
        value = S.parsed(raw,READONLY_RESPONSE_MAX)
        fields(value,'ok code data')
        need(type(value['ok']) is bool, 'F01_COORDINATOR_RESPONSE')
        return value,raw

    def data(self, role, body, until):
        value,raw = self.query(role,body,until)
        if body.get('operation') == 'get_checkpoint':
            return value.require_page().checkpoints[0],raw
        need(value['ok'] is True and value['code'] is None and type(value['data']) is dict,
             'F01_COORDINATOR_RESPONSE')
        return value['data'],raw

    def health(self, until, *, ready=True, allow_backlog=False):
        rows = {}
        for role in ROLES:
            value,_ = self.data(role,{'operation':'get_health'},until)
            good = S.health_context(value,self.run.manifest,S.PLAN['input']['profile_identity'])
            need(type(value.get('reserve_count')) is int and value['reserve_count'] == 1
                 and integer(value.get('backlog'),0,2**32) and (allow_backlog or value['backlog'] == 0)
                 and value['signing_halted'] is False and integer(value['height'],0,4096),
                 'F01_COORDINATOR_HEALTH')
            need(not ready or good, 'F01_COORDINATOR_NOT_READY')
            rows[role] = value
        return rows

    def await_stall(self, index, until):
        # Queue admission is not completion of the asynchronous collector.
        # Retain each fresh read; never resubmit U or reuse a previous phase.
        need(integer(index,0,3), 'F01_COORDINATOR_U_INDEX')
        origin = S.now_ns()
        for round_no in range(10):
            self.wait(origin+round_no*NS,until)
            self.check()
            health = self.health(until,allow_backlog=True)
            status,_ = self.data(ROLES[index],{'operation':'get_payment_status',
                'tx_id_hex':self.fixture.seed['conflicting_tx_id_hex']},until)
            fields(status,'tx_id_hex status receipt_b64 checkpoint_height last_error')
            need(status['tx_id_hex'] == self.fixture.seed['conflicting_tx_id_hex']
                 and status['status'] in ('UNKNOWN','PENDING_UNKNOWN') and status['receipt_b64'] is None
                 and status['checkpoint_height'] is None and status['last_error'] in (None,'UNAVAILABLE'),
                 'F01_COORDINATOR_U_BECAME_FINAL')
            observed = S.now_ns()
            rows = {r:{'health':h,'status':status if r == ROLES[index] else None,'observed_ns':observed}
                    for r,h in health.items()}
            former_new_file(S,S.DIRECTORY/f'formed-u-{index}-poll-{round_no:02}.json',encoded(rows))
            if status['last_error'] == 'UNAVAILABLE' and all(h['backlog'] == 0 for h in health.values()):
                live_stall(rows[ROLES[index]],ROLES[index],self.fixture.seed['conflicting_tx_id_hex'],
                    self.freeze['config_hash_hex'],self.freeze['profile_id_hex'])
                return rows
        raise Failure('F01_COORDINATOR_U_STALL_POLL_BOUND')

    def ready(self):
        origin,until = S.now_ns(),self.times['ready']
        rows = []
        for index in range(40):
            self.wait(origin+index*NS,until)
            try:
                health = self.health(until,ready=False)
                good = all(h['ready'] and h['height'] >= 2 for h in health.values())
                rows.append({'round':index,'observed_ns':S.now_ns(),'health':health})
                if good:
                    S.new_file(S.DIRECTORY/'formed-readiness.json',encoded(rows))
                    return health
            except S.Failure as error:
                need(str(error) in READONLY_REASONS, 'F01_COORDINATOR_READINESS_FATAL')
                rows.append({'round':index,'observed_ns':S.now_ns(),'reason':str(error)})
            finally:
                primary = sys.exc_info()[1]
                if not rows or rows[-1]['round'] != index:
                    rows.append({'round':index,'observed_ns':S.now_ns(),'reason':'READINESS_REJECTED'})
                try:S.save(f'formed-readiness-round-{index:02}.json',rows[-1])
                except BaseException as error:
                    if primary is None:raise
                    secondary(primary,error)
        raise Failure('F01_COORDINATOR_READINESS_BOUND')

    def pre_engine(self):
        probes = []
        until = min(self.times['ready'],S.now_ns()+S.PROBE_SECONDS*NS)
        for role in ROLES:
            item = S.start_probe(role,self.holders[role],self.net_fds[role],self.user_fd)
            probes.append((role,item))
            need(item['line'].receive(S.remaining(10)) == {'status':'PROBE_READY','role':role,
                 'namespace':self.holders[role]['namespace']}, 'F01_COORDINATOR_PROBE_READY')
            S.save('probe-holder-'+role+'-before-go.json',S.probe_holder(role,self.holders[role],self.net_fds[role],self.user_fd))
            item['line'].send({'op':'go'})
        for role,item in probes:
            value = item['line'].receive(max(.001,(until-S.now_ns())/NS))
            need(value.get('status') == 'ABCI_LISTENING' and value.get('role') == role
                 and value.get('namespace') == self.holders[role]['namespace']
                 and value.get('endpoint') == self.endpoints[role]['abci']
                 and integer(value.get('attempts'),1,750), 'F01_COORDINATOR_PROBE_RESULT')
            S.save('probe-holder-'+role+'-after-result.json',S.probe_holder(role,self.holders[role],self.net_fds[role],self.user_fd))
            item['line'].send({'op':'stop'})
            need(S.reap(item,min(until/NS,time.monotonic()+S.remaining(3))) == 0, 'F01_COORDINATOR_PROBE_EXIT')
        S.fresh_node_heads(self.run,self.items,info_transport=self.client.info)
        for role in ROLES:
            S.save('probe-holder-'+role+'-before-engines.json',S.probe_holder(role,self.holders[role],self.net_fds[role],self.user_fd))

    def parent(self):
        row = S.process(os.getpid());image = os.stat('/proc/self/exe')
        python = S.PLAN['input']['tool_images']['python']
        return {'pid':row['pid'],'start_ticks':row['start_ticks'],
            'argv_sha256':sha(S.mod('exec').small('/proc/self/cmdline',MAX_RECORD)),
            'source_path':str(SELF),'source_sha256':self.freeze['controller_sha256'],
            'image':{**python,'device':image.st_dev,'inode':image.st_ino}}

    def action_plan(self):
        f = self.formation;root = self.recipe.root
        need(type(f) is RetainedFormation and f.complete is not None and f.seal is self.recipe
             and f.result['publish_signers'] == self.recipe.signers, 'F01_COORDINATOR_FORMATION')
        ledger = root/'ledger';ledger.mkdir(mode=0o700)
        S.new_file(ledger/'lease',b'',0o600)
        ledger_fd = os.open(ledger,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.fsync(ledger_fd)
        finally:os.close(ledger_fd)
        for name,raw in (('u.bin',S.read(self.fixture.directory/'exact-conflicting-payment.bin',65536)),):
            former_new_file(S,root/name,raw)
        d,l,k = root.stat(),ledger.stat(),(ledger/'lease').stat()
        plan = {key:self.freeze[key] for key in ('run_id','manifest_sha256','config_hash_hex',
            'profile_id_hex','genesis_sha256','runtime_plan_sha256','client_sha256')}
        plan.update(schema='cec-formed-withholding-client-plan-v2',
            interpreter_sha256=S.PLAN['input']['tool_images']['python']['sha256'],
            directory={'path':str(root),'device':d.st_dev,'inode':d.st_ino,
                'ledger_device':l.st_dev,'ledger_inode':l.st_ino,'lease_device':k.st_dev,'lease_inode':k.st_ino},
            parent=f.parent,namespace=self.holders['client']['namespace'],host_namespace=S.PLAN['host_namespaces'],
            clock={k:S.PLAN['clock'][k] for k in ('boot_id','time_namespace')},
            cgroup=S.PLAN['resources']['cgroup'],arm_ns=self.arm,
            work_deadline_ns=S.PLAN['work_deadline_ns'],
            roster=[{k:self.endpoints[r][k] for k in ('operator_id','api','native_rpc')} for r in ROLES],
            t={k:f.result[k] for k in ('tx_id_hex','payment_sha256')},
            u={'tx_id_hex':self.fixture.seed['conflicting_tx_id_hex'],'payment_sha256':self.fixture.seed['conflicting_payment_sha256']},
            formation={**{k:f.complete[k] for k in ('job_sha256','result_sha256','receipt_sha256')},
                'completion_sha256':sha(encoded(f.complete)),'helper_sha256':self.freeze['former_image']['sha256'],
                'observer_sha256':f.job['observer']['sha256'],'rc_sha256':f.job['rc_sha256'],
                'vote_sha256':[r['sha256'] for r in f.job['publish_votes']],
                'publish_signers':list(self.recipe.signers),'tracer':self.freeze['tracer_image']})
        source = Path(S.DIRECTORY/'source/cec-formed-withholding-client.py')
        raw = captured(source,self.freeze['client_sha256'])
        C = types.ModuleType('formed_native_fixed_client');C.__file__ = str(source)
        exec(compile(raw,str(source),'exec'),C.__dict__)
        C.plan_shape(plan)  # Requires separately reviewed v2 client; v1 fails closed.
        former_new_file(S,root/'plan.json',encoded(plan))
        return RetainedActions(S,C,self.freeze,root,plan,sha(encoded(plan)),self.holders['client'],
                               self.net_fds['client'],self.user_fd,f)

    def live_artifacts(self, name, until):
        directory = self.fixture.directory/name;directory.mkdir(mode=0o700)
        seed = self.fixture.seed;absences = {}
        for role in ROLES:
            for kind in ('payment','reservation_certificate','publish_vote'):
                body = {'operation':'get_artifact','tx_id_hex':seed['tx_id_hex'],'kind':kind}
                value,_ = self.query(role,body,until)
                raw = coordinator_artifact(value,body)
                expected = self.recipe.staged[f'api-{role}-{kind}.bin']
                need(raw == expected, 'F01_COORDINATOR_LIVE_ARTIFACT_CHANGED')
                former_new_file(S,directory/f'api-{role}-{kind}.bin',raw)
            for key,tx in (('t',seed['tx_id_hex']),('u',seed['conflicting_tx_id_hex'])):
                body = {'operation':'get_artifact','tx_id_hex':tx,'kind':'receipt'}
                value,raw = self.query(role,body,until);absence(value)
                former_new_file(S,directory/f'api-{role}-{key}-receipt-query.json',encoded(body))
                former_new_file(S,directory/f'api-{role}-{key}-receipt-response.json',raw)
                absences[role+'-'+key] = value
        return absences

    def cache_checkpoint(self, role, height, until):
        cache = self.history.setdefault(role,{})
        need(integer(height,1,4096), 'F01_COORDINATOR_CHECKPOINT')
        if height not in cache:
            value,_ = self.data(role,{'operation':'get_checkpoint','height':height},until)
            need(value.height == height,'F01_COORDINATOR_CHECKPOINT')
            block,commit=value.block,value.commit
            need(len(block)<=16*1024**2 and len(commit)<=4*1024**2,'F01_COORDINATOR_CHECKPOINT_BOUND')
            self.history_bytes += len(block)+len(commit)
            need(self.history_bytes <= 256*1024**2, 'F01_COORDINATOR_HISTORY_BOUND')
            cache[height] = (block,commit,value.replay)
        return cache[height]

    def capture_live_tail(self, until):
        self.check()
        heights = {r:h['height'] for r,h in self.health(until).items()}
        first = self.client.sequence
        for role in ROLES:
            for height in range(1,heights[role]+1):self.cache_checkpoint(role,height,until)
        self.check()
        row = {'schema':'cec-formed-live-tail-capture-v1','heights':heights,
            'first_sequence':first,'last_sequence_exclusive':self.client.sequence,'observed_ns':S.now_ns(),
            'scope':'Captured while engines live. Final stopped heights must independently fit this retained prefix.'}
        former_new_file(S,S.DIRECTORY/'formed-live-tail-capture.json',encoded(row))
        self.stages['live-tail'] = row

    def history_prefix(self, scope, heights, until):
        need(scope in ('signed-empty-history','signed-history','stopped-history')
             and set(heights) == set(ROLES) and all(integer(h,1,4096) for h in heights.values()),
             'F01_COORDINATOR_HISTORY_SCOPE')
        if scope == 'stopped-history':
            need(all(all(h in self.history.get(role,{}) for h in range(1,heights[role]+1)) for role in ROLES),
                 'F01_STOPPED_TAIL_NOT_RETAINED')
        directory = self.fixture.directory/scope;directory.mkdir(mode=0o700)
        rows = {}
        for role in ROLES:
            dest = directory/role;dest.mkdir(mode=0o700)
            cache = self.history.setdefault(role,{})
            for height in range(1,heights[role]+1):
                if scope == 'stopped-history':
                    block,commit,replay = cache[height]  # Never RPC a reaped engine.
                else:
                    block,commit,replay = self.cache_checkpoint(role,height,until)
                self.history_staged_bytes += len(block)+len(commit)
                need(self.history_staged_bytes <= 768*1024**2, 'F01_COORDINATOR_HISTORY_COPY_BOUND')
                former_new_file(S,dest/f'block-{height}.json',block)
                former_new_file(S,dest/f'commit-{height}.json',commit)
                need(S.now_ns() < until, 'F01_COORDINATOR_HISTORY_DEADLINE')
            rows[role] = replay
        self.stages[scope] = {'heights':dict(heights),'replay':{role:{
            'state_hash_hex':r.state_hash.hex(),'root_hex':r.root.hex(),'tree_size':r.tree_size,
            'engine_block_hash_hex':r.engine_block_hash.hex()} for role,r in rows.items()}}
        return rows

    def receive(self, until):
        run = self.run;path = run.path/'wallet-configs/bob.json'
        original = S.read(path,MAX_RECORD)
        need(sha(original) == run.manifest['immutable_files_sha256']['wallet-configs/bob.json'],
             'F01_COORDINATOR_WALLET_CONFIG_PIN')
        config = S.parsed(original,MAX_RECORD)
        fields(config,'schema wallet_dir keyring_dir api_address engine_genesis_file expected_engine_sha256 '
            'expected_config_hash native_observer crypto_profile crypto_lock verification_key cargo_lock history_cache proof_threads')
        need(config['schema'] == 'cec-wallet-cli-v1' and config['wallet_dir'] == str(run.path/'wallets/bob')
             and config['keyring_dir'] == str(run.path/'keyrings/bob')
             and config['history_cache'] == str(run.path/'public-history/bob')
             and config['api_address'] == self.endpoints['v000']['api']
             and config['expected_config_hash'] == self.freeze['config_hash_hex']
             and integer(config['proof_threads'],1,12)
             and config['proof_threads'] == run.manifest['resources']['proof_workers'],
             'F01_COORDINATOR_WALLET_CONFIG')
        request = self.fixture.directory/'formed-payment-request.json'
        raw = S.read(request,1024)
        need(sha(raw) == self.fixture.seed['payment_request_sha256'], 'F01_COORDINATOR_WALLET_REQUEST')
        value = S.parsed(raw,1024);fields(value,'address amount')
        need(type(value['amount']) is int and value['amount'] == 40 and type(value['address']) is str
             and value['address'].startswith('cec0:') and len(value['address']) <= 512,
             'F01_COORDINATOR_WALLET_REQUEST')
        target = S.DIRECTORY/'formed-recipient-config.json'
        config = {**config,'api_address':self.endpoints['v002']['api']}
        former_new_file(S,target,encoded(config))
        pin = run.manifest['binaries']['wallet']['sha256']
        need(pin == S.PLAN['input']['binary_sha256']['wallet'], 'F01_COORDINATOR_WALLET_IMAGE')
        argv = [run.binary('wallet'),'receive','--config',str(target),'--tx-id',self.fixture.seed['tx_id_hex'],
                '--request',str(request)]
        self.client.check();self.phases.active.assert_held(run)
        item = S.start_exec('formed-recipient',self.net_fds['client'],self.user_fd,argv,pin,
                            workers=run.manifest['resources']['proof_workers'])
        need(S.reap(item,until/NS) == 0 and os.fstat(item['stderr'].fileno()).st_size == 0,
             'F01_COORDINATOR_WALLET_EXIT')
        terminal_identity(item,os.getpid(),argv)
        result_raw = S.read_output(item,MAX_RECORD);result = S.parsed(result_raw,MAX_RECORD)
        fields(result,'tx_id_hex state receipt_independently_verified checkpoint_height_verified')
        need(result['tx_id_hex'] == self.fixture.seed['tx_id_hex'] and result['state'] == 'CHECKPOINTED'
             and result['receipt_independently_verified'] is True
             and integer(result['checkpoint_height_verified'],self.inclusion['checkpoint_height'],4096),
             'F01_COORDINATOR_RECIPIENT_WITNESS')
        need(S.read(path,MAX_RECORD) == original and S.read(target,MAX_RECORD) == encoded(config)
             and S.read(request,1024) == raw, 'F01_COORDINATOR_RECIPIENT_INPUT_CHANGED')
        former_new_file(S,S.DIRECTORY/'formed-recipient-result.json',result_raw)
        return {'result':result,'result_sha256':sha(result_raw),'config_sha256':sha(encoded(config)),
                'request_sha256':sha(raw),'child':{k:item['record'][k] for k in ('pid','start_ticks')}}

    def replay_four(self, until):
        self.check();self.replay_commands = {}
        expected = None
        for role in ROLES:
            self.check()
            argv = [self.run.binary('generator'),'__replay',str(self.run.path),
                str(self.fixture.directory/'signed-history'/role),str(self.inclusion['signed_height'])]
            raw,item = S.command('formed-full-replay-'+role,argv,
                self.run.manifest['binaries']['generator']['sha256'],
                min(120,max(1,int((until-S.now_ns())/NS))),maximum=MAX_RECORD,
                workers=self.run.manifest['resources']['proof_workers'])
            pair = terminal_identity(item,os.getpid(),argv)
            need(any(item is retained for retained in S.OWNED), 'F01_COORDINATOR_REPLAY_OWNER')
            value = S.parsed(raw,MAX_RECORD)
            coordinator_replay(value,self.inclusion,self.history[role][self.inclusion['signed_height']][2],
                               self.freeze['genesis_sha256'])
            need(expected is None or encoded(value) == encoded(expected), 'F01_COORDINATOR_FOUR_REPLAY_DISAGREEMENT')
            expected = value
            former_new_file(S,S.DIRECTORY/('formed-signed-replay-'+role+'.json'),raw)
            self.replay_commands[role] = {'item':item,'argv':argv,'raw':raw}
        self.check()
        return {'verified':expected,'commands':{role:{'argv':row['argv'],'result_sha256':sha(row['raw']),
            'child':{k:row['item']['record'][k] for k in ('pid','start_ticks')}}
            for role,row in self.replay_commands.items()}}

    def stop_group(self, kind, until):
        need(kind in ('engine','node'), 'F01_COORDINATOR_STOP_KIND')
        S.persisted_owned(self.run,self.items)
        group = [i for i in self.items if i['native_record']['kind'] == kind]
        need(len(group) == 4, 'F01_COORDINATOR_STOP_CENSUS')
        engines = [i for i in self.items if i['native_record']['kind'] == 'engine']
        if kind == 'node':
            for item in engines:native_terminal(item)
        for item in group:
            S.owned_identity(item,True)
            need(not S.exit_observed(item), 'F01_COORDINATOR_EARLY_NATIVE_EXIT')
        for item in group:S.send_signal(item,int(signal.SIGTERM))
        for item in group:
            need(S.reap(item,until/NS) == 0, 'F01_COORDINATOR_NATIVE_EXIT')
            native_terminal(item)
            item['native_record'].update(terminal='EXIT_OBSERVED',exit_code=0)
        self.run.save_processes([i['native_record'] for i in self.items])
        if kind == 'node' and engines:
            # The lab guard mutates the retained engine record. Capture it only
            # after both groups stop, then persist before another ownership
            # comparison. Retain partial observations if a guard check fails.
            primary = None
            try:
                for item in engines:self.run.guard_stopped(item['native_record'])
            except BaseException as error:
                primary = error
                raise
            finally:
                try:self.run.save_processes([i['native_record'] for i in self.items])
                except BaseException as error:
                    if primary is None:raise
                    secondary(primary,error)

    def fixture_inputs(self, action, height, receipt_sha):
        need(action in ('verify-inclusion','inspect-stopped') and self.fixture.coordinator is self
             and integer(height,1,4096) and hasattr(self,'formation')
             and receipt_sha == self.formation.complete['receipt_sha256']
             and self.ledger.rows.get('released',{}).get('status') == 'CHECKTX_ADMITTED_ONLY',
             'F01_COORDINATOR_FIXTURE_JOIN')
        # Bind actual retained helper commands and files, never a passed-in PASS.
        for key in ('seed','verify-live-baseline','verify-empty-prefixes'):
            row = self.fixture.completed[key]
            terminal_identity(row['item'],os.getpid(),row['argv'])
            need(any(row['item'] is item for item in S.OWNED), 'F01_COORDINATOR_HELPER_OWNER')
            job = S.parsed(row['job'],MAX_RECORD);record = S.parsed(row['record'],MAX_RECORD)
            need(record['input_sha256'] == sha(row['job']) and record['result_sha256'] == sha(row['result'])
                 and record['image_sha256'] == self.freeze['fixture_image']['sha256']
                 and row['argv'] == [self.freeze['fixture_image']['path'],'--input',
                    str(self.fixture.directory/(key+'-job.json')),'--input-sha256',sha(row['job'])]
                 and S.read(Path(job['output']),1024**2) == row['result']
                 and S.read(self.fixture.directory/(key+'-job.json'),MAX_RECORD) == row['job']
                 and S.read(self.fixture.directory/(key+'-command.json'),MAX_RECORD) == row['record'],
                 'F01_COORDINATOR_HELPER_CAPTURE')
        need(S.read(self.fixture.directory/'formed-receipt.bin',65536)
             == S.read(self.recipe.root/'receipt.bin',65536)
             and sha(S.read(self.fixture.directory/'formed-receipt.bin',65536)) == receipt_sha,
             'F01_COORDINATOR_FIXTURE_RECEIPT')
        for name,raw in self.recipe.staged.items():
            need(S.read(self.fixture.directory/'baseline'/name,MAX_RECORD) == raw,
                 'F01_COORDINATOR_BASELINE_CHANGED')
        scopes = ['signed-history']+(['stopped-history'] if action == 'inspect-stopped' else [])
        for scope in scopes:
            wanted = self.stages[scope]['heights']
            need(scope != 'signed-history' or set(wanted.values()) == {height},
                 'F01_COORDINATOR_SIGNED_HEIGHT')
            for role in ROLES:
                directory = self.fixture.directory/scope/role
                names = {f'{kind}-{h}.json' for h in range(1,wanted[role]+1) for kind in ('block','commit')}
                need(set(os.listdir(directory)) == names, 'F01_COORDINATOR_HISTORY_CENSUS')
                for h in range(1,wanted[role]+1):
                    block,commit,_ = self.history[role][h]
                    need(S.read(directory/f'block-{h}.json',16*1024**2) == block
                         and S.read(directory/f'commit-{h}.json',4*1024**2) == commit,
                         'F01_COORDINATOR_HISTORY_CHANGED')
        if action == 'inspect-stopped':
            need(set(getattr(self,'replay_commands',{})) == set(ROLES), 'F01_COORDINATOR_FOUR_REPLAY_REQUIRED')
            for role, replay in self.replay_commands.items():
                terminal_identity(replay['item'],os.getpid(),replay['argv'])
                need(any(replay['item'] is item for item in S.OWNED)
                     and S.read(S.DIRECTORY/('formed-signed-replay-'+role+'.json'),MAX_RECORD) == replay['raw'],
                     'F01_COORDINATOR_REPLAY_CHANGED')
                coordinator_replay(S.parsed(replay['raw'],MAX_RECORD),self.inclusion,
                    self.history[role][height][2],self.freeze['genesis_sha256'])
            need(self.stopped and self.client.closed and len(self.items) == 8,
                 'F01_COORDINATOR_INSPECT_TERMINALS')
            for item in self.items:native_terminal(item)
            row = self.fixture.completed['verify-inclusion']
            terminal_identity(row['item'],os.getpid(),row['argv'])
            need(S.read(Path(S.parsed(row['job'],MAX_RECORD)['output']),1024**2) == row['result']
                 and S.parsed(row['result'],1024**2) == self.inclusion,
                 'F01_COORDINATOR_INCLUSION_CHANGED')

    def fixture_result(self, value, job):
        self.fixture_inputs(job['action'],job['signed_height'],job['receipt_sha256'])
        if job['action'] == 'verify-inclusion':
            fields(value,'schema action status run_id manifest_sha256 config_hash_hex pre_state_sha256 '
                'receipt_sha256 signed_height root_hex tree_size checkpoint_height checkpoint_index '
                't_entries u_entries validators')
            need(value['pre_state_sha256'] == self.fixture.seed['pre_state_sha256']
                 and value['receipt_sha256'] == job['receipt_sha256']
                 and type(value['signed_height']) is int and value['signed_height'] == job['signed_height']
                 and digest(value['root_hex']) and type(value['tree_size']) is int and value['tree_size'] == 4
                 and integer(value['checkpoint_height'],1,value['signed_height'])
                 and type(value['checkpoint_index']) is int and value['checkpoint_index'] == 0
                 and type(value['t_entries']) is int and value['t_entries'] == 1
                 and type(value['u_entries']) is int and value['u_entries'] == 0,
                 'F01_COORDINATOR_INCLUSION_RESULT')
            prefix_rows(value['validators'],value['signed_height'],inclusion=True)
            for row in value['validators']:
                replay = self.history[row['operator']][value['signed_height']][2]
                need(row['checkpoint_height'] == value['checkpoint_height']
                     and row['checkpoint_index'] == value['checkpoint_index']
                     and row['state_hash_hex'] == replay.state_hash.hex()
                     and row['native_tip_hex'] == replay.engine_block_hash.hex()
                     and value['root_hex'] == replay.root.hex() and value['tree_size'] == replay.tree_size,
                     'F01_COORDINATOR_INCLUSION_REPLAY')
        else:
            seed = self.fixture.seed
            raw = S.read(self.fixture.directory/'pre-state.json',1024**2)
            need(sha(raw) == seed['pre_state_sha256'], 'F01_COORDINATOR_PRE_STATE')
            pre = S.parsed(raw,1024**2)
            need(type(pre.get('members')) is list and [r['operator'] for r in pre['members']] == list(ROLES),
                 'F01_COORDINATOR_PRE_MEMBERS')
            expected = {**seed,'receipt_sha256':job['receipt_sha256'],'u_tx_id_hex':seed['conflicting_tx_id_hex'],
                'validators':{r['operator']:{
                    'reserve_history_sha256':sha(json.dumps(r['reserve_history'],sort_keys=True,separators=(',',':')).encode()),
                    'reserve_vote_sha256':sha(bytes.fromhex(r['reserve_vote_hex'])),
                    'publish_vote_sha256':sha(self.recipe.staged['api-'+r['operator']+'-publish_vote.bin'])}
                    for r in pre['members']}}
            inspected(value,self.freeze,expected,{'height':self.inclusion['signed_height'],
                'root_hex':self.inclusion['root_hex'],'tree_size':self.inclusion['tree_size']})
            need({r['operator']:r['height'] for r in value['validators']}
                 == self.stages['stopped-history']['heights'], 'F01_COORDINATOR_ACTUAL_STOPPED_HEIGHTS')

    def execute(self):
        with self.stage('seed',min(S.PLAN['work_deadline_ns'],S.now_ns()+120*NS)):
            S.fresh_run(self.run);self.phases.create_marker(self.run)
            self.stages['seed'] = self.fixture.invoke('seed',S.CALL_DEADLINE_NS)[2]
            self.run = self.fixture.run
        self.net_fds,self.user_fd = topology(self.holders,self.descriptors)
        before = {r:S.call(h,'snapshot',S.remaining(15))['snapshot'] for r,h in self.holders.items()}
        self.forwarders = S.forwarders_start(before,self.net_fds,self.user_fd)
        self.arm = self.recipe.arm(self.fixture);self.times = schedule(self.arm)
        self.ledger = OracleLedger(self.freeze,self.arm)
        self.endpoints = {r['operator_id']:r for r in S.PLAN['routes']['roster']}
        self.client = ReadOnlyClient(self.phases,self.holders['client'],self.net_fds['client'],self.user_fd)
        with self.stage('startup',self.times['ready']):
            for op in self.run.manifest['validators']:
                S.start_daemon(self.run,op,'node',self.net_fds[op['operator_id']],self.user_fd,self.items)
            self.pre_engine()
            for op in self.run.manifest['validators']:
                S.start_daemon(self.run,op,'engine',self.net_fds[op['operator_id']],self.user_fd,self.items)
            self.stages['ready'] = self.ready()
            requests = self.recipe.begin_live(self.client)
            for address,body in requests[:4]:self.client.request(address,body,deadline_ns=self.times['ready'])
        with self.stage('baseline',self.times['artifacts']):
            for address,body in requests[4:]:self.client.request(address,body,deadline_ns=self.times['artifacts'])
            self.recipe.stage_baseline()
            self.fixture.invoke('verify-live',self.times['artifacts'],observation='baseline')
            self.recipe.seal(self.parent())
        with self.stage('formation',self.times['formed']):
            self.formation = self.recipe.formation(self.parent());self.formation.invoke()
            receipt = S.read(self.recipe.root/'receipt.bin',65536)
            former_new_file(S,self.fixture.directory/'formed-receipt.bin',receipt)
        self.ledger.formed(self.formation.complete,self.formation.result,sha(receipt),
            {r:h['height'] for r,h in self.health(self.times['u-0']).items()},S.now_ns(),
            result_raw=S.read(self.recipe.root/'former-result.json',MAX_RECORD))
        self.actions = self.action_plan()
        for index,step in enumerate(STEPS[:4]):
            until = self.times[step]+24*NS
            self.wait(self.times[step],self.times[step]+NS)
            with self.stage(step,until):
                self.check();admission = self.actions.invoke(step)
                observations = self.await_stall(index,until)
                absences = self.live_artifacts(step,until)
                self.fixture.invoke('verify-live',until,observation=step)
                self.ledger.u_observed(index,admission,observations,absences,S.now_ns())
        with self.stage('empty-prefix',self.times['pre_release']):
            self.live_artifacts('pre-release',self.times['pre_release'])
            self.fixture.invoke('verify-live',self.times['pre_release'],observation='pre-release')
            h = min(v['height'] for v in self.health(self.times['pre_release']).values())
            need(h >= self.ledger.formation_height+2, 'F01_COORDINATOR_EMPTY_PROGRESS')
            self.history_prefix('signed-empty-history',dict.fromkeys(ROLES,h),self.times['pre_release'])
            v,raw,record = self.fixture.invoke('verify-empty-prefixes',self.times['pre_release'],
                formation_height=self.ledger.formation_height,signed_height=h,receipt_sha256=sha(receipt))
            self.ledger.pre_release(v,record,S.now_ns(),result_raw=raw)
        self.wait(self.times['release'],self.times['release']+NS)
        with self.stage('release',self.times['release_complete']):
            need(self.ledger.release_allowed(S.now_ns()) == sha(receipt), 'F01_COORDINATOR_RELEASE_BYTES')
            self.ledger.released(self.actions.invoke('release'))
        with self.stage('inclusion',self.times['inclusion']):
            directory = self.fixture.directory/'inclusion';directory.mkdir(mode=0o700)
            pending = set(ROLES);origin = S.now_ns();height = None
            for index in range(16):
                self.wait(origin+index*2*NS,self.times['inclusion'])
                for role in sorted(pending):
                    body = {'operation':'get_artifact','tx_id_hex':self.fixture.seed['tx_id_hex'],'kind':'receipt'}
                    value,_ = self.query(role,body,self.times['inclusion'])
                    if value['ok'] is False:absence(value);continue
                    need(coordinator_artifact(value,body) == receipt, 'F01_COORDINATOR_RECEIPT_CHANGED')
                    former_new_file(S,directory/f'api-{role}-receipt.bin',receipt);pending.remove(role)
                if not pending:
                    positions = []
                    for role in ROLES:
                        status,_ = self.data(role,{'operation':'get_payment_status',
                            'tx_id_hex':self.fixture.seed['tx_id_hex']},self.times['inclusion'])
                        fields(status,'tx_id_hex status receipt_b64 checkpoint_height last_error')
                        need(status['tx_id_hex'] == self.fixture.seed['tx_id_hex'], 'F01_COORDINATOR_INCLUDED_TX')
                        if status['checkpoint_height'] is not None:
                            need(integer(status['checkpoint_height'],1,4096)
                                 and coordinator_b64(status['receipt_b64'],65536) == receipt,
                                 'F01_COORDINATOR_INCLUDED_LOCATION')
                            positions.append(status['checkpoint_height'])
                    if len(positions) == 4:
                        heights = self.health(self.times['inclusion'])
                        candidate = min(v['height'] for v in heights.values())
                        if candidate >= max(positions):height = candidate;break
            need(not pending and height is not None, 'F01_COORDINATOR_RECEIPT_POLL_BOUND')
            self.history_prefix('signed-history',dict.fromkeys(ROLES,height),self.times['inclusion'])
            self.inclusion,_,_ = self.fixture.invoke('verify-inclusion',self.times['inclusion'],
                signed_height=height,receipt_sha256=sha(receipt))
        with self.stage('recipient',self.times['recipient']):
            self.stages['recipient'] = self.receive(self.times['recipient'])
        # Separate ordinary retained generator commands, in addition to the
        # fixture's native verification. Prefix height is never relabelled as stopped height.
        with self.stage('replay',self.times['replay']):
            self.stages['four-signed-replays'] = self.replay_four(self.times['replay'])
        with self.stage('live-tail',self.times['replay']):
            self.capture_live_tail(self.times['replay'])
        with self.stage('stop-engines',self.times['native_stop']):
            self.check();self.stop_group('engine',min(self.times['native_stop'],S.now_ns()+12*NS))
            heights = self.health(self.times['native_stop'],ready=False)
            self.history_prefix('stopped-history',{r:h['height'] for r,h in heights.items()},self.times['native_stop'])
            self.stop_group('node',min(self.times['native_stop'],S.now_ns()+12*NS))
            self.stopped = True
            self.client.close(self.times['native_stop'])
        with self.stage('inspect',self.times['inspect']):
            self.inspection,_,_ = self.fixture.invoke('inspect-stopped',self.times['inspect'],
                signed_height=height,receipt_sha256=sha(receipt))
        return {'schema':'cec-formed-collected-native-v1','status':'COLLECTED_NATIVE_REQUIRES_OFFLINE_EXPORT_PRIVACY',
            **{k:self.freeze[k] for k in ('run_id','manifest_sha256','config_hash_hex','profile_id_hex',
                'genesis_sha256','runtime_plan_sha256','controller_sha256')},
            'fixture_commands':{k:sha(v['record']) for k,v in self.fixture.completed.items()},
            'transport':{'artifact_calls':self.client.artifacts,'control_calls':self.client.controls,
                'response_bytes':self.client.retained,'unique_history_bytes':self.history_bytes,
                'copied_history_bytes':self.history_staged_bytes},
            'arm_ns':self.arm,'deadlines':self.times,'signed_height':height,
            'stopped_heights':{r['operator']:r['height'] for r in self.inspection['validators']},
            'stages':self.stages,'oracle':self.ledger.rows,'inspection':self.inspection,
            'export':'NOT_RUN','privacy_scan':'NOT_RUN'}


def coordinator_replay(value, inclusion, checkpoint, genesis):
    fields(value,'status height state_hash_hex root_hex tree_size spent_count issued_atomic burned_atomic '
        'native_tip_hex verified_blocks engine_genesis_sha256')
    need(value['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and type(value['height']) is int
         and value['height'] == inclusion['signed_height']
         and type(value['verified_blocks']) is int and value['verified_blocks'] == value['height']
         and value['engine_genesis_sha256'] == genesis
         and value['root_hex'] == inclusion['root_hex'] == checkpoint.root.hex()
         and type(value['tree_size']) is int and value['tree_size'] == inclusion['tree_size'] == checkpoint.tree_size == 4
         and value['state_hash_hex'] == checkpoint.state_hash.hex()
         and value['native_tip_hex'] == checkpoint.engine_block_hash.hex()
         and all(digest(value[k]) for k in ('root_hex','state_hash_hex','native_tip_hex','engine_genesis_sha256'))
         and integer(value['spent_count'],0,2**64-1)
         # cec_lab::replay emits ledger u128 totals as canonical decimal strings.
         and all(type(value[k]) is str and re.fullmatch(r'0|[1-9][0-9]{0,38}',value[k])
                 and int(value[k]) < 2**128 for k in ('issued_atomic','burned_atomic')),
         'F01_COORDINATOR_SIGNED_REPLAY')
    return value


def coordinator_b64(value, maximum):
    need(type(value) is str and len(value) <= 2*maximum, 'F01_COORDINATOR_BASE64')
    try:raw = base64.b64decode(value,validate=True)
    except (ValueError,TypeError):raise Failure('F01_COORDINATOR_BASE64') from None
    need(0 < len(raw) <= maximum and base64.b64encode(raw).decode() == value, 'F01_COORDINATOR_BASE64')
    return raw


def coordinator_artifact(value, body):
    need(value['ok'] is True and value['code'] is None, 'F01_COORDINATOR_ARTIFACT')
    data = value['data'];fields(data,'tx_id_hex kind artifact_b64')
    need(data['tx_id_hex'] == body['tx_id_hex'] and data['kind'] == body['kind'], 'F01_COORDINATOR_ARTIFACT_CONTEXT')
    return coordinator_b64(data['artifact_b64'],65536)


def native_terminal(item):
    """Native SIGTERM completion is distinct from an unsignalled helper exit."""
    record = item['record'];row = item['native_record']
    need(item['child'].returncode == 0 and type(item['child'].returncode) is int
         and record.get('exit_code') == 0 and type(record.get('exit_code')) is int
         and record.get('reaped') is True and record.get('identity_absent') is True
         and record.get('parent_pid') == os.getpid() and record.get('pid') == item['child'].pid == row['pid']
         and integer(record.get('start_ticks'),1) and str(record['start_ticks']) == row['start_ticks']
         and record.get('label') == row['operator']+'-'+row['kind']
         and record.get('actual_argv') == row['argv']
         and not Path('/proc',str(item['child'].pid)).exists() and not record.get('cleanup_error')
         and type(record.get('signals')) is list and len(record['signals']) == 1,
         'F01_COORDINATOR_NATIVE_TERMINAL')
    signal_row = record['signals'][0];fields(signal_row,'signal at_ns')
    need(type(signal_row['signal']) is int and signal_row['signal'] == signal.SIGTERM
         and integer(signal_row['at_ns'],1) and integer(record.get('terminal_observed_ns'),signal_row['at_ns']),
         'F01_COORDINATOR_NATIVE_SIGNAL')
    return (record['pid'],record['start_ticks'])


def retained_native_attempts():
    labels = {role+'-'+kind for role in ROLES for kind in ('node','engine')}
    return [item for item in getattr(S,'OWNED',()) if item.get('record',{}).get('label') in labels]


def native_start_observation():
    items = retained_native_attempts()
    return {'native_launch_attempted':bool(items),
        'native_started':True if any('native_record' in item for item in items) else None if items else False}


def compose_topology(entry, namespace, freeze):
    """Actual fixed coordinator; terminal collection still requires offline acceptance."""
    holders,descriptors,primary,phases,coordinator = {},[],None,None,None
    collected = None
    final = {'schema':'cec-formed-entry-closeout-v1','status':'FAIL','native_started':False,'secondary_failures':[]}
    try:
        authority = {'schema':'cec-formed-entry-authority-v1','process':entry['process'],'clock':entry['clock'],
            'cgroup':entry['cgroup'],'namespace':namespace,'runtime_plan_sha256':S.PLAN['plan_sha256'],
            'controller_sha256':entry['controller_sha256']}
        S.new_file(S.DIRECTORY/'formed-entry-authority.json',encoded(authority),0o400)
        S.new_file(S.DIRECTORY/'formed-freeze.json',encoded(freeze),0o400)
        phases = FormedPhases(Path(S.PLAN['input']['run']))
        phases.__enter__()
        coordinator = NativeCoordinator(freeze,phases,holders,descriptors)
        collected = coordinator.execute()
    except BaseException as error:
        primary = error
    finally:
        S.begin_cleanup()
        if coordinator is not None:
            final.update(native_start_observation())
            # All closures are attempted; forwarding remains live through native stop.
            if coordinator.client is not None:
                try:coordinator.client.close(min(S.PLAN['stop_deadline_ns'],S.now_ns()+3*NS))
                except BaseException as error:primary = secondary(primary,error)
            if retained_native_attempts() and not coordinator.stopped:
                try:S.daemon_stop(coordinator.run,coordinator.items,strict=False)
                except BaseException as error:primary = secondary(primary,error)
            if coordinator.forwarders:
                try:final['forwarders'] = S.forwarders_stop(coordinator.forwarders)
                except BaseException as error:primary = secondary(primary,error)
        if collected is not None:
            # Successful collection has finished every holder operation. Use
            # their ordinary stop protocol before generic failure cleanup;
            # SIGTERM makes a waiting holder report OPERATOR_STOPPED/exit1.
            for role,item in holders.items():
                try:
                    need(role in S.ROLES and item['record']['label'] == 'holder-'+role,
                         'F01_ENTRY_HOLDER_IDENTITY')
                    need(S.call(item,'stop',min(3,S.remaining(3,True))) == {'status':'STOPPED'},
                         'F01_ENTRY_HOLDER_STOP')
                    S.reap(item,time.monotonic()+S.remaining(3,True))
                    terminal_identity(item,os.getpid(),item['record']['argv'])
                except BaseException as error:
                    primary = secondary(primary,error)
                    final['secondary_failures'].append('HOLDER_CLOSEOUT_FAILED')
        try:
            final['children'] = S.close_all()
            need(all(r.get('reaped') and r.get('identity_absent') and not r.get('cleanup_error')
                     for r in final['children']), 'F01_ENTRY_CHILD_CLOSEOUT')
        except BaseException as error:
            primary = secondary(primary,error)
            final['secondary_failures'].append('CHILD_CLOSEOUT_FAILED')
        try:
            # Fixed persistent transport and helper calls stay below the
            # existing1024 census cap; all actual retained identities are joined.
            final['whole_tree'] = S.closed_census(os.getpid())
        except BaseException as error:
            primary = secondary(primary,error)
            final['secondary_failures'].append('TREE_CENSUS_FAILED')
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except BaseException as error:
                primary = secondary(primary,error)
                final['secondary_failures'].append('DESCRIPTOR_CLOSE_FAILED')
        try:
            final['swap_after'] = S.mod('forwarder').checked_resources(S.PLAN['resources'])
        except BaseException as error:
            primary = secondary(primary,error)
            final['secondary_failures'].append('RESOURCE_CLOSEOUT_FAILED')
        if phases is not None:
            try:
                phases.__exit__(type(primary) if primary is not None else None, primary,
                                primary.__traceback__ if primary is not None else None)
            except BaseException as error:
                primary = secondary(primary,error)
                final['secondary_failures'].append('PHASE_CLOSEOUT_FAILED')
            final['phase_close_failures'] = phases.close_failures
        if primary is None:
            try:
                need(collected is not None, 'F01_ENTRY_CANNOT_CLAIM_NATIVE_SUCCESS')
                need(S.now_ns() < coordinator.times['closed'], 'F01_COORDINATOR_CLOSE_DEADLINE')
                final['status'] = 'CLOSED_NATIVE_COLLECTION'
            except BaseException as error:
                primary = error
        if primary is not None:
            try:
                final['primary_failure'] = failure_diagnostic(primary)
            except BaseException:
                final['secondary_failures'].append('PRIMARY_DIAGNOSTIC_FAILED')
                final['primary_failure'] = {'schema':'cec-formed-failure-diagnostic-v1',
                    'code':'F01_DIAGNOSTIC_UNAVAILABLE', 'location':None,
                    'errno':None, 'secondary_count':None}
        try:
            S.save('formed-entry-closeout-private.json',final)
        except BaseException as error:
            primary = secondary(primary,error)
    if primary is not None:
        raise primary
    need(collected is not None, 'F01_ENTRY_CANNOT_CLAIM_NATIVE_SUCCESS')
    collected['closeout_sha256'] = sha(S.read(S.DIRECTORY/'formed-entry-closeout-private.json',S.RESULT_LIMIT))
    S.new_file(S.DIRECTORY/'formed-collected-native.json',S.encoded(collected))
    need(S.now_ns() < coordinator.times['closed'], 'F01_COORDINATOR_CLOSE_DEADLINE')
    return collected


def native_entry(args):
    # Deliberate prerequisite gate precedes input/run reads and namespace work.
    qualification_required()
    contract = bootstrap(args.source_sha256)
    S.install_signals()
    return enter(args,contract)


def helper_entry(arguments):
    need(len(arguments) >= 3 and arguments[0] in ('--bridge','--holder','--tool','--probe','--formed-readonly-server'), 'F01_HELPER_ENTRY_ONLY')
    mode,directory,expected,*rest = arguments
    qualification_required()
    # Independently pinned dependencies are required before reading runtime input.
    # The self hash is then joined to the entire authenticated retained plan.
    need(type(ENTRY_DEPENDENCIES) is dict, 'F01_ENTRY_SOURCES_NOT_QUALIFIED')
    raw = captured(SELF,None)
    contract = bootstrap(sha(raw))
    S.install_signals()
    deadline = None
    if len(rest) >= 2 and rest[-2] == '--work-deadline-ns':
        need(re.fullmatch('[1-9][0-9]{0,19}',rest[-1]), 'F01_HELPER_DEADLINE')
        deadline,rest = int(rest[-1]),rest[:-2]
    S.AUXILIARY = mode in ('--holder','--tool')
    S.context_from_plan(Path(directory),expected,contract=contract)
    if deadline is not None:
        need(mode != '--bridge' and S.now_ns() < deadline <= S.PLAN['work_deadline_ns'], 'F01_HELPER_ABSOLUTE_DEADLINE')
        S.CALL_DEADLINE_NS = deadline
    if mode == '--bridge':
        need(deadline is None, 'F01_BRIDGE_NO_OVERRIDE')
        return compose_topology(*authenticate_bridge(rest))
    if mode == '--holder':
        need(len(rest) == 1 and rest[0] in S.ROLES, 'F01_HOLDER_ARGUMENTS')
        return S.holder(rest[0])
    if mode == '--tool':
        need(2 <= len(rest) <= 16, 'F01_TOOL_ARGUMENTS')
        return S.tool_main(rest[0],rest[1:])
    if mode == '--formed-readonly-server':
        need(len(rest) == 3 and all(re.fullmatch('[1-9][0-9]{0,9}',v) for v in rest[:2])
             and all(3 <= int(v) < 2**31 for v in rest[:2]) and rest[0] != rest[1] and digest(rest[2]),
             'F01_READONLY_ARGUMENTS')
        return readonly_server(S.FormedClientAuthority(int(rest[0]),int(rest[1]),rest[2]))
    need(len(rest) == 4 and all(re.fullmatch('[1-9][0-9]{0,9}',v) for v in rest[1:3])
         and all(3 <= int(v) < 2**31 for v in rest[1:3]) and rest[1] != rest[2] and digest(rest[3]), 'F01_PROBE_ARGUMENTS')
    return S.probe_main(rest[0],int(rest[1]),int(rest[2]),rest[3])


def main():
    os.umask(0o077)
    args = sys.argv[1:]
    if args and args[0] in ('--bridge','--holder','--tool','--probe','--formed-readonly-server'):
        return helper_entry(args)
    flags = ('--input','--input-sha256','--source-sha256','--formed','--formed-sha256')
    need(len(args) == 10 and tuple(args[::2]) == flags, 'F01_OUTER_ARGUMENTS')
    need(all(digest(args[n]) for n in (3,5,9)), 'F01_OUTER_PINS')
    return native_entry(types.SimpleNamespace(input=args[1],input_sha256=args[3],
        source_sha256=args[5],formed=args[7],formed_sha256=args[9]))


def entrypoint():
    try:
        main()
        return 0
    except Exception as error:
        # Fixed class plus enumerated codes only; arbitrary payloads stay private.
        known = {'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED','F01_REPAIRED_CLIENT_NOT_QUALIFIED',
                 'F01_ENTRY_SOURCES_NOT_QUALIFIED','F01_FIXTURE_FORMER_ORCHESTRATION_NOT_IMPLEMENTED'}
        code = str(error) if type(error) is Failure and str(error) in known else 'F01_ENTRY_REFUSED'
        print(json.dumps({'schema':'cec-formed-withholding-controller-refusal-v1',
                          'status':'FAIL' if retained_native_attempts() else 'BLOCKED',
                          'code':code,**native_start_observation()}),file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(entrypoint())
