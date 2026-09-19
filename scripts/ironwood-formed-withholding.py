#!/usr/bin/env python3
"""Separate F01 same-PID entry/topology; remaining native stages fail closed.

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
import types

NS = 10**9
ROLES = ('v000', 'v001', 'v002', 'v003')
STEPS = ('u-0', 'u-1', 'u-2', 'u-3', 'release')
SLOTS = (185, 215, 245, 275, 300)
MAX_RECORD = 65536
MAX_ARTIFACT_CALLS = 192
MAX_CONTROL_CALLS = 4*4096+4*120+4*40+4
MAX_CONTROL_BYTES = 2*1024**3
SELF = Path(__file__).resolve()
# Deliberately absent, rather than inferring authority from an arbitrary
# PASS-shaped JSON supplied by a future caller. A reviewed follow-up must pin
# actual qualification of the new native inspector and repaired child client.
F01_INSPECTOR_QUALIFICATION_SHA256 = None
F01_CLIENT_QUALIFICATION_SHA256 = None
# Set only by a separately reviewed source qualification, never from input/HEAD.
# The repaired client0196303 remains a prerequisite, not silently adopted here.
ENTRY_DEPENDENCIES = None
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
    fields(value, 'schema controller_sha256 runtime_sha256 client_sha256 source_commit runtime_plan_sha256 '
        'run_id manifest_sha256 config_hash_hex profile_id_hex genesis_sha256 network_id_hex '
        'former_image former_qualification_sha256 fixture_image inspector_qualification_sha256 '
        'client_qualification_sha256 seed_sha256 source_closure_sha256')
    need(value['schema'] == 'cec-formed-withholding-namespace-freeze-v1', 'F01_SEPARATE_TAG')
    need(type(value['source_commit']) is str and re.fullmatch('[0-9a-f]{40}',value['source_commit'])
         and type(value['run_id']) is str and re.fullmatch('[0-9a-f]{32}',value['run_id']), 'F01_SOURCE_RUN')
    for key, pin in value.items():
        if key.endswith(('sha256','_hex')):
            need(digest(pin), 'F01_FREEZE_DIGEST')
    for key in ('former_image','fixture_image'):
        fields(value[key], 'path sha256 bytes')
        row = value[key]
        need(type(row['path']) is str and Path(row['path']).is_absolute()
             and str(Path(row['path'])) == row['path'] and '..' not in Path(row['path']).parts
             and digest(row['sha256']) and integer(row['bytes'],1,1024**3), 'F01_IMAGE')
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
    fields(value['wallets'],'sender_pending_sha256 fork_pending_sha256 sender_locks_sha256 fork_locks_sha256')
    need(value['wallets'] == expected['wallets'], 'F01_PENDING_LOCKS_UNCHANGED')
    return value


class RetainedActions:
    """Actual ordinary wait4 lifecycle via the unchanged retained runtime.

    Durably consume the controller attempt BEFORE any child launch or preflight.
    Failure is terminal, including a child whose own internal claim is absent.
    Completion records are minted only from this instance's retained Popen.
    """
    def __init__(self, runtime, client, freeze, root, plan, plan_sha, holder, net_fd, user_fd, former_item):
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
        self.identities = set()
        need(any(x is former_item for x in runtime.OWNED), 'F01_RETAINED_FORMER_REQUIRED')
        former_argv = former_item['record'].get('actual_argv',former_item['record'].get('argv'))
        need(type(former_argv) is list and len(former_argv) == 5
             and former_argv[0] == freeze['former_image']['path'] and former_argv[1] == '--job'
             and former_argv[3:] == ['--job-sha256',plan['formation']['job_sha256']], 'F01_FORMER_ARGV')
        self.former_identity = terminal_identity(former_item,self.owner_pid,former_argv)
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
        """Explicit unresolved ordinary-strace graph; never mint false wait4.

        A future adapter must own/reap tracer, observe the live former's actual
        PID/start/parent/cgroup/exec identity, and bind fresh process-only trace
        exec/exit/wait lineage. Nested observer starttime/raw stdout are not
        required or inferred. A former that exits before actual identity
        observation is a failed/incomplete stage, not reconstructed provenance.
        The leaf's current direct-child formation schema also needs an explicit
        distinct graph revision before this controller can create its record.
        """
        raise Failure('F01_TRACER_FORMER_GRAPH_ADAPTER_REQUIRED')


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

    def formed(self,completion,result,receipt_sha,observed_heights,observed_ns):
        need('formed' not in self.rows and completion['finished_ns'] <= self.times['formed']
             and result['schema'] == 'cec-offline-formed-receipt-result-v1'
             and result['status'] == 'PASS_FORMATION_ONLY' and result['receipt_sha256'] == receipt_sha
             and completion['result_sha256'] == sha(encoded(result))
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

    def pre_release(self,verified,retained_command,observed_ns):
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
             and verified['validators'] == list(ROLES)
             and retained_command['result_sha256'] == sha(encoded(verified))
             and retained_command['image_sha256'] == self.freeze['fixture_image']['sha256'],
             'F01_SIGNED_EMPTY_PROGRESS_REQUIRED')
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
    need(type(value) is dict and value.get('schema') == 'cec-formed-withholding-namespace-template-v1', 'F01_TEMPLATE_TAG')
    need('runtime_plan_sha256' not in value and set(value) >= {'runtime_input_sha256','unit'}, 'F01_TEMPLATE_FIELDS')
    projected = {k:v for k,v in value.items() if k not in ('runtime_input_sha256','unit')}
    projected.update(schema='cec-formed-withholding-namespace-freeze-v1',runtime_plan_sha256=S.PLAN['plan_sha256'])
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
    # Public diagnostics never contain exception messages. Keep only typed
    # secondary failure categories in the retained owner-only closeout.
    return primary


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


def compose_topology(entry, namespace, freeze):
    """Entry slice only: no seed/native/former callback can bypass missing stages."""
    holders,descriptors,primary = {},[],None
    final = {'schema':'cec-formed-entry-closeout-v1','status':'FAIL','native_started':False,'secondary_failures':[]}
    try:
        authority = {'schema':'cec-formed-entry-authority-v1','process':entry['process'],'clock':entry['clock'],
            'cgroup':entry['cgroup'],'namespace':namespace,'runtime_plan_sha256':S.PLAN['plan_sha256'],
            'controller_sha256':entry['controller_sha256']}
        S.new_file(S.DIRECTORY/'formed-entry-authority.json',encoded(authority),0o400)
        S.new_file(S.DIRECTORY/'formed-freeze.json',encoded(freeze),0o400)
        topology(holders,descriptors)
        raise Failure('F01_FIXTURE_FORMER_ORCHESTRATION_NOT_IMPLEMENTED')
    except BaseException as error:
        primary = error
    finally:
        S.begin_cleanup()
        try:
            final['children'] = S.close_all()
            need(all(r.get('reaped') and r.get('identity_absent') and not r.get('cleanup_error')
                     for r in final['children']), 'F01_ENTRY_CHILD_CLOSEOUT')
        except BaseException as error:
            primary = secondary(primary,error)
            final['secondary_failures'].append('CHILD_CLOSEOUT_FAILED')
        try:
            # This entry-only topology has fewer than the existing1024 census
            # bound. Do not widen it to pretend the full1536-child case ran.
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
        try:
            S.save('formed-entry-closeout-private.json',final)
        except BaseException as error:
            primary = secondary(primary,error)
    if primary is not None:
        raise primary
    raise Failure('F01_ENTRY_CANNOT_CLAIM_NATIVE_SUCCESS')


def native_entry(args):
    # Deliberate prerequisite gate precedes input/run reads and namespace work.
    qualification_required()
    contract = bootstrap(args.source_sha256)
    S.install_signals()
    return enter(args,contract)


def helper_entry(arguments):
    need(len(arguments) >= 3 and arguments[0] in ('--bridge','--holder','--tool','--probe'), 'F01_HELPER_ENTRY_ONLY')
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
    need(len(rest) == 4 and all(re.fullmatch('[1-9][0-9]{0,9}',v) for v in rest[1:3])
         and all(3 <= int(v) < 2**31 for v in rest[1:3]) and rest[1] != rest[2] and digest(rest[3]), 'F01_PROBE_ARGUMENTS')
    return S.probe_main(rest[0],int(rest[1]),int(rest[2]),rest[3])


def main():
    os.umask(0o077)
    args = sys.argv[1:]
    if args and args[0] in ('--bridge','--holder','--tool','--probe'):
        return helper_entry(args)
    flags = ('--input','--input-sha256','--source-sha256','--formed','--formed-sha256')
    need(len(args) == 10 and tuple(args[::2]) == flags, 'F01_OUTER_ARGUMENTS')
    need(all(digest(args[n]) for n in (3,5,9)), 'F01_OUTER_PINS')
    return native_entry(types.SimpleNamespace(input=args[1],input_sha256=args[3],
        source_sha256=args[5],formed=args[7],formed_sha256=args[9]))


def entrypoint():
    try:
        return main()
    except Exception as error:
        # Fixed class plus enumerated codes only; arbitrary payloads stay private.
        known = {'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED','F01_REPAIRED_CLIENT_NOT_QUALIFIED',
                 'F01_ENTRY_SOURCES_NOT_QUALIFIED','F01_FIXTURE_FORMER_ORCHESTRATION_NOT_IMPLEMENTED'}
        code = str(error) if type(error) is Failure and str(error) in known else 'F01_ENTRY_REFUSED'
        print(json.dumps({'schema':'cec-formed-withholding-controller-refusal-v1','status':'BLOCKED',
                          'code':code,'native_started':False}),file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(entrypoint())
