#!/usr/bin/env python3
"""Separately tagged F01 controller composition; draft, native entry fail-closed.

This source does not modify or enter R0/R1/collector schemas. The genuine F01
stopped-state fixture and repaired fixed client are external prerequisites.
Until their reviewed qualification pins exist, native entry is deliberately
unavailable. Public component tests are not native formation/stall evidence.

The retained-command and phase/oracle logic below is executable independently
of the missing native admission interface. It never treats an admission result
as inclusion, reconstructs private votes or accepts arbitrary stage callbacks.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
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


def qualification_required(freeze):
    """Never route F01 through an old no-receipt/takeover inspector."""
    need(digest(F01_INSPECTOR_QUALIFICATION_SHA256), 'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED')
    need(digest(F01_CLIENT_QUALIFICATION_SHA256), 'F01_REPAIRED_CLIENT_NOT_QUALIFIED')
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


def native_entry(_args):
    # Even an arbitrary external PASS-shaped freeze cannot bypass these absent
    # reviewed source qualifications. No run files are opened or processes
    # launched before this gate.
    qualification_required({})
    raise Failure('F01_SAME_PID_ENTRY_TRACE_AND_INSPECTOR_INTEGRATION_REQUIRED')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',required=True)
    parser.add_argument('--input-sha256',required=True)
    parser.add_argument('--source-sha256',required=True)
    parser.add_argument('--freeze',required=True)
    parser.add_argument('--freeze-sha256',required=True)
    args = parser.parse_args()
    try:
        return native_entry(args)
    except Failure as error:
        print(json.dumps({'schema':'cec-formed-withholding-controller-refusal-v1','status':'BLOCKED',
                          'code':str(error),'native_started':False}),file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
