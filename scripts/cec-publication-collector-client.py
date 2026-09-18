#!/usr/bin/env python3
"""Fixed native wallet commands for the separately tagged collector-loss case.

Import-only controller component. The caller owns the genuine frozen runtime,
run lease and authenticated client namespace. This module never signs, builds a
payment, opens decrypted wallet material or enlarges the read-only artifact API.
Only the existing wallet's exact-byte retry and recipient verification commands
are launched, through the retained namespace executable adapter.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import signal
import threading

NS = 10**9
MAX_CONFIG = 65536
MAX_RESULT = 65536
MAX_CIPHER = 32 * 1024**2
STEPS = ('admit-v001', 'replace-v002', 'receive-final', 'receive-checkpointed')
CONFIG_FIELDS = frozenset(('schema','wallet_dir','keyring_dir','api_address','engine_genesis_file',
    'expected_engine_sha256','expected_config_hash','native_observer','crypto_profile','crypto_lock',
    'verification_key','cargo_lock','history_cache','proof_threads'))


class Failure(Exception):
    pass


def need(value, code):
    if not value:
        raise Failure(code)


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def add_secondary(primary, error):
    if primary is None:
        return error
    if error is not primary:
        primary.cec_secondary_errors = (*getattr(primary, 'cec_secondary_errors', ()), error)[:8]
    return primary


def inode_identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink


def result_shape(value, step, tx):
    need(step in STEPS and type(value) is dict, 'COLLECTOR_WALLET_RESULT_KIND')
    if step in STEPS[:2]:
        need(set(value) == {'tx_id_hex','state','admission_reported','code','retry_exact_bytes'}
             and value['tx_id_hex'] == tx and value['state'] == 'PENDING_UNKNOWN'
             and value['admission_reported'] is True and value['retry_exact_bytes'] is True
             and value['code'] is None, 'COLLECTOR_WALLET_ADMISSION_ONLY')
    else:
        need(set(value) == {'tx_id_hex','state','receipt_independently_verified','checkpoint_height_verified'}
             and value['tx_id_hex'] == tx and value['receipt_independently_verified'] is True
             and value['state'] in ('FINAL_NOT_YET_SPENDABLE','CHECKPOINTED')
             and type(value['checkpoint_height_verified']) is int
             and 0 <= value['checkpoint_height_verified'] <= 4096, 'COLLECTOR_WALLET_RECEIPT_RESULT')
        need(value['state'] != 'CHECKPOINTED' or value['checkpoint_height_verified'] > 0,
             'COLLECTOR_WALLET_CHECKPOINT_HEIGHT')
        if step == 'receive-checkpointed':
            need(value['state'] == 'CHECKPOINTED' and value['checkpoint_height_verified'] > 0,
                 'COLLECTOR_WALLET_CHECKPOINT_REQUIRED')
    return value


def config_for(base, run, step):
    """Only the API endpoint differs from the initializer-pinned configuration."""
    need(step in STEPS, 'COLLECTOR_WALLET_FIXED_STEP')
    name = 'alice' if step in STEPS[:2] else 'recipient'
    relative = f'wallet-configs/{name}.json'
    raw = base.read(run.path/relative, MAX_CONFIG)
    need(base.sha(raw) == run.manifest['immutable_files_sha256'][relative], 'COLLECTOR_WALLET_INITIALIZER_PIN')
    config = base.parsed(raw, MAX_CONFIG)
    need(type(config) is dict and set(config) == CONFIG_FIELDS and config['schema'] == 'cec-wallet-cli-v1'
         and config['wallet_dir'] == str(run.path/'wallets'/name)
         and config['keyring_dir'] == str(run.path/'keyrings'/name)
         and config['history_cache'] == str(run.path/'public-history'/name)
         and config['expected_config_hash'] == run.manifest['config_hash_hex']
         and type(config['proof_threads']) is int and config['proof_threads'] == 1,
         'COLLECTOR_WALLET_CONFIG_SHAPE')
    need(type(run.manifest['validators']) is list and len(run.manifest['validators']) == 4,
         'COLLECTOR_WALLET_N4_ROSTER')
    roles = {row['operator_id']:row for row in run.manifest['validators']}
    need(set(roles) == {'v000','v001','v002','v003'}
         and config['api_address'] == roles['v000']['api_address'], 'COLLECTOR_WALLET_ORIGINAL_ENDPOINT')
    victim = 'v001' if step == 'admit-v001' else 'v002'
    endpoint = roles[victim]['api_address']
    need(type(endpoint) is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint)
         and int(endpoint.rsplit(':',1)[1]) < 65536, 'COLLECTOR_WALLET_ROSTER_ENDPOINT')
    return {**config,'api_address':endpoint}, raw


class WalletClient:
    """Single-owner, four-command sequence; no implicit retry or new payment."""
    def __init__(self, base, run, lease, holder, net_fd, user_fd, seed, request_ref):
        need(base.CONTRACT.kind == 'publication' and base.RUN is run
             and type(lease) is base.HeldRunLease
             and run.path == lease.path and type(seed) is dict
             and digest(seed.get('tx_id_hex')) and digest(seed.get('payment_sha256'))
             and digest(seed.get('payment_request_sha256')),
             'COLLECTOR_WALLET_RUNTIME')
        self.base, self.run, self.lease = base, run, lease
        self.holder, self.net_fd, self.user_fd = holder, net_fd, user_fd
        self.tx, self.payment_sha = seed['tx_id_hex'], seed['payment_sha256']
        self.pid, self.thread = os.getpid(), threading.get_ident()
        self.sequence, self.failed = 0, False
        self.pending_result = None
        self.root = base.DIRECTORY
        base.private_dir(self.root)
        self.root_identity = inode_identity(self.root.lstat())[:4]
        self.directory = self.root/'collector-wallet'
        self.directory.mkdir(mode=0o700)
        self.directory_identity = inode_identity(self.directory.lstat())[:4]
        self.payment = base.DIRECTORY/'publication-artifacts/exact-payment.bin'
        self.request = base.DIRECTORY/'publication-artifacts/collector-payment-request.json'
        need(type(request_ref) is dict and set(request_ref) == {'path','sha256'}
             and request_ref['path'] == str(self.request)
             and digest(request_ref['sha256']) and request_ref['sha256'] == seed['payment_request_sha256'],
             'COLLECTOR_WALLET_REQUEST_REF')
        self.request_sha = request_ref['sha256']
        self.runtime_raw, self.manifest_raw = base.encoded(base.PLAN), base.encoded(run.manifest)
        self.binary = str(run.path/'bin/cec-wallet')
        need(run.binary('wallet') == self.binary
             and run.manifest['binaries']['wallet']['sha256'] == base.PLAN['input']['binary_sha256']['wallet'],
             'COLLECTOR_WALLET_IMAGE')
        self.binary_sha = base.PLAN['input']['binary_sha256']['wallet']
        need(digest(self.binary_sha), 'COLLECTOR_WALLET_IMAGE')
        self.namespace = self.check()
        self.sender_state = self.retry_state()

    def check(self):
        b = self.base
        need(not self.failed and self.pid == os.getpid() and self.thread == threading.get_ident()
             and b.RUN is self.run and b.CONTRACT.kind == 'publication'
             and b.encoded(b.PLAN) == self.runtime_raw and b.encoded(self.run.manifest) == self.manifest_raw,
             'COLLECTOR_WALLET_OWNER_OR_CONTEXT_CHANGED')
        need(b.DIRECTORY == self.root and inode_identity(self.root.lstat())[:4] == self.root_identity
             and self.directory == self.root/'collector-wallet'
             and inode_identity(self.directory.lstat())[:4] == self.directory_identity
             and self.payment == self.root/'publication-artifacts/exact-payment.bin'
             and self.request == self.root/'publication-artifacts/collector-payment-request.json',
             'COLLECTOR_WALLET_DIRECTORY_CHANGED')
        b.private_dir(self.root); b.private_dir(self.directory)
        need(b.PLAN['input']['run'] == str(self.run.path)
             and b.PLAN['input']['run_id'] == self.run.manifest['run_id']
             and b.PLAN['input']['manifest_sha256'] == self.run.manifest_hash,
             'COLLECTOR_WALLET_RUN_CONTEXT')
        self.lease.assert_held(self.run)
        b.own_role('bridge')
        observed = b._namespace_holder('client',self.holder,self.net_fd,self.user_fd)
        need(not hasattr(self,'namespace') or observed == self.namespace, 'COLLECTOR_WALLET_NAMESPACE_CHANGED')
        need(b.sha(b.read(self.payment, 65536)) == self.payment_sha, 'COLLECTOR_WALLET_EXACT_T_CHANGED')
        raw = b.read(self.request,1024)
        need(b.sha(raw) == self.request_sha, 'COLLECTOR_WALLET_REQUEST_CHANGED')
        request = b.parsed(raw,1024)
        need(type(request) is dict and set(request) == {'address','amount'}
             and type(request['address']) is str and len(request['address']) <= 512
             and request['address'].startswith('cec0:')
             and type(request['amount']) is int and request['amount'] == 40, 'COLLECTOR_WALLET_PRIVATE_REQUEST')
        if hasattr(self, 'sender_state'):
            need(self.retry_state() == self.sender_state, 'COLLECTOR_WALLET_RETRY_MUTATED_HISTORY')
        b.remaining()
        return observed

    def retry_state(self):
        """Opaque encrypted-state fingerprints stay only in this process."""
        b = self.base
        return tuple(b.sha(b.read(path,maximum)) for path,maximum in (
            (self.run.path/'wallets/alice/wallet.age',MAX_CIPHER),
            (self.run.path/'keyrings/alice/current-head',1024)))

    def invoke(self, step, deadline_ns):
        # Preflight, launch, validation and evidence publication are one
        # consumed attempt. Even a failure before child creation poisons this
        # instance; the coordinator still owns every retained cleanup handle.
        try:
            b = self.base
            need(type(deadline_ns) is int and b.now_ns() < deadline_ns <= b.PLAN['work_deadline_ns']
                 and (b.CALL_DEADLINE_NS is None or deadline_ns <= b.CALL_DEADLINE_NS),
                 'COLLECTOR_WALLET_SEQUENCE_OR_DEADLINE')
            with b.deadline_scope(deadline_ns):
                result = self._invoke(step, deadline_ns)
        except BaseException as primary:
            self.failed = True
            try:
                if self.base.DRIVER_COMMON is None:
                    self.rollback_result(primary)
                else:
                    self.base.DRIVER_COMMON.cleanup_guard(lambda: self.rollback_result(primary))()
            except BaseException as secondary:
                add_secondary(primary,secondary)
            raise
        self.pending_result = None
        return result

    def _invoke(self, step, deadline_ns):
        b = self.base
        self.check()
        need(self.sequence < len(STEPS) and step == STEPS[self.sequence]
             and type(deadline_ns) is int and b.now_ns() < deadline_ns <= b.PLAN['work_deadline_ns']
             and deadline_ns - b.now_ns() <= 120*NS, 'COLLECTOR_WALLET_SEQUENCE_OR_DEADLINE')
        config, original = config_for(b,self.run,step)
        config_raw = b.encoded(config,MAX_CONFIG)
        config_path = self.directory/(step+'-config.json')
        b.new_file(config_path,config_raw)
        argv = [self.binary,'retry' if step in STEPS[:2] else 'receive','--config',str(config_path),'--tx-id',self.tx]
        if step in STEPS[2:]:
            argv.extend(('--request',str(self.request)))
        opaque_before = self.retry_state() if step in STEPS[:2] else None
        self.sequence += 1  # Failed work is consumed; no automatic retry.
        initial = len(b.OWNED)
        primary, item, result = None, None, None
        started = b.now_ns()
        try:
            with b.deadline_scope(deadline_ns):
                item = b.start_exec('collector-wallet-'+step,self.net_fd,self.user_fd,argv,self.binary_sha,workers=1)
                need(len(b.OWNED) == initial + 1 and b.OWNED[-1] is item,
                     'COLLECTOR_WALLET_RETAINED_CHILD')
                code = b.reap(item,deadline_ns/NS)
                need(code == 0 and item['record']['reaped'] is True and item['record']['identity_absent'] is True
                     and os.fstat(item['stderr'].fileno()).st_size == 0, 'COLLECTOR_WALLET_EXIT')
                raw = b.read_output(item,MAX_RESULT)
                result = result_shape(b.parsed(raw,MAX_RESULT),step,self.tx)
                need(item['record']['actual_argv'] == argv and b.read(config_path,MAX_CONFIG) == config_raw
                     and config_for(b,self.run,step) == (config,original), 'COLLECTOR_WALLET_COMMAND_CHANGED')
                if opaque_before is not None:
                    need(self.retry_state() == opaque_before, 'COLLECTOR_WALLET_RETRY_MUTATED_HISTORY')
                self.check()
        except BaseException as error:
            primary = error
        finally:
            # A launch may retain its handle and then fail before returning it.
            # Retain all handles for the coordinator's unconditional close_all.
            for child in b.OWNED[initial:]:
                if primary is not None and not child['record']['reaped']:
                    try:
                        b.send_signal(child,signal.SIGTERM)
                        b.reap(child,deadline_ns/NS)
                    except BaseException as error:
                        primary = add_secondary(primary,error)
            if primary is not None:
                self.failed = True
        if primary is not None:
            raise primary
        need(result is not None and b.now_ns() < deadline_ns, 'COLLECTOR_WALLET_COMPLETION_BOUND')
        row = {'schema':'cec-collector-loss-wallet-command-v1','step':step,'run_id':self.run.manifest['run_id'],
            'manifest_sha256':self.run.manifest_hash,'runtime_plan_sha256':b.PLAN['plan_sha256'],
            'tx_id_hex':self.tx,'payment_sha256':self.payment_sha,'argv':argv,
            'config_sha256':b.sha(config_raw),'wallet_binary_sha256':self.binary_sha,
            'started_ns':started,'finished_ns':b.now_ns(),'deadline_ns':deadline_ns,
            'child':{key:item['record'][key] for key in ('pid','start_ticks','exit_code','reaped','identity_absent')},
            'result':result,'original_sender_history_unchanged':True if opaque_before is not None else None,
            'scope':'Exact pending-byte submission/admission or independent native recipient verification; no worker-instruction claim.'}
        self.publish_result(step, b.encoded(row,MAX_RESULT))
        return row

    def publish_result(self, step, raw):
        """Create-only bounded receipt; failed publication cannot leave our row.

        Acquired descriptors are retained through cancellation and all closes
        are attempted. Rollback removes only the exact inode we created.
        """
        b = self.base
        path = self.directory/(step+'-result.json')
        state = {'directory_fd':None, 'file_fd':None, 'created':None}
        primary = None
        def guarded(operation):
            return operation() if b.DRIVER_COMMON is None else b.DRIVER_COMMON.cleanup_guard(operation)()
        def acquire():
            state['directory_fd'] = os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            need(inode_identity(os.fstat(state['directory_fd']))[:4] == self.directory_identity,
                 'COLLECTOR_WALLET_DIRECTORY_CHANGED')
            state['file_fd'] = os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                                      0o400,dir_fd=state['directory_fd'])
            state['created'] = inode_identity(os.fstat(state['file_fd']))
            self.pending_result = (path,self.directory_identity,state['created'])
        # Transfer ownership before close; never retry an uncertain descriptor.
        def close_all():
            nonlocal primary
            if state['created'] is None and state['file_fd'] is not None:
                try:
                    state['created'] = inode_identity(os.fstat(state['file_fd']))
                    self.pending_result = (path,self.directory_identity,state['created'])
                except BaseException as error: primary = add_secondary(primary,error)
            for key in ('file_fd','directory_fd'):
                fd,state[key] = state[key],None
                if fd is not None:
                    try: os.close(fd)
                    except BaseException as error: primary = add_secondary(primary,error)
        try:
            guarded(acquire)
            view = memoryview(raw)
            while view:
                b.remaining()
                count = os.write(state['file_fd'],view)
                need(count > 0,'COLLECTOR_WALLET_RESULT_WRITE')
                view = view[count:]
            os.fsync(state['file_fd'])
            need(b.read(path,MAX_RESULT) == raw,'COLLECTOR_WALLET_RESULT_READBACK')
            self.check()
        except BaseException as error:
            primary = error
        finally:
            try: guarded(close_all)
            except BaseException as error: primary = add_secondary(primary,error)
        if primary is None:
            try:
                self.check()
                b.remaining()
            except BaseException as error: primary = error
        if primary is not None:
            raise primary

    def rollback_result(self, primary):
        if self.pending_result is None:
            return
        path,directory_identity,created = self.pending_result
        self.pending_result = None
        try:
            need(inode_identity(path.parent.lstat())[:4] == directory_identity
                 and inode_identity(path.lstat()) == created,
                 'COLLECTOR_WALLET_RESULT_ROLLBACK_IDENTITY')
            path.unlink()
        except FileNotFoundError:
            pass
        except BaseException as error:
            add_secondary(primary,error)
