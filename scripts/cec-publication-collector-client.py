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
             and run.path == lease.path and type(seed) is dict
             and digest(seed.get('tx_id_hex')) and digest(seed.get('payment_sha256'))
             and digest(seed.get('payment_request_sha256')),
             'COLLECTOR_WALLET_RUNTIME')
        self.base, self.run, self.lease = base, run, lease
        self.holder, self.net_fd, self.user_fd = holder, net_fd, user_fd
        self.tx, self.payment_sha = seed['tx_id_hex'], seed['payment_sha256']
        self.pid, self.thread = os.getpid(), threading.get_ident()
        self.sequence, self.failed = 0, False
        self.directory = base.DIRECTORY/'collector-wallet'
        self.directory.mkdir(mode=0o700)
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
        self.namespace = self.check()

    def check(self):
        b = self.base
        need(not self.failed and self.pid == os.getpid() and self.thread == threading.get_ident()
             and b.RUN is self.run and b.CONTRACT.kind == 'publication'
             and b.encoded(b.PLAN) == self.runtime_raw and b.encoded(self.run.manifest) == self.manifest_raw,
             'COLLECTOR_WALLET_OWNER_OR_CONTEXT_CHANGED')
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
            return self._invoke(step, deadline_ns)
        except BaseException:
            self.failed = True
            raise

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
        b.new_file(self.directory/(step+'-result.json'),b.encoded(row,MAX_RESULT))
        return row
