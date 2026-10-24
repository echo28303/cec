#!/usr/bin/env python3
"""One fresh native n4 CEC network, 100 independent payment intents.

Private state is append-only under .local/payment100; only whitelisted evidence
leaves it. --smoke creates two separate fresh pairs and is never a measured run.
"""
from __future__ import annotations
import argparse
import base64
import concurrent.futures as cf
import ctypes
import csv
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import random
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

from cec_payment100_stats import ResourceSampler, summarize_ns, interval_cpu
from cec_resource_policy import load_policy, select_threads, cpu_envelope, apply_cpu_envelope

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = Path('/media/echo/WD4TB1/privacy_coin/cec-support').resolve()
NS = time.monotonic_ns
SECOND = 1_000_000_000
CONFIG = dict(sender_concurrency=6, sender_proof_threads=2,
              receiver_concurrency=4, receiver_proof_threads=1, poll_concurrency=4,
              operation_timeout_s=240, batch_deadline_s=1800, drain_deadline_s=180,
              genesis_timeout_s=1800, poll_initial_s=0.5, poll_max_s=2.0,
              receiver_retry_s=3.0, resource_interval_s=0.15, automatic_submit_retries=0,
              history_busy_retry_limit=8,history_busy_backoff_s=0.1,history_read_deadline_s=20,
              preparation_status_attempt_limit=3)

def dump(path, value):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('w') as f:
        json.dump(value, f, indent=2, allow_nan=False)
        f.write('\n')
    path.chmod(0o600)

def read(path):
    return json.loads(Path(path).read_bytes())

def sha(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def jsonl(path):
    if not Path(path).exists():
        return []
    return [json.loads(line) for line in Path(path).read_bytes().splitlines() if line]

def sender_value(result):
    value=result['value'] or {}
    if not isinstance(value.get('tx_id_hex'),str):
        prepared=next((e for e in jsonl(Path(result['directory'])/'wallet.jsonl')
                       if e.get('stage')=='transaction_prepared'),None)
        if prepared:
            value=dict(tx_id_hex=prepared['tx_id_hex'],admission_reported=False,
                       code='COMMAND_ENDED_AFTER_DURABLE_PREPARATION')
    return value

def validate_network_budget(plan):
    # This is the current fixed-network operational bound, also enforced by
    # the real implementation. It rejects an invalid lab plan before signing.
    queued=(plan['local']['max_pending']*6+1)*(plan['consensus_limits']['max_frame_bytes']+4)
    if queued>32*1024**2:
        raise ValueError('PLAN_EXCEEDS_EXISTING_NETWORK_FRAME_BUDGET')
    return queued

def host_preflight():
    memory={k:int(v.split()[0])*1024 for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines()) if k in ('MemAvailable','MemTotal','SwapTotal','SwapFree')}
    jobs=subprocess.check_output(['ps','-eo','comm='],text=True).splitlines()
    heavy=[j.strip() for j in jobs if j.strip() in ('cargo','rustc','cec-node','cec-wallet','cec-engine-guard','cometbft')]
    if heavy:raise RuntimeError('COMPETING_HEAVY_PROCESSES_REQUIRE_SERIAL_EXECUTION')
    return dict(effective_cpu_affinity_count=len(os.sched_getaffinity(0)),cpu_affinity=sorted(os.sched_getaffinity(0)),
        memory_bytes=memory,disk_free_bytes=shutil.disk_usage(ROOT).free,file_descriptor_limit=resource.getrlimit(resource.RLIMIT_NOFILE),
        process_limit=resource.getrlimit(resource.RLIMIT_NPROC),competing_heavy_processes=heavy,
        hardware_counters='NOT_RUN: perf_event_paranoid='+Path('/proc/sys/kernel/perf_event_paranoid').read_text().strip(),
        resource_policy='six two-thread sender proofs, four one-thread receivers; four validators with two verification workers/one proof thread and one Go worker; OS headroom from measured MemAvailable; no host tuning')

class Commands:
    def __init__(self, base, sampler=None):
        self.base, self.sampler = base, sampler
        self.records = []
        self.lock = threading.Lock()

    def run(self, label, argv, timeout, role='tooling', sample=None, events=False):
        directory = self.base / 'commands' / label
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        environment = os.environ.copy()
        environment.update(RAYON_NUM_THREADS=str(CONFIG['sender_proof_threads'] if role == 'sender' else 1),
                           GOMAXPROCS='1', PYTHONDONTWRITEBYTECODE='1')
        if events:
            environment.update(CEC_BENCH_EVENTS=str(directory / 'wallet.jsonl'),
                               CEC_BENCH_SAMPLE=f'{sample:03}', CEC_BENCH_ROLE=role,
                               CEC_BENCH_HTTP_EVENTS=str(directory / 'http.jsonl'))
        started = NS()
        timed_out = False
        with (directory / 'stdout').open('xb') as out, (directory / 'stderr').open('xb') as err:
            process = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=out,
                                       stderr=err, env=environment, start_new_session=True)
            proc_fields=Path(f'/proc/{process.pid}/stat').read_text().rsplit(')',1)[1].split()
            dump(directory/'active.json',dict(pid=process.pid,start_ticks=proc_fields[19],argv=argv,
                 executable=str(Path(f'/proc/{process.pid}/exe').resolve()),
                 boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
            if self.sampler:
                try:
                    self.sampler.register(process.pid, 'wallet' if role in ('sender','receiver') else 'benchmark')
                except ProcessLookupError:
                    pass  # exact wait4 still accounts for short-lived commands
            deadline = time.monotonic() + timeout
            while True:
                pid, status, usage = os.wait4(process.pid, os.WNOHANG)
                if pid:
                    process.returncode = os.waitstatus_to_exitcode(status)
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    # This unreaped direct child's process group belongs to this command.
                    try: os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                    _, status, usage = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                    break
                time.sleep(0.02)
        ended = NS()
        value = None
        try:
            value = read(directory / 'stdout')
        except (ValueError, OSError):
            pass
        result = dict(label=label, role=role, sample=sample, start_ns=started, end_ns=ended,
                      exit_code=process.returncode, timed_out=timed_out,
                      inclusive_user_cpu_ns=round(usage.ru_utime * SECOND),
                      inclusive_system_cpu_ns=round(usage.ru_stime * SECOND),
                      max_rss_bytes=usage.ru_maxrss * 1024,
                      minor_faults=usage.ru_minflt, major_faults=usage.ru_majflt,
                      voluntary_context_switches=usage.ru_nvcsw,
                      involuntary_context_switches=usage.ru_nivcsw,
                      argv=argv, directory=str(directory), value=value)
        dump(directory / 'command.json', result)
        with self.lock:
            self.records.append(result)
        return result

def load_driver():
    loader = importlib.machinery.SourceFileLoader('payment100_lab', str(ROOT / 'scripts/cec-lab'))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module
    loader.exec_module(module)
    return module

def bounded_public_read(lab, address, body, timeout=5, diagnostics=None):
    """Benchmark-only BUSY/NOT_READY retries for public history reads."""
    if body.get('operation') not in ('get_checkpoint','get_health'):
        return lab.request(address,body,timeout=timeout)
    host,port=address.rsplit(':',1)
    lab.require(host=='127.0.0.1' and 0<int(port)<65536,'LOOPBACK_ONLY')
    deadline=time.monotonic()+20
    for attempt in range(1,9):
        q=lab.urllib.request.Request('http://'+address+'/v0',data=lab.encoded(body),
            headers={'Content-Type':'application/json'},method='POST')
        with lab.OPENER.open(q,timeout=min(timeout,max(.01,deadline-time.monotonic()))) as response:
            raw=response.read(lab.MAX_RESPONSE+1)
        lab.require(len(raw)<=lab.MAX_RESPONSE,'API_RESPONSE_LIMIT')
        if body['operation']=='get_checkpoint':
            value=lab.checkpoints.decode(raw,body,response.headers)
            if value.code is None:
                return value.require_page().checkpoints[0]
            code=value.code
        else:
            value=json.loads(raw,object_pairs_hook=lab.pairs)
            if value.get('ok') is True and value.get('code') is None and isinstance(value.get('data'),dict):
                return value['data']
            code=value.get('code')
        if diagnostics is not None:
            diagnostics.append(dict(operation=body['operation'],height=body.get('height'),attempt=attempt,
                code=code if code in ('BUSY','NOT_READY','NOT_FOUND','MALFORMED') else 'API_REJECTED',ts_ns=NS()))
        if code not in ('BUSY','NOT_READY') or attempt==8 or time.monotonic()+.2>deadline:
            raise lab.LabError('BENCHMARK_PUBLIC_READ_FAILED')
        time.sleep(.2)
    raise lab.LabError('BENCHMARK_PUBLIC_READ_EXHAUSTED')

def namespace_setup():
    # Only the new user-owned network namespace's loopback device changes.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        import fcntl
        request = struct.pack('16sH14s', b'lo', 0, b'')
        flags = struct.unpack('16sH14s', fcntl.ioctl(sock, 0x8913, request))[1]
        fcntl.ioctl(sock, 0x8914, struct.pack('16sH14s', b'lo', flags | 1, b''))
    spec = importlib.util.spec_from_file_location('payment100_net_exec', ROOT / 'scripts/cec-net-exec.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.drop_namespace_capabilities(ctypes.CDLL(None, use_errno=True))

def state_sizes(run):
    def size(paths):
        total = 0
        for parent in paths:
            for p in parent.rglob('*'):
                if p.is_file():
                    total += p.stat().st_size
        return total
    return dict(wallets=size([run / 'wallets']),
                validators=size(list((run / 'validators').glob('*/cec-data'))),
                native=size(list((run / 'validators').glob('*/comet-home/data')) +
                            list((run / 'validators').glob('*/native-guard'))),
                downloaded_history=size([run / 'public-history']))

def public_command(record):
    return {k: record[k] for k in ('role', 'sample', 'start_ns', 'end_ns', 'exit_code',
        'timed_out', 'inclusive_user_cpu_ns', 'inclusive_system_cpu_ns', 'max_rss_bytes',
        'minor_faults', 'major_faults', 'voluntary_context_switches', 'involuntary_context_switches')}

def worker(base, smoke):
    namespace_setup()
    lab = load_driver()
    plan = read(ROOT / 'crates/cec-lab/examples/local-plan.json')
    count = 2 if smoke else 100
    plan['wallets'] = [dict(name=f'S{i:03}', allocations_atomic=['101']) for i in range(1, count+1)] + [
        dict(name=f'R{i:03}', allocations_atomic=[]) for i in range(1, count+1)]
    # Supported capacity and local worker settings, fixed before generation.
    plan['consensus_limits'].update(max_checkpoint_bytes=2_097_152, max_checkpoint_transactions=100)
    plan['local'].update(proof_workers=2, verification_workers=2, node_proof_threads=1,
                         collector_workers=2, max_pending=64, max_per_peer=16,
                         request_timeout_ms=10_000, engine_workers=1)
    validate_network_budget(plan)
    dump(base / 'plan.json', plan)
    preparation = base / 'preparation'
    preparation.mkdir(mode=0o700)
    os.environ['CEC_BENCH_TIMINGS_DIR'] = str(preparation)
    original_command = lab.command
    def bounded_command(argv, log, timeout, threads=2):
        return original_command(argv, log, CONFIG['genesis_timeout_s'] if '__generate' in argv else timeout, threads)
    lab.command = bounded_command
    run_path = base / 'network'
    args = argparse.Namespace(input=str(base/'plan.json'), run_dir=str(run_path),
        engine=str(ROOT/'.local/bin/cometbft-v0.38.26-cec-p0-deps'),
        helper=str(ROOT/'.local/bin/cec-engine-observer'), engine_guard_candidate=None,
        native_peer_proxies=False, node=str(ROOT/'target/release/cec-node'),
        wallet=str(ROOT/'target/release/cec-wallet'), generator=str(ROOT/'target/release/cec-lab'))
    phases = read(base/'preparation.json')
    if 'cpu_envelope' in phases:
        selected_policy = phases['build_resource_policy']['policy']
        args.expected_resource_policy = selected_policy
        args.resource_config = selected_policy['config_path'] if selected_policy['source'] == 'config' else None
    phase_start = NS()
    lab.initialize(args)
    phases['genesis_and_identity_setup'] = dict(start_ns=phase_start, end_ns=NS())
    dump(base/'preparation.json', phases)
    sampler = ResourceSampler(interval_s=CONFIG['resource_interval_s'])
    sampler.register(os.getpid(), 'benchmark')
    sampler.start()
    commands = Commands(base, sampler)
    event_dir = base/'node-events'
    event_dir.mkdir(mode=0o700)
    public_read_diagnostics=[]
    class MeasuredRun(lab.Run):
        def public_request(self,address,body,timeout=5):
            return bounded_public_read(lab,address,body,timeout,public_read_diagnostics)
        def spawn(self, operator, kind, processes):
            previous = {name: os.environ.get(name) for name in ('CEC_BENCH_NODE_EVENTS','CEC_BENCH_HTTP_EVENTS')}
            try:
                if kind == 'node':
                    os.environ['CEC_BENCH_NODE_EVENTS'] = str(event_dir/(operator['operator_id']+'.jsonl'))
                    os.environ['CEC_BENCH_HTTP_EVENTS'] = str(event_dir/(operator['operator_id']+'-http.jsonl'))
                else:
                    for name in previous:
                        os.environ.pop(name, None)
                record = super().spawn(operator, kind, processes)
                sampler.register(record['pid'], 'validator' if kind=='node' else 'native', operator['operator_id'])
                return record
            finally:
                for name, value in previous.items():
                    if value is None: os.environ.pop(name, None)
                    else: os.environ[name] = value
    run = MeasuredRun(run_path)
    ledger = []
    try:
        phase_start = NS()
        run.start()
        phases['network_startup'] = dict(start_ns=phase_start, end_ns=NS())
        configs = base/'configs'
        requests = base/'requests'
        configs.mkdir(mode=0o700)
        requests.mkdir(mode=0o700)
        indices = list(range(1, count+1))
        random.SystemRandom().shuffle(indices)
        nodes = run.manifest['validators']
        addresses = []
        for sample, i in enumerate(indices, 1):
            pair = dict(sample=sample, sender=f'S{i:03}', receiver=f'R{i:03}',
                        sender_validator=(i-1)%4, receiver_validator=i%4,
                        submission_attempts=0, receive_attempts=0, poll_attempts=0,
                        poll_not_found=0, poll_errors=0, admission_reported=False,
                        receipt_verified=False, spendable=False, status='NOT_OFFERED')
            for role in ('sender','receiver'):
                config = read(run_path/'wallet-configs'/(pair[role]+'.json'))
                config['api_address'] = nodes[pair[role+'_validator']]['api_address']
                config['proof_threads'] = CONFIG[role+'_proof_threads']
                path = configs/f'{sample:03}-{role}.json'
                dump(path, config)
                pair[role+'_config'] = str(path)
            ledger.append(pair)
        phase_start = NS()
        def prepare_pair(pair):
            for role, wanted in (('sender',101),('receiver',0)):
                config = pair[role+'_config']
                address = commands.run(f'prep-{pair["sample"]:03}-{role}-address',
                    [run.binary('wallet'),'address','--config',config], CONFIG['operation_timeout_s'])
                for attempt in range(1,CONFIG['preparation_status_attempt_limit']+1):
                    status = commands.run(f'prep-{pair["sample"]:03}-{role}-status-{attempt:02}',
                        [run.binary('wallet'),'status','--config',config], CONFIG['operation_timeout_s'],role,pair['sample'],events=True)
                    if status['exit_code']==0:break
                    code=Path(status['directory'],'stderr').read_text().strip()
                    if code!='BUSY':break
                    time.sleep(0.25*attempt)
                if address['exit_code'] != 0 or status['exit_code'] != 0:
                    raise RuntimeError('INITIAL_WALLET_SYNC_FAILED')
                v = status['value']
                if int(v['balances_atomic']['SPENDABLE']) != wanted or v['pending_tx_ids']:
                    raise RuntimeError('INITIAL_FUNDING_SPENDABILITY_MISMATCH')
                pair[role+'_address'] = address['value']['address']
            path = requests/f'{pair["sample"]:03}.json'
            dump(path, dict(address=pair['receiver_address'],amount=90))
            pair['request'] = str(path)
            return pair
        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(prepare_pair, ledger))
        for pair in ledger:
            addresses += [pair['sender_address'], pair['receiver_address']]
        if len(set(addresses)) != count*2 or len(list((run_path/'wallets').iterdir())) != count*2:
            raise RuntimeError('INDEPENDENT_WALLET_CENSUS_MISMATCH')
        phases['initial_synchronization_and_address_issuance'] = dict(start_ns=phase_start,end_ns=NS())
        phases['preparation_end_ns'] = NS()
        dump(base/'preparation.json',phases)
        dump(base/'configuration-frozen.json',dict(config=CONFIG,plan=plan,
            wallet_count=count*2,config_hashes={p.name:sha(p) for p in configs.iterdir()},
            topology='one isolated user-owned network namespace; literal loopback; four native validators',
            time_namespace=str(os.readlink('/proc/self/ns/time')),network_namespace=str(os.readlink('/proc/self/ns/net'))))
        dump(base/'private-ledger.json',ledger)
        before_sizes = state_sizes(run_path)
        before = sampler.mark('measured_start')
        offered = NS()
        for pair in ledger:
            pair.update(offered_ns=offered,status='OFFERED',next_poll_ns=None,next_receive_ns=None)
        dump(base/'private-ledger.json',ledger)  # all intents offered before any proof worker starts
        coordinator_events = []
        def point(pair, stage, at=None, **extra):
            coordinator_events.append(dict(sample=pair['sample'],stage=stage,ts_ns=NS() if at is None else at,
                                           clock='CLOCK_MONOTONIC',role='coordinator',**extra))
        for pair in ledger: point(pair,'intent_offered',offered)
        active = dict(sender=0,receiver=0,sender_peak=0,receiver_peak=0)
        activity_lock = threading.Lock()
        deadline=offered+CONFIG['batch_deadline_s']*SECOND
        drain_end=deadline+CONFIG['drain_deadline_s']*SECOND
        def command_job(pair,role,attempt):
            with activity_lock:
                active[role] += 1
                active[role+'_peak'] = max(active[role+'_peak'],active[role])
            started = NS()
            point(pair,role+'_worker_start',started,attempt=attempt)
            if role=='sender': pair['worker_start_ns']=started
            argv=[run.binary('wallet'),'send' if role=='sender' else 'receive','--config',pair[role+'_config'],
                  '--request',pair['request']]
            if role=='receiver': argv += ['--tx-id',pair['tx_id_hex']]
            try:
                remaining=max(0.01,(drain_end-NS())/SECOND)
                return commands.run(f'{role}-{pair["sample"]:03}-{attempt:02}',argv,
                    min(CONFIG['operation_timeout_s'],remaining),role,pair['sample'],events=True)
            finally:
                with activity_lock: active[role] -= 1
        def poll(pair,due):
            started=NS()
            point(pair,'receiver_poll_started',started,scheduled_ns=due,attempt=pair['poll_attempts'])
            payload=dict(operation='get_artifact',tx_id_hex=pair['tx_id_hex'],kind='receipt')
            request_bytes=lab.encoded(payload)
            response_bytes=None
            try:
                address=nodes[pair['receiver_validator']]['api_address']
                query=lab.urllib.request.Request('http://'+address+'/v0',data=request_bytes,
                    headers={'Content-Type':'application/json'},method='POST')
                with lab.OPENER.open(query,timeout=max(0.01,min(5,(drain_end-NS())/SECOND))) as response:
                    raw_response=response.read(lab.MAX_RESPONSE+1)
                response_bytes=len(raw_response)
                if response_bytes>lab.MAX_RESPONSE:raise ValueError('API_RESPONSE_LIMIT')
                envelope=json.loads(raw_response,object_pairs_hook=lab.pairs)
                if envelope.get('ok') is not True:
                    code=envelope.get('code')
                    return dict(success=False,error=code if code in ('NOT_FOUND','BUSY','NOT_READY','UNAVAILABLE') else 'API_REJECTED',
                        not_found=code=='NOT_FOUND',at_ns=NS(),request_bytes=len(request_bytes),response_bytes=response_bytes)
                result=envelope['data']
                blob=base64.b64decode(result['artifact_b64'],validate=True)
                if result.get('tx_id_hex')!=pair['tx_id_hex'] or result.get('kind')!='receipt':
                    raise ValueError('RECEIPT_CONTEXT')
                return dict(success=True,receipt_bytes=len(blob),at_ns=NS(),request_bytes=len(request_bytes),response_bytes=response_bytes)
            except Exception as error:
                return dict(success=False,error=type(error).__name__,not_found=False,at_ns=NS(),request_bytes=len(request_bytes),response_bytes=response_bytes)
        sender_pool=cf.ThreadPoolExecutor(max_workers=CONFIG['sender_concurrency'])
        receiver_pool=cf.ThreadPoolExecutor(max_workers=CONFIG['receiver_concurrency'])
        poll_pool=cf.ThreadPoolExecutor(max_workers=CONFIG['poll_concurrency'])
        sends={sender_pool.submit(command_job,p,'sender',1):p for p in ledger}
        polls, receives = {},{}
        deadline_observed=False
        last_progress=0
        try:
            while NS()<drain_end:
                now=NS()
                if now>=deadline and not deadline_observed:
                    deadline_observed=True
                    dump(base/'deadline-outcomes.json',[{k:p.get(k) for k in ('sample','admission_reported','receipt_verified','spendable')} for p in ledger])
                for future in list(sends):
                    if not future.done(): continue
                    pair=sends.pop(future)
                    result=future.result()
                    pair['sender_command']=result
                    pair['submission_attempts']=1
                    value=sender_value(result)
                    if isinstance(value.get('tx_id_hex'),str):
                        pair['tx_id_hex']=value['tx_id_hex']
                        pair['handoff_ns']=NS()
                        pair['next_poll_ns']=pair['handoff_ns']
                        pair['admission_reported']=value.get('admission_reported') is True
                        pair['status']='ADMITTED' if pair['admission_reported'] else 'SUBMISSION_UNRESOLVED'
                        point(pair,'coordinator_tx_id_handoff',pair['handoff_ns'])
                    else:
                        pair['status']='PREPARATION_FAILED'
                for future in list(polls):
                    if not future.done(): continue
                    pair=polls.pop(future)
                    pair['poll_active']=False
                    result=future.result()
                    point(pair,'receiver_poll_finished',result['at_ns'],succeeded=result['success'],
                          request_bytes=result['request_bytes'],response_bytes=result['response_bytes'],code=result.get('error'))
                    if result['success']:
                        pair.setdefault('receipt_observed_ns',result['at_ns'])
                        pair['receipt_bytes']=result['receipt_bytes']
                        pair['next_poll_ns']=None
                        pair['next_receive_ns']=result['at_ns']
                    else:
                        pair['poll_not_found']+=int(result['not_found'])
                        pair['poll_errors']+=int(not result['not_found'])
                        backoff=min(CONFIG['poll_max_s'],CONFIG['poll_initial_s']*2**min(pair['poll_attempts']-1,4))
                        pair['next_poll_ns']=result['at_ns']+round(backoff*SECOND)
                        point(pair,'receiver_poll_backoff',result['at_ns'],backoff_ns=round(backoff*SECOND))
                for future in list(receives):
                    if not future.done(): continue
                    pair=receives.pop(future)
                    pair['receive_active']=False
                    result=future.result()
                    pair.setdefault('receiver_commands',[]).append(result)
                    value=result['value'] or {}
                    if result['exit_code']==0 and value.get('receipt_independently_verified') is True:
                        pair['receipt_verified']=True
                        pair.setdefault('receipt_verified_observed_ns',result['end_ns'])
                        if value.get('received_spendable') is True:
                            pair.update(spendable=True,status='SPENDABLE',spendable_observed_ns=result['end_ns'],
                                        checkpoint_height_verified=value['checkpoint_height_verified'])
                    if not pair['spendable']:
                        pair['next_receive_ns']=NS()+round(CONFIG['receiver_retry_s']*SECOND)
                # Fair rounds: a poll occupies a worker for one bounded RPC only.
                for pair in sorted(ledger,key=lambda p:p.get('next_poll_ns') or 2**64):
                    due=pair.get('next_poll_ns')
                    if len(polls)>=CONFIG['poll_concurrency']: break
                    if due is not None and due<=now and not pair.get('poll_active'):
                        pair['poll_attempts']+=1
                        pair['poll_active']=True
                        polls[poll_pool.submit(poll,pair,due)]=pair
                for pair in sorted(ledger,key=lambda p:p.get('next_receive_ns') or 2**64):
                    due=pair.get('next_receive_ns')
                    if len(receives)>=CONFIG['receiver_concurrency']: break
                    if due is not None and due<=now and not pair.get('receive_active') and not pair['spendable']:
                        pair['receive_active']=True
                        pair['next_receive_ns']=None
                        pair['receive_attempts']+=1
                        point(pair,'receiver_processing_scheduled',now,due_ns=due,attempt=pair['receive_attempts'])
                        receives[receiver_pool.submit(command_job,pair,'receiver',pair['receive_attempts'])]=pair
                if not sends and not polls and not receives and all(p['spendable'] or p['status']=='PREPARATION_FAILED' for p in ledger):
                    break
                if now-last_progress>30*SECOND:
                    print(json.dumps(dict(progress='payment100',offered=count,submitted=sum(p['submission_attempts'] for p in ledger),
                        receipts=sum(p['receipt_verified'] for p in ledger),spendable=sum(p['spendable'] for p in ledger),elapsed_s=(now-offered)/SECOND)),flush=True)
                    last_progress=now
                time.sleep(0.05)
        finally:
            sender_pool.shutdown(wait=True,cancel_futures=True)
            receiver_pool.shutdown(wait=True,cancel_futures=True)
            poll_pool.shutdown(wait=True,cancel_futures=True)
        # Reconcile operations finishing at the boundary too. Never discard a
        # valid result solely because shutdown occurred after the last loop tick.
        for future,pair in sends.items():
            if future.cancelled():
                pair['status']='UNRESOLVED'
                continue
            result=future.result()
            pair['sender_command']=result
            pair['submission_attempts']=1
            value=sender_value(result)
            if isinstance(value.get('tx_id_hex'),str):
                pair['tx_id_hex']=value['tx_id_hex']
                pair['handoff_ns']=NS()
                pair['admission_reported']=value.get('admission_reported') is True
                pair['status']='SUBMISSION_UNRESOLVED'
            else:
                pair['status']='PREPARATION_FAILED'
        for future,pair in receives.items():
            if future.cancelled():continue
            result=future.result()
            pair.setdefault('receiver_commands',[]).append(result)
            value=result['value'] or {}
            if result['exit_code']==0 and value.get('receipt_independently_verified') is True:
                pair['receipt_verified']=True
                pair.setdefault('receipt_verified_observed_ns',result['end_ns'])
                if value.get('received_spendable') is True:
                    pair.update(spendable=True,status='SPENDABLE',spendable_observed_ns=result['end_ns'],
                                checkpoint_height_verified=value['checkpoint_height_verified'])
        ended=NS()
        after=sampler.mark('measured_end')
        after_sizes=state_sizes(run_path)
        for p in ledger:
            if not p['spendable'] and p['status']!='PREPARATION_FAILED': p['status']='UNRESOLVED'
        dump(base/'coordinator-events.json',coordinator_events)
        dump(base/'private-ledger.json',ledger)
        dump(base/'batch.json',dict(offered_ns=offered,end_ns=ended,deadline_ns=deadline,drain_end_ns=drain_end,
             deadline_observed=deadline_observed,activity=active,before=before,after=after,
             state_before=before_sizes,state_after=after_sizes))
        phase_start=NS()
        # Supported independent native/signature replay through every validator.
        verification=run.verify()
        dump(base/'network-verification.json',verification)
        dump(base/'postrun-public-read-retries.json',public_read_diagnostics)
        def verify_sender(pair):
            return commands.run(f'post-{pair["sample"]:03}-sender-status',
                [run.binary('wallet'),'status','--config',pair['sender_config']],CONFIG['operation_timeout_s'],'sender',pair['sample'],events=True)
        with cf.ThreadPoolExecutor(max_workers=4) as pool:
            final_senders=list(pool.map(verify_sender,ledger))
        failed=[(i,p) for i,(p,r) in enumerate(zip(ledger,final_senders))
                if r['exit_code']!=0 and Path(r['directory'],'stderr').read_text().strip()=='BUSY']
        if failed:
            # Post-run only: retain failed online reads and let the normal CLI
            # independently replay the same signed public files. Fresh cache
            # copies avoid sharing wallet state or overlapping cache writes.
            cache_root=base/'postrun-offline';cache_root.mkdir(mode=0o700)
            history=run_path/verification['evidence']/nodes[0]['operator_id']
            def offline_sender(item):
                i,p=item;cache=cache_root/f'{p["sample"]:03}-history';cache.mkdir(mode=0o700)
                for height in range(1,verification['height']+1):
                    for kind in ('block','commit'):
                        shutil.copyfile(history/f'{kind}-{height}.json',cache/f'{kind}-{height}.json')
                config=read(p['sender_config']);config['history_cache']=str(cache)
                path=cache_root/f'{p["sample"]:03}-config.json';dump(path,config)
                result=commands.run(f'post-{p["sample"]:03}-sender-offline-status',
                    [run.binary('wallet'),'status','--config',str(path),'--offline-height',str(verification['height'])],
                    CONFIG['operation_timeout_s'],'sender',p['sample'],events=True)
                return i,result
            with cf.ThreadPoolExecutor(max_workers=4) as pool:
                for i,result in pool.map(offline_sender,failed):final_senders[i]=result
        for p,r in zip(ledger,final_senders):
            v=r['value'] or {}
            p['change_verified']=r['exit_code']==0 and v.get('balances_atomic',{}).get('SPENDABLE')=='10' and not v.get('pending_tx_ids',[1])
        dump(base/'private-ledger.json',ledger)
        phases['postrun_verification']=dict(start_ns=phase_start,end_ns=NS())
        dump(base/'preparation.json',phases)
        dump(base/'commands.json',commands.records)
        dump(base/'resources.json',sampler.finish())
    except BaseException as error:
        dump(base/'BLOCKED.json',dict(error_type=type(error).__name__,code=str(error) if isinstance(error,lab.LabError) else type(error).__name__,
                                     last_completed_stage='see retained preparation and command records'))
        dump(base/'private-ledger.json',ledger)
        dump(base/'commands.json',commands.records)
        dump(base/'resources.json',sampler.finish())
        raise
    finally:
        cleanup_start=NS()
        result=run.stop()
        dump(base/'cleanup.json',dict(start_ns=cleanup_start,end_ns=NS(),result=result,
             active_owned_processes=sum(run.check_process(r) for r in run.processes())))
    return 0

def event_time(events, stage, phase=None):
    values=[e.get('ts_ns') for e in events if e.get('stage')==stage and (phase is None or e.get('phase')==phase) and e.get('ts_ns') is not None]
    return min(values) if values else None

def export(base, smoke):
    ledger=read(base/'private-ledger.json')
    batch=read(base/'batch.json')
    resources=read(base/'resources.json')
    phases=read(base/'preparation.json')
    manifest=read(base/'network/manifest.json')
    source=read(base/'source.json')
    commands=read(base/'commands.json')
    samples=[]
    raw=[]
    node_events=[]
    tx_to_sample={p['tx_id_hex']:p['sample'] for p in ledger if p.get('tx_id_hex')}
    for path in (base/'node-events').glob('*.jsonl'):
        if path.name.endswith('-http.jsonl'): continue
        for e in jsonl(path):
            sample=tx_to_sample.get(e.get('tx_id_hex'))
            if sample is None: continue
            e={k:v for k,v in e.items() if k!='tx_id_hex'}
            e.update(sample=sample,validator=path.stem,role='validator',ts_ns=e.pop('monotonic_ns',None))
            raw.append(e)
            node_events.append(e)
    receipt_times={}
    for e in node_events:
        if e.get('stage')=='RECEIPT_RETENTION' and e.get('outcome')=='SUCCESS':
            sample=e['sample']
            receipt_times[sample]=min(receipt_times.get(sample,2**64),e['ts_ns'])
    for p in ledger:
        sender=p.get('sender_command')
        se=jsonl(Path(sender['directory'])/'wallet.jsonl') if sender else []
        re=[]
        for r in p.get('receiver_commands',[]): re.extend(jsonl(Path(r['directory'])/'wallet.jsonl'))
        for e in se+re:
            raw.append({k:v for k,v in e.items() if k not in ('tx_id_hex',)})
        s=dict(sample=p['sample'],outcome=p['status'],offered_ns=p['offered_ns'],
               worker_start_ns=p.get('worker_start_ns'),proof_start_ns=event_time(se,'native_proof_started'),
               proof_ready_ns=event_time(se,'native_proof_complete'),submission_ns=event_time(se,'submit_request_started'),
               admission_response_ns=event_time(se,'submit_request_complete'),admission_reported=p['admission_reported'],
               receipt_network_ns=receipt_times.get(p['sample']),receipt_poll_observed_ns=p.get('receipt_observed_ns'),
               receiver_decrypt_ns=min((e['ts_ns'] for e in re if e.get('stage')=='note_trial_decrypt' and e.get('matches')),default=None),
               receiver_receipt_verified_ns=event_time(re,'recipient_verification_complete'),
               receiver_spendable_ns=p.get('spendable_observed_ns') if p['spendable'] else None,
               checkpoint_height_verified=p.get('checkpoint_height_verified'),receipt_verified=p['receipt_verified'],
               spendable=p['spendable'],change_verified=p.get('change_verified'),
               submission_attempts=p['submission_attempts'],receive_attempts=p['receive_attempts'],
               poll_attempts=p['poll_attempts'],poll_not_found=p['poll_not_found'],poll_errors=p['poll_errors'],
               receipt_bytes=p.get('receipt_bytes'),sender_exit_code=sender['exit_code'] if sender else None)
        prepared=next((e for e in se if e.get('stage')=='transaction_prepared'),{})
        for field in ('transaction_bytes','proof_bytes','input_count','real_output_count','action_count','change_created'):
            s[field]=prepared.get(field)
        for field in ('worker_start','proof_ready','submission','admission_response','receipt_network','receiver_decrypt','receiver_receipt_verified','receiver_spendable'):
            end=s.get(field+'_ns')
            s['intent_to_'+field+'_ns']=end-s['offered_ns'] if end is not None else None
        s['proof_duration_ns']=s['proof_ready_ns']-s['proof_start_ns'] if s['proof_start_ns'] is not None and s['proof_ready_ns'] is not None else None
        for field in ('receipt_network','receiver_spendable'):
            end=s.get(field+'_ns')
            s['submission_to_'+field+'_ns']=end-s['submission_ns'] if end is not None and s['submission_ns'] is not None else None
        trials=[e for e in re if e.get('stage')=='note_trial_decrypt']
        s['note_decryption_total_ns']=sum(e['duration_ns'] for e in trials) if trials else None
        s['note_decryption_attempts']=sum(e.get('attempts',0) for e in trials) if trials else None
        s['note_decryption_matches']=sum(e.get('matches',0) for e in trials) if trials else None
        s['note_decryption_duplicates']=sum(e.get('duplicates',0) for e in trials) if trials else None
        successful_receives=[r for r in p.get('receiver_commands',[]) if r['exit_code']==0]
        s['whole_receiver_processing_ns']=successful_receives[0]['end_ns']-successful_receives[0]['start_ns'] if successful_receives else None
        for stage in ('wallet_unlock_open','crypto_genesis_initialization','history_download','history_native_verification_ledger_replay','wallet_scan_witness_reconstruction','wallet_scan_persistence','receipt_decode_verify'):
            ends=[e.get('duration_ns') for e in re if e.get('stage')==stage and e.get('phase')=='end' and e.get('duration_ns') is not None]
            s[stage+'_total_ns']=sum(ends) if ends else None
        samples.append(s)
    raw.extend(read(base/'coordinator-events.json'))
    raw.sort(key=lambda e:e.get('ts_ns') or 0)
    metrics={k:summarize_ns(s[k] for s in samples) for k in samples[0] if k.endswith('_ns') and not k in (
        'offered_ns','worker_start_ns','proof_start_ns','proof_ready_ns','submission_ns','admission_response_ns',
        'receipt_network_ns','receipt_poll_observed_ns','receiver_decrypt_ns','receiver_receipt_verified_ns','receiver_spendable_ns')}
    milestones={}
    rates={}
    for field in ('proof_ready_ns','admission_response_ns','receipt_network_ns','receiver_receipt_verified_ns','receiver_spendable_ns'):
        times=sorted(s[field] for s in samples if s[field] is not None and (field!='admission_response_ns' or s['admission_reported']))
        milestones[field]={str(n):(times[n-1]-batch['offered_ns'])/SECOND if len(times)>=n else None for n in (1,50,95,100)}
        rates[field]=dict(completed_count=len(times),start_ns=batch['offered_ns'],end_ns=max(times) if times else None,
                         completed_per_second=len(times)*SECOND/(max(times)-batch['offered_ns']) if times else None)
    before=resources['samples'][batch['before']['sample_index']]
    after=resources['samples'][batch['after']['sample_index']]
    measured_samples=resources['samples'][batch['before']['sample_index']:batch['after']['sample_index']+1]
    measured_peak_rss=max(s['simultaneous_sum_rss_bytes'] for s in measured_samples)
    # Marks are complete snapshots. Long-lived roots own CPU and waited verifier
    # child CPU are disjoint from wallets' exact exit getrusage records.
    by_role={}
    per_validator={}
    def charge(role,user,system,validator=None):
        value=by_role.setdefault(role,dict(user_cpu_ns=0,system_cpu_ns=0))
        value['user_cpu_ns']+=user
        value['system_cpu_ns']+=system
        if validator:
            value=per_validator.setdefault(validator,{}).setdefault(role,dict(user_cpu_ns=0,system_cpu_ns=0))
            value['user_cpu_ns']+=user; value['system_cpu_ns']+=system
    def process_rows(mark):
        return {(p['identity']['pid'],p['identity']['start_ticks']):p for p in mark.get('processes',[])}
    start_rows,end_rows=process_rows(before),process_rows(after)
    for key,last in end_rows.items():
        first=start_rows.get(key)
        if not first or last.get('role') not in ('validator','native','benchmark'): continue
        delta=interval_cpu(first,last,resources['ticks_per_second'])
        if not delta.get('available'): continue
        charge({'native':'native_consensus','benchmark':'benchmark_tooling'}.get(last['role'],last['role']),delta['user_ns'],delta['system_ns'],last.get('validator'))
        if last['role']!='benchmark':
            charge('verifier_helpers',delta['waited_child_user_ns'],delta['waited_child_system_ns'],last.get('validator'))
    measured_commands=[c for c in commands if c['role'] in ('sender','receiver') and batch['offered_ns']<=c['start_ns']<=batch['end_ns']]
    for c in measured_commands:
        events=jsonl(Path(c['directory'])/'wallet.jsonl')
        usage=next((e for e in events if e.get('stage')=='process_resource_usage'),None)
        if usage:
            # Exact wait4 includes exit/flush after the final observation. Its
            # waited-child split is complete before that observation is emitted.
            charge(c['role']+'_wallets',c['inclusive_user_cpu_ns']-usage['waited_children_user_cpu_ns'],
                   c['inclusive_system_cpu_ns']-usage['waited_children_system_cpu_ns'])
            charge('verifier_helpers',usage['waited_children_user_cpu_ns'],usage['waited_children_system_cpu_ns'])
        else:
            charge(c['role']+'_wallet_and_helpers_unseparated',c['inclusive_user_cpu_ns'],c['inclusive_system_cpu_ns'])
    wall_ns=batch['end_ns']-batch['offered_ns']
    for v in by_role.values():
        v['total_cpu_seconds']=(v['user_cpu_ns']+v['system_cpu_ns'])/SECOND
        v['average_occupied_cores']=v['total_cpu_seconds']/(wall_ns/SECOND)
    total=sum(v['total_cpu_seconds'] for v in by_role.values())
    net_before=before.get('network',{})
    net_after=after.get('network',{})
    network={k:(net_after[k]-net_before[k] if net_after.get(k) is not None and net_before.get(k) is not None else None) for k in set(net_before)|set(net_after)}
    counts=dict(wallets_created=len(ledger)*2,payments_offered=len(ledger),payments_submitted=sum(s['submission_ns'] is not None for s in samples),
                admitted=sum(s['admission_reported'] for s in samples),verified_receipts=sum(s['receipt_verified'] for s in samples),
                independently_verified_spendable=sum(s['spendable'] for s in samples),
                failures=sum(s['outcome']=='PREPARATION_FAILED' for s in samples),
                unresolved=sum(s['outcome']=='UNRESOLVED' for s in samples),
                admission_rejections=sum(s['submission_ns'] is not None and not s['admission_reported'] for s in samples),
                successful_change_checks=sum(s['change_verified'] is True for s in samples))
    result=dict(schema='cec-payment100-summary-v1',run_name=base.name,experiment='two-pair smoke' if smoke else '100-intent development benchmark',
        counts=counts,preparation_seconds=(phases['preparation_end_ns']-phases['preparation_start_ns'])/SECOND,
        batch_seconds=wall_ns/SECOND,timing_summary=metrics,milestones_seconds=milestones,rates=rates,
        cpu=dict(total_cpu_seconds=total,roles=by_role,per_validator=per_validator,
                 cpu_seconds_per_intended=total/len(ledger),cpu_seconds_per_completed=total/counts['independently_verified_spendable'] if counts['independently_verified_spendable'] else None),
        network=network,measured_peak_simultaneous_sum_rss_bytes=measured_peak_rss,
        state_growth_bytes={k:batch['state_after'][k]-batch['state_before'][k] for k in batch['state_before']},
        network_verification=read(base/'network-verification.json')['verified'],cleanup=read(base/'cleanup.json'),
        configuration=CONFIG,quantiles='tail quantiles nearest-rank ceil(p*n); ordinary median; successful observations conditional on available milestone',
        instrumentation_overhead='unquantified; opt-in event writes and sampled /proc observer active',
        source=source)
    staging=base/'export-staging'
    staging.mkdir(mode=0o700)
    dump(staging/'summary.json',result)
    dump(staging/'manifest.json',dict(run_name=base.name,code_commit=manifest['code_commit'],source=source,
        binaries={k:dict(sha256=v['sha256']) for k,v in manifest['binaries'].items()},
        profile_id_hex=manifest['profile_id_hex'],configuration=CONFIG,
        build_resource_policy=phases.get('build_resource_policy'),
        plan_public={k:v for k,v in read(base/'plan.json').items() if k!='wallets'},
        monotonic_clock='CLOCK_MONOTONIC integer nanoseconds; same host, boot and time namespace; no wall clock subtraction'))
    dump(staging/'preparation.json',phases)
    shutil.copyfile(base/'preparation/generation-timings.json',staging/'generation-timings.json')
    dump(staging/'outcomes.json',samples)
    dump(staging/'commands.json',[public_command(c) for c in commands])
    dump(staging/'resource-counters.json',resources)
    dump(staging/'network-counters.json',network)
    with (staging/'timing-events.jsonl').open('w') as f:
        for e in raw: f.write(json.dumps(e,separators=(',',':'))+'\n')
    with (staging/'payments.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(samples[0]))
        writer.writeheader();writer.writerows(samples)
    http=[]
    for c in commands:
        if c['role'] in ('sender','receiver'):
            for e in jsonl(Path(c['directory'])/'http.jsonl'):
                e.update(role=c['role'],sample=c['sample']); http.append(e)
    for path in (base/'node-events').glob('*-http.jsonl'):
        http.extend(dict(e,role='validator_rpc',validator=path.stem.removesuffix('-http')) for e in jsonl(path))
    dump(staging/'http-counters.json',http)
    report_lines=[f'# CEC {result["experiment"]}: {base.name}', '',
        f'{counts["wallets_created"]} independent fresh wallets; {counts["payments_offered"]} offered intents; '
        f'{counts["payments_submitted"]} submitted; {counts["verified_receipts"]} verified receipts; '
        f'{counts["independently_verified_spendable"]} independently verified spendable; '
        f'{counts["failures"]} preparation failures; {counts["unresolved"]} unresolved.', '',
        f'Preparation {result["preparation_seconds"]:.3f} s; measured batch {result["batch_seconds"]:.3f} s. '
        'No re-spend payments executed. This finite local workload does not estimate maximum chain capacity or WAN behavior.', '',
        '| Timing population (seconds) | n | median | mean | p90 | p95 | p99 | max |',
        '|---|---:|---:|---:|---:|---:|---:|---:|']
    for k,v in metrics.items():
        fmt=lambda x:'null' if x is None else f'{x/SECOND:.6f}'
        report_lines.append('| '+k+' | '+str(v['n'])+' | '+' | '.join(fmt(v[x]) for x in ('median_ns','mean_ns','p90_ns','p95_ns','p99_ns','max_ns'))+' |')
    report_lines += ['',result['quantiles']+'. Missing observations are null. With 100 samples the extreme tail is weakly established.', '',
        '| Milestone from common intent barrier (seconds) | first | 50th | 95th | 100th |',
        '|---|---:|---:|---:|---:|']
    for k,v in milestones.items():
        report_lines.append('| '+k+' | '+' | '.join('null' if v[str(n)] is None else f'{v[str(n)]:.3f}' for n in (1,50,95,100))+' |')
    report_lines += ['',f'Total measured CPU {total:.3f} CPU-s; {total/len(ledger):.3f} CPU-s per intended payment. '
        f'Conditional per completed payment: {result["cpu"]["cpu_seconds_per_completed"]}.', '',
        '| CPU role | CPU seconds | average occupied cores over batch |', '|---|---:|---:|']
    for k,v in by_role.items():report_lines.append(f'| {k} | {v["total_cpu_seconds"]:.3f} | {v["average_occupied_cores"]:.3f} |')
    report_lines += ['',f'Measured-batch sampled simultaneous sum RSS peak: {measured_peak_rss} bytes (shared pages may be counted in multiple RSS values; sequential samples). '
        'Hardware counters unavailable under perf_event_paranoid=4; not collected. Stage-level CPU attribution is null.', '',
        'Network counters use only loopback TX in an otherwise isolated network namespace for aggregate transfer bytes; RX is retained as a cross-check and never added to TX. '
        'Totals include native consensus, CEC P2P/collector, wallet HTTP, checkpoint/history and local RPC; route split unavailable. '
        'HTTP application payload sizes and connect/handshake/RPC spans are separately retained; RPC includes server work and scheduling. '
        'Polling traffic contributes to totals. No subtraction of CPU from elapsed time.', '',
        'Genesis funding is proof-checked. Each sender holds one 101-unit note, pays 90 with fee 1 and 10 change; each receiver starts empty. '
        'Sender and receiver API validators differ. Receiver requests use coordinator-supplied transaction IDs and expected address/amount; '
        'this does not demonstrate a private messaging/discovery service. No decrypted note, witness or trusted replay is handed to a receiver.', '',
        'Receiver pure decryption totals sum actual action attempts, including misses and duplicates over all recorded receiver commands. '
        'Whole receive duration includes unlock, profile/genesis initialization, public history download, native verification and full replay, scanning, witness reconstruction, receipt checks and encrypted persistence. '
        'Receipt availability uses originating collector durable retention timestamps; polling observation is later. Spendability uses successful independently verified wallet checks and is observed at process completion. '
        'Actual native-finality timestamp and its exact observation delay are unavailable; checkpoint inclusion is independently verified in receiver history.', '',
        '| Measurement coverage | Classification | Boundary / reason |', '|---|---|---|',
        '| Intent, queue, native proof and authorization | Direct | common host monotonic clock; opt-in stage points |',
        '| Actual note trial decryption | Direct | timer surrounds each native action decrypt; attempts/matches/duplicates |',
        '| History native signatures and ledger replay | Combined | replay stream interleaves verifier and ledger work |',
        '| Output encryption | Combined | upstream unsigned builder includes encryption |',
        '| Complete receipt network retention | Direct | durable collector writer success before receipt relay |',
        '| Signed inclusion and spendability | Direct observation | native verifier + CEC replay + wallet witness/amount/lock eligibility |',
        '| Native finality creation time | Unavailable | no consensus monotonic event hook |',
        '| CPU by role | Direct/derived | wallet self/children getrusage; long-lived /proc deltas; no summed overlap |',
        '| Memory / disk IO | Sampled | /proc; RSS shared pages and missing short-process IO limits |',
        '| Network route total | Direct | isolated loopback TX, one count per transfer |',
        '| Pure transit and per-route transport bytes | Unavailable | interface boundaries do not separate server/transport or routes |',
        '| Hardware cycles/instructions/cache/electricity/GPU | Unavailable | counters not permitted; no energy inference |', '',
        'Instrumentation overhead is unquantified. Receiver polling, queueing and backoff are retained in raw coordinator events. '
        'Deadlines, worker budgets, source and binary bindings are in manifest.json. Per-validator counters and time-aligned samples are in resource-counters.json. '
        'Preparation, measured workload, post-run verification and cleanup boundaries are distinct. Failures and censored observations remain in outcomes.json.', '',
        'Rerun: `python3 scripts/cec-bench-payment100.py` (new run identity and new keys/state).', '',
        f'Owned processes after cleanup: {result["cleanup"]["active_owned_processes"]}. All private state retained under the run directory.']
    (staging/'REPORT.md').write_text('\n'.join(report_lines)+'\n')
    # Lossless bounded chunks and supplementary real-stage analysis share the
    # same stopped run. Preserve this first candidate rather than overwrite it.
    from cec_payment100_finalize import finish
    finish(base, smoke)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--smoke',action='store_true')
    parser.add_argument('--worker',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--skip-build',action='store_true',help='reuse already source-matched optimized locked binaries')
    parser.add_argument('--resource-config',type=Path,help='execution defaults; workload settings remain fixed')
    parser.add_argument('--jobs',type=int,help='lower override of the configured Cargo ceiling')
    parser.add_argument('--export',type=Path,help='export an already stopped retained run')
    parser.add_argument('--rerun-of',type=Path,help='identify the one retained failed preparation/run this fresh rerun succeeds')
    args=parser.parse_args()
    os.umask(0o077)
    if args.export:
        export(args.export.resolve(),args.smoke);return 0
    if args.worker:
        return worker(args.worker.resolve(),args.smoke)
    # --skip-build still creates a fresh environment. Retained worker/export
    # dispatch above remains independent of current policy.
    policy=load_policy(args.resource_config)
    envelope=cpu_envelope(policy)
    apply_cpu_envelope(envelope,policy)
    cargo_jobs=None if args.skip_build else select_threads(policy,'cargo_jobs',args.jobs)
    start=NS()
    name=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+('-smoke-' if args.smoke else '-rerun02-' if args.rerun_of else '-measured-')+uuid.uuid4().hex[:8]
    base=ROOT/'.local/payment100'/name
    base.mkdir(mode=0o700,parents=True)
    prep=dict(preparation_start_ns=start,
              cpu_envelope=envelope,
              build_resource_policy=dict(policy=policy,cargo_jobs=cargo_jobs,build_requested=not args.skip_build))
    if args.rerun_of:
        if not (args.rerun_of.resolve()/'cleanup.json').exists():raise RuntimeError('RETAINED_STOPPED_PREDECESSOR_REQUIRED')
        prep['retained_predecessor']=args.rerun_of.name
    prep['host_preflight']=host_preflight()
    dump(base/'preparation.json',prep)
    commands=Commands(base)
    if not args.skip_build:
        build=commands.run('build',['cargo','build','--locked','--offline','--release','--jobs',str(cargo_jobs),
            '-p','cec-wallet','-p','cec-node','-p','cec-lab','--bins'],900)
        privacy=commands.run('build-privacy',['cargo','build','--locked','--offline','--release','--jobs',str(cargo_jobs),
            '-p','cec-wallet','--example','payment100_privacy'],600)
        if build['exit_code'] or privacy['exit_code']:return 1
        prep['build']=dict(start_ns=build['start_ns'],end_ns=privacy['end_ns'])
        dump(base/'preparation.json',prep)
    relevant=[p for tree in ('crates','scripts','artifacts','.cargo') for p in (ROOT/tree).rglob('*')
              if p.is_file() and '.local' not in p.parts and '__pycache__' not in p.parts]
    source=dict(commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        dirty_state=subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).splitlines(),
        dirty_diff_sha256=hashlib.sha256(subprocess.check_output(['git','diff','HEAD'],cwd=ROOT)).hexdigest(),
        files_sha256={str(p.relative_to(ROOT)):sha(p) for p in relevant},
        cargo_lock_sha256=sha(ROOT/'Cargo.lock'))
    dump(base/'source.json',source)
    worker_command=['unshare','--user','--map-current-user','--keep-caps','--net',sys.executable,str(Path(__file__).resolve()),'--worker',str(base)]
    if args.smoke:worker_command.append('--smoke')
    print(json.dumps(dict(run_directory=str(base),configuration=CONFIG)),flush=True)
    process=subprocess.Popen(worker_command,cwd=ROOT,start_new_session=True)
    try:
        code=process.wait(timeout=5400)
    except (subprocess.TimeoutExpired,KeyboardInterrupt):
        process.terminate()
        try:code=process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill();code=process.wait()
        # A supervisor exit cannot be relied on for cleanup. Check exact
        # retained identities, including separately owned CLI process groups.
        lab=load_driver()
        if (base/'network/manifest.json').exists():lab.Run(base/'network').stop()
        for path in (base/'commands').glob('*/active.json'):
            record=read(path)
            proc=Path('/proc')/str(record['pid'])
            try:
                fields=(proc/'stat').read_text().rsplit(')',1)[1].split()
                if fields[0]=='Z' or fields[19]!=record['start_ticks']:continue
                if str((proc/'exe').resolve())!=record['executable']:continue
                argv=[a.decode() for a in (proc/'cmdline').read_bytes().split(b'\0') if a]
                if argv!=record['argv']:continue
                os.killpg(record['pid'],signal.SIGKILL)
            except (FileNotFoundError,ProcessLookupError):pass
    if code==0:export(base,args.smoke)
    else:print(json.dumps(dict(status='BLOCKED',worker_exit_code=code,private_evidence=str(base))),flush=True)
    return code

if __name__=='__main__':
    raise SystemExit(main())
