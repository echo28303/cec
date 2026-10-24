#!/usr/bin/env python3
"""Fresh local real-crypto swap qualification using the maintained CEC lab.

No build or public deployment occurs here. Exact immutable builds are prerequisites.
Each actor executes the production durable wallet/engine in a separate process.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
from decimal import Decimal
from datetime import datetime
import signal
import socket
import subprocess
import time
import urllib.request


class Failure(Exception):
    pass


# Each entry is one S0 before/after irreversible boundary, per external pair.
FAULT_CASES = {
    1: ('A','fund-cec','intent-before'), 2: ('A','fund-cec','intent-after'),
    3: ('A','prepare','branches-before'), 4: ('A','prepare','branches-after'),
    5: ('A','fund-cec','seal-before'), 6: ('A','fund-cec','seal-after'),
    7: ('B','fund-external','adapter-submit-before'), 8: ('B','fund-external','adapter-submit-after'),
    9: ('A','observe','assurance-before'), 10: ('A','observe','assurance-after'),
    11: ('A','claim-external','exposure-before'), 12: ('A','claim-external','exposure-after'),
    13: ('A','claim-external','adapter-prepare-before'), 14: ('A','claim-external','adapter-prepare-after'),
    15: ('B','claim-cec','adapter-submit-before'), 16: ('B','claim-cec','adapter-submit-after'),
    17: ('B','refund-external','adapter-submit-before'), 18: ('B','refund-external','adapter-submit-after'),
    19: ('B','observe','completion-before'), 20: ('B','observe','completion-after'),
}


def fault_cuts(pair,cases):
    cuts={}
    for case in cases:
        party,effect,point=FAULT_CASES[case]
        if pair=='btc' and case in (13,14):
            point='adapter-submit-'+('before' if case==13 else 'after')
        if case in (5,6):
            cuts[f'{case:02}-seal']=(case,party,effect,point,30 if case==5 else 40)
            cuts[f'{case:02}-fund']=(case,party,effect,
                    'fund-resolution-'+('before' if case==5 else 'after'),50 if case==5 else 60)
        else:cuts[f'{case:02}']=(case,party,effect,point,case*10 if case<3 else 0)
    return cuts


def parse_fault_cases(text):
    try:
        if len(text)>256:raise ValueError
        cases=[]
        for group in text.split(','):
            if '-' in group:
                start,end=map(int,group.split('-'))
                # Bound endpoints before materializing the range.
                if not 1<=start<=end<=20:raise ValueError
                cases.extend(range(start,end+1))
            else:
                case=int(group)
                if not 1<=case<=20:raise ValueError
                cases.append(case)
            if len(cases)>20:raise ValueError
        if not cases or any(case not in FAULT_CASES for case in cases) or len(cases)!=len(set(cases)):
            raise ValueError
        return cases
    except ValueError:
        raise argparse.ArgumentTypeError('Use unique S0 cases 1..20, for example 1-16,19,20') from None


def require(value, code):
    if not value:
        raise Failure(code)


def bitcoin_clock_preflight(info, header, wall):
    # Bootstrap mocktime ends before any quote/signing. The actual canonical
    # header and MTP remain the adapter's refund authority throughout the swap.
    require(header['hash']==info['bestblockhash'] and header['mediantime']==info['mediantime'],
            'SWAP_BTC_CLOCK_HEADER_BINDING')
    require(header['time']<=wall+2 and header['mediantime']<=wall+2
            and 0<=wall-header['mediantime']<=120,'SWAP_BTC_BOOTSTRAP_CLOCK')
    return {'block_hash':header['hash'],'height':header['height'],'header_time':header['time'],
            'median_time_past':header['mediantime'],'observed_wall':wall,
            'clock_uncertainty_seconds':2,'live_time_restored':True}


def rooted_ready(payload):
    # Scheduling information only. Every monetary actor operation independently
    # checks its protected selected wallet and verified native capability.
    return (payload.get('verified_height',0)>=1
            and payload.get('private_scan_height')==payload.get('verified_height')
            and payload.get('pending_commands')==0
            and payload.get('paused') is False
            and payload.get('seed_only_guard') is False
            and payload.get('contradiction_guard') is False
            and payload.get('sync_phase') in ('cached','verified_target'))


def engine_identity(record,run):
    """Check the exact maintained Comet-in-process leader, never a PID alone."""
    require(record.get('kind')=='engine' and record.get('terminal') is None,
            'SWAP_HALT_ENGINE_RECORD')
    require(record['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'SWAP_HALT_ENGINE_BOOT_CHANGED')
    pid=record['pid']
    require(isinstance(pid,int) and pid>1,'SWAP_HALT_ENGINE_PID')
    process=Path('/proc')/str(pid)
    fields=(process/'stat').read_text().rsplit(')',1)[1].split()
    require(fields[0] not in ('Z','X') and fields[19]==record['start_ticks'],
            'SWAP_HALT_ENGINE_PID_REUSED')
    require(int(fields[2])==pid and int(fields[3])==pid,
            'SWAP_HALT_ENGINE_GROUP_CHANGED')
    image=Path(record['executable'])
    require(image.parent==run/'bin' and image.is_file() and not image.is_symlink()
            and (process/'exe').resolve(strict=True)==image,
            'SWAP_HALT_ENGINE_EXECUTABLE_CHANGED')
    require(record['argv'] and record['argv'][0]==str(image)
            and (process/'cmdline').read_bytes().split(b'\0')[:-1]
                ==[item.encode() for item in record['argv']]
            and process.stat().st_uid==os.getuid(),'SWAP_HALT_ENGINE_ARGUMENTS_CHANGED')
    return fields[0]


def group_members(group):
    members=[]
    processes=[path for path in Path('/proc').iterdir() if path.name.isdigit()]
    require(len(processes)<=65536,'SWAP_HALT_PROCESS_CENSUS_LIMIT')
    for process in processes:
        try:fields=(process/'stat').read_text().rsplit(')',1)[1].split()
        except FileNotFoundError:continue
        if int(fields[2])==group:members.append(int(process.name))
    return sorted(members)


def save(path, value):
    save_bytes(path,(json.dumps(value, sort_keys=True) + '\n').encode())


def save_bytes(path,data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    with Directory(path.parent) as parent:
        os.fsync(parent)


def initializer_diagnostics(run,result):
    # Initialization can fail before a private run exists. Retain that failure
    # beside the requested fresh path, without modifying any retained run.
    directory=run/'initializer-diagnostics' if run.is_dir() else run.parent/f'.{run.name}-initializer-failure'
    directory.parent.mkdir(parents=True,exist_ok=True)
    directory.mkdir(mode=0o700)
    streams={}
    for name,data in [('stdout',result.stdout),('stderr',result.stderr)]:
        bound=1024*1024
        save_bytes(directory/f'{name}.log',data[:bound])
        streams[name]={'original_bytes':len(data),'retained_bytes':min(len(data),bound),
                       'sha256':hashlib.sha256(data).hexdigest(),'truncated':len(data)>bound}
    evidence={'exit':result.returncode,'directory':str(directory),'streams':streams}
    save(directory/'result.json',evidence)
    return evidence


class Directory:
    def __init__(self, path):
        self.path = path
    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        return self.fd
    def __exit__(self, *unused):
        os.close(self.fd)


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def satoshis(value):
    amount=Decimal(str(value))*100_000_000
    require(amount.is_finite() and amount==amount.to_integral_value()
            and amount>=0,'SWAP_CORE_AMOUNT_PRECISION')
    return int(amount)


def halt_freshness(status,policy,wall,margin):
    """Read-only signed-envelope check over genuine protected observations."""
    upper=math.ceil(wall)+policy['clock_uncertainty']
    native=status['cec_cursor']['native_time']
    external=status['external_cursor']['native_time']
    observed=status['last_freshness_check']
    require(isinstance(observed,int) and margin>=0,'SWAP_HALT_FRESHNESS_EVIDENCE')
    if native>upper or external>upper or observed>upper:return None
    until=min(observed+policy['max_observation_age'],native+policy['cec_clock_lag_max'],
              external+policy['external_clock_lag_max'])
    if upper+margin>until:return None
    return {'conservative_wall_upper':upper,'authenticated_native_time':native,
        'authenticated_external_time':external,'observation_time':observed,
        'native_age_seconds':upper-native,'external_age_seconds':upper-external,
        'observation_age_seconds':upper-observed,'fresh_until':until,
        'remaining_signed_freshness_seconds':until-upper,'required_setup_margin_seconds':margin,
        'signed_max_observation_age':policy['max_observation_age'],
        'signed_cec_clock_lag_max':policy['cec_clock_lag_max'],
        'signed_external_clock_lag_max':policy['external_clock_lag_max']}


class Driver:
    def __init__(self, args):
        self.args = args
        self.root = args.repository.resolve(strict=True)
        self.run = args.run.absolute()
        require(self.run.resolve() == self.run and not self.run.exists(), 'SWAP_RUN_MUST_BE_NEW')
        self.cleanup_reserve=args.validator_count*30+30
        require(args.timeout_seconds >= args.cec_delay + self.cleanup_reserve + 300, 'SWAP_DEADLINE_RUNTIME_MARGIN')
        self.deadline = time.monotonic() + args.timeout_seconds
        self.started = time.monotonic()
        self.children = []
        self.wallet_daemons = {}
        self.paused_engines = []
        self.fee_probe_utxo_locks = []
        self.fee_probe_original_locks = None
        self.fee_probe_base_balance = None
        self.commands = []
        self.actor_paths={}
        self.native_heights={}
        self.fault_injected = False
        singles=getattr(args,'fault_case',None) or []
        if isinstance(singles,int):singles=[singles]
        groups=getattr(args,'fault_cases',None) or []
        self.requested_faults=singles+[case for group in groups for case in group]
        require(len(self.requested_faults)==len(set(self.requested_faults)),'SWAP_DUPLICATE_FAULT_CASE')
        require(all(case in FAULT_CASES for case in self.requested_faults),'SWAP_UNKNOWN_FAULT_CASE')
        self.pending_faults=sorted(self.requested_faults)
        self.cuts=fault_cuts(args.pair,self.requested_faults)
        self.pending_cuts=sorted(self.cuts,key=lambda cut:self.cuts[cut][4])
        self.hit_cuts=set()
        self.recovered_cuts=set()
        self.hit_faults=set()
        self.recovered_faults=set()
        self.eth_resolution_receipt = None
        self.eth_withdrawal_receipt = None
        self.stage = 'preflight'
        self.env = os.environ.copy()
        for key in ('CEC_SWAP_LOCAL_FAULT_POINT','CEC_SWAP_LOCAL_FAULT_MARKER'):
            self.env.pop(key,None)
        self.env.update(CEC_ARTIFACT_STORE=str(self.root / '.local/artifact-store'),
                        CEC_LAB_REPOSITORY=str(self.root),RAYON_NUM_THREADS='2')
        self.result = {'schema': 'cec-swap-local-result-v1', 'status': 'FAIL', 'pair': args.pair,
                       'user_role': args.user_role, 'scenario': args.scenario, 'attempt': args.attempt,
                       'native_validator_count': args.validator_count, 'required_quorum': 2*args.validator_count//3+1, 'checkpoint_interval_ms': 15000,
                       'base_assurance': 'SYNTHETIC_LOCAL_ONLY' if args.pair == 'base' else None}
        if args.pair=='eth':
            self.result['eth_assurance']='SYNTHETIC_LOCAL_ONLY'
            self.result['eth_signer_scope']='FRESH_ENCRYPTED_SOFTWARE_EOA_LOCAL_ONLY'
        self.result['native_wallet_path']='current_actor'
        self.result['risk_schedule']=getattr(args,'risk_schedule',None)
        self.result['head_probe']=getattr(args,'head_probe',None)
        self.result['capability_probe']=getattr(args,'capability_probe',False)
        self.result['btc_empty_refund_wallet']=getattr(args,'btc_empty_refund_wallet',False)

    def remaining(self):
        n = self.deadline - time.monotonic() - self.cleanup_reserve
        require(n > 0, 'SWAP_ABSOLUTE_DEADLINE')
        return n

    def step(self, stage):
        self.stage = stage
        print(f'[{time.monotonic()-self.started:.1f}s] {stage}', flush=True)

    def command(self, label, argv, request=None, background=False, expected_exit=0, marker_point=None, marker_case=None, marker_cut=None, marker_forbidden=False):
        self.remaining()
        for child in self.children:
            require(child.poll() is None, 'SWAP_SERVICE_EXITED')
        log = self.run / 'logs' / f'swap-{label}.log'
        started = time.monotonic()
        command = list(map(str, argv))
        command_env=self.env.copy()
        if marker_point and marker_case is None:
            require(len(self.pending_faults)==1,'SWAP_FAULT_CASE_REQUIRED')
            marker_case=self.pending_faults[0]
        if marker_point and marker_cut is None:marker_cut=f'{marker_case:02}'
        marker=self.run/f'swap-crash-{marker_cut}.json' if marker_point else None
        if marker_point:
            require(not marker.exists() and not marker.is_symlink(),'SWAP_FAULT_MARKER_EXISTS')
            command_env.update(CEC_SWAP_LOCAL_FAULT_POINT=marker_point,CEC_SWAP_LOCAL_FAULT_MARKER=str(marker))
        with log.open('wb') as output:
            child = subprocess.Popen(command, cwd=self.root, env=command_env, stdin=subprocess.PIPE if request is not None else subprocess.DEVNULL,
                                     stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            if background:
                self.children.append(child)
                return None
            try:
                if request is not None:
                    child.stdin.write(json.dumps(request).encode())
                    child.stdin.close()
                if marker_point:
                    while child.poll() is None and not marker.exists():
                        time.sleep(min(.05,self.remaining()))
                    if marker.exists():
                        require(not marker.is_symlink() and marker.stat().st_mode & 0o077==0,'SWAP_FAULT_MARKER_UNSAFE')
                        require(marker.stat().st_size<=4096,'SWAP_FAULT_MARKER_LIMIT')
                        observed=json.loads(marker.read_text())
                        require(observed['point']==marker_point,'SWAP_FAULT_MARKER_POINT')
                        os.killpg(child.pid,signal.SIGKILL)
                        child.wait(timeout=min(10,self.remaining()))
                        expected_exit=-signal.SIGKILL
                        self.fault_injected=True
                        if marker_case==0:
                            save(self.run/f'swap-{marker_cut}-cut.json',{'point':marker_point,'marker':observed,
                                 'exit':child.returncode,'original_state_retained':True,'operation':request})
                            require(not marker_forbidden,'SWAP_UNSAFE_RISK_WRITE_REACHED')
                        else:
                            self.hit_cuts.add(marker_cut)
                            self.pending_cuts.remove(marker_cut)
                            complete=all(cut in self.hit_cuts for cut,definition in self.cuts.items() if definition[0]==marker_case)
                            if complete:
                                self.hit_faults.add(marker_case)
                                self.pending_faults.remove(marker_case)
                            evidence={'case':marker_case,'point':marker_point,'marker':observed,
                                 'cut':marker_cut,
                                 'expected_exit':expected_exit,'original_state_retained':True,
                                 'operation':request,'restart':'same config, journals, keys and intent'}
                            save(self.run/f'swap-fault-{marker_cut}.json',evidence)
                            if complete and marker_case in (5,6):
                                save(self.run/f'swap-fault-{marker_case:02}.json',{'case':marker_case,
                                    'cuts':[cut for cut,definition in self.cuts.items() if definition[0]==marker_case],
                                    'operation':request,'all_cuts_hit':True,'original_state_retained':True})
                            if len(self.requested_faults)==1 and complete:save(self.run/'swap-fault.json',evidence)
                child.wait(timeout=self.remaining())
            except BaseException:
                try:os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:pass
                child.wait()
                raise
        self.commands.append({'label': label, 'argv': command, 'exit': child.returncode,
                              'pid':child.pid,'process_group':child.pid,
                              'elapsed_seconds': round(time.monotonic()-started, 3), 'log': str(log)})
        require(child.returncode == expected_exit, f'SWAP_COMMAND_FAILED_{label.upper().replace("-", "_")}')
        raw = log.read_bytes()
        require(len(raw) <= 4*1024*1024, 'SWAP_COMMAND_OUTPUT_LIMIT')
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def actor(self, who, action, **fields):
        command=[self.run / 'bin/cec-swap-lab', self.actor_config(who)]
        request={'action': action, 'request': None, 'output': None, 'intent': None, 'transaction': None, **fields}
        target=getattr(self.args,'fault_action',None)
        if target and not self.fault_injected and fields.get('intent')==self.intent(target):
            point=self.args.fault_point
            self.command(f'{who}-{action}-crash-{len(self.commands)}', command, {**request,'fault':point},expected_exit=98)
            self.fault_injected=True
            save(self.run/'swap-fault.json',{'actor':who,'effect':target,'point':point,'expected_exit':98,
                 'original_state_retained':True,'intent':fields['intent'],'restart':'same config, journals, keys and intent'})
            self.command(f'{who}-{action}-restart-observe-{len(self.commands)}', command,
                         {'action':'resume','request':None,'output':None,'intent':None,'transaction':None})
        crashed=[]
        while True:
            matching=[]
            for cut in self.pending_cuts:
                case,party,effect,point,rank=self.cuts[cut]
                matches=(effect in ('observe','prepare') and action==effect) or fields.get('intent')==self.intent(effect)
                if party==who and matches:matching.append(cut)
            cut=matching[0] if matching else None
            case=self.cuts[cut][0] if cut else None
            label=f'{who}-{action}-{len(self.commands)}'
            result=self.command(label,command,request,marker_point=self.cuts[cut][3] if cut else None,marker_case=case,marker_cut=cut)
            if cut and cut in self.hit_cuts:
                crashed.append(cut)
                # An unarmed observation could consume the next assurance or
                # terminal cut. Reopen the exact same operation immediately.
                continue
            for recovered in crashed:
                self.recovered_cuts.add(recovered)
                case=self.cuts[recovered][0]
                save(self.run/f'swap-fault-{recovered}-recovery.json',{'case':case,'cut':recovered,'actor':who,
                     'same_intent':fields.get('intent'),'same_config':str(command[1]),
                     'recovery_command':label,'successful_exit':0,'original_state_retained':True})
                if all(other in self.recovered_cuts for other,definition in self.cuts.items() if definition[0]==case):
                    self.recovered_faults.add(case)
                    if case in (5,6):save(self.run/f'swap-fault-{case:02}-recovery.json',{'case':case,
                        'all_cuts_recovered':True,'same_intent':fields.get('intent'),'original_state_retained':True})
            return result

    def actor_config(self,who):
        return self.actor_paths.get(who,self.run/f'swap-{who}.json')

    def wallet_config(self,who):
        return Path(self.configs[who].get('wallet_configuration',
                    str(Path(self.configs[who]['run'])/f'swap-wallet-{who}.json')))

    def start_rooted_wallets(self):
        root=Path(self.args.actor_socket_root).absolute()
        require(root.resolve()==root and not root.exists(),'SWAP_ACTOR_SOCKET_ROOT_MUST_BE_NEW')
        require(all(len(os.fsencode(root/f'{who}.sock'))<=100 for who in ('A','B')),'SWAP_ACTOR_SOCKET_PATH_LIMIT')
        root.mkdir(mode=0o700)
        self.result['rooted_daemons']={}
        for who in ('A','B'):
            socket_path=root/f'{who}.sock'
            config={**self.configs[who],'actor_socket':str(socket_path)}
            path=self.run/f'swap-rooted-{who}.json';save(path,config)
            self.configs[who]=config;self.actor_paths[who]=path
            self.start_rooted_daemon(who)
        for who in ('A','B'):
            self.result['rooted_daemons'][who]['initial_readiness']=self.rooted_readiness(who)

    def start_recipient_wallet(self):
        socket_path=Path(self.args.actor_socket_root)/'recipient.sock'
        require(len(os.fsencode(socket_path))<=100,'SWAP_ACTOR_SOCKET_PATH_LIMIT')
        self.configs['recipient']={**self.configs['B'],
            'directory':str(self.run/'recipient-observer'),
            'wallet_configuration':str(self.run/'wallet-configs/recipient.json'),
            'actor_socket':str(socket_path)}
        path=self.run/'swap-recipient-observer.json';save(path,self.configs['recipient'])
        self.actor_paths['recipient']=path
        self.start_rooted_daemon('recipient')
        self.result['rooted_daemons']['recipient']['initial_readiness']=self.rooted_readiness('recipient')

    def start_rooted_daemon(self,who):
        require(who not in self.wallet_daemons,'SWAP_ROOTED_DAEMON_ALREADY_OWNED')
        socket_path=Path(self.configs[who]['actor_socket'])
        require(not socket_path.exists() and not socket_path.is_symlink(),'SWAP_ROOTED_SOCKET_EXISTS')
        argv=[self.run/'bin/cec-wallet','runtime-start','--config',self.wallet_config(who),
              '--socket',socket_path]
        self.command(f'{who}-rooted-daemon-{len(self.commands)}',argv,background=True)
        child=self.children[-1];self.wallet_daemons[who]=child
        metadata={'pid':child.pid,'process_group':child.pid,'socket':str(socket_path),
                  'config':str(self.wallet_config(who)),'current_joint_reused':True,
                  'original_wallet_state_retained':True}
        self.result.setdefault('rooted_daemons',{})[who]=metadata
        return metadata

    def rooted_readiness(self,who):
        def ready():
            if not Path(self.configs[who]['actor_socket']).exists():return None
            response=self.actor(who,'actor-status')
            return response if rooted_ready(response.get('payload') or {}) else None
        return self.wait(f'{who} rooted daemon coherent protected scan',ready)

    def stop_rooted_daemon(self,who):
        child=self.wallet_daemons[who]
        require(child.poll() is None,'SWAP_ROOTED_DAEMON_ALREADY_EXITED')
        response=self.actor(who,'actor-stop')
        require(response['status']=='stopped','SWAP_ROOTED_STOP_RESPONSE')
        try:code=child.wait(timeout=min(30,self.remaining()))
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
            raise Failure('SWAP_ROOTED_GRACEFUL_STOP_TIMEOUT')
        # The sole writer is reaped before any export or source relocation.
        self.children.remove(child);del self.wallet_daemons[who]
        try:os.killpg(child.pid,0)
        except ProcessLookupError:pass
        else:raise Failure('SWAP_ROOTED_DAEMON_GROUP_LIVE')
        require(code==0,'SWAP_ROOTED_GRACEFUL_STOP_FAILED')
        return {'pid':child.pid,'process_group':child.pid,'exit':code,'group_absent':True,
                'typed_stop_response':response}

    def repair_rooted_cache(self,who,imported):
        height=imported['native_report']['verified_height']
        require(type(height) is int and 0<=height<=4096,'SWAP_ROOTED_REPAIR_HEIGHT')
        configuration=self.wallet_config(who);original_configuration=configuration.read_bytes()
        native=json.loads(original_configuration)
        cache=Path(native['history_cache']);original_pages=Path(native['public_pages_v2'])
        pages=original_pages.with_name(original_pages.name+'-repaired')
        require(cache.is_absolute() and original_pages.is_absolute()
                and not original_pages.is_symlink(),'SWAP_ROOTED_REPAIR_PUBLIC_PATH')
        if original_pages.exists():
            metadata=original_pages.stat()
            require(original_pages.is_dir() and metadata.st_uid==os.getuid()
                    and metadata.st_mode & 0o077==0,'SWAP_ROOTED_REPAIR_PUBLIC_PATH')
        require(not pages.exists() and not pages.is_symlink(),'SWAP_ROOTED_REPAIR_DESTINATION_NOT_NEW')
        # The archive carries the exact earlier quorum captures. A later node
        # commit can have additional signatures and a different protected hash.
        # Runtime repair acquires its own cache/head leases and authenticates
        # these bytes against the restored protected roots before selection.
        require(who not in self.wallet_daemons,'SWAP_ROOTED_REPAIR_DAEMON_RUNNING')
        history=imported['native_history'];generation=imported['native_report']['private_generation']
        require(type(generation) is int and generation>=0 and history['height']==height
                and history['private_generation']==generation
                and history['source']=='ORIGINAL_PROTECTED_PUBLIC_PREFIX',
                'SWAP_ROOTED_REPAIR_HISTORY_REPORT')
        require(cache.is_dir() and not cache.is_symlink() and cache.resolve()==cache
                and cache.is_relative_to(Path(self.configs[who]['run']))
                and cache.stat().st_uid==os.getuid() and cache.stat().st_mode & 0o077==0,
                'SWAP_ROOTED_REPAIR_HISTORY_DIRECTORY')
        expected={f'{kind}-{checkpoint}.json' for checkpoint in range(1,height+1) for kind in ('block','commit')}
        require(isinstance(history['files'],list) and len(history['files'])==len(expected)
                and len(history['files'])<=1024,'SWAP_ROOTED_REPAIR_HISTORY_REPORT')
        reported={};total=0
        for row in history['files']:
            name=row['name'];size=row['bytes'];digest=row['sha256']
            require(isinstance(name,str) and name in expected and name not in reported
                    and type(size) is int and 0<size<=6*1024*1024
                    and isinstance(digest,str) and len(digest)==64
                    and all(c in '0123456789abcdef' for c in digest),'SWAP_ROOTED_REPAIR_HISTORY_REPORT')
            path=cache/name;metadata=path.lstat()
            require(path.is_file() and not path.is_symlink() and metadata.st_uid==os.getuid()
                    and metadata.st_mode & 0o777==0o600 and metadata.st_size==size,
                    'SWAP_ROOTED_REPAIR_PUBLIC_FILE')
            data=path.read_bytes();total+=len(data)
            require(total<=6*1024*1024 and len(data)==size
                    and hashlib.sha256(data).hexdigest()==digest,'SWAP_ROOTED_REPAIR_HISTORY_DIGEST')
            reported[name]={'file':name,'bytes':size,'sha256':digest}
        names=[]
        for path in cache.iterdir():
            names.append(path.name)
            require(len(names)<=len(expected)+1,'SWAP_ROOTED_REPAIR_HISTORY_FILES')
            if path.name=='cache.lock':
                metadata=path.lstat()
                require(path.is_file() and not path.is_symlink() and metadata.st_uid==os.getuid()
                        and metadata.st_mode & 0o777==0o600,'SWAP_ROOTED_REPAIR_PUBLIC_FILE')
        require(set(names)-{'cache.lock'}==expected,'SWAP_ROOTED_REPAIR_HISTORY_FILES')
        rows=[reported[name] for name in sorted(reported)]
        repaired=self.command(f'{who}-restore-runtime-repair',
            [self.run/'bin/cec-wallet','runtime-repair','--config',self.wallet_config(who),'--output',pages])
        require(repaired['state']=='EXACT_PUBLIC_CACHE_REPAIRED'
                and repaired['selection']['verified_height']==height
                and repaired['selection']['private_generation']==imported['native_report']['private_generation']
                and repaired['selection']['public_cache']=='VERIFIED','SWAP_ROOTED_REPAIR_BINDING')
        require(configuration.read_bytes()==original_configuration,'SWAP_ROOTED_REPAIR_CONFIGURATION_CHANGED')
        retained=configuration.with_name(configuration.name+'.before-public-repair')
        pending=configuration.with_name(configuration.name+'.repaired-pending')
        save_bytes(retained,original_configuration)
        native['public_pages_v2']=str(pages)
        save(pending,native)
        os.replace(pending,configuration)
        with Directory(configuration.parent) as parent:os.fsync(parent)
        evidence={'protected_height':height,'public_files':rows,'imported_history':history,'repair':repaired,
                  'original_portable_history_preserved':True,'later_node_commit_recapture_used':False,
                  'import_created_public_cache_preserved':str(original_pages),
                  'validated_repaired_public_cache':str(pages),'configuration_selected_after_exact_repair':True,
                  'original_configuration_retained':str(retained),'private_generation_unchanged':True}
        save(self.run/f'swap-rooted-{who}-restore-cache-repair.json',evidence)
        return evidence

    def wait_recipient_inclusion(self,transaction,request):
        deadline=time.monotonic()+min(300,self.remaining())
        observations=[]
        def included():
            require(time.monotonic()<deadline,'SWAP_RECIPIENT_INCLUSION_DEADLINE')
            response=self.actor('recipient','actor-received-spendability',transaction=transaction)
            require(time.monotonic()<deadline,'SWAP_RECIPIENT_INCLUSION_DEADLINE')
            require(response.get('status') in ('observed','deferred') and response.get('error_code') is None,
                    'SWAP_RECIPIENT_INCLUSION_EVIDENCE')
            value=response.get('received_spendability')
            if value is None:
                require(response['status']=='deferred','SWAP_RECIPIENT_INCLUSION_EVIDENCE')
                return None
            height=value.get('verified_height');scan=value.get('private_scan_height')
            owned=value.get('owned_output_count');witness=value.get('witness_verified_output_count')
            require(type(height) is int and height>0 and scan==height
                    and type(owned) is int and type(witness) is int and 0<=witness<=owned<=2
                    and type(value.get('included')) is bool,'SWAP_RECIPIENT_INCLUSION_EVIDENCE')
            spendable=value['included'] and owned>0 and witness==owned
            state='CHECKPOINTED' if spendable else 'FINAL_NOT_YET_SPENDABLE' if value['included'] else 'NOT_INCLUDED'
            observations.append({'state':state,'checkpoint_height_verified':height,
                                 'owned_outputs':owned,'witness_verified_outputs':witness})
            if spendable:
                return {'state':state,'tx_id_hex':transaction,'checkpoint_height_verified':height,
                        'received_spendable':True,'history_independently_verified':True}
        received=self.wait('recipient independently verifies exact ordinary transaction inclusion',included)
        self.result['recipient_inclusion']={'transaction':transaction,'observations':observations,
            'checkpoint_height':received['checkpoint_height_verified'],'exact_transaction_checkpointed':True,
            'receipt_alone_accepted':False,'acceptance_limit_seconds':300,
            'wait_bound_scope':'SUCCESS_ACCEPTANCE_DEADLINE_SYNCHRONOUS_IO_MAY_OVERRUN'}
        return received

    def verify_expected_recipient(self,transaction,request):
        stopped=self.stop_rooted_daemon('recipient')
        verified=self.actor('recipient','verify-received',request=str(request),transaction=transaction)
        require(verified.get('state')=='EXPECTED_PAYMENT_SPENDABLE'
                and verified.get('tx_id_hex')==transaction
                and verified.get('request_matches_verified') is True,
                'SWAP_RECIPIENT_EXPECTED_PAYMENT')
        self.result['recipient_inclusion'].update(original_actor_joined=stopped,expected_payment=verified)
        return verified

    def native_accounting(self,who):
        required=self.native_heights.get(who,1)
        self.wait('all nodes reach rooted accounting checkpoint',lambda:self.nodes_at_height(required))
        verified=self.command(f'rooted-accounting-verify-{len(self.commands)}',
            ['python3','-B',self.root/'scripts/cec-lab','verify','--run',self.run])
        require(verified['status']=='PASS' and verified['height']>=required,'SWAP_ROOTED_ACCOUNTING_HISTORY')
        manifest=json.loads((self.run/'manifest.json').read_text())
        request=self.run/f'swap-rooted-accounting-{len(self.commands)}.json'
        save(request,{'blocks':str(self.run/verified['evidence']/manifest['validators'][0]['operator_id']),
                      'height':verified['height'],'network_run':str(self.run)})
        accounting=self.actor(who,'accounting',request=str(request))
        require(accounting['checkpoint_height']==verified['height']
                and accounting['state_hash_hex']==verified['verified']['state_hash_hex'],
                'SWAP_ROOTED_ACCOUNTING_BINDING')
        return accounting

    def portable_restore(self,who,previously_exported=None):
        archive=self.run.parent/f'{self.run.name}-bundle-{who}'
        recovery_keys=self.run.parent/f'{self.run.name}-recovery-keys-{who}'
        destination=self.run.parent/f'{self.run.name}-restored-{who}'
        for path in ((destination,) if previously_exported else (archive,recovery_keys,destination)):
            require(not path.exists() and not path.is_symlink(),'SWAP_RESTORE_PATH_MUST_BE_NEW')
        export_request=self.run/f'swap-export-bundle-{who}.json'
        operations=[self.run/f'swap-original-{who}-financial-operation.json']
        require(all(path.is_file() for path in operations),'SWAP_RESTORE_ORIGINAL_OPERATION')
        if not previously_exported:
            save(export_request,{'directory':str(archive),'recovery_keyring':str(recovery_keys),
                                 'operation_files':list(map(str,operations))})
        stopped=self.stop_rooted_daemon(who)
        exported=previously_exported or self.actor(who,'export-bundle',request=str(export_request))
        restored={**self.configs[who],'run':str(destination),'directory':str(destination/f'actor-{who}')}
        socket=Path(self.args.actor_socket_root)/f'restored-{who}.sock'
        require(len(os.fsencode(socket))<=100 and not socket.exists() and not socket.is_symlink(),
                'SWAP_RESTORE_FRESH_SOCKET')
        restored['actor_socket']=str(socket)
        config_path=self.run/f'swap-restored-{who}.json';save(config_path,restored)
        original_wallet=json.loads(self.wallet_config(who).read_text())
        observer_hash=hashlib.sha256(Path(original_wallet['native_observer']).read_bytes()).hexdigest()
        # Resolve the already published immutable observer directly; import may
        # not depend on an original run-local alias or original private keyring.
        observer=self.root/'.local/artifact-store/objects/sha256'/observer_hash
        require(observer.is_file() and not observer.is_symlink()
                and hashlib.sha256(observer.read_bytes()).hexdigest()==observer_hash,'SWAP_RESTORE_OBSERVER_PIN')
        sources=[Path(self.configs[who]['directory']),Path(original_wallet['wallet_dir']),Path(original_wallet['keyring_dir'])]
        for field in ('engine_directory','engine_keyring'):
            if self.configs[who].get(field):sources.append(Path(self.configs[who][field]))
        sources=[path for path in dict.fromkeys(sources) if not any(parent!=path and parent in path.parents for parent in sources)]
        retained=[]
        for source in sources:
            destination_path=source.with_name(source.name+'.portable-source-retained')
            require(source.resolve()==source and self.run in source.parents and source.is_dir()
                    and not source.is_symlink() and source.stat().st_uid==os.getuid()
                    and source.stat().st_mode & 0o077==0,'SWAP_RESTORE_SOURCE_DIRECTORY')
            require(not destination_path.exists() and not destination_path.is_symlink(),'SWAP_RESTORE_RETENTION_PATH_EXISTS')
            retained.append({'original':str(source),'retained':str(destination_path)})
        save(self.run/f'swap-original-{who}-retention-plan.json',retained)
        for row in retained:
            os.rename(row['original'],row['retained'])
            with Directory(Path(row['original']).parent) as directory:os.fsync(directory)
        require(all(not Path(row['original']).exists() for row in retained),'SWAP_RESTORE_ORIGINAL_PATH_AVAILABLE')
        import_request=self.run/f'swap-import-bundle-{who}.json'
        save(import_request,{'directory':str(archive),'recovery_keyring':str(recovery_keys),'native_observer':str(observer)})
        imported=self.command(f'{who}-portable-import',[self.run/'bin/cec-swap-lab',config_path],
            {'action':'import-bundle','request':str(import_request),'output':None,'intent':None,'transaction':None,'fault':None})
        self.actor_paths[who]=config_path
        self.configs[who]=restored
        repair=None;restarted=None;resumed=None
        require(imported['state']=='PORTABLE_ROOTED_ROLE_BUNDLE_IMPORTED_RESTART_RECONCILIATION_REQUIRED'
                and imported['native_format']=='joint','SWAP_PORTABLE_ROOTED_RESTART_STATE')
        repair=self.repair_rooted_cache(who,imported)
        restarted=self.start_rooted_daemon(who)
        restarted['initial_readiness']=self.rooted_readiness(who)
        resumed=self.actor(who,'resume')
        self.result.setdefault('portable_restores',{})[who]={'export':exported,'import':imported,
            'original_daemon_stopped':stopped,'public_cache_repair':repair,
            'fresh_daemon':restarted,'resumed':resumed,
            'fresh_destination':str(destination),'original_state_retained':True,
            'retained_original_paths':retained,'original_paths_unavailable':True,
            'agreement_lock_and_operations_unchanged':True}

    def party_state_digest(self,who):
        paths=[Path(self.configs[who]['directory']),Path(self.configs[who]['run'])/'wallets'/who]
        rows=[];total=0
        for base in paths:
            require(base.is_dir() and not base.is_symlink(),'SWAP_OFFLINE_STATE_MISSING')
            for path in sorted(base.rglob('*')):
                require(not path.is_symlink(),'SWAP_OFFLINE_STATE_SYMLINK')
                if path.is_file():
                    total+=path.stat().st_size
                    require(len(rows)<4096 and total<=128*1024*1024,'SWAP_OFFLINE_STATE_BOUND')
                    rows.append((str(path.relative_to(base)),hashlib.sha256(path.read_bytes()).hexdigest()))
        return {'digest':hashlib.sha256(json.dumps(rows).encode()).hexdigest(),'files':len(rows)}

    def offline_interval(self,who):
        self.step('counterparty offline while disclosure is canonical')
        before=self.party_state_digest(who)
        command_start=len(self.commands)
        started=time.monotonic()
        duration=self.args.offline_seconds
        groups=[command['process_group'] for command in self.commands
                if len(command['argv'])>1 and command['argv'][1]==str(self.actor_config(who))]
        require(groups,'SWAP_OFFLINE_HELPER_HISTORY')
        while time.monotonic()-started<duration:
            self.remaining()
            for group in groups:
                try:os.killpg(group,0)
                except ProcessLookupError:continue
                raise Failure('SWAP_OFFLINE_HELPER_GROUP_LIVE')
            # No counterparty helper exists between synchronous invocations;
            # the helper that last touched its private state has been reaped.
            require(not any(f'/{self.actor_config(who).name}' in item
                    for command in self.commands[command_start:] for item in command['argv']),
                    'SWAP_OFFLINE_PARTY_COMMAND')
            require(self.party_state_digest(who)==before,'SWAP_OFFLINE_PARTY_STATE_CHANGED')
            time.sleep(max(0,min(.5,self.remaining(),duration-(time.monotonic()-started))))
        self.result['offline_party']={'party':who,'seconds':time.monotonic()-started,
            'protected_state_before':before,'protected_state_after':self.party_state_digest(who),
            'counterparty_commands':0,'previous_helper_reaped':True,'helper_groups_checked':groups,
            'canonical_disclosure_precedes_resume':True}

    def intent(self, label):
        return list(hashlib.sha256((self.args.attempt+':'+label).encode()).digest())

    def rpc(self, method, params=None):
        request = urllib.request.Request(self.url, data=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params or []}).encode(),
                                         headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(request, timeout=min(15, self.remaining())) as response:
            body = json.load(response)
        require('error' not in body, 'SWAP_LOCAL_EVM_RPC_FAILED')
        return body['result']

    def core(self, method, *args, wallet=None):
        command = [self.run/'bin/bitcoin-cli', '-regtest', '-rpcconnect=127.0.0.1', '-rpcclienttimeout=20',
                   f'-datadir={self.run / "bitcoin"}', f'-rpcport={self.rpcport}']
        if wallet:
            command.append(f'-rpcwallet={wallet}')
        # Only public local setup/RPC arguments, never secret-bearing claims.
        return self.command(f'core-{method}-{len(self.commands)}', command+[method,*map(str,args)])

    def wait(self, label, predicate):
        self.step(label)
        while True:
            if self.args.pair=='btc' and hasattr(self,'mine_address') and time.monotonic()-getattr(self,'last_mined',0)>=15:
                self.core('generatetoaddress',1,self.mine_address,wallet='funder')
                self.last_mined=time.monotonic()
            value = predicate()
            if value:
                return value
            time.sleep(min(2, self.remaining()))

    def initialize(self):
        spec = importlib.util.spec_from_file_location('swap_artifacts', self.root/'scripts/cec_artifacts.py')
        artifacts = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(artifacts)
        store = artifacts.Store(self.root/'.local/artifact-store')
        lab_id, lab_build = store.select(self.args.lab_build)
        swap_id, swap_build = store.select(self.args.swap_build)
        required = {'swap_helper','swap_driver'} | ({'bitcoin_cli','bitcoind'} if self.args.pair=='btc' else
                    {'anvil','eth_escrow_bytecode'} if self.args.pair=='eth' else
                    {'anvil','base_escrow_bytecode','base_token_bytecode'})
        require(required <= set(swap_build['roles']), 'SWAP_BUILD_ROLES_MISSING')
        own = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        require(own == swap_build['roles']['swap_driver']['sha256'], 'SWAP_DRIVER_SOURCE_CHANGED')
        # Maintained initializer creates fresh identities, wallets, native guard and exact hardlinks.
        init_command=['python3','-B',str(self.root/'scripts/cec-lab'),'init','--artifact-build',lab_id,
                      '--input',str(self.root/f'crates/cec-lab/examples/swap-n{self.args.validator_count}-plan.json'),'--run',str(self.run)]
        try:
            init=subprocess.run(init_command,cwd=self.root,env=self.env,capture_output=True,timeout=self.remaining())
        except subprocess.TimeoutExpired as error:
            init=subprocess.CompletedProcess(init_command,None,error.stdout or b'',error.stderr or b'')
            self.result['initializer']=initializer_diagnostics(self.run,init)
            self.commands.append({'label':'native-init','argv':init.args,'exit':None,'timeout':True,
                                  'diagnostics':self.result['initializer']['directory']})
            raise Failure('SWAP_NATIVE_INITIALIZER_TIMEOUT') from None
        self.result['initializer']=initializer_diagnostics(self.run,init)
        self.commands.append({'label':'native-init','argv':init.args,'exit':init.returncode,
                              'diagnostics':self.result['initializer']['directory']})
        require(init.returncode == 0, 'SWAP_NATIVE_INITIALIZER_FAILED')
        for role in required:
            name = {'swap_helper':'cec-swap-lab','swap_driver':'cec-swap-local.py','bitcoin_cli':'bitcoin-cli',
                    'base_escrow_bytecode':'base-escrow.json','base_token_bytecode':'base-token.json',
                    'eth_escrow_bytecode':'eth-escrow.json'}.get(role,role)
            row = swap_build['roles'][role]
            store.materialize(row['sha256'],self.run/'bin'/name,row['bytes'])
        capabilities=self.command('swap-capabilities',[self.run/'bin/cec-swap-lab','--capabilities'])
        require(not(self.requested_faults or getattr(self.args,'risk_schedule',None)
                    or getattr(self.args,'head_probe',None) or getattr(self.args,'capability_probe',False))
                or capabilities['local_fault_tests'],'SWAP_FAULT_FEATURE_REQUIRED')
        generated = json.loads((self.run/'generated-public.json').read_text())
        descriptor = json.loads((self.run/'network-descriptor.json').read_text())
        require(len(generated['validators'])==self.args.validator_count and generated['capacity']['quorum']==2*self.args.validator_count//3+1 and generated['capacity']['swap_lock_bytes']==18591,
                'SWAP_NATIVE_CONFIGURATION')
        require(descriptor['schema_version']=='cec-network-descriptor-v3', 'SWAP_ACTIVATION_REQUIRED')
        if self.args.pair=='eth':
            require(descriptor.get('swap_contract')=='cec-frozen-native-swaps-v1.1',
                    'SWAP_ETH_V11_REQUIRED')
        manifest = json.loads((self.run/'manifest.json').read_text())
        require(manifest['resources']['checkpoint_interval_ms']==15000, 'SWAP_CHECKPOINT_CADENCE')
        # Assign separate node APIs to the independent parties without changing pinned lab configs.
        self.configs = {}
        for who,index in [('A',0),('B',1)]:
            config = json.loads((self.run/'wallet-configs'/f'{who}.json').read_text())
            config['api_address'] = manifest['validators'][index]['api_address']
            path=self.run/f'swap-wallet-{who}.json'
            save(path,config)
            self.configs[who] = {'run':str(self.run),'directory':str(self.run/f'actor-{who}'),
                                'role':'CecContributor' if who=='A' else 'ExternalContributor','pair':self.args.pair,
                                'bitcoin_cli':None,'bitcoin_datadir':None,'bitcoin_port':None,
                                'base_endpoint':None,'base_identity':None,'base_address':None,'confirmations':1}
        if self.args.pair=='eth':
            for config in self.configs.values():
                config.update(eth_endpoint=None,eth_identity=None,eth_address=None)
        # Each helper uses swap-wallet-A/B.json and independently replays its own node API.
        save(self.run/'swap-bindings.json',{'lab_build':lab_id,'swap_build':swap_id,'lab_roles':lab_build['roles'],
                                         'swap_roles':swap_build['roles'],'source_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.root,text=True).strip(),
                                         'source_status_sha256':hashlib.sha256(subprocess.check_output(['git','status','--porcelain'],cwd=self.root)).hexdigest(),
                                         'deadline_seconds':self.args.timeout_seconds,'attempt':self.args.attempt})
        self.command('native-start',['python3','-B',self.root/'scripts/cec-lab','start','--run',self.run])

    def external(self):
        self.step('external local chain initialization')
        if self.args.pair=='btc':
            self.rpcport=port(); datadir=self.run/'bitcoin';datadir.mkdir(mode=0o700)
            self.core_argv=[self.run/'bin/bitcoind',f'-datadir={datadir}','-regtest','-listen=0','-discover=0','-dnsseed=0',
                '-txindex=1','-fallbackfee=0.00002000','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1',f'-rpcport={self.rpcport}',
                '-printtoconsole=0','-persistmempool=0','-walletbroadcast=0']
            self.command('bitcoind',self.core_argv,background=True);self.core_child=self.children[-1]
            for _ in range(100):
                cookie=datadir/'regtest/.cookie'
                if cookie.is_file():break
                time.sleep(.1)
            self.core('createwallet','funder')
            # Core plain string RPC output is decoded below from its private log.
            self.core('getnewaddress',wallet='funder')
            self.mine_address=Path(self.commands[-1]['log']).read_text().strip().strip('"')
            # Rapid bootstrap mining otherwise pushes Core's enforced increasing
            # timestamps ahead of wall time. Seed only the fresh pre-quote chain
            # in the past, replace its MTP window, then restore actual live time.
            self.core('setmocktime',int(time.time())-3600)
            self.core('generatetoaddress',101,self.mine_address,wallet='funder')
            self.core('setmocktime',int(time.time())-30)
            self.core('generatetoaddress',6,self.mine_address,wallet='funder')
            self.core('setmocktime',0)
            self.core('generatetoaddress',1,self.mine_address,wallet='funder')
            info=self.core('getblockchaininfo')
            header=self.core('getblockheader',info['bestblockhash'])
            self.result['bitcoin_clock_preflight']=bitcoin_clock_preflight(info,header,int(time.time()))
            self.last_mined=time.monotonic()
            for c in self.configs.values():c.update(bitcoin_cli=str(self.run/'bin/bitcoin-cli'),bitcoin_datadir=str(datadir),bitcoin_port=self.rpcport)
        elif self.args.pair=='eth':
            self.external_eth()
        else:
            self.rpcport=port();self.url=f'http://127.0.0.1:{self.rpcport}'
            self.base_genesis_timestamp=int(time.time())
            save(self.run/'swap-base-chain-configuration.json',{'chain_id':31337,
                'genesis_timestamp':self.base_genesis_timestamp,'endpoint':self.url,
                'state_file':str(self.run/'anvil-state.json'),'historical_states':True})
            self.command('anvil',[self.run/'bin/anvil','--host','127.0.0.1','--port',str(self.rpcport),'--chain-id','31337','--block-time','15',
                                 '--timestamp',str(self.base_genesis_timestamp),
                                 '--state',self.run/'anvil-state.json','--state-interval','1','--preserve-historical-states','--silent'],background=True)
            for _ in range(100):
                try:
                    accounts=self.rpc('eth_accounts');break
                except (OSError,ValueError):time.sleep(.1)
            else:raise Failure('SWAP_ANVIL_NOT_READY')
            token=json.loads((self.run/'bin/base-token.json').read_text())['bytecode']['object']
            escrow=json.loads((self.run/'bin/base-escrow.json').read_text())['bytecode']['object']
            self.token=self.send(accounts[0],None,token+(6).to_bytes(32,'big').hex())['contractAddress']
            self.escrow=self.send(accounts[0],None,escrow+self.token[2:].rjust(64,'0'))['contractAddress']
            for who,index in [('A',0),('B',1)]:self.configs[who].update(base_endpoint=f'127.0.0.1:{self.rpcport}',base_address=list(bytes.fromhex(accounts[index][2:])))
            temp=self.run/'swap-base-identity-input.json';save(temp,[list(bytes.fromhex(self.token[2:])),list(bytes.fromhex(self.escrow[2:]))])
            save(self.run/'swap-A-bootstrap.json',self.configs['A'])
            identity=self.command('base-identity',[self.run/'bin/cec-swap-lab',self.run/'swap-A-bootstrap.json'],{'action':'base-identity','request':str(temp),'output':None,'intent':None,'transaction':None})
            for c in self.configs.values():c['base_identity']=identity
            self.send(accounts[0],self.token,'0x40c10f19'+accounts[1][2:].rjust(64,'0')+(1_000_000).to_bytes(32,'big').hex())
            self.send(accounts[1],self.token,'0x095ea7b3'+self.escrow[2:].rjust(64,'0')+(1_000_000).to_bytes(32,'big').hex())
        for who,c in self.configs.items():save(self.run/f'swap-{who}.json',c)

    def external_eth(self):
        self.rpcport=port();self.url=f'http://127.0.0.1:{self.rpcport}'
        timestamp=int(time.time())
        save(self.run/'swap-eth-chain-configuration.json',{'chain_id':31337,
            'genesis_timestamp':timestamp,'endpoint':self.url,
            'state_file':str(self.run/'anvil-state.json'),'historical_states':True,
            'deployment_signer':'DISPOSABLE_RANDOM_ANVIL_ACCOUNT',
            'participant_signers':'FRESH_ENCRYPTED_SOFTWARE_EOA',
            'assurance':'SYNTHETIC_LOCAL_ONLY'})
        self.command('anvil',[self.run/'bin/anvil','--host','127.0.0.1','--port',str(self.rpcport),
            '--chain-id','31337','--block-time','15','--timestamp',str(timestamp),
            '--mnemonic-random','--state',self.run/'anvil-state.json','--state-interval','1',
            '--preserve-historical-states','--silent'],background=True)
        for _ in range(100):
            try:
                accounts=self.rpc('eth_accounts');break
            except (OSError,ValueError):time.sleep(.1)
        else:raise Failure('SWAP_ANVIL_NOT_READY')
        artifact=json.loads((self.run/'bin/eth-escrow.json').read_text())
        creation=artifact.get('creation') or artifact.get('bytecode',{}).get('object')
        require(isinstance(creation,str) and len(creation)>2,'SWAP_ETH_BYTECODE_REQUIRED')
        deployed=self.send(accounts[0],None,creation)
        self.escrow=deployed['contractAddress']
        for c in self.configs.values():c['eth_endpoint']=f'127.0.0.1:{self.rpcport}'
        request=self.run/'swap-eth-identity-input.json';save(request,list(bytes.fromhex(self.escrow[2:])))
        config=self.run/'swap-A-bootstrap.json';save(config,self.configs['A'])
        identity=self.command('eth-identity',[self.run/'bin/cec-swap-lab',config],
            {'action':'eth-identity','request':str(request),'output':None,'intent':None,'transaction':None})
        for c in self.configs.values():c['eth_identity']=identity
        self.result['eth_deployment']={'transaction':deployed['transactionHash'],
            'block_hash':deployed['blockHash'],'escrow':self.escrow,'identity':identity,
            'native_ETH':True,'token_fixture':False}

    def initialize_eth_addresses(self,peers):
        # Init creates and encrypts independent EOA keys. Local faucet grants are
        # setup only; principal settlement must later be proven by exact receipts.
        accounts={a.lower() for a in self.rpc('eth_accounts')}
        addresses=[]
        for who,peer in zip(('A','B'),peers):
            raw=peer.get('eth_address')
            require(isinstance(raw,list) and len(raw)==20 and all(type(x) is int and 0<=x<=255 for x in raw),
                    'SWAP_ETH_PUBLIC_ADDRESS')
            address='0x'+bytes(raw).hex()
            require(address not in accounts and address not in addresses and bytes(raw)!=bytes(20),
                    'SWAP_ETH_SIGNER_NOT_INDEPENDENT')
            addresses.append(address)
            self.configs[who]['eth_address']=raw
            path=self.actor_config(who);pending=path.with_name(path.name+'.initialized')
            save(pending,self.configs[who]);os.replace(pending,path)
            with Directory(path.parent) as directory:os.fsync(directory)
            granted=10**20
            self.rpc('anvil_setBalance',[address,hex(granted)])
            require(int(self.rpc('eth_getBalance',[address,'latest']),16)==granted,'SWAP_ETH_FAUCET_BALANCE')
        self.result['eth_local_faucet']={'addresses':addresses,'grant_wei':str(granted),
            'scope':'LOCAL_SETUP_ONLY_NOT_PAYMENT_EVIDENCE','unlocked_account_signing':False}

    def withdraw_eth(self,who,resolution,funding=None,restore=False):
        self.wait('canonical ETH resolution creates unpaid credit',
                  lambda:self.state(self.observe(who),'external','WithdrawalCredit'))
        credit=self.observe(who)['external']['WithdrawalCredit']
        require(credit['resolution']==resolution and credit['withdrawal']=='Unpaid',
                'SWAP_ETH_UNPAID_CREDIT_STATE')
        proof=self.external_accounting('credit',funding,who=who)
        self.result.setdefault('eth_withdrawal_credits',[]).append(proof)
        if restore:
            self.portable_restore(who)
            restored=self.observe(who)['external']['WithdrawalCredit']
            require(restored['beneficiary']==credit['beneficiary'] and restored['amount']==credit['amount']
                    and restored['resolution']==credit['resolution'],'SWAP_ETH_RESTORED_CREDIT_CHANGED')
            self.result['portable_restores'][who]['unpaid_ETH_credit_preserved']=True
        self.eth_withdrawal_receipt=self.actor(who,'withdraw',intent=self.intent('withdraw-'+resolution.lower()))
        terminal='Claimed' if resolution=='Claim' else 'Refunded'
        self.wait('canonical ETH withdrawal delivers principal',
                  lambda:self.state(self.observe(who),'external',terminal))

    def send(self,sender,to,data):
        tx={'from':sender,'data':data,'gas':'0x4c4b40'}
        if to:tx['to']=to
        txid=self.rpc('eth_sendTransaction',[tx])
        result=self.wait('local bytecode receipt',lambda:self.rpc('eth_getTransactionReceipt',[txid]))
        require(result['status']=='0x1','SWAP_BYTECODE_EFFECT_FAILED');return result

    def observe(self,who):
        status=self.actor(who,'observe')
        require(status['role']==self.configs[who]['role'],'SWAP_ROLE_DRIFT')
        cursor=status.get('cec_cursor')
        if cursor:self.native_heights[who]=max(self.native_heights.get(who,0),cursor['height'])
        return status

    def state(self,status,leg,state):
        value=status[leg]
        return value==state or isinstance(value,dict) and state in value

    def wait_cec_funding_handoff(self):
        def first_funded():
            status=self.observe('A')
            return status if self.state(status,'cec','Funded') else None
        first=self.wait('authenticated CEC funding',first_funded)
        reference=first['cec_cursor'];binding=first['cec']['Funded']
        limit=json.loads((self.run/'swap-signed.json').read_text())['quote']['terms']['deadlines']['max_observation_age']
        require(type(limit) is int and 1<=limit<=3600,'SWAP_COUNTERPARTY_CEC_FUNDING_WAIT_POLICY')
        deadline=time.monotonic()+min(limit,self.remaining())
        evidence={'status':'NOT_COMPLETE','first_A_funded_cursor':reference,
                  'swap_id_hex':bytes(first['swap_id']).hex(),'lock_id_hex':bytes(binding['locator']).hex(),
                  'latest_new_exposure':first['latest_new_exposure'],'counterparty_observations':[],
                  'acceptance_limit_seconds':limit,
                  'wait_bound_scope':'SUCCESS_ACCEPTANCE_DEADLINE_SYNCHRONOUS_IO_MAY_OVERRUN',
                  'financial_resubmission':False,'original_signed_cutoff_unchanged':True}
        self.result['cec_funding_handoff']=evidence
        def counterparty_funded():
            require(time.monotonic()<deadline,'SWAP_COUNTERPARTY_CEC_FUNDING_DEADLINE')
            status=self.observe('B');cursor=status['cec_cursor'];value=status['cec']
            state=value if isinstance(value,str) else next(iter(value))
            evidence['counterparty_observations'].append({'state':state,'cursor':cursor})
            require(time.monotonic()<deadline,'SWAP_COUNTERPARTY_CEC_FUNDING_DEADLINE')
            require(status['swap_id']==first['swap_id'] and status['latest_new_exposure']==first['latest_new_exposure'],
                    'SWAP_COUNTERPARTY_CEC_FUNDING_CONTEXT')
            if cursor['height']==reference['height']:
                require(cursor==reference and self.state(status,'cec','Funded'),
                        'SWAP_COUNTERPARTY_CEC_FUNDING_HISTORY_CONFLICT')
            if cursor['height']>=reference['height']:
                require(self.state(status,'cec','Funded'),'SWAP_COUNTERPARTY_CEC_FUNDING_NOT_RETAINED')
                other=status['cec']['Funded']
                require(all(other[field]==binding[field] for field in ('agreement_digest','locator','cec_branches')),
                        'SWAP_COUNTERPARTY_CEC_FUNDING_LOCK_CONFLICT')
                return status
        self.step('counterparty authenticates original CEC funding checkpoint')
        while True:
            confirmed=counterparty_funded()
            if confirmed:break
            time.sleep(min(2,self.remaining()))
        evidence.update(status='PASS',counterparty_funded_cursor=confirmed['cec_cursor'])
        return confirmed

    def nodes_at_height(self,required):
        values=self.native_health()
        heights=[value['height'] for value in values]
        return heights if min(heights)>=required else None

    def native_health(self):
        manifest=json.loads((self.run/'manifest.json').read_text())
        values=[]
        for node in manifest['validators']:
            address=node['api_address']
            require(address.split(':')[0]=='127.0.0.1','SWAP_NATIVE_LOOPBACK_REQUIRED')
            request=urllib.request.Request('http://'+address+'/v0',data=b'{"operation":"get_health"}',
                                            headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(request,timeout=min(5,self.remaining())) as response:
                payload=response.read(128*1024+1)
            require(len(payload)<=128*1024,'SWAP_NATIVE_HEALTH_LIMIT')
            value=json.loads(payload)
            require(value.get('ok') is True,'SWAP_NATIVE_HEALTH_FAILED')
            data=value['data']
            require(data['config_hash_hex']==manifest['config_hash_hex']
                    and data['profile_id_hex']==manifest['profile_id_hex'],'SWAP_NATIVE_HEALTH_CONTEXT')
            values.append({'operator':node['operator_id'],'height':data['height'],
                           'state_hash_hex':data['state_hash_hex']})
        return values

    def pause_native_engines(self):
        manifest_path=self.run/'manifest.json'
        manifest=json.loads(manifest_path.read_text())
        path=self.run/'processes.json'
        require(path.is_file() and not path.is_symlink() and path.stat().st_size<=16*1024*1024,
                'SWAP_HALT_PROCESS_RECORD_UNSAFE')
        records=json.loads(path.read_bytes())
        require(records['run_id']==manifest['run_id']
                and records['manifest_sha256']==hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                and len(records['processes'])<=10000,'SWAP_HALT_PROCESS_RECORD_CONTEXT')
        image=self.run/'bin/cec-engine-guard'
        require(not image.is_symlink() and image.is_file()
                and hashlib.sha256(image.read_bytes()).hexdigest()==manifest['binaries']['engine_guard']['sha256'],
                'SWAP_HALT_ENGINE_IMAGE_CHANGED')
        # The maintained Go guard embeds Comet directly; no separate native
        # executable or inherited child process exists in this engine group.
        for node in manifest['validators']:
            row=next((record for record in reversed(records['processes'])
                      if record['operator']==node['operator_id'] and record['kind']=='engine'),None)
            require(row is not None and row['executable']==str(image),'SWAP_HALT_ENGINE_RECORD_MISSING')
            handle=os.pidfd_open(row['pid'])
            self.paused_engines.append({'record':row,'pidfd':handle,'paused':False})
            engine_identity(row,self.run)
            require(group_members(row['pid'])==[row['pid']],'SWAP_HALT_ENGINE_GROUP_CENSUS')
        require(len(self.paused_engines)==self.args.validator_count,'SWAP_HALT_ENGINE_COUNT')
        for entry in self.paused_engines:
            engine_identity(entry['record'],self.run)
            # A held pidfd signals the exact captured process even if a numeric
            # PID later disappears. Its proven single-member group is paused.
            signal.pidfd_send_signal(entry['pidfd'],signal.SIGSTOP)
            entry['paused']=True
        limit=time.monotonic()+min(5,self.remaining())
        while True:
            states=[engine_identity(entry['record'],self.run) for entry in self.paused_engines]
            if all(state=='T' for state in states):break
            require(time.monotonic()<limit,'SWAP_HALT_ENGINE_NOT_STOPPED')
            time.sleep(.01)
        evidence=[{key:entry['record'][key] for key in
                   ('operator','pid','start_ticks','boot_id','executable','argv')}
                  | {'process_group':entry['record']['pid'],'session':entry['record']['pid'],
                     'group_members':[entry['record']['pid']],'stopped_state':'T','pidfd_bound':True}
                  for entry in self.paused_engines]
        self.result.setdefault('halt_probe',{})['paused_engines']=evidence
        save(self.run/'swap-halt-owned-engine-groups.json',evidence)

    def resume_native_engines(self):
        failures=[];resumed=[]
        # Resume every retained kernel handle first, including partial pause or
        # interrupted setup. Cleanup does this before maintained native stop.
        for entry in self.paused_engines:
            try:
                signal.pidfd_send_signal(entry['pidfd'],signal.SIGCONT)
                resumed.append(entry['record']['pid'])
            except ProcessLookupError:failures.append('SWAP_HALT_ENGINE_EXITED')
            except OSError:failures.append('SWAP_HALT_ENGINE_RESUME_FAILED')
        for entry in self.paused_engines:
            try:
                engine_identity(entry['record'],self.run)
                require(group_members(entry['record']['pid'])==[entry['record']['pid']],
                        'SWAP_HALT_ENGINE_GROUP_CHANGED')
            except Exception:failures.append('SWAP_HALT_ENGINE_IDENTITY_CHANGED')
            finally:os.close(entry['pidfd'])
        self.paused_engines=[]
        if resumed:self.result.setdefault('halt_probe',{})['resumed_original_engine_pids']=resumed
        require(not failures,'SWAP_HALT_ENGINE_RESUME_UNPROVEN')

    def external_head(self):
        if self.args.pair=='btc':
            info=self.core('getblockchaininfo')
            return {'height':info['blocks'],'block_hash':info['bestblockhash'],'native_time':info['mediantime']}
        block=self.rpc('eth_getBlockByNumber',['latest',False])
        return {'height':int(block['number'],16),'block_hash':block['hash'],
                'native_time':int(block['timestamp'],16)}

    def halt_probe(self):
        self.step('signed funded native history before genuine engine halt')
        policy=json.loads((self.run/'swap-signed.json').read_text())['quote']['terms']['deadlines']
        duration=policy['max_observation_age']+policy['clock_uncertainty']+5
        require(1<=duration<=3600,'SWAP_HALT_PROBE_DURATION')
        cadence=self.result['checkpoint_interval_ms']//1000
        coherence_deadline=time.monotonic()+policy['cec_clock_lag_max']
        def coherent():
            require(time.monotonic()<coherence_deadline,'SWAP_HALT_COHERENCE_DEADLINE')
            before=self.observe('A');other=self.observe('B')
            require(before['disclosure']=='Private' and not before['secret_exposed']
                    and self.state(before,'cec','Funded') and self.state(before,'external','Funded'),
                    'SWAP_HALT_PRIVATE_FUNDED_REQUIRED')
            cursor=before['cec_cursor'];health=self.native_health()
            require(time.monotonic()<coherence_deadline,'SWAP_HALT_COHERENCE_DEADLINE')
            require(math.ceil(time.time())+policy['clock_uncertainty']+duration+180
                    <before['latest_new_exposure'],'SWAP_HALT_POST_RESUME_CLAIM_MARGIN')
            if (other['cec_cursor']==cursor and all(row['height']==cursor['height']
                    and row['state_hash_hex']==bytes(cursor['undo_digest']).hex() for row in health)
                    and halt_freshness(before,policy,time.time(),2*cadence)
                    and halt_freshness(other,policy,time.time(),2*cadence)):
                return before,other,health
        before,other,health=self.wait('coherent recent authenticated native checkpoint',coherent)
        require(time.time()+duration+180<before['latest_new_exposure'],'SWAP_HALT_POST_RESUME_CLAIM_MARGIN')
        request=self.run/'swap-halt-authenticated-history.json'
        external=self.external_head()
        initial_freshness={who:halt_freshness(status,policy,time.time(),cadence)
                           for who,status in (('A',before),('B',other))}
        require(all(initial_freshness.values()),'SWAP_HALT_INITIAL_OBSERVATION_STALE')
        self.result['halt_probe']={'status':'NOT_COMPLETE','before':before,'counterparty_before':other,
            'signed_history':None,'native_health_before':health,'external_before':external,
            'signed_max_observation_age':policy['max_observation_age'],
            'signed_cec_clock_lag_max':policy['cec_clock_lag_max'],
            'requested_halt_seconds':duration,'probe_native_source':'GENUINE_FROZEN_SIGNED_REPLAY',
            'initial_signed_freshness':initial_freshness,
            'coherence_wait_limit_seconds':policy['cec_clock_lag_max'],
            'coherence_wait_bound_scope':'SUCCESS_ACCEPTANCE_DEADLINE_SYNCHRONOUS_IO_MAY_OVERRUN',
            'current_actor_freshness_qualification':False}
        try:
            # Recheck immediately before acquiring/stopping the exact processes;
            # authenticated 15-second checkpoints normally trail wall time.
            require(all(halt_freshness(status,policy,time.time(),cadence)
                        for status in (before,other)),'SWAP_HALT_INITIAL_OBSERVATION_STALE')
            require(math.ceil(time.time())+policy['clock_uncertainty']+duration+180
                    <before['latest_new_exposure'],'SWAP_HALT_POST_RESUME_CLAIM_MARGIN')
            self.pause_native_engines()
            started=time.monotonic()
            require(self.native_health()==health,'SWAP_HALT_NATIVE_HEAD_CHANGED')
            # Freeze the exact already protected prefix before expensive replay;
            # live verify would otherwise capture a later time-bound state.
            signed=self.authenticate_halt_prefix(before)
            self.result['halt_probe']['signed_history']=signed
            require(self.native_health()==health,'SWAP_HALT_NATIVE_HEAD_CHANGED')
            save(request,{'blocks':signed['blocks_directory'],'height':signed['height'],
                          'network_run':str(self.run)})
            self.step('native halted while external chain progresses')
            while time.monotonic()-started<duration:
                self.remaining()
                require(all(engine_identity(entry['record'],self.run)=='T'
                            for entry in self.paused_engines),'SWAP_HALT_ENGINE_RESUMED_EARLY')
                require(self.native_health()==health,'SWAP_HALT_NATIVE_HEAD_CHANGED')
                if self.args.pair=='btc' and time.monotonic()-self.last_mined>=15:
                    self.core('generatetoaddress',1,self.mine_address,wallet='funder')
                    self.last_mined=time.monotonic()
                time.sleep(max(0,min(2,self.remaining(),duration-(time.monotonic()-started))))
            current_external=self.external_head()
            require(current_external['height']>external['height']
                    and current_external['native_time']>external['native_time'],
                    'SWAP_HALT_EXTERNAL_DID_NOT_PROGRESS')
            saved_before=self.actor('A','status')
            require(saved_before['observation_scope']=='saved' and saved_before['disclosure']=='Private'
                    and self.state(saved_before,'cec','Funded') and self.state(saved_before,'external','Funded')
                    and saved_before['cec_cursor']==before['cec_cursor'],
                    'SWAP_HALT_SAVED_FUNDED_MONITOR_LOST')
            rpc_label='halt-current-actor-first-claim'
            rpc_marker='halt-current-actor-forbidden-write'
            self.command(rpc_label,[self.run/'bin/cec-swap-lab',self.actor_config('A')],
                {'action':'claim','request':None,'output':None,
                 'intent':self.intent('halt-current-actor-first-claim'),'transaction':None,'fault':None},
                expected_exit=1,marker_point='risk-write-before',marker_case=0,
                marker_cut=rpc_marker,marker_forbidden=True)
            rpc_error=(self.run/'logs'/f'swap-{rpc_label}.log').read_bytes()
            require(rpc_error==b'SWAP_STALE_OBSERVATION\n'
                    and not (self.run/f'swap-crash-{rpc_marker}.json').exists(),
                    'SWAP_HALT_CURRENT_ACTOR_REFUSAL_CLASS')
            self.result['halt_probe']['current_actor_observation']={
                'error':'SWAP_STALE_OBSERVATION',
                'qualification_scope':'CURRENT_ACTOR_SIGNED_PREFIX_FRESHNESS_REFUSAL',
                'external_secret_prepare_or_submit_reached':False,
                'forbidden_write_marker_absent':True}
            marker='halt-forbidden-write'
            label='halt-stale-first-claim'
            self.command(label,[self.run/'bin/cec-swap-lab',self.actor_config('A')],
                {'action':'halt-claim-probe','request':str(request),'output':None,
                 'intent':self.intent('halt-first-claim'),'transaction':None,'fault':None},
                expected_exit=1,marker_point='risk-write-before',marker_case=0,
                marker_cut=marker,marker_forbidden=True)
            error=(self.run/'logs'/f'swap-{label}.log').read_bytes()
            require(error==b'SWAP_STALE_OBSERVATION\n'
                    and not (self.run/f'swap-crash-{marker}.json').exists(),
                    'SWAP_HALT_STALE_REFUSAL_CLASS')
            saved_after=self.actor('A','status')
            require(saved_after['disclosure']=='Private' and not saved_after['secret_exposed']
                    and self.state(saved_after,'cec','Funded') and self.state(saved_after,'external','Funded')
                    and saved_after['cec_cursor']==before['cec_cursor']
                    and self.native_health()==health,'SWAP_HALT_ORIGINAL_MONITOR_CHANGED')
            self.result['halt_probe'].update(halt_seconds=time.monotonic()-started,
                external_after=current_external,native_health_after=health,
                native_cursor_unchanged=before['cec_cursor'],saved_before=saved_before,saved_after=saved_after,
                error='SWAP_STALE_OBSERVATION',external_secret_prepare_or_submit_reached=False,
                forbidden_write_marker_absent=True,guard_refusal_qualified=True)
        finally:self.resume_native_engines()
        self.result['halt_probe']['resumed_signed_freshness']=self.wait_halt_resume_freshness(before,policy,cadence)
        self.result['halt_probe']['status']='GUARDED_REFUSAL_ORIGINAL_OPERATION_PENDING_SETTLEMENT'

    def wait_halt_resume_freshness(self,before,policy,cadence):
        deadline=time.monotonic()+policy['cec_clock_lag_max']
        def fresh():
            require(time.monotonic()<deadline,'SWAP_HALT_RESUME_FRESHNESS_DEADLINE')
            statuses={who:self.observe(who) for who in ('A','B')}
            require(time.monotonic()<deadline,'SWAP_HALT_RESUME_FRESHNESS_DEADLINE')
            wall=time.time()
            proofs={who:halt_freshness(status,policy,wall,2*cadence)
                    for who,status in statuses.items()}
            for status in statuses.values():
                require(status['disclosure']=='Private' and not status['secret_exposed']
                        and self.state(status,'cec','Funded') and self.state(status,'external','Funded'),
                        'SWAP_HALT_RESUMED_ORIGINAL_MONITOR_CHANGED')
                require(math.ceil(wall)+policy['clock_uncertainty']+120<status['latest_new_exposure'],
                        'SWAP_HALT_POST_RESUME_CLAIM_MARGIN')
            if all(proofs.values()) and all(status['cec_cursor']['height']>before['cec_cursor']['height']
                                           for status in statuses.values()):
                return {'status':'PASS','observations':statuses,'freshness':proofs,
                    'wait_limit_seconds':policy['cec_clock_lag_max'],
                    'wait_bound_scope':'SUCCESS_ACCEPTANCE_DEADLINE_SYNCHRONOUS_IO_MAY_OVERRUN',
                    'required_claim_margin_seconds':120,'higher_height_alone_accepted':False}
        return self.wait('original engines resume with genuine signed fresh time and claim margin',fresh)

    def authenticate_halt_prefix(self,status):
        cursor=status['cec_cursor'];height=cursor['height']
        require(isinstance(height,int) and 1<=height<=4096,'SWAP_HALT_PREFIX_HEIGHT')
        config=json.loads(self.wallet_config('A').read_text())
        cache=Path(config['history_cache'])
        require(cache.is_absolute() and not cache.is_symlink() and cache.is_dir()
                and cache.is_relative_to(self.run),'SWAP_HALT_PREFIX_CACHE')
        directory=self.run/'swap-halt-signed-prefix';directory.mkdir(mode=0o700)
        captured=[];total=0
        for current in range(1,height+1):
            for kind in ('block','commit'):
                name=f'{kind}-{current}.json';source=cache/name
                require(source.is_file() and not source.is_symlink() and 0<source.stat().st_size<=8*1024*1024,
                        'SWAP_HALT_PREFIX_CAPTURE')
                data=source.read_bytes();total+=len(data)
                require(total<=64*1024*1024,'SWAP_HALT_PREFIX_CAPTURE_LIMIT')
                save_bytes(directory/name,data)
                captured.append({'file':name,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
        # Maintained explicit-height identity replay authenticates this entire
        # genesis/descriptor/profile/commit/quorum prefix before exposing hashes.
        verified=self.command('halt-signed-native-history',
            [self.run/'bin/cec-lab','__replay_identity',self.run,directory,str(height)])
        summary=verified['summary'];blocks=verified['blocks']
        require(verified['schema']=='cec-authenticated-prefix-v1'
                and summary['status']=='VERIFIED_SIGNED_FULL_REPLAY'
                and summary['height']==summary['verified_blocks']==height
                and len(blocks)==height and [row['height'] for row in blocks]==list(range(1,height+1))
                and summary['state_hash_hex']==blocks[-1]['state_hash_hex']==bytes(cursor['undo_digest']).hex()
                and summary['native_tip_hex']==blocks[-1]['block_hash_hex']==bytes(cursor['block_hash']).hex(),
                'SWAP_HALT_SIGNED_HISTORY_BINDING')
        for row in blocks:
            for kind in ('block','commit'):
                file=directory/f'{kind}-{row["height"]}.json'
                require(hashlib.sha256(file.read_bytes()).hexdigest()==row[f'{kind}_file_sha256'],
                        'SWAP_HALT_PREFIX_CAPTURE_CHANGED')
        if height>1:
            require(blocks[-2]['block_hash_hex']==bytes(cursor['parent_hash']).hex(),
                    'SWAP_HALT_PREFIX_PARENT')
        last=json.loads((directory/f'block-{height}.json').read_text())['result']['block']['header']
        timestamp=datetime.fromisoformat(last['time'].replace('Z','+00:00'))
        require(timestamp.tzinfo is not None and int(timestamp.timestamp())==cursor['native_time'],
                'SWAP_HALT_PREFIX_NATIVE_TIME')
        return {'status':'PASS','height':height,'blocks_directory':str(directory),
                'verified':summary,'context':verified['context'],'captured_files':captured,
                'last_authenticated_block':blocks[-1],'native_time':cursor['native_time'],
                'source':'ORIGINAL_PROTECTED_PUBLIC_HISTORY_CACHE_EXACT_PREFIX',
                'live_head_substituted':False}

    def external_accounting(self,stage,funding=None,who='B'):
        request=self.run/f'swap-external-{stage}-{len(self.commands)}-request.json'
        body={'stage':stage,'funding_locator':funding['locator'] if funding else None}
        if self.args.pair=='eth':
            body.update(resolution_locator=self.eth_resolution_receipt['locator'] if self.eth_resolution_receipt else None,
                        withdrawal_locator=self.eth_withdrawal_receipt['locator'] if self.eth_withdrawal_receipt else None)
        save(request,body)
        # Assurance fault cuts are observed on A before this independent read.
        return self.actor(who,'external-accounting',request=str(request))

    def user_capabilities(self,user):
        caps=self.actor(user,'signer-capabilities')
        expected={'A':({'FundCec','RefundCec'},{'ClaimExternal'}),
                  'B':({'ClaimCec'},{'FundExternal','RefundExternal'})}[user]
        external_actions=caps['external']['actions']
        if self.args.pair=='eth':
            expected[1].add('WithdrawExternal')
            withdrawals=[action for action in external_actions if isinstance(action,dict)]
            require(withdrawals==[{'WithdrawExternal':{'destination':self.configs[user]['eth_address']}}],
                    'SWAP_ETH_WITHDRAWAL_AUTHORITY')
            external_actions=[next(iter(action)) if isinstance(action,dict) else action for action in external_actions]
        require(caps['role']==self.configs[user]['role']
                and set(caps['native']['actions'])==expected[0]
                and set(external_actions)==expected[1],'SWAP_USER_ROLE_AUTHORITY')
        self.result['user_signer_capabilities']=caps

    def capability_refusals(self,who,action):
        self.step(f'{who} registered provider policy and emergency authority refusals')
        primary='native' if who=='A' else 'external'
        requests=[('native','unavailable'),('external','unavailable'),
                  (primary,'zero_fee_cap'),(primary,'zero_fee_reserve')]
        intent=self.intent(action)
        real=self.actor(who,'signer-capabilities')
        for authority,limit in requests:
            label=f'capability-{who}-{authority}-{limit}'
            request=self.run/f'swap-{label}-request.json'
            output=self.run/f'swap-{label}-proof.json'
            body={'action':'FundCec' if who=='A' else 'FundExternal','authority':authority,'limit':limit}
            save(request,body)
            self.command(label,[self.run/'bin/cec-swap-lab',self.actor_config(who)],
                {'action':'capability-probe','request':str(request),'output':str(output),
                 'intent':intent,'transaction':None,'fault':None},expected_exit=1,
                marker_point='capability-write-before',marker_case=0,
                marker_cut=label,marker_forbidden=True)
            expected='SWAP_UNSUPPORTED_SIGNER' if limit=='unavailable' else 'SWAP_INSUFFICIENT_FEE_RESERVE'
            require((self.run/'logs'/f'swap-{label}.log').read_bytes()==(expected+'\n').encode()
                    and output.is_file() and not output.is_symlink() and output.stat().st_size<=16384,
                    'SWAP_CAPABILITY_REFUSAL_CLASS')
            proof=json.loads(output.read_bytes())
            require(proof['request']==body and proof['intent']==intent
                    and proof['registered_reference']==real[authority]['reference']
                    and proof['target_provider_calls']>0 and proof['error']==expected
                    and proof['monitoring_under_withdrawn_policy'] is True
                    and proof['disclosure_before']==proof['disclosure_after']=='Private'
                    and proof['pending_effects_before']==proof['pending_effects_after']==0
                    and not (self.run/f'swap-crash-{label}.json').exists(),
                    'SWAP_CAPABILITY_MONITOR_PROOF')
            require(self.state({'cec':proof['cec_after']},'cec','Unfunded' if who=='A' else 'Funded')
                    and self.state({'external':proof['external_after']},'external','Unfunded'),
                    'SWAP_CAPABILITY_NEW_LIABILITY')
            self.result.setdefault('capability_policy_refusals',[]).append({
                'party':who,'proof':proof,'real_provider_before':real,
                'same_original_intent':True,'new_financial_prepare_or_submit_reached':False,
                'forbidden_boundary_marker_absent':True})

    def fee_cleanup_core(self,method,*arguments):
        argv=[str(self.run/'bin/bitcoin-cli'),'-regtest','-rpcconnect=127.0.0.1',
              f'-datadir={self.run/"bitcoin"}',f'-rpcport={self.rpcport}',
              '-rpcwallet=funder','-rpcclienttimeout=4',method,*map(str,arguments)]
        remaining=self.fee_cleanup_deadline-time.monotonic()
        require(remaining>0,'SWAP_FEE_RESOURCE_CLEANUP_DEADLINE')
        completed=subprocess.run(argv,cwd=self.root,env=self.env,capture_output=True,timeout=min(5,remaining))
        require(completed.returncode==0 and len(completed.stdout)<=1024*1024
                and len(completed.stderr)<=1024*1024,'SWAP_FEE_RESOURCE_CLEANUP_RPC')
        path=self.run/'logs'/f'swap-fee-resource-cleanup-{method}-{len(self.commands)}.log'
        save_bytes(path,completed.stdout+completed.stderr)
        self.commands.append({'label':'fee-resource-cleanup-'+method,'argv':argv,'exit':completed.returncode,'log':str(path)})
        return json.loads(completed.stdout)

    def restore_fee_resources(self,cleanup=False):
        if cleanup:self.fee_cleanup_deadline=time.monotonic()+20
        if self.fee_probe_utxo_locks:
            call=self.fee_cleanup_core if cleanup else lambda method,*args:self.core(method,*args,wallet='funder')
            current=call('listlockunspent')
            original={(row['txid'],row['vout']) for row in self.fee_probe_original_locks}
            scoped={(row['txid'],row['vout']) for row in self.fee_probe_utxo_locks}
            require(not original.intersection(scoped),'SWAP_FEE_PROBE_ORIGINAL_LOCK_SCOPE')
            selected=[row for row in current if (row['txid'],row['vout']) in scoped]
            if selected:require(call('lockunspent','true',json.dumps(selected)) is True,'SWAP_FEE_PROBE_UNLOCK_FAILED')
            restored=call('listlockunspent')
            require({(row['txid'],row['vout']) for row in restored}==original,
                    'SWAP_FEE_PROBE_ORIGINAL_LOCKS_CHANGED')
            self.fee_probe_utxo_locks=[]
            self.result.setdefault('actual_fee_reserve_probe',{})['original_Core_locks_restored']=True
        if self.fee_probe_base_balance:
            old=self.fee_probe_base_balance
            def call(method,params):
                if not cleanup:return self.rpc(method,params)
                remaining=self.fee_cleanup_deadline-time.monotonic()
                require(remaining>0,'SWAP_FEE_RESOURCE_CLEANUP_DEADLINE')
                request=urllib.request.Request(self.url,data=json.dumps({'jsonrpc':'2.0','id':1,
                    'method':method,'params':params}).encode(),headers={'Content-Type':'application/json'})
                with urllib.request.urlopen(request,timeout=min(5,remaining)) as response:body=json.load(response)
                require('error' not in body,'SWAP_FEE_RESOURCE_CLEANUP_RPC')
                return body['result']
            call('anvil_setBalance',[old['address'],old['hex']])
            require(call('eth_getBalance',[old['address'],'latest'])==old['hex'],
                    'SWAP_FEE_PROBE_ETH_RESTORE_FAILED')
            self.fee_probe_base_balance=None
            self.result.setdefault('actual_fee_reserve_probe',{})['original_ETH_balance_restored_exactly']=True

    def actual_fee_reserve_probe(self):
        self.step('genuine external chain fee reserve refusal before original funding')
        evidence=self.result.setdefault('actual_fee_reserve_probe',{})
        if self.args.pair=='btc':
            terms=json.loads((self.run/'swap-signed.json').read_text())['quote']['terms']
            gross=terms['external_gross']
            original=self.core('listlockunspent',wallet='funder')
            require(len(original)<=4096,'SWAP_FEE_PROBE_LOCK_LIMIT')
            self.fee_probe_original_locks=original
            self.core('getnewaddress',wallet='funder')
            address=Path(self.commands[-1]['log']).read_text().strip().strip('"')
            self.core('sendtoaddress',address,f'{gross//100000000}.{gross%100000000:08d}',wallet='funder')
            txid=Path(self.commands[-1]['log']).read_text().strip().strip('"')
            self.broadcast_ordinary_wallet_transaction(txid)
            self.core('generatetoaddress',1,self.mine_address,wallet='funder')
            unspent=self.core('listunspent',1,wallet='funder')
            eligible=[row for row in unspent if row['spendable'] and row.get('safe',True)]
            require(len(eligible)<=4096,'SWAP_FEE_PROBE_UTXO_LIMIT')
            exact=[row for row in eligible if row['txid']==txid and row.get('address')==address
                   and satoshis(row['amount'])==gross]
            require(len(exact)==1,'SWAP_FEE_PROBE_EXACT_PRINCIPAL_UTXO')
            target=exact[0]
            scoped=[{'txid':row['txid'],'vout':row['vout']} for row in eligible
                    if (row['txid'],row['vout'])!=(target['txid'],target['vout'])]
            require(scoped,'SWAP_FEE_PROBE_FUNDING_WALLET_UNDERFUNDED')
            evidence.update(scope='ACTUAL_CORE_SPENDABLE_PRINCIPAL_WITHOUT_FEE',original_locks=original,
                scoped_locks=scoped,principal_outpoint={'txid':txid,'vout':target['vout']},
                principal_sat=str(gross),signed_funding_fee_max_sat=str(terms['fees']['external_funding_max']))
            save(self.run/'swap-fee-probe-Core-scope.json',evidence)
            self.fee_probe_utxo_locks=scoped
            try:
                require(self.core('lockunspent','false',json.dumps(scoped),wallet='funder') is True,
                        'SWAP_FEE_PROBE_LOCK_FAILED')
                available=self.core('listunspent',1,wallet='funder')
                available=[row for row in available if row['spendable'] and row.get('safe',True)]
                require(len(available)==1 and available[0]['txid']==txid
                        and available[0]['vout']==target['vout'] and satoshis(available[0]['amount'])==gross,
                        'SWAP_FEE_PROBE_EXACT_AVAILABLE_INPUTS')
                caps=self.actor('B','signer-capabilities')
                require(int(caps['external']['available_fee_reserve'])>=terms['fees']['external_funding_max'],
                        'SWAP_FEE_PROBE_FUNDING_CAP_PREFLIGHT')
                self.reserve_refusal('adapter-prepare-after')
                evidence.update(actual_available_principal_sat=str(gross),provider_caps=caps,
                    adapter_fee_refusal_before_signed_prepared_effect=True)
            finally:self.restore_fee_resources()
        else:
            address='0x'+bytes(self.configs['B']['base_address']).hex()
            original=self.rpc('eth_getBalance',[address,'latest'])
            require(int(original,16)>0,'SWAP_FEE_PROBE_INITIAL_ETH_RESERVE')
            evidence.update(scope='ACTUAL_ANVIL_ACCOUNT_ETH_ZERO_WITH_USDC_PRINCIPAL_RETAINED',
                address=address,original_ETH_wei=str(int(original,16)),original_ETH_hex=original,
                local_administrative_balance_probe=True)
            save(self.run/'swap-fee-probe-Base-scope.json',evidence)
            self.fee_probe_base_balance={'address':address,'hex':original}
            try:
                self.rpc('anvil_setBalance',[address,'0x0'])
                require(self.rpc('eth_getBalance',[address,'latest'])=='0x0','SWAP_FEE_PROBE_ETH_NOT_ZERO')
                caps=self.actor('B','signer-capabilities')
                require(caps['external']['available_fee_reserve']=='0','SWAP_FEE_PROBE_ETH_CAP_NOT_ZERO')
                self.reserve_refusal('capability-write-before')
                evidence.update(provider_caps=caps,new_financial_prepare_or_submit_reached=False)
            finally:self.restore_fee_resources()

    def reserve_refusal(self,point):
        label=f'capability-{self.args.pair}-actual-fee-reserve'
        self.command(label,[self.run/'bin/cec-swap-lab',self.actor_config('B')],
            {'action':'fund-external','request':None,'output':None,
             'intent':self.intent('fund-external'),'transaction':None,'fault':None},expected_exit=1,
            marker_point=point,marker_case=0,marker_cut=label,marker_forbidden=True)
        require((self.run/'logs'/f'swap-{label}.log').read_bytes()==b'SWAP_INSUFFICIENT_FEE_RESERVE\n'
                and not (self.run/f'swap-crash-{label}.json').exists(),
                'SWAP_ACTUAL_FEE_RESERVE_REFUSAL_CLASS')
        status=self.observe('B')
        require(status['disclosure']=='Private' and self.state(status,'cec','Funded')
                and self.state(status,'external','Unfunded'),'SWAP_ACTUAL_FEE_RESERVE_MONITOR_LOST')
        self.result['actual_fee_reserve_probe'].update(error='SWAP_INSUFFICIENT_FEE_RESERVE',
            intent=self.intent('fund-external'),same_original_intent=True,
            no_signed_effect_returned_or_submitted=True,forbidden_boundary_marker_absent=True,
            retained_funded_monitor=status)

    def drain_bitcoin_refund_wallet(self,funded,final=False):
        self.step('B ordinary free-wallet drain before original HTLC refund' if final else
                  'B retained ordinary wallet drain after authenticated HTLC funding')
        evidence=self.result.setdefault('bitcoin_refund_fee_source',{'ordinary_drains':[],
            'scope':'ACTUAL_HTLC_REFUND_WITH_ZERO_ORDINARY_FUNDING_WALLET_RESERVE'})
        if not final:
            require(self.core('listlockunspent',wallet='funder')==[],
                    'SWAP_REFUND_DRAIN_EXISTING_LOCKS')
            self.core('createwallet','refund-drain-B')
            self.core('getnewaddress',wallet='refund-drain-B')
            self.refund_drain_address=Path(self.commands[-1]['log']).read_text().strip().strip('"')
            # All subsequent coinbase rewards belong to this retained B wallet.
            self.mine_address=self.refund_drain_address
            evidence['B_owned_drain_wallet']='refund-drain-B'
            evidence['B_owned_drain_address']=self.refund_drain_address
            evidence['original_funding_transaction']=funded['funding_transaction']
            evidence['original_funding_vout']=funded['funding_vout']
        balance=self.core('getbalances',wallet='funder')
        trusted=satoshis(balance['mine']['trusted'])
        if trusted:
            receipt=self.core('sendall',json.dumps([self.refund_drain_address]),'null','unset','2',wallet='funder')
            require(receipt['complete'] is True and isinstance(receipt.get('txid'),str),
                    'SWAP_REFUND_DRAIN_RECEIPT')
            broadcast=self.broadcast_ordinary_wallet_transaction(receipt['txid'])
            raw=self.core('getrawtransaction',receipt['txid'],'true')
            original=(funded['funding_transaction'],funded['funding_vout'])
            require(all((row.get('txid'),row.get('vout'))!=original for row in raw['vin'])
                    and all(row['scriptPubKey'].get('address')==self.refund_drain_address for row in raw['vout']),
                    'SWAP_REFUND_DRAIN_HTLC_OR_PAYEE')
            evidence['ordinary_drains'].append({'receipt':receipt,'explicit_broadcast':broadcast,'trusted_before_sat':str(trusted),
                'ordinary_inputs':[{'txid':row['txid'],'vout':row['vout']} for row in raw['vin']],
                'drain_outputs':[{'vout':row['n'],'amount_sat':str(satoshis(row['value'])),
                                  'address':self.refund_drain_address} for row in raw['vout']],
                'original_HTLC_not_consumed':True,'final_before_refund':final})
        elif not final:raise Failure('SWAP_REFUND_DRAIN_INITIAL_FREE_WALLET_EMPTY')
        require(satoshis(self.core('getbalances',wallet='funder')['mine']['trusted'])==0,
                'SWAP_REFUND_DRAIN_FREE_BALANCE_NONZERO')
        require(self.core('gettxout',funded['funding_transaction'],funded['funding_vout'],'false') is not None,
                'SWAP_REFUND_DRAIN_ORIGINAL_HTLC_SPENT')
        if not final:
            self.core('generatetoaddress',1,self.mine_address,wallet='refund-drain-B')
            self.last_mined=time.monotonic()
            first=self.core('getrawtransaction',evidence['ordinary_drains'][0]['receipt']['txid'],'true')
            require(first['confirmations']>=1,'SWAP_REFUND_DRAIN_INITIAL_NOT_CONFIRMED')
            evidence['ordinary_drains'][0]['confirmed_block_hash']=first['blockhash']
        else:
            # No mining or wait call occurs until the original refund helper has
            # submitted. Previously immature coins may mature after its inclusion.
            evidence['trusted_sat_immediately_before_refund']='0'
            evidence['original_HTLC_unspent_immediately_before_refund']=True

    def broadcast_ordinary_wallet_transaction(self,txid):
        # Fresh Core deliberately disables automatic wallet broadcast so an
        # evicted swap claim cannot be silently retransmitted. These ordinary
        # setup/drain transactions still require explicit unchanged broadcast.
        require(isinstance(txid,str) and len(txid)==64 and all(c in '0123456789abcdef' for c in txid),
                'SWAP_ORDINARY_CORE_TXID')
        prepared=self.core('gettransaction',txid,wallet='funder')
        raw=prepared.get('hex')
        require(prepared.get('txid')==txid and isinstance(raw,str) and 0<len(raw)<=2*1024*1024
                and len(raw)%2==0 and all(c in '0123456789abcdef' for c in raw),
                'SWAP_ORDINARY_CORE_SIGNED_BYTES')
        self.core('sendrawtransaction',raw)
        reported=Path(self.commands[-1]['log']).read_text().strip().strip('"')
        require(reported==txid,'SWAP_ORDINARY_CORE_BROADCAST_ID')
        evidence={'txid':txid,'signed_bytes':len(raw)//2,
            'signed_payload_sha256':hashlib.sha256(bytes.fromhex(raw)).hexdigest(),
            'exact_wallet_signed_bytes_broadcast':True,'automatic_wallet_broadcast':False}
        self.result.setdefault('ordinary_Core_broadcasts',[]).append(evidence)
        return evidence

    def qualify_bitcoin_refund_drains(self):
        evidence=self.result['bitcoin_refund_fee_source']
        for drain in evidence['ordinary_drains']:
            raw=self.core('getrawtransaction',drain['receipt']['txid'],'true')
            require(raw['confirmations']>=1,'SWAP_REFUND_DRAIN_FINAL_NOT_CONFIRMED')
            drain['confirmed_block_hash']=raw['blockhash']
            drain['confirmations']=raw['confirmations']
        evidence['all_ordinary_drains_confirmed']=True
        evidence['HTLC_refund_fee_accounting_scope']='SEPARATE_EXACT_EXTERNAL_TERMINAL_ACCOUNTING'

    def external_fee_balance(self,before,after):
        if self.args.pair!='base':return
        charges={'cec_party':0,'external_party':0}
        for receipt in after['receipts']:
            party='cec_party' if receipt['effect']=='claim' else 'external_party'
            charges[party]+=int(receipt['charged_wei'])
        for party,charged in charges.items():
            require(int(before[f'{party}_eth_wei'])-int(after[f'{party}_eth_wei'])==charged,
                    'SWAP_EXACT_ETH_GAS_BALANCE')
        self.result['base_realized_gas_wei']=charges

    def success_external_claim(self):
        selected=getattr(self.args,'portable_restore',None)
        if selected in ('B','both'):self.portable_restore('B')
        save(self.run/'swap-original-A-financial-operation.json',{'action':'claim','intent':self.intent('claim-external')})
        original_claim=self.actor('A','claim',intent=self.intent('claim-external'))
        if self.args.pair=='eth':
            self.eth_resolution_receipt=original_claim
            self.withdraw_eth('A','Claim',getattr(self,'eth_funding_receipt',None),restore=selected in ('A','both'))
            return
        if self.args.pair=='btc':self.core('generatetoaddress',1,self.mine_address,wallet='funder')
        if selected in ('A','both'):
            self.wait('original disclosure independently confirmed before A restore',lambda:self.state(self.observe('A'),'external','Claimed'))
            self.portable_restore('A')
            recovered_claim=self.actor('A','claim',intent=self.intent('claim-external'))
            require(recovered_claim==original_claim,'SWAP_RESTORE_EXACT_SETTLED_RECEIPT')
            self.result['portable_restores']['A']['same_original_claim_receipt']=True

    def risk_archive_before_exposure(self):
        archive=self.run.parent/f'{self.run.name}-bundle-A'
        keys=self.run.parent/f'{self.run.name}-recovery-keys-A'
        require(not archive.exists() and not keys.exists(),'SWAP_RISK_ARCHIVE_MUST_BE_NEW')
        operation=self.run/'swap-original-A-financial-operation.json'
        save(operation,{'action':'claim','intent':self.intent('claim-external')})
        request=self.run/'swap-export-bundle-A.json'
        save(request,{'directory':str(archive),'recovery_keyring':str(keys),'operation_files':[str(operation)]})
        status=self.observe('A')
        require(status['disclosure']=='Private' and self.state(status,'cec','Funded')
                and self.state(status,'external','Funded'),'SWAP_RISK_PREFLIGHT_PRIVATE_FUNDED')
        stopped=self.stop_rooted_daemon('A')
        exported=self.actor('A','export-bundle',request=str(request))
        restarted=self.start_rooted_daemon('A')
        restarted['initial_readiness']=self.rooted_readiness('A')
        self.result['risk_archive_native_owner']={'stopped':stopped,'restarted':restarted}
        self.result['risk_pre_exposure_archive']={'status':status,'export':exported,
                                                'original_operation':str(operation)}
        return exported

    def risk_crash(self,point):
        self.command('risk-original-claim-cut',[self.run/'bin/cec-swap-lab',self.actor_config('A')],
            {'action':'claim','request':None,'output':None,'intent':self.intent('claim-external'),
             'transaction':None,'fault':None},marker_point=point,marker_case=0,marker_cut='risk-exposure')
        require((self.run/'swap-risk-exposure-cut.json').is_file(),'SWAP_RISK_REQUIRED_CUT_NOT_HIT')

    def evict_unseen_bitcoin_claim(self,funded):
        # No party observer or mining call is allowed before the exact Core
        # restart removes the unpersisted public mempool transaction.
        original=self.actor('A','claim',intent=self.intent('claim-external'))
        claim=bytes(original['locator']).decode()
        pool=self.core('getrawmempool')
        require(claim in pool and len(pool)==1,'SWAP_RISK_CLAIM_NOT_PUBLIC_PENDING')
        tip=self.core('getbestblockhash')
        if not isinstance(tip,str):tip=Path(self.commands[-1]['log']).read_text().strip().strip('"')
        wallet_names=self.core('listwallets')
        require(isinstance(wallet_names,list) and 'funder' in wallet_names and len(wallet_names)<=16
                and len(set(wallet_names))==len(wallet_names)
                and all(isinstance(name,str) and 0<len(name)<=128 for name in wallet_names),
                'SWAP_RISK_CORE_WALLET_SET')
        wallets={name:self.core_wallet_identity(name) for name in wallet_names}
        child=self.core_child
        self.core('stop')
        require(child.wait(timeout=min(30,self.remaining()))==0,'SWAP_RISK_CORE_GRACEFUL_STOP')
        self.children.remove(child)
        try:os.killpg(child.pid,0)
        except ProcessLookupError:pass
        else:raise Failure('SWAP_RISK_CORE_GROUP_LIVE')
        self.command('risk-original-Core-restart',self.core_argv,background=True)
        self.core_child=self.children[-1]
        # bitcoin-cli -rpcwait is bounded by the existing absolute command cap;
        # it performs no mining, transaction submission or wallet rebroadcast.
        ready=self.command('risk-Core-original-identity-ready',
            [self.run/'bin/bitcoin-cli','-regtest',f'-datadir={self.run/"bitcoin"}',
             f'-rpcport={self.rpcport}','-rpcconnect=127.0.0.1','-rpcwait','-rpcwaittimeout=30','getblockchaininfo'])
        require(ready['bestblockhash']==tip,'SWAP_RISK_CORE_TIP_CHANGED')
        ready_deadline=time.monotonic()+min(30,self.remaining())
        while True:
            index=self.core('getindexinfo')
            mempool=self.core('getmempoolinfo')
            current=self.core('getblockchaininfo')
            require(current['bestblockhash']==tip,'SWAP_RISK_CORE_TIP_CHANGED')
            if index.get('txindex',{}).get('synced') is True and mempool.get('loaded') is True:break
            require(time.monotonic()<ready_deadline,'SWAP_RISK_CORE_INDEX_UNREADY')
            time.sleep(min(.2,self.remaining()))
        retained_wallets=self.restore_retained_core_wallets(wallets)
        require(self.core('getblockchaininfo')['bestblockhash']==tip,'SWAP_RISK_CORE_TIP_CHANGED')
        pool=self.core('getrawmempool')
        funding=funded['funding_transaction'];vout=funded['funding_vout']
        unspent=self.core('gettxout',funding,vout,'false')
        spenders=self.core('gettxspendingprevout',json.dumps([{'txid':funding,'vout':vout}]))
        require(pool==[] and unspent is not None and not spenders[0].get('spendingtxid'),
                'SWAP_RISK_CLAIM_NOT_EVICTED')
        self.result['unseen_bitcoin_claim']={'original_claim_receipt':original,'public_pending_before':True,
            'public_claim_seen_by_B':False,'same_Core_datadir_and_tip':True,'tip':tip,
            'mempool_after':pool,'funding_outpoint_unspent':True,'funding_transaction':funding,'funding_vout':vout,
            'persistmempool':False,'walletbroadcast':False,'original_journals_retained':True,
            'retained_wallet_readiness':retained_wallets}

    def core_wallet_identity(self,name):
        info=self.core('getwalletinfo',wallet=name)
        require(info['walletname']==name and info.get('scanning') is False,'SWAP_RISK_CORE_WALLET_UNREADY')
        return {field:info[field] for field in ('walletname','walletversion','descriptors','private_keys_enabled')}

    def restore_retained_core_wallets(self,expected):
        deadline=time.monotonic()+min(30,self.remaining())
        loaded=self.core('listwallets')
        require(time.monotonic()<deadline,'SWAP_RISK_CORE_WALLET_READINESS_DEADLINE')
        require(isinstance(loaded,list) and len(loaded)==len(set(loaded))
                and set(loaded).issubset(expected),'SWAP_RISK_CORE_WALLET_SET')
        restored=[]
        for name in sorted(expected):
            require(time.monotonic()<deadline,'SWAP_RISK_CORE_WALLET_READINESS_DEADLINE')
            if name not in loaded:
                response=self.core('loadwallet',name)
                require(response['name']==name,'SWAP_RISK_CORE_WALLET_LOAD')
                restored.append(name)
        final=self.core('listwallets')
        require(isinstance(final,list) and len(final)==len(expected) and set(final)==set(expected),
                'SWAP_RISK_CORE_WALLET_SET')
        for name,identity in expected.items():
            require(self.core_wallet_identity(name)==identity,'SWAP_RISK_CORE_WALLET_IDENTITY_CHANGED')
        require(time.monotonic()<deadline,'SWAP_RISK_CORE_WALLET_READINESS_DEADLINE')
        return {'original_loaded_wallets':sorted(expected),'explicitly_reloaded_wallets':restored,
                'final_loaded_wallets':sorted(final),'retained_wallet_properties_verified':True,
                'verified_properties':['walletname','walletversion','descriptors','private_keys_enabled'],
                'readiness_acceptance_limit_seconds':30,
                'readiness_bound_scope':'SUCCESS_ACCEPTANCE_DEADLINE_SYNCHRONOUS_IO_MAY_OVERRUN',
                'new_wallet_or_keys_created':False,'explicit_rescan_requested':False}

    def late_claim_refusal(self,label,new_intent=False):
        before=self.observe('A')
        require(before['secret_exposed'] and before['disclosure'] in ('PossibleExposure','RestoreUncertain'),
                'SWAP_RISK_DISCLOSURE_GUARD_LOST')
        require(before['cec_cursor']['native_time']>=before['latest_new_exposure'],
                'SWAP_RISK_NATIVE_CUTOFF_NOT_REACHED')
        marker=f'risk-{label}-forbidden-write'
        command=f'risk-{label}-late-claim'
        intent=self.intent('risk-new-first-claim') if new_intent else self.intent('claim-external')
        expected_error='SWAP_INTENT_CONFLICT' if new_intent else 'SWAP_UNSAFE_DEADLINE'
        if new_intent:
            require(self.args.pair=='btc' and self.args.risk_schedule=='unseen-leak'
                    and before['disclosure']=='PossibleExposure','SWAP_RISK_ACKED_INTENT_SCOPE')
            # Historical acknowledgement cannot be relabeled as a new secret
            # disclosure. The exact original receipt must be returned without
            # prepare/submit, while a different intent conflicts with that action.
            historical=self.command(f'risk-{label}-late-cached-receipt',
                [self.run/'bin/cec-swap-lab',self.actor_config('A')],
                {'action':'claim','request':None,'output':None,'intent':self.intent('claim-external'),
                 'transaction':None,'fault':None},marker_point='risk-write-before',marker_case=0,
                marker_cut=f'risk-{label}-cached-forbidden-write',marker_forbidden=True)
            require(historical==self.result['unseen_bitcoin_claim']['original_claim_receipt'],
                    'SWAP_RISK_ORIGINAL_ACK_RECEIPT_CHANGED')
            self.result['unseen_bitcoin_claim']['historical_receipt_after_cutoff']=historical
            self.result['unseen_bitcoin_claim']['historical_ack_without_new_secret_write']=True
        self.command(command,[self.run/'bin/cec-swap-lab',self.actor_config('A')],
            {'action':'claim','request':None,'output':None,'intent':intent,
             'transaction':None,'fault':None},expected_exit=1,marker_point='risk-write-before',
             marker_case=0,marker_cut=marker,marker_forbidden=True)
        error=(self.run/'logs'/f'swap-{command}.log').read_bytes()
        require(error==(expected_error+'\n').encode() and not (self.run/f'swap-crash-{marker}.json').exists(),
                'SWAP_RISK_LATE_REFUSAL_CLASS')
        after=self.observe('A')
        require(after['secret_exposed'] and after['disclosure']==before['disclosure'],
                'SWAP_RISK_DISCLOSURE_RESET')
        self.result.setdefault('risk_late_refusals',{})[label]={'before':before,'after':after,
            'original_operation_intent':self.intent('claim-external'),'refused_intent':intent,
            'same_original_intent':not new_intent,'error':expected_error,
            'qualification_scope':'ACKNOWLEDGED_ACTION_DIFFERENT_INTENT_CONFLICT' if new_intent else 'FIRST_DISCLOSURE_PAST_CUTOFF',
            'external_prepare_or_submit_reached':False,'forbidden_write_marker_absent':True}

    def risk_settlement(self,funded):
        self.step('pre-exposure archive and original irreversible disclosure boundary')
        exported=self.risk_archive_before_exposure()
        schedule=self.args.risk_schedule
        if schedule=='unseen-leak' and self.args.pair=='btc':self.evict_unseen_bitcoin_claim(funded)
        else:
            self.risk_crash('adapter-prepare-after' if schedule=='unseen-leak' else 'exposure-after')
            if schedule=='unseen-leak':
                require(self.args.pair=='base','SWAP_RISK_PRIVATE_PROVIDER_PAIR')
                path=self.run/'swap-crash-risk-exposure.effect-summary.json'
                require(path.is_file() and not path.is_symlink() and path.stat().st_size<=4096
                        and path.stat().st_mode & 0o077==0,'SWAP_RISK_RPC_SIGNED_SUMMARY_MISSING')
                signed=json.loads(path.read_text())
                require(signed['stage']=='BASE_SECRET_RPC_SIGNED_VERIFIED_DURABLE_PREPARATION_RETURNED'
                        and signed['transaction_type']==2 and signed['signed_payload_bytes']>65
                        and len(signed['payload_sha256'])==64,'SWAP_RISK_RPC_SIGNED_SUMMARY_INVALID')
                self.result['private_provider_leak']={'actual_secret_bearing_eth_signTransaction_completed':True,
                    'adapter_signed_effect_durable':True,'engine_outbox_not_published':True,
                    'party_B_not_observed':True,'public_transfer_not_asserted':True,'signed_effect_summary':signed}
        # After a leak/flag crash, independently observe only A. B remains a
        # stopped watcher until the original liability is ready for refund.
        status=self.observe('A')
        require(status['disclosure']=='PossibleExposure' and status['secret_exposed'],
                'SWAP_RISK_POSSIBLE_EXPOSURE_NOT_DURABLE')
        require(not self.state(status,'external','Claimed'),'SWAP_RISK_UNEXPECTED_PUBLIC_SETTLEMENT')
        self.result['original_durable_exposure_status']=status
        def past_cutoff():
            current=self.observe('A')
            return current if current['cec_cursor']['native_time']>=current['latest_new_exposure'] else None
        self.wait('authenticated CEC time passes first-disclosure cutoff',past_cutoff)
        # The completed BTC broadcast receipt can be returned idempotently
        # without another write. A new first-disclosure operation must refuse.
        self.late_claim_refusal('original',new_intent=schedule=='unseen-leak' and self.args.pair=='btc')
        self.portable_restore('A',previously_exported=exported)
        restored=self.observe('A')
        require(restored['disclosure']=='RestoreUncertain' and restored['secret_exposed'],
                'SWAP_RISK_STALE_ARCHIVE_NOT_UNCERTAIN')
        self.late_claim_refusal('stale-restored')
        self.wait('external actual refund maturity after uncertainty',lambda:self.observe('B')['external_refund_ready'])
        self.actor('B','refund',intent=self.intent('refund-external'))
        if self.args.pair=='btc':self.core('generatetoaddress',1,self.mine_address,wallet='funder')
        self.wait('external refund on original funding outpoint',lambda:self.state(self.observe('B'),'external','Refunded'))
        self.wait('authenticated CEC refund eligibility after uncertain restore',lambda:self.observe('A')['cec_refund_ready'])
        self.actor('A','refund',intent=self.intent('refund-cec'))
        self.wait('original uncertain CEC liability refunded',lambda:self.state(self.observe('A'),'cec','Refunded'))
        self.observe('B')
        return 'A'

    def reorg_refusal(self):
        before=self.observe('A')
        require(before['disclosure']=='Private' and not before['secret_exposed']
                and not self.state(before,'external','Funded'),'SWAP_REORG_ASSURANCE_NOT_REVOKED')
        self.command('risk-reorg-claim-refusal',[self.run/'bin/cec-swap-lab',self.actor_config('A')],
            {'action':'claim','request':None,'output':None,'intent':self.intent('risk-reorg-first-claim'),
             'transaction':None,'fault':None},expected_exit=1,marker_point='risk-write-before',
             marker_case=0,marker_cut='risk-reorg-forbidden-write',marker_forbidden=True)
        error=(self.run/'logs/swap-risk-reorg-claim-refusal.log').read_bytes()
        require(error==b'SWAP_INVALID_STATE\n' and not (self.run/'swap-crash-risk-reorg-forbidden-write.json').exists(),
                'SWAP_REORG_REFUSAL_CLASS')
        after=self.observe('A')
        require(after['disclosure']=='Private' and not after['secret_exposed'],'SWAP_REORG_SECRET_EXPOSED')
        return {'before':before,'after':after,'error':'SWAP_INVALID_STATE','external_prepare_or_submit_reached':False}

    def funding_reorg(self,funding,funded):
        self.step('actual canonical funding reorg and exposure refusal')
        if self.args.pair=='btc':
            raw=self.core('getrawtransaction',funded['funding_transaction'],'true')
            block=raw['blockhash'];original=self.core('getblockchaininfo')
            require(raw['confirmations']>=1,'SWAP_REORG_FUNDING_NOT_CANONICAL')
            self.core('invalidateblock',block)
            refusal=self.reorg_refusal()
            self.core('reconsiderblock',block)
            restored=self.core('getblockchaininfo')
            require(restored['bestblockhash']==original['bestblockhash'],'SWAP_REORG_ORIGINAL_BLOCK_NOT_RESTORED')
            self.wait('original funding regains agreed assurance',lambda:self.state(self.observe('A'),'external','Funded'))
            self.result['funding_reorg']={'funding_block':block,'original_tip':original['bestblockhash'],
                'original_transaction':funded['funding_transaction'],'original_outpoint_vout':funded['funding_vout'],
                'refusal':refusal,'same_original_chain_restored':True,'fresh_funding_transaction':False}
            return None
        require(self.rpc('evm_revert',[self.base_prefund_snapshot]) is True,'SWAP_REORG_BASE_REVERT_FAILED')
        refusal=self.reorg_refusal()
        status=self.observe('A')
        require(self.state(status,'external','Reorged'),'SWAP_REORG_BASE_PROVED_HISTORY_LOST')
        after=self.external_accounting('reorged',funding)
        self.result['funding_reorg']={'snapshot':self.base_prefund_snapshot,'refusal':refusal,
            'external_reorg_accounting':after,'same_Anvil_identity':True,'fresh_funding_transaction':False,
            'external_funding_canonically_removed':True,'workflow_completed_asserted':False}
        self.wait('authenticated CEC refund after external funding reorg',lambda:self.observe('A')['cec_refund_ready'])
        self.actor('A','refund',intent=self.intent('refund-cec'))
        self.wait('CEC liability genuinely refunded after external reorg',lambda:self.state(self.observe('A'),'cec','Refunded'))
        self.observe('B')
        return 'A'

    def lifecycle(self):
        self.start_rooted_wallets()
        self.step('independent party initialization and quote signatures')
        user='A' if self.args.user_role=='cec' else 'B'
        counterparty='B' if user=='A' else 'A'
        self.result['user_actor']=user
        self.result['user_engine_role']=self.configs[user]['role']
        self.actor(user,'init');self.actor(counterparty,'init')
        peers=[json.loads((self.run/f'actor-{p}/public.json').read_text()) for p in ['A','B']]
        if self.args.pair=='eth':self.initialize_eth_addresses(peers)
        save(self.run/'swap-peers.json',peers)
        offer=self.run/'swap-offer-request.json';invite=self.run/'swap-invitation.json';signed=self.run/'swap-signed.json'
        save(offer,{'peer':str(self.run/'actor-B/public.json'),'output':str(invite),'external_delay':self.args.external_delay,'cec_delay':self.args.cec_delay})
        self.actor('A','offer',request=str(offer));self.actor('B','sign',request=str(invite),output=str(signed));self.actor('A','import',request=str(signed))
        self.step('genuine frozen native branches and durable acceptance')
        lock=self.actor('A','prepare',intent=self.intent('prepare'),output=str(self.run/'swap-lock.bin'))
        require(lock['bytes']==18591,'SWAP_BRANCH_BYTES')
        self.actor(user,'accept',intent=self.intent('accept-'+user))
        self.actor(counterparty,'accept',intent=self.intent('accept-'+counterparty))
        self.user_capabilities(user)
        external_before=self.external_accounting('before-fund')
        if getattr(self.args,'capability_probe',False):self.capability_refusals('A','fund-cec')
        self.actor('A','fund-cec',intent=self.intent('fund-cec'))
        self.wait_cec_funding_handoff()
        locked=self.native_accounting('B')
        require(locked['fees']=='1','SWAP_LOCK_FEE_ONCE')
        funding=None
        external_funded=None
        if self.args.scenario!='no-external':
            if getattr(self.args,'capability_probe',False):
                self.capability_refusals('B','fund-external')
                self.actual_fee_reserve_probe()
            if getattr(self.args,'risk_schedule',None)=='funding-reorg' and self.args.pair=='base':
                self.base_prefund_snapshot=self.rpc('evm_snapshot')
            save(self.run/'swap-original-B-financial-operation.json',{'action':'fund-external','intent':self.intent('fund-external')})
            funding=self.actor('B','fund-external',intent=self.intent('fund-external'))
            if self.args.pair=='eth':self.eth_funding_receipt=funding
            if self.args.pair=='btc':
                txid=bytes(funding['locator']).decode()
                self.actor('A','track-funding',transaction=txid)
                self.core('generatetoaddress',1,self.mine_address,wallet='funder')
            self.wait('independently verified external funding',lambda:self.state(self.observe('A'),'external','Funded'))
            external_funded=self.external_accounting('funded',funding)
            if getattr(self.args,'btc_empty_refund_wallet',False):
                self.drain_bitcoin_refund_wallet(external_funded)
        risk=getattr(self.args,'risk_schedule',None)
        if getattr(self.args,'head_probe',None):self.halt_probe()
        if risk=='funding-reorg':
            spender=self.funding_reorg(funding,external_funded)
            if self.args.pair=='btc':
                self.success_external_claim()
                self.wait('counterparty observes public claim after original reorg recovery',lambda:self.observe('B')['disclosure']=='ObservedPublic')
                self.actor('B','claim',intent=self.intent('claim-cec'))
                self.wait('CEC claim after original funding reorg recovery',lambda:self.state(self.observe('B'),'cec','Claimed'))
                self.wait('external claim after original funding reorg recovery',lambda:self.state(self.observe('A'),'external','Claimed'))
                spender='B'
        elif risk:
            spender=self.risk_settlement(external_funded)
        elif self.args.scenario=='success':
            self.success_external_claim()
            if getattr(self.args,'offline_party',None):
                self.wait('disclosure canonical while counterparty offline',lambda:self.state(self.observe('A'),'external','Claimed'))
                self.offline_interval('B')
            self.wait('public disclosure discovered by counterparty',lambda:self.observe('B')['disclosure']=='ObservedPublic')
            self.actor('B','claim',intent=self.intent('claim-cec'))
            self.wait('CEC claimed at signed checkpoint',lambda:self.state(self.observe('B'),'cec','Claimed'))
            self.wait('external payout at selected assurance',lambda:self.state(self.observe('A'),'external','Claimed'))
            spender='B'
        else:
            if self.args.scenario=='refund':
                self.wait('external actual refund maturity',lambda:self.observe('B')['external_refund_ready'])
                if getattr(self.args,'btc_empty_refund_wallet',False):
                    self.drain_bitcoin_refund_wallet(external_funded,final=True)
                refund=self.actor('B','refund',intent=self.intent('refund-external'))
                if self.args.pair=='eth':
                    self.eth_resolution_receipt=refund
                    self.withdraw_eth('B','Refund',funding,restore=getattr(self.args,'portable_restore',None) in ('B','both'))
                if self.args.pair=='btc':self.core('generatetoaddress',1,self.mine_address,wallet='funder')
                self.wait('external actual refund settlement',lambda:self.state(self.observe('B'),'external','Refunded'))
                if getattr(self.args,'btc_empty_refund_wallet',False):self.qualify_bitcoin_refund_drains()
            self.wait('CEC fixed refund eligibility',lambda:self.observe('A')['cec_refund_ready'])
            if self.args.pair=='eth' and getattr(self.args,'portable_restore',None) in ('A','both'):
                save(self.run/'swap-original-A-financial-operation.json',{'action':'refund','intent':self.intent('refund-cec')})
                self.portable_restore('A')
            self.actor('A','refund',intent=self.intent('refund-cec'))
            self.wait('CEC fixed refund finalized',lambda:self.state(self.observe('A'),'cec','Refunded'))
            self.observe('B')
            spender='A'
        external_stage=('reorged' if risk=='funding-reorg' and self.args.pair=='base' else
                        'claimed' if risk=='funding-reorg' and self.args.pair=='btc' else
                        'refunded' if risk else 'claimed' if self.args.scenario=='success' else
                        'refunded' if self.args.scenario=='refund' else 'no-external')
        external_terminal=self.external_accounting(external_stage,funding)
        self.external_fee_balance(external_before,external_terminal)
        self.result['external_accounting']={'before':external_before,'funded':external_funded,'terminal':external_terminal}
        if getattr(self.args,'capability_probe',False):
            require(len(self.result.get('capability_policy_refusals',[]))==8
                    and self.result['actual_fee_reserve_probe'].get(
                        'original_Core_locks_restored' if self.args.pair=='btc' else
                        'original_ETH_balance_restored_exactly') is True,
                    'SWAP_CAPABILITY_MATRIX_INCOMPLETE')
            self.result['capability_original_funding_recovered']={
                'CEC_original_intent':self.intent('fund-cec'),'external_original_intent':self.intent('fund-external'),
                'external_funding_receipt':funding,'actual_funding_after_refusal':True}
        released=self.native_accounting(spender)
        require(released['fees']=='1','SWAP_RELEASE_FEE_ONCE')
        self.step('genuine ordinary re-spend of released CEC')
        self.start_recipient_wallet()
        recipient=self.actor('recipient','actor-receive')
        address=recipient.get('receive_address')
        require(isinstance(address,str),'SWAP_RECIPIENT_ADDRESS')
        request=self.run/'swap-respend-request.json';save(request,{'address':address,'amount':40})
        sent=self.actor(spender,'actor-send',request=str(request),intent=self.intent('ordinary-respend'))
        self.result['respend_tx_id']=sent['tx_id_hex'];self.result['lock_id']=lock['lock_id']
        received=self.wait_recipient_inclusion(sent['tx_id_hex'],request)
        self.verify_expected_recipient(sent['tx_id_hex'],request)
        required=received['checkpoint_height_verified']
        self.wait('all nodes reach independently verified recipient checkpoint',lambda:self.nodes_at_height(required))
        signed=self.command('rooted-respend-signed-history',
            ['python3','-B',self.root/'scripts/cec-lab','verify','--run',self.run])
        require(signed['status']=='PASS' and signed['height']>=required,'SWAP_ROOTED_RESPEND_HISTORY')
        manifest=json.loads((self.run/'manifest.json').read_text())
        linkage_request=self.run/'swap-rooted-respend-history.json'
        save(linkage_request,{'blocks':str(self.run/signed['evidence']/manifest['validators'][0]['operator_id']),
                              'height':signed['height'],'network_run':str(self.run),
                              'ordinary_transaction':sent['tx_id_hex']})
        self.result['rooted_respend_signed_history']=signed
        linkage=self.command('respend-linkage',[self.run/'bin/cec-swap-lab',self.actor_config(spender)],{'action':'respend-check','request':str(linkage_request),'transaction':sent['tx_id_hex'],'output':None,'intent':None})
        self.native_heights[spender]=max(self.native_heights.get(spender,0),linkage['checkpoint_height'])
        respent=self.native_accounting(spender)
        require(respent['fees']=='2','SWAP_RESPEND_FEE_ACCOUNTING')
        self.result['accounting']={'lock':locked,'release':released,'respend':respent}
        self.result['respend_provenance']=linkage
        required_height=max(received['checkpoint_height_verified'],released['checkpoint_height'],
                            respent['checkpoint_height'],linkage['checkpoint_height'],linkage['ordinary_inclusion_height'])
        self.result['required_final_height']=required_height
        self.result['node_height_preflight']=self.wait('all nodes reach authenticated respend checkpoint',lambda:self.nodes_at_height(required_height))
        verified=self.command('native-final-verification',['python3','-B',self.root/'scripts/cec-lab','verify','--run',self.run])
        require(verified['status']=='PASS' and verified['validators']==self.args.validator_count
                and verified['height']>=required_height,'SWAP_FINAL_STATE_AGREEMENT')
        self.result['final_verification']=verified
        manifest=json.loads((self.run/'manifest.json').read_text())
        audit_request=self.run/'swap-final-history-request.json'
        save(audit_request,{'blocks':str(self.run/verified['evidence']/manifest['validators'][0]['operator_id']),
                            'height':verified['height'],'ordinary_transaction':sent['tx_id_hex'],'network_run':str(self.run)})
        audit=self.actor(spender,'audit-final-history',request=str(audit_request))
        require(audit['checkpoint_height']==verified['height'] and audit['state_hash_hex']==verified['verified']['state_hash_hex']
                and audit['native_tip_hex']==verified['verified']['native_tip_hex']
                and audit['swap_record_sha256']==respent['swap_record_sha256'],'SWAP_FINAL_HISTORY_BINDING')
        self.result['final_swap_history']=audit
        if getattr(self.args,'head_probe',None):
            self.result['halt_probe'].update(status='PASS_ORIGINAL_FULL_EXCHANGE_AND_RESPEND',
                final_verified_height=verified['height'],respend_transaction=sent['tx_id_hex'])
        self.result['parties']={who:self.observe(who) for who in ['A','B']}
        if risk:
            self.result['qualification_outcome']=(
                'ORIGINAL_CANONICAL_FUNDING_RESTORED_FULL_EXCHANGE' if risk=='funding-reorg' and self.args.pair=='btc' else
                'CANONICAL_EXTERNAL_FUNDING_REMOVED_CEC_REFUND_AND_RESPEND' if risk=='funding-reorg' else
                'DURABLE_UNCERTAINTY_PAST_CUTOFF_REFUSAL_STALE_RESTORE_REFUNDS_AND_RESPEND')
        require(not getattr(self.args,'fault_action',None) or self.fault_injected,'SWAP_FAULT_BOUNDARY_NOT_REACHED')
        require(set(self.requested_faults)==self.hit_faults==self.recovered_faults,'SWAP_FAULT_QUEUE_INCOMPLETE')
        require(set(self.cuts)==self.hit_cuts==self.recovered_cuts,'SWAP_FAULT_SUBCUTS_INCOMPLETE')
        self.result['fault_qualification']={'requested_original_cases':self.requested_faults,
                'physical_cuts':sorted(self.cuts),'hit_cuts':sorted(self.hit_cuts),
                'recovered_cuts':sorted(self.recovered_cuts)}
        for case in self.requested_faults:
            save(self.run/f'swap-fault-{case:02}-final.json',{'case':case,'status':'PASS','accounting':self.result['accounting'],
                 'respend_tx_id':self.result['respend_tx_id'],'verified_height':verified['height'],
                 'final_outcome':self.args.scenario,'original_state_retained':True})
        self.result['fault_injected']=self.fault_injected
        self.result['status']='PASS'

    def cleanup(self):
        self.step('owned process cleanup')
        resume_failed=False
        if self.paused_engines:
            try:self.resume_native_engines()
            except Exception:resume_failed=True
        fee_restore_failed=False
        try:self.restore_fee_resources(cleanup=True)
        except Exception:fee_restore_failed=True
        for child in self.children:
            try:os.killpg(child.pid,signal.SIGTERM)
            except ProcessLookupError:pass
        for child in self.children:
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
        if (self.run/'manifest.json').is_file():
            result=subprocess.run(['python3','-B',str(self.root/'scripts/cec-lab'),'stop','--run',str(self.run)],cwd=self.root,env=self.env,capture_output=True,timeout=self.cleanup_reserve)
            require(result.returncode==0,'SWAP_NATIVE_STOP_FAILED')
        self.result['external_direct_children_stopped']=all(p.poll() is not None for p in self.children)
        if self.args.pair in ('base','eth'):
            state=self.run/'anvil-state.json'
            require(state.is_file() and not state.is_symlink() and state.stat().st_mode & 0o077==0,'SWAP_BASE_STATE_NOT_RETAINED')
            self.result[f'{self.args.pair}_state_retained']={'path':str(state),'bytes':state.stat().st_size,
                'sha256':hashlib.sha256(state.read_bytes()).hexdigest(),'restart_full_history_qualified':False}
        self.result['owned_descendant_census']='Lab stop result required; no inferred global zero'
        require(not resume_failed,'SWAP_HALT_CLEANUP_RESUME_UNPROVEN')
        require(not fee_restore_failed,'SWAP_FEE_RESOURCE_CLEANUP_UNPROVEN')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository',type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--lab-build',required=True);parser.add_argument('--swap-build',required=True)
    parser.add_argument('--pair',choices=['btc','base','eth'],required=True)
    parser.add_argument('--user-role',choices=['cec','external'],required=True)
    parser.add_argument('--scenario',choices=['success','refund','no-external'],default='success')
    parser.add_argument('--attempt',required=True)
    parser.add_argument('--validator-count',type=int,choices=[4,9],default=9)
    parser.add_argument('--timeout-seconds',type=int,default=5400)
    parser.add_argument('--external-delay',type=int,default=900);parser.add_argument('--cec-delay',type=int,default=1800)
    parser.add_argument('--fault-action',choices=['fund-cec','fund-external','claim-external','claim-cec','refund-external','refund-cec','withdraw-claim','withdraw-refund'])
    parser.add_argument('--fault-point',choices=['before-prepare','after-prepare','before-submit','after-submit'])
    parser.add_argument('--fault-case',type=int,action='append',choices=range(1,21),help='One exact S0 crash subcase; repeatable')
    parser.add_argument('--fault-cases',type=parse_fault_cases,action='append',help='Compatible queue, for example 1-16,19,20')
    parser.add_argument('--portable-restore',choices=['A','B','both'],help='Export funded role state and settle from a fresh imported installation')
    parser.add_argument('--offline-party',choices=['B'],help='Keep the counterparty stopped through canonical disclosure before original-state resume')
    parser.add_argument('--offline-seconds',type=int,default=30)
    parser.add_argument('--risk-schedule',choices=['unseen-leak','past-cutoff','funding-reorg'],
        help='Original durable exposure then past-cutoff refusal, stale clean-install refusal and both genuine refunds')
    parser.add_argument('--head-probe',choices=['halt'],
        help='Stop exactly recorded Comet groups, qualify signed stale-head refusal, resume and settle the original swap')
    parser.add_argument('--capability-probe',action='store_true',
        help='Withhold registered capabilities and actual external fee reserve before same-intent genuine funding')
    parser.add_argument('--btc-empty-refund-wallet',action='store_true',
        help='Drain B ordinary BTC coins to a retained B wallet, then refund the original HTLC with zero free-wallet reserve')
    parser.add_argument('--actor-socket-root',type=Path,required=True,help='Fresh absolute short owner-only directory for rooted daemon sockets')
    args=parser.parse_args();os.umask(0o077)
    require(bool(args.fault_action)==bool(args.fault_point),'SWAP_FAULT_SELECTORS_INCOMPLETE')
    cases=(args.fault_case or [])+[case for group in args.fault_cases or [] for case in group]
    require(not(cases and args.fault_action),'SWAP_FAULT_SELECTORS_CONFLICT')
    require(not args.portable_restore or args.scenario=='success' or args.pair=='eth' and args.scenario=='refund','SWAP_RESTORE_SCENARIO')
    require(args.pair!='eth' or not(args.risk_schedule or args.capability_probe),
            'SWAP_ETH_UNQUALIFIED_SCHEDULE')
    require(not args.offline_party or args.scenario=='success' and 15<=args.offline_seconds<=300,'SWAP_OFFLINE_SCENARIO')
    require(not args.risk_schedule or args.scenario==('success' if args.risk_schedule=='funding-reorg' and args.pair=='btc' else 'refund')
            and not(args.portable_restore or args.offline_party or cases or args.fault_action),'SWAP_RISK_SCHEDULE_CONFLICT')
    require(not args.head_probe or args.scenario=='success'
            and not(args.risk_schedule or args.offline_party or cases or args.fault_action),
            'SWAP_HEAD_PROBE_SCHEDULE_CONFLICT')
    require(not args.capability_probe or args.scenario in ('success','refund')
            and not(args.risk_schedule or args.offline_party or cases or args.fault_action),
            'SWAP_CAPABILITY_PROBE_SCHEDULE_CONFLICT')
    require(not args.btc_empty_refund_wallet or args.pair=='btc' and args.scenario=='refund'
            and not(args.risk_schedule or args.head_probe or args.portable_restore or args.offline_party
                    or cases or args.fault_action),'SWAP_EMPTY_REFUND_WALLET_SCHEDULE_CONFLICT')
    require(args.actor_socket_root.is_absolute(),'SWAP_ROOTED_SOCKET_ABSOLUTE')
    # These native fault/offline schedules have no current actor qualification.
    # Preserve the existing refusal until their actual boundaries are qualified.
    require(not(args.offline_party or cases or args.fault_action),'SWAP_CURRENT_ACTOR_SCHEDULE_NOT_QUALIFIED')
    if cases:
        require(not(args.scenario=='success' and any(case in (17,18) for case in cases)),'SWAP_FAULT_SCENARIO')
        require(not(args.scenario!='success' and any(case in (11,12,13,14,15,16) for case in cases)),'SWAP_FAULT_SCENARIO')
    driver=None
    def interrupted(*unused):raise Failure('SWAP_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    try:
        driver=Driver(args);driver.initialize();driver.external();driver.lifecycle()
    except Exception as error:
        if driver:driver.result.update(status='FAIL',failing_stage=driver.stage,error=str(error) if isinstance(error,Failure) else 'SWAP_HARNESS_FAILED')
        else:print('SWAP_PREFLIGHT_FAILED',flush=True)
    finally:
        if driver:
            try:driver.cleanup()
            except Exception:driver.result.update(status='FAIL',cleanup='SWAP_CLEANUP_UNRESOLVED')
            driver.result['elapsed_seconds']=round(time.monotonic()-driver.started,3)
            driver.result.update(fault_cases_requested=driver.requested_faults,fault_cases_hit=sorted(driver.hit_faults),
                                 fault_cases_recovered=sorted(driver.recovered_faults),fault_cases_unhit=driver.pending_faults)
            if driver.run.is_dir():
                save(driver.run/'swap-result.json',driver.result);save(driver.run/'swap-commands.json',driver.commands)
            print(json.dumps(driver.result,sort_keys=True))
    return 0 if driver and driver.result['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
