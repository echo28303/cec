#!/usr/bin/env python3
"""One fresh P6 protected owner journey; maintained wallets and native writers own effects."""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import urllib.request
import urllib.error

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P6/run-01'
BUDGETS = dict(controller_seconds=7200, startup_seconds=300, control_seconds=120,
               phase_seconds=2400, proof_seconds=1800, replay_seconds=1800,
               checkpoint_interval_ms=6000, max_height=4096, max_handovers=8,
               funded_seconds=604800, monetary_margin_seconds=86400,
               history_source_bytes=64*1024*1024, history_turn=2048, prospective_height=1280)
RUNTIME_ROLES = {'engine','helper','engine_guard','generator','node','wallet','driver','artifact_helper'}
ABIS = dict(provider='pndr-s17-provider-request-file-v1', archive='pndr-s17-archive-request-file-v1',
            envelope='pndr-nd1-open-stdio-v1',seal='pndr-nd1-seal-stdio-v1',
            contact='pndr-contact-history-stdio-v1',verifier='pndr-native-archive-private-root-stdio-v1',
            current_discovery='pndr-current-discovery-request-file-v1')
OWNERS = [('s','sender','p','sender'),('r','recipient','q','recipient'),('q','onward','r','onward')]


def module(name, path):
    sys.path.insert(0,str(CHECKOUT/'scripts'))
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;loader.exec_module(value)
    return value

base=module('p6_base',CHECKOUT/'scripts/dpos-p3.py')
need,read,save,put=base.need,base.read,base.save,base.put
b64=lambda raw:base64.b64encode(raw).decode()
unb64=lambda raw:base64.b64decode(raw,validate=True)


def binding(profile, identities, workers):
    return dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],
        owners=[dict(owner=name,owner_key_hex=identities['owners'][key],owner_root=str(ROOT/'w'/private),
                     endpoint_root=str(ROOT/endpoint)) for name,private,endpoint,key in OWNERS],
        workers={role:{**workers[role], 'abi':abi} for role,abi in ABIS.items()})


def plan(profile, identities, workers):
    value=base.plan(profile,identities)
    value['dpos_p6']=value.pop('dpos_p3')
    value['dpos_p6']['local_profile_hex']=profile['dpos_p6_local_profile_hex']
    value['dpos_p6'].update(trust_seconds=3000,evidence_seconds=3600,unbonding_seconds=4200)
    value['local']['checkpoint_interval_ms']=BUDGETS['checkpoint_interval_ms']
    value['dpos_p6_binding']=binding(profile,identities,workers)
    return value


WORKER_ENTRYPOINTS=dict(provider='s17-coordinator',archive='s17-archive-owner',envelope='pndr-nd1-worker',
    seal='pndr-nd1-seal-worker',contact='pndr-contact-history-worker',verifier='pndr-archive-verifier',
    current_discovery='s17-coordinator')

def check_entrypoints(build,expected):
    selected=build.get('provenance',{}).get('entrypoints',{})
    need(all(selected.get(role)==name for role,name in expected.items()),'P6_EXACT_SOURCE_ENTRYPOINTS')


def preflight(args,lab,artifacts):
    need(CHECKOUT==Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'),'EXACT_P6_CHECKOUT')
    need(not ROOT.exists(),'FRESH_FIXTURE_REQUIRED_NO_AUTOMATIC_RETRY')
    store=artifacts.Store(create=False)
    build_id,build=store.select(args.artifact_build);worker_id,worker_build=store.select(args.worker_build)
    need(set(build['roles'])==RUNTIME_ROLES and set(worker_build['roles'])==set(ABIS),'EXACT_PINNED_ROLE_SETS')
    check_entrypoints(worker_build,WORKER_ENTRYPOINTS)
    check_entrypoints(build,dict(node='cec-node',wallet='cec-wallet',generator='cec-lab'))
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    for selected in (build,worker_build):
        need(selected['provenance']['source_revision']==revision and selected['provenance']['source_dirty'] is False,
             'SOURCE_BOUND_CLEAN_ROLES')
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT),'COMMITTED_SOURCE_REQUIRED')
    for role,path in [('driver',CHECKOUT/'scripts/cec-lab'),('artifact_helper',CHECKOUT/'scripts/cec_artifacts.py')]:
        need(lab.digest(path)==build['roles'][role]['sha256'],'FROZEN_DRIVER_BINDING')
    _,guard=lab.reference_guard_candidate(args.engine_guard_candidate,dpos_p6=True)
    need(guard['binary_sha256']==build['roles']['engine_guard']['sha256'],'P6_GUARD_BUILD_BINDING')
    generator=store.object(build['roles']['generator']['sha256'])
    profile,_,_=lab.reference_profile_identity(generator,build['roles']['generator']['sha256'])
    workers={role:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256'])
             for role,row in worker_build['roles'].items()}
    probe=subprocess.run([workers['provider']['path']],stdin=subprocess.DEVNULL,capture_output=True,
        timeout=30,check=False,env={**os.environ,'RAYON_NUM_THREADS':'2','GOMAXPROCS':'2'})
    need(probe.returncode==1 and probe.stdout==b'' and probe.stderr==b'S17_MAILBOX_DRIVER FAIL 2\n',
         'P6_CONCRETE_PROVIDER_ENTRYPOINT')
    # Public placeholders exercise all profile/ABI/path checks without creating identities.
    identities=dict(owners={name:f'{i:064x}' for i,name in enumerate(
        ('alice','bob','carol','dave','reserve','sender','recipient','onward'),1)},
        admission_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    import tempfile
    with tempfile.TemporaryDirectory(prefix='cec-p6-plan-') as temporary:
        path=Path(temporary)/'plan.json';raw=base.encoded(plan(profile,identities,workers));put(path,raw)
        normalized,_=lab.validated_local_plan(generator,build['roles']['generator']['sha256'],path,raw)
    return dict(schema='cec-dpos-s05-p6-preflight-v1',status='PREFLIGHT_ONLY',source_revision=revision,
        artifact_build=build_id,worker_build=worker_id,controller_sha256=lab.digest(Path(__file__)),
        normalized_template_sha256=hashlib.sha256(base.encoded(normalized)).hexdigest(),profile=profile,
        budgets=BUDGETS,capacity=lab.capacity_report(normalized),native_started=False),store,build,workers


class Journey:
    def __init__(self,lab,run,roles,deadline):
        self.lab,self.run,self.roles,self.deadline=lab,run,roles,deadline
        self.serial=0;self.handovers=0;self.processes=[];self.provider=None
        self.native_live=False;self.clock_origin=None;self.last_control=0;self.status_cache={};self.forecast=None
        self.history=ROOT/'history';self.history.mkdir(mode=0o700)
        self.working=ROOT/'handover-history';self.working.mkdir(mode=0o700)
        generated=read(run.path/'generated-public.json')
        public={n['operator_id']:n for n in generated['validators']}
        self.nodes=[{**n,**public[n['operator_id']]} for n in run.manifest['validators']]
        self.tokens={n['operator_id']:(run.path/'validators'/n['operator_id']/'metrics-token').read_text().strip()
                     for n in self.nodes}

    def left(self,seconds):
        left=self.deadline-time.monotonic();need(left>0,'ABSOLUTE_P6_CONTROLLER_EXPIRED')
        return min(seconds,left)

    def record(self,label,value):
        self.serial+=1;save(ROOT/f'{self.serial:04}-{label}.json',value)
        return value

    def clock(self):
        now=int(time.time())
        if self.clock_origin is None:
            self.clock_origin=now
            save(ROOT/'service-origin.json',dict(unix_seconds=now,source='actual system UTC seconds'))
            put(ROOT/'clock',now.to_bytes(8,'big'))
        else:
            prior=int.from_bytes((ROOT/'clock').read_bytes(),'big')
            need(self.clock_origin<=prior<=now<self.clock_origin+BUDGETS['funded_seconds']-1,'REAL_ORIGINAL_FUNDED_CLOCK')
            temporary=ROOT/'clock-next';put(temporary,now.to_bytes(8,'big'));os.replace(temporary,ROOT/'clock')
            directory=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
        if self.provider is not None:need(self.provider.poll() is None,'OWNED_PROVIDER_TERMINATED')

    def spawn(self,label,argv):
        self.serial+=1;folder=ROOT/'captures'/f'{self.serial:04}-{label}';folder.mkdir(mode=0o700)
        out=(folder/'stdout').open('xb');err=(folder/'stderr').open('xb')
        env={**os.environ,'CEC_LAB_REPOSITORY':str(CHECKOUT),'RAYON_NUM_THREADS':'2','GOMAXPROCS':'2'}
        process=subprocess.Popen(list(map(str,argv)),cwd=CHECKOUT,env=env,stdout=out,stderr=err,start_new_session=True)
        self.processes.append((process,out,err,folder))
        save(folder/'process.json',dict(pid=process.pid,argv=list(map(str,argv))))
        return process,folder

    @staticmethod
    def stop_process(process):
        if process.poll() is None:
            try:os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)

    def call(self,label,argv,seconds=2400,pump=True):
        process,folder=self.spawn(label,argv);end=time.monotonic()+self.left(seconds)
        try:
            while process.poll() is None:
                need(time.monotonic()<end,'FINITE_P6_CHILD_EXPIRED')
                if self.clock_origin is not None:self.clock()
                if pump and self.native_live and time.monotonic()-self.last_control>=2:self.ready()
                time.sleep(.25)
        except BaseException:
            self.stop_process(process);raise
        save(folder/'result.json',dict(exit_code=process.returncode))
        need(process.returncode==0,'P6_CHILD_FAILED_SEE_PRIVATE_CAPTURE')
        return read(folder/'stdout')

    def control(self,node,kind,**fields):
        request=urllib.request.Request('http://'+node['api_address']+'/v0',data=base.encoded(
            dict(operation='dpos_p6_control',action=dict(kind=kind,**fields))),
            headers={'Content-Type':'application/json','Authorization':'Bearer '+self.tokens[node['operator_id']]},method='POST')
        try:
            with self.lab.OPENER.open(request,timeout=self.left(120)) as response:raw=response.read(self.lab.MAX_RESPONSE+1)
        except urllib.error.HTTPError as error:raw=error.read(self.lab.MAX_RESPONSE+1)
        need(len(raw)<=self.lab.MAX_RESPONSE,'P6_CONTROL_RESPONSE_BOUND')
        value=json.loads(raw,object_pairs_hook=base.pairs)
        if kind!='status' or self.status_cache.get(node['operator_id'])!=value:
            self.record('control-'+node['operator_id']+'-'+kind,value)
            if kind=='status':self.status_cache[node['operator_id']]=value
        need(value.get('ok') is True and isinstance(value.get('data'),dict),'P6_CONTROL_REFUSED')
        return value['data']

    def health(self):return base.health(self.run)

    def prefix(self,all_nodes=False):
        _,heights=self.health();through=min(heights)
        need(2<=through<=BUDGETS['prospective_height'],'P6_SIGNED_PREFIX_BOUND')
        for node in self.nodes if all_nodes else self.nodes[:1]:
            destination=self.working/node['operator_id'];destination.mkdir(mode=0o700,exist_ok=True)
            for height in range(1,through+1):
                block=destination/f'block-{height}.json';commit=destination/f'commit-{height}.json'
                need(block.exists()==commit.exists(),'NO_PARTIAL_P6_RAW_HISTORY')
                if block.exists():continue
                checkpoint=self.run.public_request(node['api_address'],dict(operation='get_checkpoint',height=height),timeout=30)
                need(checkpoint.height==height,'EXACT_RAW_CHECKPOINT_HEIGHT')
                put(block,checkpoint.block);put(commit,checkpoint.commit)
                value=json.loads(checkpoint.block);header=value.get('result',value)['block']['header']
                if header['next_validators_hash']!=header['validators_hash']:
                    req=urllib.request.Request(f"http://{node['engine_rpc']}/validators?height={height+1}&per_page=100")
                    with self.lab.OPENER.open(req,timeout=30) as response:raw=response.read(base.MAX_FILE+1)
                    need(0<len(raw)<=1024*1024,'FULL_HISTORICAL_VECTOR_BOUND')
                    put(destination/f'validators-{height+1}.json',raw)
            if node==self.nodes[0]:
                for source in destination.iterdir():
                    target=self.history/source.name
                    if not target.exists():put(target,source.read_bytes())
                    else:need(target.read_bytes()==source.read_bytes(),'RAW_HISTORY_BYTE_PRESERVATION')
        self.check_captured_capacity()
        return through-1,self.working/self.nodes[0]['operator_id']

    def upload(self,node,record,raw):
        digest=hashlib.sha256(raw).hexdigest()
        for offset in range(0,len(raw),65536):
            value=self.control(node,'upload',record=record,sha256_hex=digest,total_bytes=len(raw),offset=offset,
                               chunk_b64=b64(raw[offset:offset+65536]))
            need(value['received_bytes']==min(offset+65536,len(raw)),'P6_BOUNDED_H01_UPLOAD')
        return digest

    def assemble(self,request):
        height,blocks=self.prefix();self.serial+=1
        source=ROOT/f'assemble-{self.serial}-input.json';target=ROOT/f'assemble-{self.serial}-output.json';save(source,request)
        self.call('assemble',[self.run.binary('generator'),'__p5_assemble',self.run.path,blocks,height,source,target],1800,pump=False)
        return read(target)

    def ready(self):
        self.last_control=time.monotonic()
        states=[self.control(node,'status') for node in self.nodes]
        if all(s['financial_ready'] for s in states):return
        self.handovers+=1;need(self.handovers<=BUDGETS['max_handovers'],'EXISTING_EIGHT_HANDOVER_LIMIT')
        reports=[self.control(node,'seal')['report_b64'] for node in self.nodes]
        manifest=self.assemble(dict(operation='manifest',reports_hex=[unb64(row).hex() for row in reports]))
        acks=[]
        for node in self.nodes:
            digest=self.upload(node,'manifest',bytes.fromhex(manifest['manifest_hex']))
            acks.append(self.control(node,'install',sha256_hex=digest)['ack_b64'])
        complete=self.assemble(dict(operation='completion',manifest_hex=manifest['manifest_hex'],acks_hex=[unb64(a).hex() for a in acks]))
        for node in self.nodes:
            digest=self.upload(node,'completion',bytes.fromhex(complete['completion_hex']))
            self.control(node,'release',sha256_hex=digest)
        after=[self.control(node,'status') for node in self.nodes]
        self.record('all-four-handover',dict(before=states,after=after,manifest_root=manifest['root_hex'],completion_root=complete['root_hex']))
        need(all(s['financial_ready'] for s in after),'EXACT_CURRENT_H01_RELEASE')

    def wait(self,predicate,label,seconds=1800):
        end=time.monotonic()+self.left(seconds)
        while time.monotonic()<end:
            self.clock()
            if self.native_live and time.monotonic()-self.last_control>=2:self.ready()
            if predicate():return
            time.sleep(.5)
        raise ValueError('FINITE_'+label+'_EXPIRED')

    def phase(self,stage,owner=0,change=False,payment=None,transaction=None,height=None):
        if height is None:height,_=self.prefix()
        self.serial+=1;source=ROOT/f'owner-{self.serial}-{stage}-input.json';target=ROOT/f'owner-{self.serial}-{stage}-output.json'
        save(source,dict(height=height,owner=owner,change=change,payment=payment,transaction=transaction))
        self.call('owner-'+stage,[self.roles['wallet']['path'],'dpos-p6-journey',stage,source,target])
        return read(target)

    def check_captured_capacity(self):
        if self.forecast is None:return
        for node in self.nodes:
            directory=self.working/node['operator_id']
            if not directory.exists():continue
            files=list(directory.iterdir())
            need(sum(path.stat().st_size for path in files)<=self.forecast['full_history_source_upper'],
                 'P6_ACTUAL_SOURCE_EXCEEDS_FORECAST')
            vectors=[path for path in files if path.name.startswith('validators-')]
            need(len(vectors)<=BUDGETS['max_handovers']
                 and sum(path.stat().st_size for path in vectors)<=BUDGETS['max_handovers']*1024*1024,
                 'P6_ACTUAL_VECTOR_CAPACITY')
            payload_bytes=0;payload_blocks=0
            for path in files:
                if not path.name.startswith('block-'):continue
                value=json.loads(path.read_bytes());block=value.get('result',value)['block']
                paired=path.stat().st_size+(directory/path.name.replace('block-','commit-')).stat().st_size
                if block.get('data',{}).get('txs'):
                    payload_bytes+=paired;payload_blocks+=1
                else:need(paired<=self.forecast['signed_pair_forecast'],'P6_EMPTY_PAIR_FORECAST_CHANGED')
            need(payload_blocks<=2 and payload_bytes<=2*1024*1024,'P6_ACTUAL_TWO_PAYMENT_ENVELOPES')

    def capacity_preflight(self):
        # Workload forecasts are operational bounds, never provider quota changes.
        # Each native record contains all four signatures. Wallets independently
        # archive their authenticated selections; no controller dump is authority.
        maximum=BUDGETS['prospective_height']
        cadence=BUDGETS['checkpoint_interval_ms']/1000
        need(BUDGETS['controller_seconds']/cadence+2<=maximum<BUDGETS['history_turn'],
             'P6_PROSPECTIVE_NATIVE_AND_TURN_BUDGET')
        samples=[]
        for height in (1,2):
            files=[self.history/f'{kind}-{height}.json' for kind in ('block','commit')]
            samples.append(sum(path.stat().st_size for path in files))
        # Allow at least twice the measured initial complete signed pair, with
        # 8KiB floor; two full checkpoint envelopes cover both monetary records.
        empty_pair=max(8192,2*max(samples))
        vectors=BUDGETS['max_handovers']*1024*1024
        source=maximum*empty_pair+2*1024*1024+vectors
        need(source<BUDGETS['history_source_bytes'],'P6_FULL_FOUR_HISTORY_CAPACITY')
        need(2*(maximum+1)+BUDGETS['max_handovers']<=3*4096,'P6_SOURCE_OBJECT_CAPACITY')
        owners={}
        for name,private,_,_ in OWNERS:
            directory=ROOT/'w'/private
            initial=sum(path.stat().st_size for path in directory.rglob('*') if path.is_file())
            # Existing contract budgets:96 setup/import generations plus32/send,
            # 64 base publications plus32/send. Reserve remains unchanged.
            generations=96+32;publications=64+32
            raw=initial+generations*256*1024+source+4*1024*1024
            metadata=publications*2*1024*1024
            need(generations<385 and publications<352 and raw<207*1024*1024//2
                 and metadata<1024*1024*1024,'P6_ORIGINAL_OWNER_ARCHIVE_CAPACITY')
            owners[name]=dict(initial_bytes=initial,planned_generations=generations,
                planned_publications=publications,raw_archive_upper=raw,metadata_upper=metadata)
        self.forecast=dict(status='PASS',scope='workload_forecast_before_provider_obligations',
            native_height_upper=maximum,measured_initial_signed_pair_bytes=samples,
            signed_pair_forecast=empty_pair,full_history_source_upper=source,source_limit=64*1024*1024,
            source_object_upper=2*(maximum+1)+BUDGETS['max_handovers'],
            raw_archive_limit=207*1024*1024//2,sealed_archive_limit=112*1024*1024,
            object_limit=8*1024*1024,protected_limit=42*1024*1024*1024,
            completion_bytes=256*1024*1024,completion_objects=512,owners=owners,
            funded_seconds=BUDGETS['funded_seconds'],monetary_margin_seconds=BUDGETS['monetary_margin_seconds'])
        self.check_captured_capacity()
        return self.record('prospective-pndr-capacity',self.forecast)

    def providers(self):
        def blob(path):
            raw=os.fsencode(path);return len(raw).to_bytes(4,'big')+raw
        raw=b'PNDRCURRENTD\x01\x01'
        for path in (ROOT,ROOT/'clock',Path(self.roles['archive']['path'])):raw+=blob(path)
        raw+=bytes.fromhex(self.roles['archive']['sha256_hex'])
        for _,private,_,_ in OWNERS:
            for name in ('original','recovery-backend','receive-key.cipher','change-key.cipher'):raw+=blob(ROOT/'w'/private/name)
        put(ROOT/'provider-plan',raw)
        self.provider,_=self.spawn('providers',[self.roles['provider']['path'],'--local-current',ROOT/'provider-plan'])
        self.wait(lambda:all((ROOT/endpoint/'c.sock').is_socket() for _,_,endpoint,_ in OWNERS),'PROVIDER_STARTUP',900)
        funding=int.from_bytes((ROOT/'funding-origin').read_bytes(),'big')
        need(self.clock_origin<=funding<=int(time.time()),'ORIGINAL_SYNTHETIC_SERVICE_FUNDING')

    def stop_children(self):
        result=[]
        for process,out,err,folder in reversed(self.processes):
            self.stop_process(process);out.close();err.close()
            result.append(dict(pid=process.pid,exit_code=process.returncode,capture=str(folder)))
        return result


def reconcile(summary,initial,operations,states):
    f=summary['height'];subsidy=f*4_000_000;s=summary['staking']
    need(int(summary['issued_atomic'])==200_000_000_000_000+subsidy and summary['native_supply']['eligible_rewards']==f
         and int(summary['native_supply']['future_issued'])==subsidy and int(summary['native_supply']['burned'])==0,'ACTUAL_NATIVE_ISSUANCE')
    need(int(summary['collected_fees_atomic'])==int(summary['outstanding_fee_holdings_atomic'])==0
         and int(s['funded_fee_atoms'])==14 and int(s['funded_subsidy_atoms'])==subsidy
         and int(s['funded_rewards_quanta'])==(subsidy+14)*4096,'FEE14_FUNDED_ONCE')
    records=summary['monetary_records'];need(len(records)==2 and sum(r['fee'] for r in records)==14,'EXACTLY_TWO_TRANSFERS')
    by_tx={r['transaction']:r for r in records}
    t,v=(by_tx[operations[label]['transaction']] for label in ('T','V'))
    need(t['fee']==v['fee']==7 and len(t['outputs'])==len(v['outputs'])==2
         and len(t['nullifiers'])==len(v['nullifiers'])==1,'T_V_EFFECT_SHAPES')
    need(t['nullifiers']==[operations['T']['exact_input_nullifier']]
         and v['nullifiers']==[operations['V']['exact_input_nullifier']],'EXACT_ORIGINAL_INPUTS')
    for effect in (t,v):
        need(all(summary['nullifiers_hex'].count(nf)==1 for nf in effect['nullifiers'])
             and all(summary['commitments_hex'].count(cm)==1 for cm in effect['outputs']),'ONCE_ONLY_NATIVE_EFFECTS')
    expected={'s':893,'r':53,'q':40}
    for name,state in states.items():
        eligible=[n for n in state['notes'] if n['asset']=='00'*32 and n['eligible'] and not n['spent']]
        need(len(eligible)==1 and eligible[0]['amount']==expected[name],'FINAL_NORMAL_OWNER_ELIGIBILITY')
    received=[n for n in states['r']['notes'] if n['origin']==operations['T']['transaction'] and n['amount']==100]
    need(len(received)==1 and received[0]['nullifier']==operations['V']['exact_input_nullifier']
         and received[0]['commitment'] in t['outputs'] and received[0]['spent'],'RECEIVED_T100_SPENT_BY_V')
    pooled=0
    for pool in s['pools']:
        gross=int(pool['cumulative_gross_atoms'])*4096
        commission,carry=divmod(gross*pool['commission_rate'],1_000_000)
        need(int(pool['cumulative_commission_quanta'])==commission and pool['commission_rate_carry']==carry,'POOL_COMMISSION_CARRY')
        assets=sum(int(pool[key]) for key in ('backing_quanta','commission_reserve_quanta','held_reserve_quanta','paid_native_quanta'))
        need(assets==initial[pool['pool_id_hex']]*4096+gross,'ALL_POOL_CONSERVATION');pooled+=assets
        need(int(pool['operator_units'])+int(pool['delegator_units'])==int(pool['supply_units'])
             and pool['commission_materialized_units']==pool['commission_materialized_reserve_quanta']==0,'NO_COMMISSION_MATERIALIZATION')
    need(sum(int(p['cumulative_gross_atoms']) for p in s['pools'])==subsidy+14 and pooled%4096==0
         and 151_000_000_000_000-14+45_000_000_000_000+pooled//4096==int(summary['issued_atomic']),'GLOBAL_CONSERVATION')
    funding=s['funding_records'];need(len(funding)==f,'EVERY_REAL_BLOCK_FUNDED')
    for row in funding:
        powers={p['pool_id_hex']:p['power'] for p in row['effective']};total=sum(powers.values())
        need(row['reward_atoms']==4_000_000,'EMPTY_BLOCK_SUBSIDY_PRESERVED')
        amount=row['reward_atoms']+row['fee_atoms'];quotas={key:divmod(amount*power,total) for key,power in powers.items()}
        wanted={key:quotient for key,(quotient,_) in quotas.items()}
        for key in sorted(quotas,key=lambda key:(-quotas[key][1],bytes.fromhex(key)))[:amount-sum(wanted.values())]:wanted[key]+=1
        need({r['pool_id_hex']:r['allocation_atoms'] for r in row['allocations']}==wanted,'ACTUAL_EFFECTIVE_ALLOCATION')
    return dict(status='PASS',height=f,fees_atoms=14,subsidy_atoms=str(subsidy),used1000_liquid_atoms=986,owners=expected)


def execute(args,lab,before,store,build,workers):
    review=read(args.review)
    need(all(review.get(key)==before[key] for key in ('source_revision','artifact_build','worker_build','controller_sha256','normalized_template_sha256'))
         and review.get('focused_checks')==review.get('independent_review')=='PASS','EXACT_REVIEWED_PREFLIGHT')
    ROOT.parent.mkdir(parents=True,exist_ok=True,mode=0o700);ROOT.mkdir(mode=0o700);(ROOT/'captures').mkdir(mode=0o700)
    save(ROOT/'preflight.json',before);deadline=time.monotonic()+BUDGETS['controller_seconds'];run=journey=None
    try:
        save(ROOT/'identity-input.json',dict(schema='cec-dpos-s05-p6-identity-v1',root=str(ROOT)))
        base.call('identities',[store.object(build['roles']['wallet']['sha256']),'dpos-genesis','identity',ROOT/'identity-input.json',ROOT/'identities.json'],300,ROOT/'captures')
        save(ROOT/'plan.json',plan(before['profile'],read(ROOT/'identities.json'),workers))
        base.call('initialize',[sys.executable,'-B',CHECKOUT/'scripts/cec-lab','init','--artifact-build',before['artifact_build'],
            '--engine-guard-candidate',args.engine_guard_candidate,'--input',ROOT/'plan.json','--run',ROOT/'native'],1800,ROOT/'captures')
        run=lab.Run(ROOT/'native');roles={**workers,**{role:dict(path=run.binary(role),sha256_hex=run.binary_sha256(role)) for role in ('wallet','helper')}}
        save(ROOT/'runtime.json',dict(schema='cec-dpos-s05-p6-runtime-v1',native_directory=str(run.path),roles=roles))
        journey=Journey(lab,run,roles,deadline);journey.clock()
        save(ROOT/'first-start.json',run.start());journey.native_live=True
        journey.wait(lambda:min(journey.health()[1])>=2,'INITIAL_SIGNED_HISTORY',300)
        journey.prefix();save(ROOT/'setup-native-stop.json',run.stop());journey.native_live=False
        # A real initial signed prefix permits enrollment without burning native height during setup.
        journey.phase('create',height=1);journey.capacity_preflight();journey.providers();journey.phase('protect',height=1)

        for owner in range(3):journey.phase('contacts',owner=owner,height=1)
        save(ROOT/'owner-ready-start.json',run.start());journey.native_live=True;journey.ready()
        operations={}
        for label,sender,recipient in [('T',0,1),('V',1,2)]:
            if label=='V':
                reopened=journey.phase('reopen',owner=1)
                journey.record('original-R-reopen',reopened)
            operations[label]=journey.phase('send',owner=sender,payment=label)
            tx=operations[label]['transaction']
            journey.wait(lambda:all(run.public_request(n['api_address'],dict(operation='get_payment_status',tx_id_hex=tx),timeout=30).get('status')=='CHECKPOINTED' for n in journey.nodes),'NATIVE_'+label+'_INCLUSION')
            heights=[run.public_request(n['api_address'],dict(operation='get_payment_status',tx_id_hex=tx),timeout=30)['checkpoint_height'] for n in journey.nodes]
            journey.wait(lambda:min(journey.health()[1])>=max(heights)+1,'NATIVE_'+label+'_FOLLOW_ON')
            received=journey.phase('receive',owner=recipient,payment=label,transaction=tx)
            change=journey.phase('receive',owner=sender,change=True,payment=label,transaction=tx)
            duplicate=journey.phase('discover-again',owner=recipient,payment=label,transaction=tx)
            before_notes={(n['commitment'],n['nullifier']) for n in received['notes']}
            need({(n['commitment'],n['nullifier']) for n in duplicate['notes']}==before_notes,'DUPLICATE_IMPORT_NO_CREDIT')
            journey.record(label+'-normal-imports',dict(recipient=received,change=change,duplicate=duplicate,inclusion_heights=heights))
        f,_=journey.prefix(all_nodes=True)
        observed={}
        for node in journey.nodes:
            checkpoint=run.public_request(node['api_address'],dict(operation='get_checkpoint',height=f),timeout=30)
            observed[node['operator_id']]=dict(height=checkpoint.height,state_hash_hex=checkpoint.replay.state_hash.hex(),
                root_hex=checkpoint.replay.root.hex(),tree_size=checkpoint.replay.tree_size,native_tip_hex=checkpoint.replay.engine_block_hash.hex())
        save(ROOT/'final-live-checkpoints.json',observed);save(ROOT/'final-native-stop.json',run.stop());journey.native_live=False
        terminal={n['operator_id']:run.native_preflight(n) for n in run.manifest['validators']};save(ROOT/'terminal-stopped-signers.json',terminal)
        states={name:journey.phase('status',owner=i,height=f) for i,(name,_,_,_) in enumerate(OWNERS)}
        replays=[]
        for node in journey.nodes:
            value=journey.call('final-replay-'+node['operator_id'],[run.binary('generator'),'__replay',run.path,journey.working/node['operator_id'],f],1800)
            need(value['signed_state_checkpoint']['signed_follow_on_height']==f+1
                 and all(value[key]==expected for key,expected in observed[node['operator_id']].items()),'GENUINE_COMMON_F_AND_F_PLUS_ONE')
            replays.append(value)
        comparable=lambda row:{k:v for k,v in row.items() if k!='signed_state_checkpoint'}
        need(all(comparable(value)==comparable(replays[0]) for value in replays),'FOUR_SIGNED_REPLAYS_AGREE')
        for state in states.values():
            need(state['height']==f and state['state_hash']==replays[0]['state_hash_hex'] and state['tree_root']==replays[0]['root_hex']
                 and state['tree_size']==replays[0]['tree_size'],'INDEPENDENT_WALLET_F_STATE')
        initial={p['pool_id_hex']:p['initial_power'] for p in read(run.path/'generated-public.json')['native_genesis_pools']}
        accounting=reconcile(replays[0],initial,operations,states)
        stopped=journey.stop_children()
        result=dict(schema='cec-dpos-s05-p6-result-v1',status='PASS',accounting=accounting,F=f,F_plus_one=f+1,
            operations=operations,wallets=states,replays=replays,handovers=journey.handovers,
            stopped_native_tips={key:value['height'] for key,value in terminal.items()},stopped_children=stopped,native_status=run.status())
        save(ROOT/'result.json',result)
        return dict(status='PASS',root=str(ROOT),F=f,F_plus_one=f+1,fees_atoms=14)
    finally:
        try:
            if run is not None:save(ROOT/'cleanup-native.json',run.stop())
        finally:
            if journey is not None:save(ROOT/'cleanup-children.json',journey.stop_children())


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=('preflight','run'))
    parser.add_argument('--artifact-build',required=True);parser.add_argument('--worker-build',required=True)
    parser.add_argument('--engine-guard-candidate',type=Path,required=True);parser.add_argument('--review',type=Path)
    args=parser.parse_args();os.umask(0o077);os.environ['CEC_LAB_REPOSITORY']=str(CHECKOUT)
    def interrupted(signum,frame):raise InterruptedError('OWNED_P6_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted)
    lab=module('p6_lab',CHECKOUT/'scripts/cec-lab');artifacts=module('p6_artifacts',CHECKOUT/'scripts/cec_artifacts.py')
    before,store,build,workers=preflight(args,lab,artifacts)
    if args.command=='preflight':result=before
    else:
        need(args.review is not None,'P6_REVIEW_RECORD_REQUIRED');result=execute(args,lab,before,store,build,workers)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
