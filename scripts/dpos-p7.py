#!/usr/bin/env python3
"""One fresh P7 delayed commission journey through the protected original owner."""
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
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P7/run-01'
BUDGETS = dict(controller_seconds=5400, startup_seconds=300, control_seconds=120,
               phase_seconds=2400, proof_seconds=1800, replay_seconds=1800,
               checkpoint_interval_ms=3000, max_height=4096, max_handovers=8,
               funded_seconds=604800, monetary_margin_seconds=86400,
               history_source_bytes=64*1024*1024, history_turn=2048, prospective_height=1808)
RUNTIME_ROLES = {'engine','helper','engine_guard','generator','node','wallet','driver','artifact_helper'}
ABIS = dict(provider='pndr-s17-provider-request-file-v1', archive='pndr-s17-archive-request-file-v1',
            envelope='pndr-nd1-open-stdio-v1',seal='pndr-nd1-seal-stdio-v1',
            contact='pndr-contact-history-stdio-v1',verifier='pndr-native-archive-private-root-stdio-v1',
            current_discovery='pndr-current-discovery-request-file-v1')
OWNERS = [('o','operator','p','operator')]


def module(name, path):
    sys.path.insert(0,str(CHECKOUT/'scripts'))
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;loader.exec_module(value)
    return value

base=module('p7_base',CHECKOUT/'scripts/dpos-p3.py')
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
    value['dpos_p7']=value.pop('dpos_p3')
    value['dpos_p7']['local_profile_hex']=profile['dpos_p7_local_profile_hex']
    value['dpos_p7'].update(trust_seconds=3000,evidence_seconds=3600,unbonding_seconds=4200)
    value['local']['checkpoint_interval_ms']=BUDGETS['checkpoint_interval_ms']
    value['dpos_p7_binding']=binding(profile,identities,workers)
    return value


WORKER_ENTRYPOINTS=dict(provider='s17-coordinator',archive='s17-archive-owner',envelope='pndr-nd1-worker',
    seal='pndr-nd1-seal-worker',contact='pndr-contact-history-worker',verifier='pndr-archive-verifier',
    current_discovery='s17-coordinator')

def check_entrypoints(build,expected):
    selected=build.get('provenance',{}).get('entrypoints',{})
    need(all(selected.get(role)==name for role,name in expected.items()),'P7_EXACT_SOURCE_ENTRYPOINTS')


def preflight(args,lab,artifacts):
    need(CHECKOUT==Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'),'EXACT_P7_CHECKOUT')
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
    _,guard=lab.reference_guard_candidate(args.engine_guard_candidate,dpos_p7=True)
    need(guard['binary_sha256']==build['roles']['engine_guard']['sha256'],'P7_GUARD_BUILD_BINDING')
    generator=store.object(build['roles']['generator']['sha256'])
    profile,_,_=lab.reference_profile_identity(generator,build['roles']['generator']['sha256'])
    workers={role:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256'])
             for role,row in worker_build['roles'].items()}
    probe=subprocess.run([workers['provider']['path']],stdin=subprocess.DEVNULL,capture_output=True,
        timeout=30,check=False,env={**os.environ,'RAYON_NUM_THREADS':'2','GOMAXPROCS':'2'})
    need(probe.returncode==1 and probe.stdout==b'' and probe.stderr==b'S17_MAILBOX_DRIVER FAIL 2\n',
         'P7_CONCRETE_PROVIDER_ENTRYPOINT')
    # Public placeholders exercise all profile/ABI/path checks without creating identities.
    identities=dict(owners={name:f'{i:064x}' for i,name in enumerate(
        ('alice','bob','carol','dave','reserve','operator'),1)},
        admission_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    import tempfile
    with tempfile.TemporaryDirectory(prefix='cec-p7-plan-') as temporary:
        path=Path(temporary)/'plan.json';raw=base.encoded(plan(profile,identities,workers));put(path,raw)
        normalized,_=lab.validated_local_plan(generator,build['roles']['generator']['sha256'],path,raw)
    return dict(schema='cec-dpos-s05-p7-preflight-v1',status='PREFLIGHT_ONLY',source_revision=revision,
        artifact_build=build_id,worker_build=worker_id,controller_sha256=lab.digest(Path(__file__)),
        normalized_template_sha256=hashlib.sha256(base.encoded(normalized)).hexdigest(),profile=profile,
        budgets=BUDGETS,capacity=lab.capacity_report(normalized),native_started=False),store,build,workers


class Journey:
    root=ROOT
    budgets=BUDGETS
    profile='p7'
    max_operations=2
    def __init__(self,lab,run,roles,deadline):
        self.lab,self.run,self.roles,self.deadline=lab,run,roles,deadline
        self.serial=0;self.handovers=0;self.processes=[];self.provider=None
        self.native_live=False;self.clock_origin=None;self.last_control=0;self.status_cache={};self.forecast=None
        self.history=self.root/'history';self.history.mkdir(mode=0o700)
        self.working=self.root/'handover-history';self.working.mkdir(mode=0o700)
        generated=read(run.path/'generated-public.json')
        public={n['operator_id']:n for n in generated['validators']}
        self.nodes=[{**n,**public[n['operator_id']]} for n in run.manifest['validators']]
        self.tokens={n['operator_id']:(run.path/'validators'/n['operator_id']/'metrics-token').read_text().strip()
                     for n in self.nodes}

    def left(self,seconds):
        left=self.deadline-time.monotonic();need(left>0,'ABSOLUTE_P7_CONTROLLER_EXPIRED')
        return min(seconds,left)

    def record(self,label,value):
        self.serial+=1;save(self.root/f'{self.serial:04}-{label}.json',value)
        return value

    def clock(self):
        now=int(time.time())
        if self.clock_origin is None:
            self.clock_origin=now
            save(self.root/'service-origin.json',dict(unix_seconds=now,source='actual system UTC seconds'))
            put(self.root/'clock',now.to_bytes(8,'big'))
        else:
            prior=int.from_bytes((self.root/'clock').read_bytes(),'big')
            need(self.clock_origin<=prior<=now<self.clock_origin+self.budgets['funded_seconds']-1,'REAL_ORIGINAL_FUNDED_CLOCK')
            temporary=self.root/'clock-next';put(temporary,now.to_bytes(8,'big'));os.replace(temporary,self.root/'clock')
            directory=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory)
            finally:os.close(directory)
        if self.provider is not None:need(self.provider.poll() is None,'OWNED_PROVIDER_TERMINATED')

    def spawn(self,label,argv):
        self.serial+=1;folder=self.root/'captures'/f'{self.serial:04}-{label}';folder.mkdir(mode=0o700)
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
                need(time.monotonic()<end,'FINITE_P7_CHILD_EXPIRED')
                if self.clock_origin is not None:self.clock()
                if pump and self.native_live and time.monotonic()-self.last_control>=2:self.ready()
                time.sleep(.25)
        except BaseException:
            self.stop_process(process);raise
        save(folder/'result.json',dict(exit_code=process.returncode))
        need(process.returncode==0,'P7_CHILD_FAILED_SEE_PRIVATE_CAPTURE')
        return read(folder/'stdout')

    def control(self,node,kind,**fields):
        request=urllib.request.Request('http://'+node['api_address']+'/v0',data=base.encoded(
            dict(operation=f'dpos_{self.profile}_control',action=dict(kind=kind,**fields))),
            headers={'Content-Type':'application/json','Authorization':'Bearer '+self.tokens[node['operator_id']]},method='POST')
        try:
            with self.lab.OPENER.open(request,timeout=self.left(120)) as response:raw=response.read(self.lab.MAX_RESPONSE+1)
        except urllib.error.HTTPError as error:raw=error.read(self.lab.MAX_RESPONSE+1)
        need(len(raw)<=self.lab.MAX_RESPONSE,'P7_CONTROL_RESPONSE_BOUND')
        value=json.loads(raw,object_pairs_hook=base.pairs)
        if kind!='status' or self.status_cache.get(node['operator_id'])!=value:
            self.record('control-'+node['operator_id']+'-'+kind,value)
            if kind=='status':self.status_cache[node['operator_id']]=value
        need(value.get('ok') is True and isinstance(value.get('data'),dict),'P7_CONTROL_REFUSED')
        return value['data']

    def health(self):return base.health(self.run)

    def prefix(self,all_nodes=False):
        _,heights=self.health();through=min(heights)
        need(2<=through<=self.budgets['prospective_height'],'P7_SIGNED_PREFIX_BOUND')
        for node in self.nodes if all_nodes else self.nodes[:1]:
            destination=self.working/node['operator_id'];destination.mkdir(mode=0o700,exist_ok=True)
            for height in range(1,through+1):
                block=destination/f'block-{height}.json';commit=destination/f'commit-{height}.json'
                need(block.exists()==commit.exists(),'NO_PARTIAL_P7_RAW_HISTORY')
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
            need(value['received_bytes']==min(offset+65536,len(raw)),'P7_BOUNDED_H01_UPLOAD')
        return digest

    def assemble(self,request):
        height,blocks=self.prefix();self.serial+=1
        source=self.root/f'assemble-{self.serial}-input.json';target=self.root/f'assemble-{self.serial}-output.json';save(source,request)
        self.call('assemble',[self.run.binary('generator'),'__p5_assemble',self.run.path,blocks,height,source,target],1800,pump=False)
        return read(target)

    def ready(self):
        self.last_control=time.monotonic()
        states=[self.control(node,'status') for node in self.nodes]
        if all(s['financial_ready'] for s in states):return
        self.handovers+=1;need(self.handovers<=self.budgets['max_handovers'],'EXISTING_EIGHT_HANDOVER_LIMIT')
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

    def phase(self,stage='command',command=None,height=None):
        if height is None:height,_=self.prefix()
        self.serial+=1;source=self.root/f'owner-{self.serial}-{stage}-input.json';target=self.root/f'owner-{self.serial}-{stage}-output.json'
        save(source,dict(height=height,command=command))
        self.call('owner-'+stage,[self.roles['wallet']['path'],f'dpos-{self.profile}-journey',stage,source,target])
        return read(target)

    def check_captured_capacity(self):
        if self.forecast is None:return
        for node in self.nodes:
            directory=self.working/node['operator_id']
            if not directory.exists():continue
            files=list(directory.iterdir())
            need(sum(path.stat().st_size for path in files)<=self.forecast['full_history_source_upper'],
                 'P7_ACTUAL_SOURCE_EXCEEDS_FORECAST')
            vectors=[path for path in files if path.name.startswith('validators-')]
            need(len(vectors)<=self.budgets['max_handovers']
                 and sum(path.stat().st_size for path in vectors)<=self.budgets['max_handovers']*1024*1024,
                 'P7_ACTUAL_VECTOR_CAPACITY')
            payload_bytes=0;payload_blocks=0
            for path in files:
                if not path.name.startswith('block-'):continue
                value=json.loads(path.read_bytes());block=value.get('result',value)['block']
                paired=path.stat().st_size+(directory/path.name.replace('block-','commit-')).stat().st_size
                if block.get('data',{}).get('txs'):
                    payload_bytes+=paired;payload_blocks+=1
                else:need(paired<=self.forecast['signed_pair_forecast'],'P7_EMPTY_PAIR_FORECAST_CHANGED')
            need(payload_blocks<=self.max_operations and payload_bytes<=self.max_operations*1024*1024,'P7_ACTUAL_TWO_PAYMENT_ENVELOPES')

    def capacity_preflight(self):
        # Workload forecasts are operational bounds, never provider quota changes.
        # Each native record contains all four signatures. Wallets independently
        # archive their authenticated selections; no controller dump is authority.
        maximum=self.budgets['prospective_height']
        cadence=self.budgets['checkpoint_interval_ms']/1000
        need(self.budgets['controller_seconds']/cadence+2<=maximum<self.budgets['history_turn'],
             'P7_PROSPECTIVE_NATIVE_AND_TURN_BUDGET')
        samples=[]
        for height in (1,2):
            files=[self.history/f'{kind}-{height}.json' for kind in ('block','commit')]
            samples.append(sum(path.stat().st_size for path in files))
        # Allow at least twice the measured initial complete signed pair, with
        # 8KiB floor; one full checkpoint envelope per prospective monetary operation.
        empty_pair=max(8192,2*max(samples))
        vectors=self.budgets['max_handovers']*1024*1024
        source=maximum*empty_pair+self.max_operations*1024*1024+vectors
        need(source<self.budgets['history_source_bytes'],'P7_FULL_FOUR_HISTORY_CAPACITY')
        need(2*(maximum+1)+self.budgets['max_handovers']<=3*4096,'P7_SOURCE_OBJECT_CAPACITY')
        owners={}
        for name,private,_,_ in OWNERS:
            directory=self.root/'w'/private
            initial=sum(path.stat().st_size for path in directory.rglob('*') if path.is_file())
            # Existing contract budgets:96 setup/import generations plus32/send,
            # 64 base publications plus32/operation. Quotas remain unchanged.
            generations=96+self.max_operations*32;publications=64+self.max_operations*32
            raw=initial+generations*256*1024+source+4*1024*1024
            metadata=publications*2*1024*1024
            need(generations<385 and publications<352 and raw<207*1024*1024//2
                 and metadata<1024*1024*1024,'P7_ORIGINAL_OWNER_ARCHIVE_CAPACITY')
            owners[name]=dict(initial_bytes=initial,planned_generations=generations,
                planned_publications=publications,raw_archive_upper=raw,metadata_upper=metadata)
        self.forecast=dict(status='PASS',scope='workload_forecast_before_provider_obligations',
            native_height_upper=maximum,measured_initial_signed_pair_bytes=samples,
            signed_pair_forecast=empty_pair,full_history_source_upper=source,source_limit=64*1024*1024,
            source_object_upper=2*(maximum+1)+self.budgets['max_handovers'],
            raw_archive_limit=207*1024*1024//2,sealed_archive_limit=112*1024*1024,
            object_limit=8*1024*1024,protected_limit=42*1024*1024*1024,
            completion_bytes=256*1024*1024,completion_objects=512,owners=owners,
            funded_seconds=self.budgets['funded_seconds'],monetary_margin_seconds=self.budgets['monetary_margin_seconds'])
        self.check_captured_capacity()
        return self.record('prospective-pndr-capacity',self.forecast)

    def providers(self):
        def blob(path):
            raw=os.fsencode(path);return len(raw).to_bytes(4,'big')+raw
        raw=b'PNDRCURRENTD\x01\x01'
        for path in (self.root,self.root/'clock',Path(self.roles['archive']['path'])):raw+=blob(path)
        raw+=bytes.fromhex(self.roles['archive']['sha256_hex'])
        for _,private,_,_ in OWNERS:
            for name in ('original','recovery-backend','receive-key.cipher','change-key.cipher'):raw+=blob(self.root/'w'/private/name)
        put(self.root/'provider-plan',raw)
        self.provider,_=self.spawn('providers',[self.roles['provider']['path'],'--local-current',self.root/'provider-plan'])
        self.wait(lambda:all((self.root/endpoint/'c.sock').is_socket() for _,_,endpoint,_ in OWNERS),'PROVIDER_STARTUP',900)
        funding=int.from_bytes((self.root/'funding-origin').read_bytes(),'big')
        need(self.clock_origin<=funding<=int(time.time()),'ORIGINAL_SYNTHETIC_SERVICE_FUNDING')

    def stop_children(self):
        result=[]
        for process,out,err,folder in reversed(self.processes):
            self.stop_process(process);out.close();err.close()
            result.append(dict(pid=process.pid,exit_code=process.returncode,capture=str(folder)))
        return result


def exact_candidate(state, plan_id):
    rows=[row for row in state['candidates'] if row['plan']==plan_id]
    need(len(rows)==1,'ONE_RETAINED_ORIGINAL_CANDIDATE')
    return rows[0]


def reconcile(summary, initial, operations, owner):
    f=summary['height'];subsidy=f*4_000_000;s=summary['staking']
    need(int(summary['issued_atomic'])==200_000_000_000_000+subsidy
         and summary['native_supply']['eligible_rewards']==f
         and int(summary['native_supply']['future_issued'])==subsidy
         and int(summary['native_supply']['burned'])==0,'ACTUAL_NATIVE_ISSUANCE')
    need(int(summary['collected_fees_atomic'])==int(summary['outstanding_fee_holdings_atomic'])==0
         and int(s['funded_fee_atoms'])==0 and int(s['funded_subsidy_atoms'])==subsidy
         and int(s['funded_rewards_quanta'])==subsidy*4096,'ZERO_FEES_REAL_SUBSIDY')
    records=summary['monetary_records'];need(len(records)==2,'EXACTLY_TWO_NATIVE_CLAIMS')
    by_tx={row['transaction']:row for row in records}
    need(set(by_tx)=={row['candidate']['transaction'] for row in operations.values()},'EXACT_TWO_RETAINED_TRANSACTIONS')
    for operation in operations.values():
        candidate=operation['candidate'];row=by_tx[candidate['transaction']]
        need(row['fee']==0 and row['outputs']==[] and row['nullifiers']==[], 'NO_NATIVE_NOTES_PAYOUT_OR_SPEND')
        need(row['height']==operation['confirmed']['height'],'ACTUAL_SIGNED_INCLUSION')
        need(candidate['output_commitment'] in s['claim_commitments_hex'],'PRIVATE_CLAIM_COMMITTED')
    need(len(s['claim_commitments_hex'])==2 and len(owner['claims'])==2,'ONCE_ONLY_CLAIM_OWNERSHIP')
    need({row['claim'] for row in owner['claims']}=={row['candidate']['output_commitment'] for row in operations.values()},'EXACT_OWNER_OPENINGS')
    pooled=0;pool_reports=[]
    for pool in s['pools']:
        gross=int(pool['cumulative_gross_atoms'])*4096
        commission,carry=divmod(gross*pool['commission_rate'],1_000_000)
        need(int(pool['cumulative_commission_quanta'])==commission and pool['commission_rate_carry']==carry,'POOL_COMMISSION_CARRY')
        assets=sum(int(pool[key]) for key in ('backing_quanta','commission_reserve_quanta','held_reserve_quanta','paid_native_quanta'))
        need(assets==initial[pool['pool_id_hex']]*4096+gross,'ALL_POOL_CONSERVATION');pooled+=assets
        need(int(pool['operator_units'])+int(pool['delegator_units'])==int(pool['supply_units']), 'ORIGINAL_OPERATOR_ATTRIBUTION')
        credits=pool['commission_credits'];materialized=sum(row['units'] for row in credits if row['kind']=='shares')
        need(materialized==pool['commission_materialized_units'] and pool['commission_materialized_reserve_quanta']==0
             and int(pool['paid_native_quanta'])==0,'SHARE_ONLY_REPRESENTATION')
        outstanding=pool['commission_units']-materialized
        need(outstanding>=0 and materialized+outstanding==pool['commission_units'],'MINTED_EQUALS_MATERIALIZED_PLUS_OUTSTANDING')
        if pool['commission_rate']==250000:
            selected=sum(row['candidate']['units'] for row in operations.values())
            need(len(credits)==2 and materialized==selected and outstanding>0,'TWO_DISJOINT_PREFIXES_AND_LATER_ACCRUAL')
            ordered=sorted(credits,key=lambda row:row['through_height'])
            need(ordered[0]['from_height']==1 and ordered[1]['from_height']==ordered[0]['through_height']+1,'CONTIGUOUS_ADVANCING_CURSOR')
            for credit,operation in zip(ordered,operations.values()):
                need(credit['through_height']==operation['candidate']['selection']['through_height']
                     and credit['units']==operation['candidate']['units']
                     and credit['applied_height']==operation['confirmed']['height']
                     and credit['after_reward'] is False,'EXACT_PREFIX_REAL_INCLUSION')
        else:need(credits==[] and materialized==0,'OTHER_POOLS_UNMATERIALIZED')
        pool_reports.append(dict(pool=pool['pool_id_hex'],minted=pool['commission_units'],materialized=materialized,
            outstanding=outstanding,backing=pool['backing_quanta'],supply=pool['supply_units'],
            operator=pool['operator_units'],delegator=pool['delegator_units'],reserve=pool['commission_reserve_quanta'],
            carry=pool['commission_rate_carry'],credits=credits))
    need(sum(int(p['cumulative_gross_atoms']) for p in s['pools'])==subsidy and pooled%4096==0
         and 151_000_000_000_000+45_000_000_000_000+pooled//4096==int(summary['issued_atomic']),'GLOBAL_CONSERVATION')
    funding=s['funding_records'];need(len(funding)==f,'EVERY_REAL_BLOCK_FUNDED')
    for row in funding:
        powers={p['pool_id_hex']:p['power'] for p in row['effective']};total=sum(powers.values())
        need(row['reward_atoms']==4_000_000 and row['fee_atoms']==0,'UNCHANGED_FUNDED_REWARDS')
        quotas={key:divmod(row['reward_atoms']*power,total) for key,power in powers.items()}
        wanted={key:quotient for key,(quotient,_) in quotas.items()}
        for key in sorted(quotas,key=lambda key:(-quotas[key][1],bytes.fromhex(key)))[:row['reward_atoms']-sum(wanted.values())]:wanted[key]+=1
        need({r['pool_id_hex']:r['allocation_atoms'] for r in row['allocations']}==wanted,'ACTUAL_EFFECTIVE_ALLOCATION')
    return dict(status='PASS',height=f,fees_atoms=0,payout_atoms=0,burn_atoms=0,subsidy_atoms=str(subsidy),
        issued_atoms=summary['issued_atomic'],liquid_atoms=151_000_000_000_000,locked_atoms=45_000_000_000_000,
        aggregate_pool_atoms=pooled//4096,pools=pool_reports)


def execute(args,lab,before,store,build,workers):
    review=read(args.review)
    need(all(review.get(key)==before[key] for key in ('source_revision','artifact_build','worker_build','controller_sha256','normalized_template_sha256'))
         and review.get('focused_checks')==review.get('independent_review')=='PASS','EXACT_REVIEWED_PREFLIGHT')
    ROOT.parent.mkdir(parents=True,exist_ok=True,mode=0o700);ROOT.mkdir(mode=0o700);(ROOT/'captures').mkdir(mode=0o700)
    save(ROOT/'preflight.json',before);deadline=time.monotonic()+BUDGETS['controller_seconds'];run=journey=None
    try:
        save(ROOT/'identity-input.json',dict(schema='cec-dpos-s05-p7-identity-v1',root=str(ROOT)))
        base.call('identities',[store.object(build['roles']['wallet']['sha256']),'dpos-genesis','identity',ROOT/'identity-input.json',ROOT/'identities.json'],300,ROOT/'captures')
        save(ROOT/'plan.json',plan(before['profile'],read(ROOT/'identities.json'),workers))
        base.call('initialize',[sys.executable,'-B',CHECKOUT/'scripts/cec-lab','init','--artifact-build',before['artifact_build'],
            '--engine-guard-candidate',args.engine_guard_candidate,'--input',ROOT/'plan.json','--run',ROOT/'native'],1800,ROOT/'captures')
        run=lab.Run(ROOT/'native');roles={**workers,**{role:dict(path=run.binary(role),sha256_hex=run.binary_sha256(role)) for role in ('wallet','helper')}}
        save(ROOT/'runtime.json',dict(schema='cec-dpos-s05-p7-runtime-v1',native_directory=str(run.path),roles=roles))
        journey=Journey(lab,run,roles,deadline);journey.clock()
        save(ROOT/'first-start.json',run.start());journey.native_live=True
        journey.wait(lambda:min(journey.health()[1])>=2,'INITIAL_SIGNED_HISTORY',300)
        journey.prefix();save(ROOT/'setup-native-stop.json',run.stop());journey.native_live=False
        # Initial signed setup precedes any commission plan. C1 never freezes consensus.
        journey.phase('create',height=1);journey.capacity_preflight();journey.providers();journey.phase('protect',height=1)
        generated=read(run.path/'generated-public.json');pools=generated['native_genesis_pools']
        selected=[p for p in pools if p['commission']==250000];need(len(selected)==1,'ONE_25_PERCENT_OPERATOR')
        pool=selected[0]['pool_id_hex'];need(selected[0]['financial_owner_hex']==read(ROOT/'identities.json')['owners']['operator'],'ACTUAL_ORIGINAL_WALLET_FINANCIAL_OWNER')
        save(ROOT/'owner-ready-start.json',run.start());journey.native_live=True;journey.ready()
        h,_=journey.prefix();H=((h+180)//240+1)*240;E=H+2
        need(E+180<BUDGETS['prospective_height'],'PROSPECTIVE_TRANSITION_ROOM')
        journey.record('prospective-C1-cutoff-transition',dict(h=h,H=H,E=E,preparation_room_blocks=E-h))
        operations={}
        prepared=journey.phase(command=dict(op='commission',fee=0,pool=pool,through_height=h),height=h)
        plan1=prepared['result']['plan'];proved=journey.phase(command=dict(op='prove',plan=plan1))
        candidate1=exact_candidate(proved,plan1)
        done,_=journey.prefix();need(done<E,'C1_PROVED_AND_PROTECTED_BEFORE_TRANSITION')
        need(candidate1['selection']==dict(predecessor=0,through_height=h),'AUTHENTICATED_C1_SELECTION')
        journey.record('C1-original-protected-candidate',dict(candidate=candidate1,protected_at_height=done,
            protected_selection=proved['protected_selection'],private_generation=proved['private_generation']))
        # Hold only the user's Submit. Actual blocks, funded rewards and all-four H01 continue.
        journey.wait(lambda:min(journey.health()[1])>=max(E+2,h+3),'C1_REAL_AUTHORITY_TRANSITION',2400)
        checked=journey.phase(command=dict(op='check',plan=plan1));need(exact_candidate(checked,plan1)==candidate1,'UNCHANGED_C1_ACROSS_NATIVE_REWARDS_AND_H01')
        need(journey.handovers>=1,'ACTUAL_ALL_FOUR_HANDOVER_OCCURRED')
        def settle(label,plan_id,candidate):
            submitted=journey.phase(command=dict(op='submit',plan=plan_id))
            need(exact_candidate(submitted,plan_id)==candidate,'EXACT_ORIGINAL_FINANCIAL_RELEASE')
            tx=candidate['transaction']
            journey.wait(lambda:all(run.public_request(n['api_address'],dict(operation='get_payment_status',tx_id_hex=tx),timeout=30).get('status')=='CHECKPOINTED' for n in journey.nodes),'NATIVE_'+label+'_INCLUSION')
            heights=[run.public_request(n['api_address'],dict(operation='get_payment_status',tx_id_hex=tx),timeout=30)['checkpoint_height'] for n in journey.nodes]
            need(len(set(heights))==1,'ALL_FOUR_SAME_INCLUSION')
            journey.wait(lambda:min(journey.health()[1])>=heights[0]+1,'NATIVE_'+label+'_FOLLOW_ON')
            confirmed=journey.phase(command=dict(op='confirm',plan=plan_id));duplicate=journey.phase(command=dict(op='confirm',plan=plan_id))
            need(confirmed['claims']==duplicate['claims'] and confirmed['result']==duplicate['result'],'REPEATED_CONFIRM_NO_CREDIT')
            return dict(candidate=candidate,submitted=submitted['result'],confirmed=confirmed['result'],inclusion_heights=heights,
                duplicate_confirm_no_credit=True,protected_selection=submitted['protected_selection'])
        operations['C1']=settle('C1',plan1,candidate1)
        need(operations['C1']['confirmed']['height']>E and operations['C1']['confirmed']['height']>=h+2,'DELAYED_C1_ACTUAL_INCLUSION_AFTER_E')
        reopened=journey.phase('reopen');need(len(reopened['claims'])==1 and reopened['claims'][0]['claim']==candidate1['output_commitment'],'ORIGINAL_OWNER_PRECISE_C1_REOPEN')
        journey.record('original-owner-C1-reopen',reopened)
        terminal=journey.phase('terminal',command=dict(op='submit',plan=plan1))
        need(terminal['claims']==reopened['claims'] and terminal['result']['consumed_submit_refused'], 'EXACT_DUPLICATE_C1_NO_EFFECT')
        operations['C1']['terminal_duplicate']=terminal['result']
        h2,_=journey.prefix();need(h2>h,'LATER_AUTHENTICATED_C2_CUTOFF')
        prepared2=journey.phase(command=dict(op='commission',fee=0,pool=pool,through_height=h2),height=h2)
        plan2=prepared2['result']['plan'];proved2=journey.phase(command=dict(op='prove',plan=plan2));candidate2=exact_candidate(proved2,plan2)
        need(candidate2['selection']==dict(predecessor=h,through_height=h2),'C2_DISJOINT_ADVANCED_CURSOR')
        operations['C2']=settle('C2',plan2,candidate2)
        f,_=journey.prefix(all_nodes=True);observed={}
        for node in journey.nodes:
            checkpoint=run.public_request(node['api_address'],dict(operation='get_checkpoint',height=f),timeout=30)
            observed[node['operator_id']]=dict(height=checkpoint.height,state_hash_hex=checkpoint.replay.state_hash.hex(),
                root_hex=checkpoint.replay.root.hex(),tree_size=checkpoint.replay.tree_size,native_tip_hex=checkpoint.replay.engine_block_hash.hex())
        save(ROOT/'final-live-checkpoints.json',observed);save(ROOT/'final-native-stop.json',run.stop());journey.native_live=False
        terminal={n['operator_id']:run.native_preflight(n) for n in run.manifest['validators']};save(ROOT/'terminal-stopped-signers.json',terminal)
        owner=journey.phase('status',height=f);replays=[]
        for node in journey.nodes:
            value=journey.call('final-replay-'+node['operator_id'],[run.binary('generator'),'__replay',run.path,journey.working/node['operator_id'],f],1800)
            need(value['signed_state_checkpoint']['signed_follow_on_height']==f+1
                 and all(value[key]==expected for key,expected in observed[node['operator_id']].items()),'GENUINE_COMMON_F_AND_F_PLUS_ONE')
            replays.append(value)
        comparable=lambda row:{k:v for k,v in row.items() if k!='signed_state_checkpoint'}
        need(all(comparable(value)==comparable(replays[0]) for value in replays),'FOUR_SIGNED_REPLAYS_AGREE')
        need(owner['height']==f and owner['state_hash']==replays[0]['state_hash_hex'] and owner['tree_root']==replays[0]['root_hex']
             and owner['tree_size']==replays[0]['tree_size'],'INDEPENDENT_ORIGINAL_WALLET_F_STATE')
        initial={p['pool_id_hex']:p['initial_power'] for p in pools};accounting=reconcile(replays[0],initial,operations,owner)
        stopped=journey.stop_children()
        result=dict(schema='cec-dpos-s05-p7-result-v1',status='PASS',accounting=accounting,h=h,H=H,E=E,h2=h2,F=f,F_plus_one=f+1,
            operations=operations,owner=owner,replays=replays,handovers=journey.handovers,
            stopped_signing_highwaters={key:value['height'] for key,value in terminal.items()},stopped_children=stopped,native_status=run.status())
        save(ROOT/'result.json',result)
        return dict(status='PASS',root=str(ROOT),h=h,H=H,E=E,h2=h2,F=f,F_plus_one=f+1,fees_atoms=0)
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
    def interrupted(signum,frame):raise InterruptedError('OWNED_P7_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted)
    lab=module('p7_lab',CHECKOUT/'scripts/cec-lab');artifacts=module('p7_artifacts',CHECKOUT/'scripts/cec_artifacts.py')
    before,store,build,workers=preflight(args,lab,artifacts)
    if args.command=='preflight':result=before
    else:
        need(args.review is not None,'P7_REVIEW_RECORD_REQUIRED');result=execute(args,lab,before,store,build,workers)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
