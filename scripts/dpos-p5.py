#!/usr/bin/env python3
"""One bounded P5 native journey; writers, proofs and signed replay own authority."""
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
import tempfile
import time
import urllib.error
import urllib.request

CHECKOUT = Path(__file__).resolve().parents[1]
ROOT = CHECKOUT / '.local/CEC-DPoS/S05-P5/run-01'
BUDGETS = {'controller_seconds':7200,'startup_seconds':300,'readiness_seconds':120,'progress_seconds':1800,
           'proof_seconds':1800,'replay_seconds':1800,'control_seconds':120,
           'checkpoint_interval_ms':3000,'max_height':4096,'max_handovers':8}


def module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    loader.exec_module(value)
    return value

base = module('dpos_p5_shared', CHECKOUT/'scripts/dpos-p3.py')
need, read, save, put, call = base.need, base.read, base.save, base.put, base.call


def b64(raw): return base64.b64encode(raw).decode()
def unb64(value): return base64.b64decode(value, validate=True)
def private_read(path):
    path=Path(path)
    need(path.is_file() and not path.is_symlink() and path.stat().st_size<=2*(4*4*1024*1024+8192)+16384, "P5_ASSEMBLY_OUTPUT_BOUND")
    return json.loads(path.read_bytes(),object_pairs_hook=base.pairs)

def tag_height(tag): return int.from_bytes(bytes.fromhex(tag)[:8], 'little')


def plan(profile, identities):
    value = base.plan({'dpos_p3_local_profile_hex':profile['dpos_p5_local_profile_hex']}, identities)
    value['dpos_p5'] = value.pop('dpos_p3')
    # The exact supported local cadence leaves finite time for real proofs.
    value['local']['checkpoint_interval_ms'] = BUDGETS['checkpoint_interval_ms']
    value['dpos_p5'].update(trust_seconds=3000,evidence_seconds=3600,unbonding_seconds=4200)
    return value


def preflight(args, lab, artifacts):
    need(CHECKOUT == Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'), 'EXACT_SOURCE_CHECKOUT')
    need(not ROOT.exists(), 'FRESH_FIXTURE_REQUIRED_NO_AUTOMATIC_RETRY')
    store = artifacts.Store(create=False)
    build_id, build = store.select(args.artifact_build)
    need(set(build['roles']) == {'engine','helper','engine_guard','node','wallet','generator','driver','artifact_helper'}, 'EXACT_RUNTIME_ROLES')
    revision = subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    need(build['provenance']['source_revision'] == revision and build['provenance']['source_dirty'] is False, 'CLEAN_SOURCE_MATCHED_BUILD')
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT), 'COMMITTED_SOURCE_REQUIRED')
    for role,path in [('driver',CHECKOUT/'scripts/cec-lab'),('artifact_helper',CHECKOUT/'scripts/cec_artifacts.py')]:
        need(lab.digest(path) == build['roles'][role]['sha256'], 'RUNTIME_SOURCE_BINDING')
    _,guard = lab.reference_guard_candidate(args.engine_guard_candidate,dpos_p5=True)
    need(guard['binary_sha256'] == build['roles']['engine_guard']['sha256'], 'GUARD_BUILD_BINDING')
    generator = store.object(build['roles']['generator']['sha256'])
    profile,_,_ = lab.reference_profile_identity(generator,build['roles']['generator']['sha256'])
    identities = {'owners':{name:f'{i:064x}' for i,name in enumerate(('alice','bob','carol','dave','reserve'),1)},
                  'admission_key_hex':'d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'}
    with tempfile.TemporaryDirectory(prefix='cec-p5-plan-') as temporary:
        path = Path(temporary)/'plan.json'
        raw = base.encoded(plan(profile,identities));put(path,raw)
        normalized,_ = lab.validated_local_plan(generator,build['roles']['generator']['sha256'],path,raw)
    return {'schema':'cec-dpos-s05-p5-preflight-v1','status':'PREFLIGHT_ONLY','source_revision':revision,
        'artifact_build':build_id,'controller_sha256':lab.digest(Path(__file__)),
        'normalized_template_sha256':hashlib.sha256(base.encoded(normalized)).hexdigest(),
        'profile':profile,'budgets':BUDGETS,'capacity':lab.capacity_report(normalized),'native_started':False},store,build


class Journey:
    def __init__(self, run, lab, deadline=None):
        self.run,self.lab = run,lab
        self.captures = ROOT/'captures'
        self.serial = 0
        self.handovers = 0
        self.history = ROOT/'working-history'
        self.history.mkdir(mode=0o700)
        self.deadline = deadline if deadline is not None else time.monotonic()+BUDGETS['controller_seconds']
        generated = read(run.path/'generated-public.json')
        public = {n['operator_id']:n for n in generated['validators']}
        self.nodes = {n['operator_id']:{**n,**public[n['operator_id']]} for n in run.manifest['validators']}
        # Economic labels follow the verified pool/key map, never descriptor order.
        generated = read(run.path/'generated-public.json')
        pools = {p['consensus_hex']:p for p in generated['native_genesis_pools']}
        rates = {0:'A',250000:'B',500000:'C',1000000:'D'}
        self.labels = {rates[pools[n['comet_public_key_hex']]['commission']]:n for n in self.nodes.values()}
        need(len(self.labels)==4,'COMPLETE_ECONOMIC_LABELS')
        self.tokens = {name:(run.path/'validators'/name/'metrics-token').read_text().strip() for name in self.nodes}

    def remaining(self,seconds):
        available = int(self.deadline-time.monotonic())
        need(available>0,"FINITE_CONTROLLER_EXPIRED")
        return min(seconds,available)

    def record(self,label,value):
        self.remaining(1)
        self.serial += 1
        save(ROOT/f'{self.serial:04}-{label}.json',value)
        return value

    def control(self,node,kind,*,refusal=None,_receipt_not_ready=False,_timeout=None,**fields):
        need(not _receipt_not_ready or kind=='learn_receipt','RECEIPT_ONLY_NOT_READY_RETRY')
        body = {'operation':'dpos_p5_control','action':{'kind':kind,**fields}}
        token = self.tokens[node['operator_id']]
        request = urllib.request.Request('http://'+node['api_address']+'/v0',data=base.encoded(body),
            headers={'Content-Type':'application/json','Authorization':'Bearer '+token},method='POST')
        try:
            with self.lab.OPENER.open(request,timeout=self.remaining(BUDGETS['control_seconds']) if _timeout is None else _timeout) as response:
                raw = response.read(self.lab.MAX_RESPONSE+1)
        except urllib.error.HTTPError as error:
            raw = error.read(self.lab.MAX_RESPONSE+1)
        need(len(raw)<=self.lab.MAX_RESPONSE,'CONTROL_RESPONSE_BOUND')
        result = json.loads(raw,object_pairs_hook=base.pairs)
        # No bearer or private fixture witness is included in this evidence.
        self.record('control-'+node['operator_id']+'-'+kind,result)
        if _receipt_not_ready and result.get('ok') is False and result.get('code')=='NOT_READY':
            return result
        if refusal is not None:
            need(result.get('ok') is False and result.get('code') in refusal,'EXACT_CONTROL_REFUSAL')
            return result
        need(result.get('ok') is True and isinstance(result.get('data'),dict),'CONTROL_FAILED_SEE_RETAINED_RESULT')
        return result['data']

    def health(self): return base.health(self.run)

    def wait(self,predicate,label):
        deadline = time.monotonic()+self.remaining(BUDGETS['progress_seconds'])
        while time.monotonic()<deadline:
            status,heights = self.health()
            if predicate(status,heights): return status
            time.sleep(1)
        raise ValueError('FINITE_'+label+'_EXPIRED')

    def prefix(self,all_nodes=False):
        status,heights = self.health()
        through = min(heights)
        need(2<=through<=4096,'SIGNED_PREFIX_HEIGHT')
        for node in self.nodes.values() if all_nodes else [self.labels['A']]:
            dest = self.history/node['operator_id'];dest.mkdir(mode=0o700,exist_ok=True)
            for height in range(1,through+1):
                if (dest/f'commit-{height}.json').exists(): continue
                c = self.run.public_request(node['api_address'],{'operation':'get_checkpoint','height':height},timeout=30)
                need(c.height==height,'EXACT_CHECKPOINT_HEIGHT')
                for kind,raw in [('block',c.block),('commit',c.commit)]:put(dest/f'{kind}-{height}.json',raw)
                block = json.loads(c.block,object_pairs_hook=base.pairs)
                header = block.get('result',block)['block']['header']
                if header['next_validators_hash'] != header['validators_hash']:
                    query = urllib.request.Request(f"http://{node['engine_rpc']}/validators?height={height+1}&per_page=100")
                    with self.lab.OPENER.open(query,timeout=30) as response: raw=response.read(base.MAX_FILE+1)
                    need(0<len(raw)<=base.MAX_FILE,'VALIDATOR_EXPORT_BOUND')
                    put(dest/f'validators-{height+1}.json',raw)
        return through-1,self.history/self.labels['A']['operator_id']

    def assemble(self,label,request):
        height,blocks = self.prefix()
        self.serial += 1
        source,target = ROOT/f'assemble-{self.serial}-input.json',ROOT/f'assemble-{self.serial}-output.json'
        save(source,request)
        call(label+'-'+str(self.serial),[self.run.binary('generator'),'__p5_assemble',self.run.path,blocks,height,source,target],self.remaining(1800),self.captures)
        return private_read(target)

    def fixture(self,stage,prior=None,label=None):
        height,blocks = self.prefix()
        stem=stage+('-'+label if label else '')
        source,target = ROOT/f'{stem}-input.json',ROOT/f'{stem}-fixture.json'
        request = {'schema':'cec-dpos-s05-p5-fixture-v1','root':str(ROOT),'height':height,'blocks_directory':str(blocks)}
        if prior is not None:request['prior_fixture']=str(prior)
        if label is not None:request['label']=label
        save(source,request)
        call(stem,[self.run.binary('wallet'),'dpos-genesis',stage,source,target],self.remaining(1800),self.captures)
        return read(target)

    def upload(self,node,record,raw):
        digest = hashlib.sha256(raw).hexdigest()
        for offset in range(0,len(raw),65536):
            result = self.control(node,'upload',record=record,sha256_hex=digest,total_bytes=len(raw),offset=offset,chunk_b64=b64(raw[offset:offset+65536]))
            need(result['received_bytes']==min(offset+65536,len(raw)),'EXACT_CHUNK_INSTALL')
        return digest

    def restart_original(self,node):
        with self.run.lock():
            processes = self.run.processes()
            engine = self.run.latest(processes,node['operator_id'],'engine')
            before = self.run.native_preflight(node)
            for kind in ('engine','node'):
                record=self.run.latest(processes,node['operator_id'],kind)
                need(record is not None and self.run.check_process(record),'OWNED_RESTART_PROCESS')
                self.run.terminate(record);self.run.save_processes(processes)
            self.run.guard_stopped(engine);self.run.save_processes(processes)
            after = self.run.native_preflight(node)
            need(before['key_sha256']==after['key_sha256'],'ORIGINAL_KEY_RETAINED')
        # start() reuses all other owned live handles and restarts only this member.
        self.record('original-low-power-restart',self.run.start())
        return before

    def handover(self,restart=False):
        self.handovers += 1;need(self.handovers<=8,'EXISTING_EIGHT_HANDOVER_BOUND')
        before = {label:self.control(node,'status') for label,node in self.labels.items()}
        need(any(not s['financial_ready'] for s in before.values()),'HANDOVER_REQUIRED')
        # Withhold D report while a genuine reward-bearing block advances.
        reports = [self.control(self.labels[label],'seal')['report_b64'] for label in ('A','B','C')]
        _,heights = self.health();start=min(heights)
        self.wait(lambda status,heights:min(heights)>start,'CONSENSUS_DURING_WITHHELD_REPORT')
        paused={label:self.control(node,'status') for label,node in self.labels.items()}
        need(all(not s['financial_ready'] for s in paused.values()),'ALL_FINANCIAL_SIGNATURES_CLOSED')
        self.record('withheld-report-native-progress',{'before_height':start,'after_heights':self.health()[1],'financial':paused})
        if hasattr(self,'conflict'):
            self.control(self.labels['B'],'vote',phase='reserve',payment_b64=self.conflict['candidate_b64'],reservation_b64=None,continuation=False,refusal={'NOT_READY'})
        reports.append(self.control(self.labels['D'],'seal')['report_b64'])
        manifest=self.assemble('manifest',{'operation':'manifest','reports_hex':[unb64(r).hex() for r in reports]})
        self.last_manifest=manifest
        raw=bytes.fromhex(manifest['manifest_hex']);acks=[]
        for label,node in self.labels.items():
            digest=self.upload(node,'manifest',raw)
            ack=self.control(node,'install',sha256_hex=digest)['ack_b64']
            if restart and label=='D':
                self.restart_original(node)
                digest=self.upload(node,'manifest',raw)
                retry=self.control(node,'install',sha256_hex=digest)['ack_b64']
                need(retry==ack,'EXACT_RETAINED_INSTALL_ACK_RETRY')
                self.record('withheld-ack-retry',{'ack_b64':ack,'retry_b64':retry,'identical':True})
            acks.append(ack)
        completion=self.assemble('completion',{'operation':'completion','manifest_hex':manifest['manifest_hex'],'acks_hex':[unb64(a).hex() for a in acks]})
        for node in self.nodes.values():
            digest=self.upload(node,'completion',bytes.fromhex(completion['completion_hex']))
            self.control(node,'release',sha256_hex=digest)
        after={label:self.control(node,'status') for label,node in self.labels.items()}
        self.record('handover-completed',{'before':before,'after':after,'manifest_root':manifest['root_hex'],'completion_root':completion['root_hex']})
        return all(s['financial_ready'] for s in after.values())

    def ready(self):
        for _ in range(8):
            states=[self.control(n,'status') for n in self.nodes.values()]
            if all(s['financial_ready'] for s in states):return
            self.handover()
        raise ValueError('HANDOVER_DID_NOT_REACH_CURRENT_AUTHORITY')

    def certificate(self,row,phase,reserve=None,continuation=False,only=None):
        self.ready()
        nodes=[self.labels[only]] if only else list(self.nodes.values())
        status=self.control(nodes[0],'status')
        authority_height=tag_height(status['effective_authority_hex'])
        votes=[self.control(n,'vote',phase=phase,payment_b64=row['candidate_b64'],reservation_b64=reserve,continuation=continuation)['vote_b64'] for n in nodes]
        assembled=self.assemble(phase+'-certificate',{'operation':'certificate','authority_height':authority_height,
            'phase':phase,'tx_id_hex':row['transaction_hex'],'votes_hex':[unb64(v).hex() for v in votes]})
        return b64(bytes.fromhex(assembled['certificate_hex']))

    def deliver_receipt(self,row,receipt_b64):
        # NOT_READY is an explicit refusal at the consensus boundary. Retain
        # exactly these receipt bytes, reconcile actual effects, and retry only
        # this data delivery within one shared original control allowance.
        deadline=time.monotonic()+self.remaining(BUDGETS['control_seconds'])
        payload_sha256=hashlib.sha256(unb64(receipt_b64)).hexdigest()
        while time.monotonic()<deadline:
            status,_=self.health()
            target=next(n for n in status['nodes'] if n['operator_id']==self.labels['B']['operator_id'])
            if not target['health']['consensus_ready']:
                time.sleep(1);continue
            seconds=min(self.remaining(BUDGETS['control_seconds']),deadline-time.monotonic())
            need(seconds>0,'FINITE_EXACT_RECEIPT_DELIVERY_EXPIRED')
            response=self.control(self.labels['B'],'learn_receipt',receipt_b64=receipt_b64,
                _receipt_not_ready=True,_timeout=seconds)
            if response.get('code')!='NOT_READY':
                need(response.get('tx_id_hex')==row['transaction_hex'],'EXACT_RECEIPT_TRANSACTION')
                return response
            effects={}
            for node in self.nodes.values():
                seconds=min(self.remaining(30),deadline-time.monotonic())
                need(seconds>0,'FINITE_EXACT_RECEIPT_DELIVERY_EXPIRED')
                effects[node['operator_id']]=self.run.public_request(node['api_address'],
                    {'operation':'get_payment_status','tx_id_hex':row['transaction_hex']},timeout=seconds)
            self.record('receipt-not-ready-reconciliation',{'transaction':row['transaction_hex'],
                'receipt_sha256':payload_sha256,'per_node_status':effects})
            if all(effect.get('status')=='CHECKPOINTED' for effect in effects.values()):
                return {'tx_id_hex':row['transaction_hex'],'status':'CHECKPOINTED'}
            time.sleep(1)
        raise ValueError('FINITE_EXACT_RECEIPT_DELIVERY_EXPIRED')

    def submit(self,row,reserve=None,continuation=False):
        if reserve is None:reserve=self.certificate(row,'reserve')
        publish=self.certificate(row,'publish',reserve,continuation,only='B' if continuation else None)
        result=self.assemble('receipt',{'operation':'receipt','candidate_hex':unb64(row['candidate_b64']).hex(),
            'reserve_hex':unb64(reserve).hex(),'publish_hex':unb64(publish).hex()})
        self.deliver_receipt(row,b64(bytes.fromhex(result['receipt_hex'])))
        self.wait(lambda status,heights:self.run.public_request(self.labels['B']['api_address'],
            {'operation':'get_payment_status','tx_id_hex':row['transaction_hex']},timeout=30).get('status')=='CHECKPOINTED','NATIVE_PAYMENT_INCLUSION')
        checkpoint = self.run.public_request(self.labels['B']['api_address'],
            {'operation':'get_payment_status','tx_id_hex':row['transaction_hex']},timeout=30)['checkpoint_height']
        need(type(checkpoint) is int and 1 <= checkpoint < BUDGETS['max_height'],'NATIVE_INCLUSION_HEIGHT')
        # The next owner fixture authenticates F=min(native heights)-1. Its
        # signed prefix must include this effect, rather than its predecessor.
        self.wait(lambda status,heights:min(heights)>=checkpoint+1,'SIGNED_DEPENDENCY_COVERAGE')
        return result


def accounting(summary, initial, payment_rows):
    f=summary['height'];s=summary['staking'];subsidy=f*4_000_000
    need(summary['native_supply']['eligible_rewards']==f and int(summary['native_supply']['future_issued'])==subsidy
         and int(summary['issued_atomic'])==200_000_000_000_000+subsidy and int(summary['native_supply']['burned'])==0,'ONCE_ONLY_NATIVE_ISSUANCE')
    # Collected fees are the unallocated balance; staking consumed T's fee once.
    need(int(summary['collected_fees_atomic'])==0 and int(summary['outstanding_fee_holdings_atomic'])==0
         and int(s['funded_fee_atoms'])==7 and int(s['funded_subsidy_atoms'])==subsidy
         and int(s['funded_rewards_quanta'])==(subsidy+7)*4096,'EXACT_SUBSIDY_AND_FEE_SOURCE')
    need(summary['genesis_partition']=={k:str(v) for k,v in dict(liquid=151_000_000_000_000,bonded=4_000_000_000_000,
        locked=45_000_000_000_000,issued=200_000_000_000_000,future_unissued=800_000_000_000_000).items()},'EXACT_NATIVE_GENESIS_PARTITION')
    need(s['evidence_complete'] is True and len(s['pools'])==4,'COMPLETE_ALL_POOL_ACCOUNTING')
    need(sum(int(p['cumulative_gross_atoms']) for p in s['pools'])==subsidy+7,'NO_DUPLICATED_POOL_SOURCES')
    retained_pool_quanta=0
    for p in s['pools']:
        gross=int(p['cumulative_gross_atoms'])*4096
        commission,carry=divmod(gross*p['commission_rate'],1_000_000)
        need(commission==int(p['cumulative_commission_quanta']) and carry==p['commission_rate_carry'],'POOL_COMMISSION_AND_CARRY')
        assets=sum(int(p[k]) for k in ('backing_quanta','commission_reserve_quanta','held_reserve_quanta','paid_native_quanta'))
        retained_pool_quanta+=assets
        need(assets==initial[p['pool_id_hex']]*4096+gross,'POOL_EXIT_RESERVE_AND_BACKING_CONSERVATION')
        need(int(p['operator_units'])+int(p['delegator_units'])==int(p['supply_units']) and int(p['commission_units'])<=int(p['operator_units']),'POOL_SHARE_OWNERSHIP')
        # All three delegation entitlements were adopted and exited; the four
        # original operator entitlements and commission credits stay unconverted.
        self_bond=400_000_000_000 if p['commission_rate']==250_000 else 40_000_000_000
        need(int(p['operator_units'])-int(p['commission_units'])==self_bond*4096
             and int(p['delegator_units'])==0,'CONVERTED_AND_UNCONVERTED_OWNERSHIP')
        need(p['commission_materialized_units']==p['commission_materialized_reserve_quanta']==0,'NO_COMMISSION_MATERIALIZATION')
    need(retained_pool_quanta%4096==0
         and (151_000_000_000_000-7)+45_000_000_000_000+retained_pool_quanta//4096==int(summary['issued_atomic']),
         'GLOBAL_LIQUID_LOCKED_AND_POOL_CONSERVATION')
    records=s['funding_records'];need(len(records)==f,'ALL_NATIVE_FUNDING_RECORDS')
    for record in records:
        powers={p['pool_id_hex']:p['power'] for p in record['effective']};total=sum(powers.values())
        funded=record['reward_atoms']+record['fee_atoms'];quotas={key:divmod(funded*power,total) for key,power in powers.items()}
        expected={key:q for key,(q,_) in quotas.items()}
        for key in sorted(quotas,key=lambda key:(-quotas[key][1],bytes.fromhex(key)))[:funded-sum(expected.values())]:expected[key]+=1
        need({a['pool_id_hex']:a['allocation_atoms'] for a in record['allocations']}==expected,'PER_BLOCK_EFFECTIVE_POWER_ALLOCATION')
    t,u=payment_rows['T'],payment_rows['U']
    need(t['input_amount_atomic']==u['input_amount_atomic']==1000 and t['output_amounts_atomic']==u['output_amounts_atomic']==[100,893],'EXACT_T_AND_U_FIXTURE_AMOUNTS')
    monetary=summary['monetary_records'];settled=[r for r in monetary if r['transaction']==t['transaction_hex']]
    need(len(settled)==1 and not any(r['transaction']==u['transaction_hex'] for r in monetary),'T_ONCE_U_NEVER')
    need(settled[0]['fee']==7 and len(settled[0]['nullifiers'])==1 and len(settled[0]['outputs'])==2,'T_EXACT_EFFECT_SHAPE')
    need(len(monetary)==7 and sum(r['fee'] for r in monetary)==7,'SIX_ZERO_FEE_CLAIMS_AND_ONE_PAYMENT')
    need(summary['nullifiers_hex'].count(settled[0]['nullifiers'][0])==1,'T_ORIGINAL_INPUT_SPENT_ONCE')
    need(all(summary['commitments_hex'].count(cm)==1 for cm in settled[0]['outputs']),'T_OUTPUTS_CREATED_ONCE')
    return {'status':'PASS','height':f,'subsidy_atoms':str(subsidy),'fees_atoms':'7','operations':7,'pool_count':4}


def execute(args,lab,before,store,build):
    review=read(args.review)
    need(all(review.get(key)==before[key] for key in ('source_revision','artifact_build','controller_sha256','normalized_template_sha256'))
         and review.get('focused_checks')==review.get('independent_review')=='PASS','EXACT_REVIEWED_STARTUP_REQUIRED')
    deadline=time.monotonic()+BUDGETS['controller_seconds']
    ROOT.parent.mkdir(mode=0o700,parents=True,exist_ok=True);ROOT.mkdir(mode=0o700)
    captures=ROOT/'captures';captures.mkdir(mode=0o700)
    save(ROOT/'preflight.json',before)
    save(ROOT/'identity-input.json',{'schema':'cec-dpos-s05-p5-identity-v1','root':str(ROOT)})
    run=None
    try:
        call('identities',[store.object(build['roles']['wallet']['sha256']),'dpos-genesis','identity',ROOT/'identity-input.json',ROOT/'identities.json'],300,captures)
        save(ROOT/'plan.json',plan(before['profile'],read(ROOT/'identities.json')))
        call('initialize',[sys.executable,'-B',CHECKOUT/'scripts/cec-lab','init','--artifact-build',before['artifact_build'],
            '--engine-guard-candidate',args.engine_guard_candidate,'--input',ROOT/'plan.json','--run',ROOT/'native'],1800,captures)
        run=lab.Run(ROOT/'native');run.enforce_workload_envelope()
        save(ROOT/'first-start.json',run.start())
        journey=Journey(run,lab,deadline)
        states={label:journey.control(node,'status') for label,node in journey.labels.items()}
        need(all(s['financial_ready'] and s['reserved_journal_bytes']<s['max_journal_bytes'] for s in states.values()),'PREFLIGHT_CLOSURE_JOURNAL_CREDIT')
        journey.wait(lambda status,heights:min(heights)>=3,'INITIAL_NATIVE_PREFIX')
        payment_fixture=journey.fixture('payments')
        payments={r['label']:r for r in payment_fixture['candidates']};t,u=payments['T'],payments['U'];journey.conflict=u
        valid_u=run.public_request(journey.labels['B']['api_address'],{'operation':'dry_run','payment_b64':u['candidate_b64']},timeout=120)
        need(valid_u.get('status')=='VALID_NOT_RESERVED' and valid_u.get('tx_id_hex')==u['transaction_hex'],'U_INDEPENDENT_NATIVE_VALIDITY')
        journey.record('U-independently-valid-before-transfer',valid_u)
        unaware=journey.control(journey.labels['B'],'candidate_status',tx_id_hex=t['transaction_hex'])
        need(not unaware['payment_known'] and not unaware['fact_known'] and unaware['restriction_count']==0,'B_INITIALLY_UNAWARE_OF_T')
        old_reserve=journey.certificate(t,'reserve',only='A')
        save(ROOT/'original-reserve.json',{'candidate_sha256':hashlib.sha256(unb64(t['candidate_b64'])).hexdigest(),'reserve_b64':old_reserve})
        unaware=journey.control(journey.labels['B'],'candidate_status',tx_id_hex=t['transaction_hex'])
        need(not unaware['payment_known'] and not unaware['fact_known'] and unaware['restriction_count']==0,'A_ONLY_OLD_RESERVATION')
        for label in ('A','C','D'):
            adopt=journey.fixture('adopt',label=label)
            journey.submit(adopt['candidates'][0])
            request=journey.fixture('request',prior=ROOT/f'adopt-{label}-fixture.json',label=label)
            journey.submit(request['candidates'][0])
        # Wait for actual native authority advancement; no controller weights or H setter.
        journey.wait(lambda status,heights:not journey.control(journey.labels['B'],'status')['financial_ready'],'ACTUAL_NATIVE_HANDOVER')
        journey.handover(restart=True)
        journey.ready()
        manifest=journey.last_manifest
        b_key=journey.labels['B']['cec_public_key_hex']
        powers={m['cec_key_hex']:m['power'] for m in manifest['target_members']}
        need(powers[b_key]*3>sum(powers.values())*2 and all(p>0 for p in powers.values()),'ACTUAL_B_SUFFICIENT_POSITIVE_TARGET')
        imported=journey.control(journey.labels['B'],'candidate_status',tx_id_hex=t['transaction_hex'])
        need(imported['payment_known'] and imported['fact_known'] and imported['restriction_count']>0,'T_RESTRICTION_IMPORTED_TO_B')
        before_conflict=journey.control(journey.labels['B'],'candidate_status',tx_id_hex=t['transaction_hex'])
        journey.control(journey.labels['B'],'vote',phase='reserve',payment_b64=u['candidate_b64'],reservation_b64=None,continuation=False,
            refusal={'RESERVATION_CONFLICT','CERTIFIED_CONFLICT'})
        after_conflict=journey.control(journey.labels['B'],'candidate_status',tx_id_hex=t['transaction_hex'])
        need(before_conflict==after_conflict,'TRANSFERRED_T_RESTRICTION_UNCHANGED_AFTER_U')
        receipt=journey.submit(t,reserve=old_reserve,continuation=True)
        need(hashlib.sha256(unb64(t['candidate_b64'])).hexdigest()==read(ROOT/'original-reserve.json')['candidate_sha256'],'EXACT_ORIGINAL_T_CANDIDATE')
        # Current-state exact receipt retry retains T; it cannot create new effects.
        journey.deliver_receipt(t,b64(bytes.fromhex(receipt['receipt_hex'])))
        status,_=journey.health();settled_height=run.public_request(journey.labels['B']['api_address'],
            {'operation':'get_payment_status','tx_id_hex':t['transaction_hex']},timeout=30)['checkpoint_height']
        journey.wait(lambda status,heights:min(heights)>=settled_height+2,'GENUINE_SIGNED_FOLLOW_ON')
        f,blocks=journey.prefix(all_nodes=True)
        observed={}
        for node in journey.nodes.values():
            checkpoint=run.public_request(node['api_address'],{'operation':'get_checkpoint','height':f},timeout=30)
            observed[node['operator_id']]={'height':checkpoint.height,'state_hash_hex':checkpoint.replay.state_hash.hex(),
                'root_hex':checkpoint.replay.root.hex(),'tree_size':checkpoint.replay.tree_size,'native_tip_hex':checkpoint.replay.engine_block_hash.hex()}
        save(ROOT/'common-live-checkpoints.json',observed)
        save(ROOT/'final-live-health.json',journey.health()[0])
        save(ROOT/'final-stop.json',run.stop())
        terminal={n['operator_id']:run.native_preflight(n) for n in run.manifest['validators']}
        save(ROOT/'terminal-stopped-signers.json',terminal)
        summaries=[]
        for node in run.manifest['validators']:
            result=call('final-replay-'+node['operator_id'],[run.binary('generator'),'__replay',run.path,
                journey.history/node['operator_id'],f],journey.remaining(1800),captures)
            need(result['signed_state_checkpoint']['signed_follow_on_height']==f+1,'SIGNED_F_PLUS_ONE')
            need(all(result[key]==expected for key,expected in observed[node['operator_id']].items()),'LIVE_AND_REPLAY_COMMON_STATE')
            summaries.append(result)
        comparable=lambda summary:{k:v for k,v in summary.items() if k!='signed_state_checkpoint'}
        need(all(comparable(s)==comparable(summaries[0]) for s in summaries),'ALL_FOUR_COMMON_LEDGER_REPLAY')
        anchor_keys=('height','state_hash_hex','signed_follow_on_height','signed_follow_on_block_hash_hex')
        need(all(all(s['signed_state_checkpoint'][k]==summaries[0]['signed_state_checkpoint'][k] for k in anchor_keys) for s in summaries),'ALL_FOUR_SIGNED_FOLLOW_ON_IDENTITY')
        generated=read(run.path/'generated-public.json');initial={p['pool_id_hex']:p['initial_power'] for p in generated['native_genesis_pools']}
        reconciled=accounting(summaries[0],initial,payments)
        # A native reward while paused is now authenticated through the common replay.
        withheld=[read(path) for path in ROOT.glob('*-withheld-report-native-progress.json')]
        records={r['height']:r for r in summaries[0]['staking']['funding_records']}
        need(any(any(start<height<=min(item['after_heights']) and records[height]['reward_atoms']==4_000_000 for height in records)
                     for item in withheld for start in [item['before_height']]),'SIGNED_REWARD_DURING_FINANCIAL_PAUSE')
        outcome={'schema':'cec-dpos-s05-p5-result-v1','status':'PASS','accounting':reconciled,'checkpoint_height':f,
            'per_node_replays':summaries,'actual_terminal_native_signing_heights':{name:v['height'] for name,v in terminal.items()},
            'handovers':journey.handovers,'T_transaction':t['transaction_hex'],'U_transaction':u['transaction_hex'],
            'stopped':run.status()}
        need(all(not any(n['processes'].values()) for n in outcome['stopped']['nodes']),'ALL_OWNED_PROCESSES_STOPPED')
        save(ROOT/'result.json',outcome)
        return {'status':'PASS','root':str(ROOT),'authenticated_checkpoint':f}
    finally:
        if run is not None:save(ROOT/'cleanup.json',run.stop())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('preflight','run'))
    parser.add_argument('--artifact-build',required=True)
    parser.add_argument('--engine-guard-candidate',type=Path,required=True)
    parser.add_argument('--review',type=Path)
    args=parser.parse_args()
    def interrupted(signum,frame):raise InterruptedError('OWNED_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);os.umask(0o077)
    os.environ['CEC_LAB_REPOSITORY']=str(CHECKOUT)
    lab=base.module('p5_lab',CHECKOUT/'scripts/cec-lab');artifacts=base.module('p5_artifacts',CHECKOUT/'scripts/cec_artifacts.py')
    before,store,build=preflight(args,lab,artifacts)
    if args.command=='preflight':result=before
    else:
        need(args.review is not None,'REVIEW_RECORD_REQUIRED')
        result=execute(args,lab,before,store,build)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
