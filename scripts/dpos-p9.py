#!/usr/bin/env python3
"""One fresh protected Reserve capture and delayed original-owner realization."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import importlib.machinery
import importlib.util

CHECKOUT=Path(__file__).resolve().parents[1]
ROOT=CHECKOUT/'.local/CEC-DPoS/S05-P9/run-01'

def module(name,path):
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;loader.exec_module(value)
    return value

shared=module('p9_original_owner_transport',CHECKOUT/'scripts/dpos-p7.py')
base=shared.base
need,read,save,put=shared.need,shared.read,shared.save,shared.put
BUDGETS={**shared.BUDGETS,'funding_warmup_height':16}
MAX_CAPTURES=3


def binding(profile,identities,workers):
    return dict(capacity_id_hex=profile['dpos_i5_local_profile_hex'],
        owners=[dict(owner='o',owner_key_hex=identities['owners']['operator'],
            owner_root=str(ROOT/'w/operator'),endpoint_root=str(ROOT/'p'))],
        workers={role:{**workers[role],'abi':abi} for role,abi in shared.ABIS.items()})


def plan(profile,identities,workers):
    value=base.plan(profile,identities)
    value['dpos_p9']=value.pop('dpos_p3')
    value['dpos_p9'].update(local_profile_hex=profile['dpos_p9_local_profile_hex'],
        protocol_minimum=1,trust_seconds=3000,evidence_seconds=3600,unbonding_seconds=4200)
    value['local']['checkpoint_interval_ms']=BUDGETS['checkpoint_interval_ms']
    value['dpos_p9_binding']=binding(profile,identities,workers)
    return value


def preflight(args,lab,artifacts):
    need(CHECKOUT==Path('/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source'),'EXACT_P9_CHECKOUT')
    continuing=args.command in ('continue-initialized','preflight-initialized')
    prepared_run=None;original=None
    if continuing:
        need(ROOT.is_dir() and (ROOT/'native/manifest.json').is_file()
            and (ROOT/'native/initialization-correction.json').is_file(),'EXACT_REVIEWED_PARTIAL_INITIALIZATION_REQUIRED')
        need(not any((ROOT/name).exists() for name in ('runtime.json','first-start.json','clock','provider-plan')),
            'PARTIAL_INITIALIZATION_ONLY_NO_RETAINED_RUN_RESTART')
        original=read(ROOT/'preflight.json')
        need(args.artifact_build==original['artifact_build'] and args.worker_build==original['worker_build'],
            'PRESERVE_ORIGINAL_ROLE_SELECTIONS')
        prepared_run=lab.Run(ROOT/'native')
    else:
        need(not ROOT.exists(),'FRESH_FIXTURE_REQUIRED_NO_AUTOMATIC_RETRY')
    store=artifacts.Store(create=False)
    build_id,build=store.select(args.artifact_build);worker_id,worker_build=store.select(args.worker_build)
    need(set(build['roles'])==shared.RUNTIME_ROLES and set(worker_build['roles'])==set(shared.ABIS),'EXACT_PINNED_ROLE_SETS')
    shared.check_entrypoints(worker_build,shared.WORKER_ENTRYPOINTS)
    shared.check_entrypoints(build,dict(node='cec-node',wallet='cec-wallet',generator='cec-lab'))
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    for selected in (build,worker_build):
        need(selected['provenance']['source_revision']==(original['source_revision'] if continuing else revision)
            and selected['provenance']['source_dirty'] is False,'SOURCE_BOUND_CLEAN_ROLES')
    if continuing:
        subprocess.run(['git','merge-base','--is-ancestor',original['source_revision'],revision],cwd=CHECKOUT,check=True)
        delta=set(subprocess.check_output(['git','diff','--name-only',original['source_revision'],revision],cwd=CHECKOUT,text=True).splitlines())
        need(delta<={'scripts/cec-lab','scripts/dpos-p9.py','crates/cec-lab/tests/test_dpos_p9_plumbing.py'},
            'NO_MONETARY_OR_WORKER_CONTEXT_CHANGE')
        correction=read(ROOT/'native/initialization-correction.json')
        need(correction['corrected_build']['provenance']['source_revision']==revision,
            'EXACT_CORRECTED_INITIALIZER_SOURCE')
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT),'COMMITTED_SOURCE_REQUIRED')
    for role,path in [('driver',CHECKOUT/'scripts/cec-lab'),('artifact_helper',CHECKOUT/'scripts/cec_artifacts.py')]:
        need(lab.digest(path)==(prepared_run.binary_sha256(role) if continuing else build['roles'][role]['sha256']),
            'FROZEN_DRIVER_BINDING')
    _,guard=lab.reference_guard_candidate(args.engine_guard_candidate,dpos_p9=True)
    need(guard['binary_sha256']==build['roles']['engine_guard']['sha256'],'P9_GUARD_BUILD_BINDING')
    generator=Path(prepared_run.binary('generator')) if continuing else store.object(build['roles']['generator']['sha256'])
    generator_sha=prepared_run.binary_sha256('generator') if continuing else build['roles']['generator']['sha256']
    profile,_,_=lab.reference_profile_identity(generator,generator_sha)
    if continuing:
        need({k:v for k,v in profile.items() if k!='driver_sha256'}=={k:v for k,v in original['profile'].items() if k!='driver_sha256'},
            'PRESERVE_COMPLETE_ORIGINAL_COMPILED_MONETARY_CONTEXT')
    workers={role:dict(path=str(store.object(row['sha256'])),sha256_hex=row['sha256']) for role,row in worker_build['roles'].items()}
    probe=subprocess.run([workers['provider']['path']],stdin=subprocess.DEVNULL,capture_output=True,timeout=30,check=False,
        env={**os.environ,'RAYON_NUM_THREADS':'2','GOMAXPROCS':'2'})
    need(probe.returncode==1 and probe.stdout==b'' and probe.stderr==b'S17_MAILBOX_DRIVER FAIL 2\n','P9_CONCRETE_PROVIDER_ENTRYPOINT')
    identities=dict(owners={name:f'{i:064x}' for i,name in enumerate(('alice','bob','carol','dave','reserve','operator'),1)},
        admission_key_hex='d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    with tempfile.TemporaryDirectory(prefix='cec-p9-plan-') as temporary:
        path=Path(temporary)/'plan.json';raw=base.encoded(plan(profile,identities,workers));put(path,raw)
        normalized,_=lab.validated_local_plan(generator,generator_sha,path,raw)
    return dict(schema='cec-dpos-s05-p9-preflight-v1',status='PREFLIGHT_ONLY',source_revision=revision,
        artifact_build=build_id,worker_build=worker_id,controller_sha256=lab.digest(Path(__file__)),
        shared_journey_sha256=lab.digest(CHECKOUT/'scripts/dpos-p7.py'),
        normalized_template_sha256=hashlib.sha256(base.encoded(normalized)).hexdigest(),profile=profile,
        budgets=BUDGETS,capacity=lab.capacity_report(normalized),max_capture_commands=MAX_CAPTURES,
        native_started=False,continued_partial_initialization=continuing,
        initialization_correction_sha256=lab.digest(ROOT/'native/initialization-correction.json') if continuing else None),store,build,workers,prepared_run


class Journey(shared.Journey):
    root=ROOT
    budgets=BUDGETS
    profile='p9'
    max_operations=MAX_CAPTURES+1


def result_projection(row):
    # Different maintained diagnostic surfaces retain their existing schemas.
    # Compare every shared immutable economic field and realization marker.
    fields={'identity':'identity_hex','source':'source_hex','statement':'statement_hex',
        'pool':'pool_id_hex','block':'block_hex','origin':'origin_hex','amount':'amount_quanta'}
    common=('identity','source','statement','pool','predecessor','applied_height','applied_seconds',
        'applied_nanos','block','origin','origin_height','amount','realized_height')
    return {key:row[key] if key in row else row[fields[key]] for key in common}


def immutable_result(row):
    return {key:value for key,value in result_projection(row).items() if key!='realized_height'}


def reconcile(summary,initial,operations,owner):
    f=summary['height'];subsidy=f*4_000_000;s=summary['staking']
    need(int(summary['issued_atomic'])==200_000_000_000_000+subsidy and summary['native_supply']['eligible_rewards']==f
        and int(summary['native_supply']['future_issued'])==subsidy and int(summary['native_supply']['burned'])==0,'ACTUAL_NATIVE_ISSUANCE')
    need(int(summary['collected_fees_atomic'])==int(summary['outstanding_fee_holdings_atomic'])==0
        and int(s['funded_fee_atoms'])==0 and int(s['funded_subsidy_atoms'])==subsidy
        and int(s['funded_rewards_quanta'])==subsidy*4096,'ZERO_FEES_REAL_SUBSIDY')
    records=summary['monetary_records'];by_tx={row['transaction']:row for row in records}
    need(len(records)==len(operations) and set(by_tx)=={o['candidate']['transaction'] for o in operations},'EXACT_RETAINED_OPERATIONS')
    for operation in operations:
        row=by_tx[operation['candidate']['transaction']]
        need(row['fee']==0 and row['outputs']==[] and row['nullifiers']==[],'NO_NATIVE_PAYOUT_OR_SPEND')
        need(row['height']==operation['confirmed']['height'],'ACTUAL_SIGNED_INCLUSION')
    captures=[o for o in operations if o['candidate']['action']==11]
    realizations=[o for o in operations if o['candidate']['action']==12]
    positive=[o for o in captures if int(o['confirmed']['reserve_result']['amount'])>0]
    need(1<=len(captures)<=MAX_CAPTURES and len(positive)==len(realizations)==1,'ONE_POSITIVE_RESULT_REALIZED')
    capture=positive[0];realization=realizations[0];frozen=capture['confirmed']['reserve_result'];q=int(frozen['amount'])
    need(all(o['candidate']['outputs']==0 and o['candidate']['output_commitment'] is None for o in captures),'CAPTURE_ZERO_PRIVATE_OUTPUTS')
    need(len(s['claim_commitments_hex'])==len(owner['claims'])==1,'ONE_PRIVATE_CLAIM')
    cm=realization['candidate']['output_commitment'];claim=owner['claims'][0]
    need(cm in s['claim_commitments_hex'] and claim['claim']==cm and claim['class']==8 and claim['units']==q
        and claim['pool']==frozen['pool'] and claim['effective_height']==frozen['origin_height']
        and claim['exposures']==[dict(history=frozen['identity'],basis=q,accounted=0,paid=0,debt=0)],
        'ACTUAL_NONSPENDABLE_ORIGINAL_OWNER_OPENING')
    pooled=0;pool_reports=[];results=[]
    for pool in s['pools']:
        pid=pool['pool_id_hex'];gross=int(pool['cumulative_gross_atoms'])*4096
        commission,carry=divmod(gross*pool['commission_rate'],1_000_000)
        need(int(pool['cumulative_commission_quanta'])==commission and pool['commission_rate_carry']==carry,'POOL_COMMISSION_CARRY')
        assets=sum(int(pool[key]) for key in ('backing_quanta','commission_reserve_quanta','held_reserve_quanta','paid_native_quanta'))
        need(assets==initial[pid]*4096+gross and int(pool['paid_native_quanta'])==0,'EVERY_POOL_CONSERVATION');pooled+=assets
        need(int(pool['operator_units'])+int(pool['delegator_units'])==int(pool['supply_units']),'OPERATOR_ATTRIBUTION')
        need(pool['commission_materialized_units']==0,'NO_SHARE_CLAIMS')
        pending=int(pool['commission_pending_reserve_quanta']);materialized=int(pool['commission_materialized_reserve_quanta'])
        if pid==capture['candidate']['pool']:
            need(pending==0 and materialized==q and int(pool['held_reserve_quanta'])==q,'REALIZATION_REPRESENTS_HELD_ONCE')
        else:need(pending==materialized==int(pool['held_reserve_quanta'])==0,'OTHER_POOLS_NO_HELD_RESULT')
        results.extend(result_projection(r) for r in pool['reserve_results']);pool_reports.append(pool)
    need(len(results)==len(captures),'EVERY_CAPTURE_RESULT_RETAINED')
    actual=[r for r in results if r['identity']==frozen['identity']];need(len(actual)==1,'EXACT_RESULT_ID')
    need(immutable_result(actual[0])==immutable_result(frozen) and actual[0]['realized_height']==realization['confirmed']['height'],'FROZEN_RESULT_REALIZED_ONCE')
    owner_result=[r for r in owner['reserve_results'] if r['identity']==frozen['identity']]
    need(len(owner_result)==1 and result_projection(owner_result[0])==actual[0] and owner_result[0]['transaction']==capture['candidate']['transaction']
        and owner_result[0]['plan']==capture['candidate']['plan'] and owner_result[0]['applied_height']==capture['confirmed']['height'],
        'ORIGINAL_OWNER_EXACT_AUTHENTICATED_RESULT')
    liquid=200_000_000_000_000-45_000_000_000_000-sum(initial.values())
    need(pooled%4096==0 and liquid+45_000_000_000_000+pooled//4096==int(summary['issued_atomic']),'GLOBAL_CONSERVATION')
    funding=s['funding_records'];need(len(funding)==f,'EVERY_REAL_BLOCK_FUNDED')
    for row in funding:
        powers={p['pool_id_hex']:p['power'] for p in row['effective']};total=sum(powers.values())
        need(row['reward_atoms']==4_000_000 and row['fee_atoms']==0,'UNCHANGED_REWARD')
        quotas={key:divmod(row['reward_atoms']*power,total) for key,power in powers.items()}
        wanted={key:quotient for key,(quotient,_) in quotas.items()}
        for key in sorted(quotas,key=lambda key:(-quotas[key][1],bytes.fromhex(key)))[:row['reward_atoms']-sum(wanted.values())]:wanted[key]+=1
        need({r['pool_id_hex']:r['allocation_atoms'] for r in row['allocations']}==wanted,'EVERY_BLOCK_EFFECTIVE_ALLOCATION')
    return dict(status='PASS',height=f,fees_atoms=0,payout_atoms=0,burn_atoms=0,subsidy_atoms=str(subsidy),
        issued_atoms=summary['issued_atomic'],liquid_atoms=liquid,locked_atoms=45_000_000_000_000,
        aggregate_pool_atoms=pooled//4096,captured_quanta=q,result=frozen,pools=pool_reports)


def reconcile_capture(before,after,capture):
    frozen=capture['confirmed']['reserve_result'];pool=frozen['pool'];h=frozen['applied_height'];q=int(frozen['amount'])
    need(before['height']==h-1 and after['height']==h,'ACTUAL_CAPTURE_BOUNDARIES')
    need(before['staking']['claim_commitments_hex']==after['staking']['claim_commitments_hex']==[],
        'CAPTURE_APPENDS_NO_PRIVATE_CLAIM')
    pre=next(p for p in before['staking']['pools'] if p['pool_id_hex']==pool)
    post=next(p for p in after['staking']['pools'] if p['pool_id_hex']==pool)
    funding=next(r for r in after['staking']['funding_records'] if r['height']==h)
    allocation=next(a for a in funding['allocations'] if a['pool_id_hex']==pool)
    need(q==int(pre['commission_reserve_quanta']) and int(post['held_reserve_quanta'])==int(pre['held_reserve_quanta'])+q
        and int(post['commission_pending_reserve_quanta'])==q,'ACTUAL_PRE_REWARD_RESERVE_TO_HELD')
    need(allocation['reserve_before_quanta']==0 and allocation['quote_backing_quanta']==int(pre['backing_quanta'])
        and allocation['quote_supply_units']==int(pre['supply_units']),'CAPTURE_CHANGES_NO_BACKING_OR_SHARES')
    gross=allocation['allocation_atoms']*4096;commission=allocation['commission_quanta'];cost=allocation['cost_quanta']
    need(int(post['backing_quanta'])==int(pre['backing_quanta'])+gross-commission+cost
        and int(post['commission_reserve_quanta'])==commission-cost
        and int(post['supply_units'])==int(pre['supply_units'])+allocation['minted_units'], 'ORDINARY_POST_CAPTURE_REWARDS')
    need(frozen['block']==after['native_tip_hex'] and frozen['applied_seconds']==after['staking']['seconds']
        and frozen['applied_nanos']==after['staking']['nanos'],'ACTUAL_SIGNED_RESULT_BLOCK_AND_TIME')
    actual=[r for r in post['reserve_results'] if r['identity_hex']==frozen['identity']]
    need(len(actual)==1 and immutable_result(actual[0])==immutable_result(frozen),'COMPLETE_IMMUTABLE_CAPTURE_RESULT')
    return dict(status='PASS',capture_height=h,pre_height=h-1,captured_quanta=q,pre_live_reserve=pre['commission_reserve_quanta'],
        held_before=pre['held_reserve_quanta'],held_after=post['held_reserve_quanta'],post_reward_live_reserve=post['commission_reserve_quanta'],
        actual_reward=allocation,block=frozen['block'],seconds=frozen['applied_seconds'],nanos=frozen['applied_nanos'])


def execute(args,lab,before,store,build,workers,prepared_run=None):
    review=read(args.review)
    need(all(review.get(key)==before[key] for key in ('source_revision','artifact_build','worker_build','controller_sha256',
        'shared_journey_sha256','normalized_template_sha256')) and review.get('focused_checks')==review.get('independent_review')
        ==review.get('reserve_arithmetic')=='PASS','EXACT_REVIEWED_PREFLIGHT')
    continuing=before['continued_partial_initialization']
    if continuing:
        origin=read(ROOT/'controller-origin.json')
        need(origin['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            and time.time()<origin['unix_deadline'] and time.monotonic()<origin['monotonic_deadline'],
            'ORIGINAL_CONTROLLER_DEADLINE_NO_RENEWAL')
        need(review.get('initialization_correction_sha256')==before['initialization_correction_sha256'],
            'EXACT_REVIEWED_INITIALIZATION_CONTINUATION')
        deadline=origin['monotonic_deadline']
        save(ROOT/'continuation-preflight.json',before)
    else:
        ROOT.parent.mkdir(parents=True,exist_ok=True,mode=0o700);ROOT.mkdir(mode=0o700);(ROOT/'captures').mkdir(mode=0o700)
        save(ROOT/'preflight.json',before)
        started=time.monotonic();wall_started=time.time();deadline=started+BUDGETS['controller_seconds']
        save(ROOT/'controller-origin.json',dict(monotonic_started=started,monotonic_deadline=deadline,
            unix_started=wall_started,unix_deadline=wall_started+BUDGETS['controller_seconds'],
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    run=journey=None
    try:
        if not continuing:
            save(ROOT/'identity-input.json',dict(schema='cec-dpos-s05-p9-identity-v1',root=str(ROOT)))
            base.call('identities',[store.object(build['roles']['wallet']['sha256']),'dpos-genesis','identity',ROOT/'identity-input.json',ROOT/'identities.json'],300,ROOT/'captures')
            save(ROOT/'plan.json',plan(before['profile'],read(ROOT/'identities.json'),workers))
            base.call('initialize',[sys.executable,'-B',CHECKOUT/'scripts/cec-lab','init','--artifact-build',before['artifact_build'],
                '--engine-guard-candidate',args.engine_guard_candidate,'--input',ROOT/'plan.json','--run',ROOT/'native'],1800,ROOT/'captures')
        run=prepared_run or lab.Run(ROOT/'native');roles={**workers,**{role:dict(path=run.binary(role),sha256_hex=run.binary_sha256(role)) for role in ('wallet','helper')}}
        save(ROOT/'runtime.json',dict(schema='cec-dpos-s05-p9-runtime-v1',native_directory=str(run.path),roles=roles))
        journey=Journey(lab,run,roles,deadline);journey.clock()
        save(ROOT/'first-start.json',run.start());journey.native_live=True
        journey.wait(lambda:min(journey.health()[1])>=2,'INITIAL_SIGNED_HISTORY',300)
        journey.prefix();save(ROOT/'setup-native-stop.json',run.stop());journey.native_live=False
        journey.phase('create',height=1);journey.capacity_preflight();journey.providers();journey.phase('protect',height=1)
        pools=read(run.path/'generated-public.json')['native_genesis_pools']
        selected=[p for p in pools if p['commission']==333333];need(len(selected)==1,'ONE_SELECTED_RESERVE_OWNER')
        pool=selected[0]['pool_id_hex'];need(selected[0]['financial_owner_hex']==read(ROOT/'identities.json')['owners']['operator'],'ACTUAL_FINANCIAL_OWNER')
        save(ROOT/'owner-ready-start.json',run.start());journey.native_live=True;journey.ready()
        journey.wait(lambda:min(journey.health()[1])>=BUDGETS['funding_warmup_height'],
            'ORDINARY_REWARD_FUNDING_WINDOW',300)
        operations=[]
        def settle(label,plan_id,candidate):
            submitted=journey.phase(command=dict(op='submit',plan=plan_id))
            need(shared.exact_candidate(submitted,plan_id)==candidate,'EXACT_ORIGINAL_CANDIDATE_RELEASE')
            tx=candidate['transaction']
            def statuses():return [run.public_request(n['api_address'],dict(operation='get_payment_status',tx_id_hex=tx),timeout=30) for n in journey.nodes]
            journey.wait(lambda:all(r.get('status')=='CHECKPOINTED' for r in statuses()),label+'_INCLUSION')
            heights=[r['checkpoint_height'] for r in statuses()];need(len(set(heights))==1,'ALL_FOUR_INCLUSION')
            journey.wait(lambda:min(journey.health()[1])>=heights[0]+1,label+'_SIGNED_FOLLOW_ON')
            confirmed=journey.phase(command=dict(op='confirm',plan=plan_id));duplicate=journey.phase(command=dict(op='confirm',plan=plan_id))
            need(confirmed['claims']==duplicate['claims'] and confirmed['result']==duplicate['result']
                and confirmed['reserve_results']==duplicate['reserve_results'],'IDEMPOTENT_CONFIRMATION')
            result=dict(candidate=candidate,submitted=submitted['result'],confirmed=confirmed['result'],
                inclusion_heights=heights,duplicate_confirm_no_credit=True,protected_selection=confirmed['protected_selection'])
            terminal=journey.phase('terminal',command=dict(op='submit',plan=plan_id))
            need(terminal['result']['consumed_submit_refused'],'CONSUMED_RESUBMISSION_REFUSED')
            result['terminal_duplicate']=terminal['result'];operations.append(result)
            return result,confirmed
        for attempt in range(MAX_CAPTURES):
            h,_=journey.prefix();prepared=journey.phase(command=dict(op='capture_reserve',fee=0,pool=pool),height=h)
            h=prepared['height'];prepared_tip=min(journey.health()[1])
            plan_id=prepared['result']['plan'];proved=journey.phase(command=dict(op='prove',plan=plan_id));candidate=shared.exact_candidate(proved,plan_id)
            need(candidate['action']==11 and candidate['outputs']==0 and candidate['output_commitment'] is None,'GENUINE_NO_OUTPUT_CAPTURE')
            journey.record('protected-capture-request',dict(attempt=attempt+1,prepared_height=h,preparation_completed_native_tip=prepared_tip,candidate=candidate,
                protected_selection=proved['protected_selection'],private_generation=proved['private_generation']))
            journey.wait(lambda:min(journey.health()[1])>=prepared_tip+2,'INTERVENING_ORDINARY_REWARDS')
            capture,pending=settle('CAPTURE_'+str(attempt+1),plan_id,candidate)
            frozen=capture['confirmed']['reserve_result'];q=int(frozen['amount'])
            capture['prepared_height']=h;capture['preparation_completed_native_tip']=prepared_tip
            need(capture['confirmed']['height']>prepared_tip,'ACTUAL_REWARD_AFTER_PREPARATION')
            if q>0:break
            need(frozen['outcome']=='EMPTY','ONLY_SIGNED_EMPTY_AUTHORIZES_NEXT_COMMAND')
        need(q>0,'THREE_EMPTY_RESULTS_POSITIVE_NATIVE_GATE_UNMET')
        closed_at,_=journey.prefix();journey.wait(lambda:min(journey.health()[1])>=closed_at+3,'PENDING_OWNER_CLOSED_REWARDS')
        reopened=journey.phase('reopen');retained=[r for r in reopened['reserve_results'] if r['identity']==frozen['identity']]
        need(len(retained)==1 and retained[0]==frozen and reopened['claims']==[],'SAME_ORIGINAL_PENDING_RESULT_REOPEN')
        journey.record('pending-original-owner-reopened',reopened)
        prepared=journey.phase(command=dict(op='realize_reserve',fee=0,result=frozen['identity']))
        realization_plan=prepared['result']['plan'];proved=journey.phase(command=dict(op='prove',plan=realization_plan));candidate=shared.exact_candidate(proved,realization_plan)
        need(candidate['action']==12 and candidate['outputs']==1 and candidate['source']==frozen['identity'],'GENUINE_FROZEN_RESULT_REALIZATION')
        journey.record('protected-realization-opening',dict(candidate=candidate,protected_selection=proved['protected_selection'],private_generation=proved['private_generation']))
        realization,confirmed=settle('REALIZATION',realization_plan,candidate)
        reopened=journey.phase('reopen');need(len(reopened['claims'])==1 and reopened['claims']==confirmed['claims'],'FINAL_ORIGINAL_CLAIM_REOPEN')
        journey.record('realized-original-owner-reopened',reopened)
        f,_=journey.prefix(all_nodes=True);observed={}
        for node in journey.nodes:
            checkpoint=run.public_request(node['api_address'],dict(operation='get_checkpoint',height=f),timeout=30)
            observed[node['operator_id']]=dict(height=checkpoint.height,state_hash_hex=checkpoint.replay.state_hash.hex(),
                root_hex=checkpoint.replay.root.hex(),tree_size=checkpoint.replay.tree_size,native_tip_hex=checkpoint.replay.engine_block_hash.hex())
        save(ROOT/'final-live-checkpoints.json',observed)
        journey.ready()
        final_financial={n['operator_id']:journey.control(n,'status') for n in journey.nodes}
        need(all(s['financial_ready'] and s['effective_authority_hex']==s['financial_authority_hex'] for s in final_financial.values()),
            'ALL_CURRENT_H01_BEFORE_STOP')
        save(ROOT/'final-live-financial-authorities.json',final_financial)
        save(ROOT/'final-native-stop.json',run.stop());journey.native_live=False
        terminal={n['operator_id']:run.native_preflight(n) for n in run.manifest['validators']};save(ROOT/'terminal-stopped-signers.json',terminal)
        owner=journey.phase('status',height=f);replays=[]
        for node in journey.nodes:
            value=journey.call('final-replay-'+node['operator_id'],[run.binary('generator'),'__replay',run.path,journey.working/node['operator_id'],f],1800)
            need(value['signed_state_checkpoint']['signed_follow_on_height']==f+1 and all(value[k]==v for k,v in observed[node['operator_id']].items()),'GENUINE_SIGNED_F_AND_F_PLUS_ONE')
            replays.append(value)
        comparable=lambda row:{k:v for k,v in row.items() if k!='signed_state_checkpoint'}
        need(all(comparable(v)==comparable(replays[0]) for v in replays),'FOUR_SIGNED_REPLAYS_AGREE')
        need(owner['height']==f and owner['state_hash']==replays[0]['state_hash_hex'] and owner['tree_root']==replays[0]['root_hex']
            and owner['tree_size']==replays[0]['tree_size'],'INDEPENDENT_OWNER_F_STATE')
        accounting=reconcile(replays[0],{p['pool_id_hex']:p['initial_power'] for p in pools},operations,owner)
        boundary=[]
        for height in (frozen['applied_height']-1,frozen['applied_height']):
            boundary.append(journey.call('capture-boundary-replay-'+str(height),[run.binary('generator'),'__replay',run.path,journey.working/journey.nodes[0]['operator_id'],height],1800))
        capture_accounting=reconcile_capture(boundary[0],boundary[1],capture)
        journey.record('capture-pre-and-post-reward-accounting',capture_accounting)
        stopped=journey.stop_children()
        result=dict(schema='cec-dpos-s05-p9-result-v1',status='PASS',accounting=accounting,capture_accounting=capture_accounting,F=f,F_plus_one=f+1,
            operations=operations,owner=owner,replays=replays,handovers=journey.handovers,final_live_financial_authorities=final_financial,
            stopped_signing_highwaters={k:v['height'] for k,v in terminal.items()},stopped_children=stopped,native_status=run.status())
        save(ROOT/'result.json',result)
        return dict(status='PASS',root=str(ROOT),captured_quanta=q,F=f,F_plus_one=f+1,fees_atoms=0,handovers=journey.handovers)
    finally:
        try:
            if run is not None:save(ROOT/'cleanup-native.json',run.stop())
        finally:
            if journey is not None:save(ROOT/'cleanup-children.json',journey.stop_children())


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=('preflight','run','preflight-initialized','continue-initialized'))
    parser.add_argument('--artifact-build',required=True);parser.add_argument('--worker-build',required=True)
    parser.add_argument('--engine-guard-candidate',type=Path,required=True);parser.add_argument('--review',type=Path)
    args=parser.parse_args();os.umask(0o077);os.environ['CEC_LAB_REPOSITORY']=str(CHECKOUT)
    def interrupted(signum,frame):raise InterruptedError('OWNED_P9_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted)
    lab=module('p9_lab',CHECKOUT/'scripts/cec-lab');artifacts=module('p9_artifacts',CHECKOUT/'scripts/cec_artifacts.py')
    before,store,build,workers,prepared_run=preflight(args,lab,artifacts)
    if args.command in ('preflight','preflight-initialized'):result=before
    else:
        need(args.review is not None,'P9_REVIEW_RECORD_REQUIRED');result=execute(args,lab,before,store,build,workers,prepared_run)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
