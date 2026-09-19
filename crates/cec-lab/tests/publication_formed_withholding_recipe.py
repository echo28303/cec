#!/usr/bin/env python3
"""Public recipe/seal tests; synthetic crypto, observations and child histories.

Only temporary create-only files and operational/controller leases are real.
No native daemon, former, signer, proof or network is exercised by this suite.
The positive case is structural admission, never a cryptographic qualification.
"""
import base64
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('f01_recipe_orchestration',
    ROOT/'crates/cec-lab/tests/publication_formed_withholding_orchestration.py')
O = importlib.util.module_from_spec(spec);spec.loader.exec_module(O)
F,S,H = O.F,O.S,O.H


def v3(old, run, directory):
    value = copy.deepcopy(old)
    value.pop('formation_job_sha256')
    value['schema'] = 'cec-formed-withholding-namespace-freeze-v3'
    value['formation_recipe'] = {'schema':'cec-formed-withholding-formation-recipe-v1',
        'run_path':str(run.path),'runtime_directory':str(directory),'selected_operators':list(F.ROLES[:3]),
        'seed_job_sha256':value['seed_sha256'],
        'observer':{'path':str(run.path/'bin/cec-engine-observer'),'sha256':F.FORMER_OBSERVER_SHA256,'bytes':128}}
    value['formation_recipe_sha256'] = F.sha(F.encoded(value['formation_recipe']))
    return value


@contextlib.contextmanager
def synthetic(*, arm=True, live=True, observations=True):
    with O.environment() as (run,old,d),contextlib.ExitStack() as stack:
        now = [S.now_ns()]
        stack.enter_context(mock.patch.object(S,'now_ns',side_effect=lambda:now[0]))
        stack.enter_context(mock.patch.object(F,'qualification_required'))
        stack.enter_context(mock.patch.object(S,'CALL_DEADLINE_NS',None))
        old['runtime_plan_sha256'] = S.PLAN['plan_sha256']
        genesis = b'{"public_synthetic_genesis":true}'
        old['genesis_sha256'] = F.sha(genesis);S.new_file(run.path/'engine-genesis.json',genesis)
        run.manifest.update(config_hash_hex=old['config_hash_hex'],profile_id_hex=old['profile_id_hex'],
            binaries={'helper':{'sha256':F.FORMER_OBSERVER_SHA256},'node':{'sha256':H(19)}})
        raw = F.encoded(run.manifest)
        (run.path/'manifest.json').chmod(0o600);(run.path/'manifest.json').write_bytes(raw)
        run.manifest_hash = old['manifest_sha256'] = F.sha(raw)
        source = {'ironwood-formed-withholding.py':old['controller_sha256'],
            'ironwood-native-namespace-smoke.py':old['runtime_sha256'],
            'cec-formed-withholding-client.py':old['client_sha256']}
        old['source_closure_sha256'] = F.sha(F.encoded(source))
        profile = {'profile_id_hex':old['profile_id_hex'],
            'artifact_sha256':{'Cargo.lock':H(20),'crypto-profile.json':H(21),'crypto-lock.json':H(22)}}
        S.PLAN['input'].update(manifest_sha256=run.manifest_hash,config_hash_hex=old['config_hash_hex'],
            engine_genesis_sha256=old['genesis_sha256'],source_sha256=source,profile_identity=profile)
        S.PLAN.update(input_sha256=H(23),work_deadline_ns=now[0]+1000*F.NS,stop_deadline_ns=now[0]+1010*F.NS,
            routes={'roster':[{'operator_id':r,'api':f'127.0.0.1:{12000+n}','abci':f'127.0.0.1:{13000+n}'}
                              for n,r in enumerate(F.ROLES)]})
        contract = S.RuntimeContract('formed-withholding',extra_sources={
            name:source[name] for name in S.RuntimeContract.FORMED_WITHHOLDING_SOURCES})
        stack.enter_context(mock.patch.object(S,'CONTRACT',contract))
        artifacts = d/'formed-artifacts';artifacts.mkdir(mode=0o700)
        seed_job = F.fixture_job('seed',run,artifacts,old)
        old['seed_sha256'] = F.sha(F.encoded(seed_job))
        freeze = v3(old,run,d)
        S.new_file(d/'formed-freeze.json',F.encoded(freeze))
        phases = stack.enter_context(F.FormedPhases(run.path));phases.create_marker(run)
        recipe = F.FormationRecipe(freeze,phases)
        stage = object.__new__(F.FixtureStages)
        stage.freeze=freeze;stage.phases=phases;stage.run=run;stage.held=phases.active
        stage.directory=artifacts;stage.failed=False;stage.used=set();stage.completed={};stage.seed=None
        stage.ops=SimpleNamespace(check=lambda _:None)
        seed = O.seed_files(artifacts,seed_job)
        phases.release_for_helper('seed',run);phases.reacquire('seed');stage.held=phases.active
        def completed(key,job,value):
            now[0] += 10
            started = now[0];now[0] += 10
            job_raw = F.encoded(job);result_raw = json.dumps(value,indent=2).encode()
            argv = [freeze['fixture_image']['path'],'--input',str(artifacts/(key+'-job.json')),
                '--input-sha256',F.sha(job_raw)]
            pid = 987650000+len(stage.completed)
            item = {'child':SimpleNamespace(pid=pid,returncode=0),'record':{
                'pid':pid,'start_ticks':101+len(stage.completed),'parent_pid':os.getpid(),'argv':argv,
                'exit_code':0,'reaped':True,'identity_absent':True,'terminal_observed_ns':now[0],'signals':[]}}
            S.OWNED.append(item)
            record = {'schema':'cec-formed-fixture-command-v1','input_sha256':F.sha(job_raw),
                'result_sha256':F.sha(result_raw),'image_sha256':freeze['fixture_image']['sha256'],
                'child':{k:item['record'][k] for k in ('pid','start_ticks')},'observed_ns':now[0],
                'action':job['action'],'observation':job['observation'],
                'deadline_ns':now[0]+F.NS if key=='seed' else F.schedule(recipe.arm_ns)['artifacts']}
            for path,data in ((artifacts/(key+'-job.json'),job_raw),(Path(job['output']),result_raw),
                    (artifacts/(key+'-command.json'),F.encoded(record)),
                    (artifacts/(key+'-helper.log'),b'FORMED_WITHHOLDING_FIXTURE_PASS\n')):
                S.new_file(path,data)
            stage.completed[key]={'item':item,'argv':argv,'job':job_raw,'result':result_raw,
                'record':F.encoded(record),'started_ns':started}
        completed('seed',seed_job,seed);stage.seed=seed
        x = SimpleNamespace(recipe=recipe,fixture=stage,phases=phases,run=run,directory=d,freeze=freeze,
            now=now,stack=stack,completed=completed,client=None)
        x.parent = {'pid':recipe.owner['pid'],'start_ticks':recipe.owner['start_ticks'],
            'argv_sha256':H(31),'source_path':str(F.SELF),'source_sha256':freeze['controller_sha256'],
            'image':{'path':'/public/python','sha256':H(32),'bytes':100,'device':1,'inode':2}}
        if arm:
            now[0] += 10;recipe.arm(stage)
        if live:
            own={'namespace':{'net':7,'user':8}}
            stack.enter_context(mock.patch.object(S,'_namespace_holder',return_value=own))
            stack.enter_context(mock.patch.object(S,'daemons_live'))
            stack.enter_context(mock.patch.object(S,'owned_identity',side_effect=lambda item,_:item['record']))
            for n,(role,kind) in enumerate((r,k) for r in F.ROLES for k in ('node','engine')):
                S.OWNED.append({'native_record':{'operator':role,'kind':kind},
                    'record':{'label':role+'-'+kind,'pid':987651000+n,'start_ticks':200+n}})
            client = F.ReadOnlyClient(phases,{},3,4);x.client=client
            client.item={'record':{'pid':987652000,'start_ticks':300,'formed_client_authority_sha256':H(33)}}
            S.OWNED.append(client.item)
            now[0] += 10;recipe.begin_live(client)
            if observations:
                for sequence,(role,address,body) in enumerate(recipe.requests):
                    now[0] += 10
                    request={'schema':'cec-formed-readonly-request-v1','sequence':sequence,
                        'runtime_plan_sha256':freeze['runtime_plan_sha256'],'input_sha256':S.PLAN['input_sha256'],
                        'deadline_ns':now[0]+F.NS,'created_ns':now[0],'address':address,'body':body,'info':False,
                        'parent':{k:recipe.owner[k] for k in ('pid','start_ticks')},'namespace':own['namespace']}
                    if sequence < 4:
                        data={'ready':True,'signing_halted':False,'height':2,'reserve_count':1,'backlog':0,
                            'config_hash_hex':freeze['config_hash_hex'],'profile_id_hex':freeze['profile_id_hex'],
                            'version_hashes':{'node_binary_sha256':H(19),'cargo_lock_sha256':H(20),
                                'crypto_profile_sha256':H(21),'crypto_lock_sha256':H(22)}}
                        envelope={'ok':True,'code':None,'data':data}
                    elif body['kind']=='receipt':
                        envelope={'ok':False,'code':'NOT_FOUND','data':None}
                    else:
                        artifact={'payment':b'public-T','reservation_certificate':b'public-RC',
                            'publish_vote':('public-vote-'+role).encode()}[body['kind']]
                        envelope={'ok':True,'code':None,'data':{'tx_id_hex':body['tx_id_hex'],'kind':body['kind'],
                            'artifact_b64':base64.b64encode(artifact).decode()}}
                    raw=F.encoded(request);response=F.encoded(envelope)
                    meta={'schema':'cec-formed-readonly-response-v1','sequence':sequence,'input_sha256':F.sha(raw),
                        'bytes':len(response),'sha256':F.sha(response),'reason':None,'started_ns':now[0]+1,
                        'finished_ns':now[0]+2,'child':{k:client.item['record'][k] for k in ('pid','start_ticks')},
                        'authority_sha256':H(33)}
                    client.observations[sequence]=(raw,response,F.encoded(meta))
                    for suffix,payload in zip(('.json','.response','.observation.json'),client.observations[sequence]):
                        S.new_file(d/f'formed-readonly-{sequence:05}{suffix}',payload)
                    now[0] += 3
                client.sequence=24
        yield x


def baseline_and_oracle(x):
    x.recipe.stage_baseline()
    job=F.fixture_job('verify-live',x.run,x.fixture.directory,x.freeze,
        pre_state=x.fixture.seed['pre_state_sha256'],observation='baseline')
    value={k:x.freeze[k] for k in ('run_id','manifest_sha256','config_hash_hex')}
    value.update(schema=F.FIXTURE_RESULT,status='PASS',action='verify-live',observation='baseline',
        pre_state_sha256=x.fixture.seed['pre_state_sha256'],t_receipts=0,u_receipts=0,validators=[])
    for role in F.ROLES:
        vote=x.recipe.staged[f'api-{role}-publish_vote.bin']
        value['validators'].append({'operator':role,'signer_index':x.fixture.seed['operator_signer_indexes'][role],
            'payment_sha256':x.fixture.seed['payment_sha256'],'rc_sha256':x.fixture.seed['rc_sha256'],
            'publish_vote_sha256':F.sha(vote),'publish_vote_bytes':len(vote),'strict_own_publish_signature':'PASS'})
    x.completed('verify-live-baseline',job,value)


def mutate_observation(x,sequence,*,request=None,response=None,meta=None):
    raw,body,row=x.client.observations[sequence]
    req=json.loads(raw);env=json.loads(body);record=json.loads(row)
    if request:request(req)
    if response:response(env)
    raw=F.encoded(req);body=F.encoded(env)
    record.update(input_sha256=F.sha(raw),sha256=F.sha(body),bytes=len(body))
    if meta:meta(record)
    rows=(raw,body,F.encoded(record));x.client.observations[sequence]=rows
    for suffix,payload in zip(('.json','.response','.observation.json'),rows):
        path=x.directory/f'formed-readonly-{sequence:05}{suffix}';path.chmod(0o600);path.write_bytes(payload)


class RecipeTests(unittest.TestCase):
    def test_separate_v3_does_not_accept_future_job_hash_or_mixed_fields(self):
        with synthetic(arm=False,live=False) as x:
            F.freeze_shape(x.freeze)
            for key,value in (('formation_job_sha256',H(1)),('unknown',1)):
                wrong=copy.deepcopy(x.freeze);wrong[key]=value
                with self.subTest(key=key),self.assertRaises(F.Failure):F.freeze_shape(wrong)
            old=O.C.freeze();F.freeze_shape(old);old['formation_recipe']=x.freeze['formation_recipe']
            with self.assertRaises(F.Failure):F.freeze_shape(old)

    def test_recipe_rejects_operator_substitution_observer_and_alias_paths(self):
        with synthetic(arm=False,live=False) as x:
            for key,value in (('selected_operators',['v001','v002','v003']),('run_path','/a/../b'),
                    ('seed_job_sha256',H(3)),('observer',{'path':'/arbitrary','sha256':H(3),'bytes':1})):
                wrong=copy.deepcopy(x.freeze);wrong['formation_recipe'][key]=value
                wrong['formation_recipe_sha256']=F.sha(F.encoded(wrong['formation_recipe']))
                with self.subTest(key=key),self.assertRaises(F.Failure):F.freeze_shape(wrong)

    def test_public_structural_positive_seals_exact_inputs_and_grants_once(self):
        with synthetic() as x:
            baseline_and_oracle(x);pin=x.recipe.seal(x.parent)
            self.assertEqual(x.recipe.signers,[0,2,3])
            job=json.loads((x.recipe.root/'former-job.json').read_bytes())
            self.assertEqual(F.sha(F.encoded(job)),pin)
            self.assertEqual(job['schema'],'cec-offline-formed-receipt-job-v1')
            self.assertEqual(len(list((x.recipe.root/'former-input').iterdir())),7)
            self.assertEqual(len(list((x.fixture.directory/'baseline').iterdir())),28)
            former=x.recipe.formation(x.parent)
            self.assertIs(former.seal,x.recipe);self.assertEqual(former.job_pin,pin)
            self.assertEqual(former.argv()[0][-1],pin)
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_ONCE'):x.recipe.formation(x.parent)

    def test_v3_cannot_construct_former_from_caller_job_pin(self):
        with synthetic() as x:
            with self.assertRaisesRegex(F.Failure,'F01_FORMER_SEALED_AUTHORITY'):
                F.RetainedFormation(S,x.run,x.phases.active,x.freeze,x.directory/'formed-client',x.recipe.arm_ns,x.parent)

    def test_seal_without_actual_retained_live_completion_is_terminal(self):
        with synthetic() as x:
            x.recipe.stage_baseline()
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_RETAINED_FIXTURE'):x.recipe.seal(x.parent)
            self.assertTrue(x.recipe.failed)
            self.assertTrue((x.directory/'formed-recipe-seal-attempt.json').exists())
            with self.assertRaises(F.Failure):x.recipe.seal(x.parent)

    def test_seed_completed_before_native_start_is_required(self):
        with synthetic(arm=False,live=False) as x:
            S.OWNED.append({'native_record':{}})
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_PRESTART_SEED'):x.recipe.arm(x.fixture)

    def test_missing_seed_child_ownership_rejected(self):
        with synthetic(arm=False,live=False) as x:
            S.OWNED.remove(x.fixture.completed['seed']['item'])
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_FIXTURE_CHILD'):x.recipe.arm(x.fixture)

    def test_failed_seed_oracle_cannot_become_authority(self):
        with synthetic(arm=False,live=False) as x:
            x.fixture.failed=True
            # The retained helper wrapper itself is terminal after any failure.
            with self.assertRaises(F.Failure):x.recipe.arm(x.fixture)

    def test_later_actual_invoke_refusal_poison_prevents_reusing_prior_successes(self):
        with synthetic() as x:
            baseline_and_oracle(x)
            with self.assertRaisesRegex(F.Failure,'F01_FIXTURE_DEADLINE'):
                x.fixture.invoke('verify-live',1,observation='u-0')
            self.assertTrue(x.fixture.failed)
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_FIXTURE_TERMINAL'):x.recipe.seal(x.parent)

    def test_baseline_exact_census_missing_extra_or_boolean_sequence(self):
        for change in ('missing','extra','bool'):
            with self.subTest(change=change),synthetic() as x:
                if change=='missing':x.client.observations.pop(13)
                elif change=='extra':x.client.sequence+=1
                else:mutate_observation(x,0,request=lambda r:r.update(sequence=False))
                with self.assertRaises(F.Failure):x.recipe.stage_baseline()

    def test_endpoint_context_parent_and_child_substitution_rejected(self):
        for part,key,value in (('request','address','127.0.0.1:9999'),('request','runtime_plan_sha256',H(3)),
                ('request','parent',{'pid':1,'start_ticks':1}),('meta','child',{'pid':1,'start_ticks':1}),
                ('meta','authority_sha256',H(3))):
            with self.subTest(key=key),synthetic() as x:
                mutate_observation(x,4,**{part:lambda row:row.update({key:value})})
                with self.assertRaises(F.Failure):x.recipe.stage_baseline()

    def test_transient_zero_bytes_is_never_receipt_absence(self):
        with synthetic() as x:
            mutate_observation(x,7,meta=lambda row:row.update(reason='API_CONNECTION_REFUSED'))
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_OBSERVATION_JOIN'):x.recipe.stage_baseline()

    def test_receipt_present_or_numeric_false_refuses(self):
        for change in ({'ok':True,'code':None,'data':{}},{'ok':0}):
            with self.subTest(change=change),synthetic() as x:
                mutate_observation(x,7,response=lambda row:row.update(change))
                with self.assertRaisesRegex(F.Failure,'F01_RECEIPT_MUST_BE_ABSENT'):x.recipe.stage_baseline()

    def test_artifact_wrong_payment_and_noncanonical_base64_rejected(self):
        for text in (base64.b64encode(b'wrong-payment').decode(),'***'):
            with self.subTest(text=text),synthetic() as x:
                mutate_observation(x,4,response=lambda row:row['data'].update(artifact_b64=text))
                with self.assertRaises(F.Failure):x.recipe.stage_baseline()

    def test_ready_deadline_and_observation_chronology_rejected(self):
        for change in ('late','reordered'):
            with self.subTest(change=change),synthetic() as x:
                if change=='late':
                    mutate_observation(x,0,request=lambda row:row.update(deadline_ns=F.schedule(x.recipe.arm_ns)['ready']+1))
                else:mutate_observation(x,1,request=lambda row:row.update(created_ns=x.recipe.live_ns))
                with self.assertRaises(F.Failure):x.recipe.stage_baseline()

    def test_raw_observation_changed_on_disk_refuses_before_staging(self):
        with synthetic() as x:
            path=x.directory/'formed-readonly-00004.response';path.chmod(0o600);path.write_bytes(b'{}')
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_CAPTURE'):x.recipe.stage_baseline()
            self.assertFalse((x.fixture.directory/'baseline').exists())

    def test_genuine_vote_hash_join_cannot_use_different_staged_vote(self):
        with synthetic() as x:
            baseline_and_oracle(x)
            row=x.fixture.completed['verify-live-baseline']
            result=json.loads(row['result']);result['validators'][0]['publish_vote_sha256']=H(55)
            row['result']=json.dumps(result,indent=2).encode()
            record=json.loads(row['record']);record['result_sha256']=F.sha(row['result']);row['record']=F.encoded(record)
            for suffix,raw in (('result',row['result']),('command',row['record'])):
                path=x.fixture.directory/f'verify-live-baseline-{suffix}.json';path.chmod(0o600);path.write_bytes(raw)
            with self.assertRaisesRegex(F.Failure,'F01_RECIPE_GENUINE_VOTE_JOIN'):x.recipe.seal(x.parent)

    def test_oracle_started_before_staging_or_late_refuses(self):
        for late in (False,True):
            with self.subTest(late=late),synthetic() as x:
                baseline_and_oracle(x);row=x.fixture.completed['verify-live-baseline']
                if late:x.now[0]=F.schedule(x.recipe.arm_ns)['formed']
                else:row['started_ns']=x.recipe.live_ns
                with self.assertRaises(F.Failure):x.recipe.seal(x.parent)

    def test_stage_mutation_or_extra_file_cannot_grant(self):
        for change in ('bytes','extra','signers','parent'):
            with self.subTest(change=change),synthetic() as x:
                baseline_and_oracle(x);x.recipe.seal(x.parent)
                if change=='bytes':
                    path=x.recipe.root/'former-input/vote-0.bin';path.chmod(0o600);path.write_bytes(b'changed')
                elif change=='extra':S.new_file(x.recipe.root/'former-input/extra.bin',b'extra')
                elif change=='signers':x.recipe.signers=[0,1,2]
                else:x.recipe.parent['argv_sha256']=H(44)
                with self.assertRaises(F.Failure):x.recipe.formation(x.parent)

    def test_failed_durable_seal_is_consumed_and_preserves_primary(self):
        with synthetic() as x:
            baseline_and_oracle(x)
            original=F.former_new_file;primary=OSError('PUBLIC_DURABILITY_FAILURE')
            def write(runtime,path,raw):
                original(runtime,path,raw)
                if path.name=='formation-stage-seal.json':raise primary
            with mock.patch.object(F,'former_new_file',side_effect=write),self.assertRaises(OSError) as caught:
                x.recipe.seal(x.parent)
            self.assertIs(caught.exception,primary);self.assertTrue(x.recipe.failed)
            self.assertTrue((x.recipe.root/'formation-stage-seal.json').exists())
            with self.assertRaises(F.Failure):x.recipe.formation(x.parent)

    def test_replaced_operational_lease_refuses_seal(self):
        with synthetic() as x:
            baseline_and_oracle(x);original=x.phases.active;x.phases.active=None
            try:
                with self.assertRaises(F.Failure):x.recipe.seal(x.parent)
            finally:x.phases.active=original

    def test_unqualified_native_boundary_still_refuses(self):
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None):
            with self.assertRaisesRegex(F.Failure,'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED'):
                F.qualification_required()


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(RecipeTests))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
