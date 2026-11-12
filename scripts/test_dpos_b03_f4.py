"""F4 routing regressions only; no real services, custody, signatures or payments."""
import base64
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('b03_f4_entry_test',Path(__file__).with_name('dpos-b03-f4.py'))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)
f4 = entry.controller


class F4Controller(unittest.TestCase):
    def test_fixed_f2_instance_with_distinct_f4_permit_and_exporter(self):
        self.assertEqual(f4.TASK,'B03-F4')
        self.assertEqual(f4.ROOT,f4.CHECKOUT/'.local/dpos-b03-f2/native-01')
        self.assertEqual(f4.OUTPUT,f4.CHECKOUT/'.local/dpos-b03-f4/continuation-01')
        self.assertEqual(f4.MARKER,f4.CHECKOUT/'.local/dpos-b03-f4/native-use.json')
        self.assertEqual(f4.environment(f4.ROOT)['CEC_B03_TASK'],'B03-F4')
        self.assertEqual(f4.stopped_capture_schema(f4.ROOT),'cec-b03-f2-stopped-public-history-job-v1')
        self.assertEqual(f4.capture_paths(f4.ROOT,'successor-E-minus-one'),
                         (f4.ROOT/'captures/f4-successor-E-minus-one',f4.OUTPUT/'capture-job-successor-E-minus-one.json'))
        for root in (f4.OUTPUT,f4.CHECKOUT/'.local/dpos-b03-f1/native-01',f4.ROOT.parent/'native-02'):
            with self.assertRaisesRegex(ValueError,'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
                f4.stopped_capture_schema(root)
        with self.assertRaisesRegex(ValueError,'F4_SINGLE_EXACT_TASK_SELECTION'):
            f4.select_f4()

    def test_fresh_and_completed_phases_refuse_before_execution(self):
        owned=Mock()
        for name in ('init','prepare','preflight','continue-registered','enroll','register','bond','anchor-6','join-transfer'):
            with self.assertRaisesRegex(ValueError,'F4_FORBIDS_COMPLETED_OR_FRESH_PHASE'):
                f4.phase(owned,f4.ROOT,name)
        owned.finite.assert_not_called()
        with self.assertRaisesRegex(ValueError,'F3_FORBIDS_FRESH_PREPARATION'):
            f4.prepare(f4.ROOT,None,'',{})
        history=f4.ROOT/'captures/f3-member-E-minus-one/v0'
        for name in ('verify-routing','prepare-member','member-application','rotate','anchor-key','key-transfer','complete','replay'):
            f4.phase(owned,f4.ROOT,name,history=history)
            args=owned.finite.call_args
            self.assertEqual(args.args[1][0],f4.OUTPUT/'bin/test')
            self.assertEqual(args.args[1][2],'b03_native_tests::retained_f4_phase')
            self.assertEqual(args.args[3]['CEC_B03_PHASE'],name)
            self.assertEqual(args.args[3]['CEC_B03_HISTORY'],str(history))

    def test_observed_inclusive_routine_schedule_and_signed_horizon(self):
        for request,selection in ((8,10),(9,10),(10,10),(11,15),(15,15),(16,20),(124,125)):
            with self.subTest(request=request):
                result=f4.routine_key_schedule(request)
                self.assertEqual(result,{'request_height':request,'selection':selection,'parent':selection+1,'E':selection+2,'follow':selection+3})
        for request in (None,True,6,125,129):
            with self.assertRaises(ValueError):f4.routine_key_schedule(request)

    def test_consumed_partial_marker_and_wrong_root_refuse_before_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            marker=Path(directory)/'native-use.json'
            for raw in ('','{','{"attempt":1}'):
                marker.write_text(raw)
                with patch.object(f4,'MARKER',marker):
                    with self.assertRaisesRegex(ValueError,'F4_SINGLE_USE_NO_RESUME'):
                        f4.member_ready(f4.ROOT,'',None,{})
            with self.assertRaisesRegex(ValueError,'F4_EXACT_RETAINED_INSTANCE_AND_OUTPUT'):
                f4.member_ready(f4.OUTPUT,'',None,{})

    def runtime_fixture(self,checkout):
        root=checkout/'.local/dpos-b03-f2/native-01';root.mkdir(parents=True)
        output=checkout/'.local/dpos-b03-f4/continuation-01';output.mkdir(parents=True)
        history=root/'captures/f3-member-E-minus-one/v0';history.mkdir(parents=True)
        for i in range(1,4):(history.parent/f'v{i}').mkdir()
        (output/'bin').mkdir();(output/'bin/inspector').write_bytes(b'corrected-inspector-selected-role')
        (root/'engine-genesis.json').write_text('{}')
        (root/'original.candidate').write_bytes(b'original-candidate')
        (root/'rotate.entry').write_bytes(b'same-rotation')
        prepared={'build_id':'aa'*32,'profile':f4.F3_PROFILE,'source_revision':'b'*40,
                  'controller_sha256':'cc'*32,'candidate_sha256':{'original':f4.digest(root/'original.candidate')}}
        (output/'prepared.json').write_text(json.dumps(prepared))
        (output/'review.json').write_text(json.dumps({**prepared,'focused_checks':'PASS','independent_review':'PASS'}))
        nodes=[]
        for i in range(6):
            path=root/f'v{i}/engine/config';path.mkdir(parents=True)
            (path/'cec-native-authority.json').write_text(json.dumps({'height':6,'app_hash_hex':'dd'*32}))
            (path/'config.toml').write_text('original-config')
            nodes.append({'abci':f'127.0.0.1:{i+1}','rpc':f'http://127.0.0.1:{i+10}','public_key_hex':f'{i+1:02x}'*32})
        (root/'network.json').write_text(json.dumps({'nodes':nodes,'run_id':'ee'*16}))
        (root/'public.json').write_text(json.dumps({'app_hash_hex':'00'*32,'config_hash_hex':'ff'*32,'chain_id':'original-chain'}))
        journal=root/'v4/guard';journal.mkdir(parents=True);(journal/'journal.bin').write_bytes(b'complete-own-journal')
        ready={'history':str(history),'histories':{str(i):str(history.parent/f'v{min(i,3)}') for i in range(5)},
               'heads':{str(i):{'height':6,'state_hash':'dd'*32} for i in range(5)}}
        return root,output,ready,nodes

    def test_ready_binds_real_retained_files_preparation_roles_and_both_old_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.runtime_fixture(checkout)
            save=lambda path,value:path.write_text(json.dumps(value))
            roles={role:{'sha256':str(i)*64,'bytes':i} for i,role in enumerate(('node','guard','helper','engine'),1)}
            build={'roles':{**roles,'inspector':{'sha256':f4.F3_INSPECTOR}},'provenance':{'profile':f4.F3_PROFILE}}
            save(root/'artifact-build.json',{'build':{'roles':roles}})
            save(output/'artifact-build.json',{'build':build})
            candidates={'original':f4.digest(root/'original.candidate')}
            save(root/'prepared.json',{'profile':f4.F3_PROFILE,'candidate_sha256':candidates})
            save(root/'result.json',{'status':'FAIL','all_reaped':True,'within_900s':True})
            save(root.parent/'native-use.json',{'new_root':f4.root_identity(root)})
            f3=checkout/'.local/dpos-b03-f3/continuation-01';f3.mkdir(parents=True)
            save(f3.parent/'native-use.json',{'instance':f4.root_identity(root)})
            save(f3/'result.json',{'status':'FAIL','all_reaped':True,'within_900s':True})
            for name in ('anchor-6.json','stopped-anchored-writers-6.json'):save(f3/name,{'historical':'unchanged'})
            (root/'admission.public').write_bytes(b'exact-admission')
            (root/'original.reserve').write_bytes(b'exact-original-reservation')
            for stem in ('register','enroll','bond'):(root/f'{stem}.entry').write_text('completed-'+stem)
            capture=Path(ready['history']).parent;slots=[]
            for i in range(4):
                file=capture/f'v{i}/block-6.json';file.write_text('original-H6')
                slots.append({'index':i,'height':6,'app_hash_hex':'dd'*32,'tip_post_state_authenticated':False,
                              'files':[{'path':str(file.relative_to(capture)),'bytes':file.stat().st_size,'sha256':f4.digest(file)}]})
            save(capture/'capture.json',{'schema':'cec-b03-f2-stopped-public-history-capture-v1',
                 'capture_binary_sha256':f4.F3_INSPECTOR,'sources_unchanged':True,'captured_height':6,'slots':slots})
            public={}
            for name in ('blockstore.db','state.db'):
                for i in (3,4):
                    path=root/f'v{i}/engine/data/{name}';path.mkdir(parents=True)
                    (path/'immutable-public').write_text('same-original-H6')
                public[name]=f4.public_tree(root/f'v3/engine/data/{name}')
            save(output/'public-transfer-4.json',{'source':3,'target':4,'height':6,'private_custody_unchanged':True,'public_databases':public})
            save(output/'join-pending.json',{'status':'MISSING_OLD_REPORT_FINANCIALLY_CLOSED','height':6,
                 'reports':3,'target_acks':0,'old_effective':1,'target_effective':7})
            save(output/'member-application.json',{'status':'PASS_NON_SERVING_MEMBER_APPLICATION','no_listener':True,
                 'no_native_start':True,'info_height':6,'query_code':0,'admission_sha256':f4.digest(root/'admission.public'),
                 'heads':{str(i):{'height':6,'state_hash':'dd'*32,'financial_ready':False} for i in range(5)}})
            save(output/'source-routing.json',{'source_dispatch':'routing-fixture'})
            member_capture=root/'captures/f4-prepared-member';member_capture.mkdir()
            member_job={'schema':'cec-b03-f2-stopped-public-history-job-v1','run':str(root),'run_id':'ee'*16,
                        'config_hash':'ff'*32,'engine_genesis_sha256':f4.digest(root/'engine-genesis.json'),
                        'capture_binary_sha256':f4.F3_INSPECTOR,'output_directory':str(member_capture),'expected_height':6,
                        'slots':[{'index':4,'expected_app_hash':'dd'*32}]}
            save(output/'capture-job-prepared-member.json',member_job)
            save(member_capture/'capture.json',{'schema':'cec-b03-f2-stopped-public-history-capture-v1',
                 **{key:member_job[key] for key in ('run_id','config_hash','engine_genesis_sha256','capture_binary_sha256')},
                 'captured_height':6,'sources_unchanged':True,'slots':[{'index':4,'height':6,'app_hash_hex':'dd'*32,'files':[]}]})
            save(output/'member-preparation-01.json',{'status':'PASS_RETAINED_MEMBER_PREPARATION',
                 'all_reaped':True,'service_spawn':False,'admission_sha256':f4.digest(root/'admission.public')})
            ready.update(status='PASS_RETAINED_H6_MEMBER_READY',root_identity=f4.root_identity(root),profile=f4.F3_PROFILE,
                         candidate_sha256=candidates,capture_sha256=f4.digest(capture/'capture.json'),member_capture_sha256=f4.digest(member_capture/'capture.json'),
                         completed_entry_sha256={s:f4.digest(root/f'{s}.entry') for s in ('register','enroll','bond')},
                         phase_receipts={s:f4.digest(output/s) for s in ('source-routing.json','join-pending.json','member-application.json','public-transfer-4.json','member-preparation-01.json','capture-job-prepared-member.json')})
            bindings={'prepared_sha256':root/'prepared.json','result_sha256':root/'result.json',
                'f2_marker_sha256':root.parent/'native-use.json','f3_marker_sha256':f3.parent/'native-use.json',
                'f3_result_sha256':f3/'result.json','genesis_sha256':root/'engine-genesis.json','public_sha256':root/'public.json',
                'network_sha256':root/'network.json','reservation_sha256':root/'original.reserve','admission_sha256':root/'admission.public',
                'f3_anchor_sha256':f3/'anchor-6.json','f3_writer_observation_sha256':f3/'stopped-anchored-writers-6.json'}
            ready.update({key:f4.digest(path) for key,path in bindings.items()});save(output/'ready.json',ready)
            review={'build_id':'aa'*32,'schedule':f4.SCHEDULE,'focused_checks':'PASS','independent_review':'PASS'}
            save(output/'review.json',review)
            prepared={'build_id':'aa'*32,'profile':f4.F3_PROFILE,'candidate_sha256':candidates,
                      'ready_sha256':f4.digest(output/'ready.json'),'review_sha256':f4.digest(output/'review.json')}
            save(output/'prepared.json',prepared)
            old_markers=[(root.parent/'native-use.json').read_bytes(),(f3.parent/'native-use.json').read_bytes()]
            with patch.multiple(f4,CHECKOUT=checkout,EXPECTED_CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'):
                self.assertEqual(f4.member_ready(root,'aa'*32,output/'review.json',build),ready)
                for role in ('node','inspector'):
                    bad={**build,'roles':{**build['roles'],role:{'sha256':'00'*32}}}
                    with self.assertRaises(ValueError):f4.member_ready(root,'aa'*32,output/'review.json',bad)
                bad={**build,'provenance':{'profile':'00'*32}}
                with self.assertRaisesRegex(ValueError,'F4_UNCHANGED_AUTHENTICATED_PROFILE'):
                    f4.member_ready(root,'aa'*32,output/'review.json',bad)
                bound=f4.consume_retained_allowance(root,prepared,'aa'*32,100,{},ready,output/'review.json')
                self.assertEqual(bound['schema'],'cec-dpos-b03-f4-native-use-v1')
                self.assertEqual(bound['instance'],f4.root_identity(root))
                self.assertEqual(bound['f3_marker_sha256'],ready['f3_marker_sha256'])
                self.assertEqual(bound['phase_receipts'],ready['phase_receipts'])
                with self.assertRaises(FileExistsError):
                    f4.consume_retained_allowance(root,prepared,'aa'*32,200,{},ready,output/'review.json')
            self.assertEqual(old_markers,[(root.parent/'native-use.json').read_bytes(),(f3.parent/'native-use.json').read_bytes()])

    def test_prepare_member_routes_actual_inspector_after_nonserving_join_and_bind(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.runtime_fixture(checkout)
            (root.parent/'native-use.json').write_text(json.dumps({'new_root':f4.root_identity(root)}))
            owned=Mock();owned.records=[]
            spawn=owned.spawn
            events=[]
            def transfer(*args,**kwargs):
                events.append('public-transfer')
                self.assertTrue(kwargs['reconcile'])
                (output/'public-transfer-4.json').write_text('{}')
            def finite(label,args,seconds,extra=None):
                events.append(label)
                if label=='verify-routing':(output/'source-routing.json').write_text('{}')
                elif label=='prepare-member':(output/'join-pending.json').write_text('{}')
                elif label=='member-application':
                    (root/'admission.public').write_bytes(b'exact-admission')
                    (output/'member-application.json').write_text(json.dumps({
                        'status':'PASS_NON_SERVING_MEMBER_APPLICATION','no_listener':True,'no_native_start':True,
                        'info_height':6,'query_code':0,'heads':{'4':{'height':6,'state_hash':'dd'*32,'financial_ready':False}}}))
                elif label=='bind-new-4':self.assertEqual(args[1],'bind')
                else:
                    self.assertEqual(label,'capture-prepared-member')
                    self.assertEqual(args[0],output/'bin/inspector')
                    job=json.loads(Path(extra['CEC_B03_F1_CAPTURE_JOB']).read_text())
                    self.assertEqual(job['run'],str(root))
                    self.assertEqual(job['schema'],'cec-b03-f2-stopped-public-history-job-v1')
                    self.assertEqual([s['index'] for s in job['slots']],[4])
                    capture=Path(job['output_directory']);self.assertEqual(capture,root/'captures/f4-prepared-member')
                    (capture/'capture.json').write_text(json.dumps({
                        'schema':'cec-b03-f2-stopped-public-history-capture-v1','sources_unchanged':True,'captured_height':6,
                        **{key:job[key] for key in ('run_id','config_hash','engine_genesis_sha256','capture_binary_sha256')},
                        'slots':[{'index':4,'height':6,'app_hash_hex':'dd'*32,'files':[]}]}))
            owned.finite.side_effect=finite
            with patch.multiple(f4,CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'), \
                 patch.object(f4,'verify_materialized'),patch.object(f4.b01,'Owned',return_value=owned), \
                 patch.object(f4.b01,'cleanup',return_value=[]),patch.object(f4,'transfer_native',side_effect=transfer):
                f4.prepare_member(root,'aa'*32,{})
            self.assertEqual(events,['verify-routing','prepare-member','public-transfer','member-application','bind-new-4','capture-prepared-member'])
            result=json.loads((output/'member-preparation-01.json').read_text())
            self.assertEqual(result['status'],'PASS_RETAINED_MEMBER_PREPARATION')
            self.assertFalse(result['service_spawn'])
            self.assertEqual(result['member_capture_sha256'],f4.digest(root/'captures/f4-prepared-member/capture.json'))
            spawn.assert_not_called()

    def test_actual_f4_live_entry_starts_five_then_routes_f2_job_to_selected_inspector(self):
        # Drive the maintained run/stop path through its real job constructor and
        # finite-command dispatch. Synthetic actor replies test routing only.
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.runtime_fixture(checkout)
            actor=Mock();actor.poll.return_value=None
            owned=Mock();owned.records=[];owned.spawn.return_value=actor
            spawn=owned.spawn
            captured_jobs=[]
            def finite(label,args,seconds,extra):
                if label=='rotate':raise RuntimeError('stop-after-capture')
                self.assertEqual(label,'capture-rotate-under-effective-member')
                self.assertEqual(args[0],output/'bin/inspector')
                self.assertEqual(args[2],'-test.run=^TestB03F1StoppedPublicCaptureFromJob$')
                job_path=Path(extra['CEC_B03_F1_CAPTURE_JOB']);job=json.loads(job_path.read_text())
                self.assertEqual(job_path,output/'capture-job-rotate-under-effective-member.json')
                self.assertEqual(job['run'],str(root))
                self.assertEqual(job['schema'],'cec-b03-f2-stopped-public-history-job-v1')
                self.assertEqual(job['capture_binary_sha256'],f4.digest(output/'bin/inspector'))
                self.assertEqual(job['expected_height'],8)
                self.assertEqual([s['index'] for s in job['slots']],[0,1,2,3,4])
                capture=Path(job['output_directory'])
                self.assertEqual(capture,root/'captures/f4-rotate-under-effective-member')
                (capture/'capture.json').write_text(json.dumps({
                    'schema':'cec-b03-f2-stopped-public-history-capture-v1','sources_unchanged':True,'captured_height':8,
                    **{key:job[key] for key in ('run_id','config_hash','engine_genesis_sha256','capture_binary_sha256')},
                    'slots':[{'index':s['index'],'height':8,'app_hash_hex':s['expected_app_hash'],'files':[]} for s in job['slots']]}))
                for i in range(5):(capture/f'v{i}').mkdir()
                (capture/'v0/commit-7.json').write_text(json.dumps({'result':{'synthetic':'routing-only'}}))
                captured_jobs.append(job)
            owned.finite.side_effect=finite
            addresses=[hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex() for n in nodes[:5]]
            def bounded_rpc(node,path,deadline):
                if path.startswith('/commit?'):
                    return b'',{'signed_header':{'commit':{'signatures':[{'validator_address':a,'block_id_flag':2} for a in addresses]}}}
                if path.startswith('/validators?'):
                    return b'',{'total':'5','validators':[{'address':a,'voting_power':str(5 if i==4 else 1)} for i,a in enumerate(addresses)]}
                return b'',{'sync_info':{'latest_block_height':'8'}}
            def actual_application(address,projection,config,expected,deadline):
                return expected if expected is not None else {'height':8,'state_hash':'ab'*32}
            def wait_until(deadline,actors,condition,label):self.assertTrue(condition())
            with ExitStack() as stack:
                for target,kwargs in [
                    (f4,{'CHECKOUT':checkout,'ROOT':root,'OUTPUT':output,'MARKER':output.parent/'native-use.json'}),
                ]:stack.enter_context(patch.multiple(target,**kwargs))
                patches=[patch.object(f4,'member_ready',return_value=ready),patch.object(f4,'verify_materialized',return_value={}),
                         patch.object(f4,'consume_retained_allowance'),patch.object(f4.b01,'Owned',return_value=owned),
                         patch.object(f4.b01,'cleanup',return_value=[]),patch.object(f4,'original',return_value=['guard','start']),
                         patch.object(f4,'checked_application',side_effect=actual_application),
                         patch.object(f4.s11,'wait_until',side_effect=wait_until),patch.object(f4.s11,'bounded_rpc',side_effect=bounded_rpc),
                         patch.object(f4,'live_rpc',side_effect=lambda actors,node,path,deadline:bounded_rpc(node,path,deadline)),
                         patch.object(f4.s11,'stop_native',return_value=[]),patch.object(f4.s11,'stop_apps',return_value=[]),
                         patch.object(f4.s08,'trace_records',return_value=[{'sign_height':7,'parent_height':6}]),
                         patch.object(f4.s11,'journal',return_value=([],b'complete-own-journal')),
                         patch.object(f4,'retained_precommit',return_value={'height':7})]
                for item in patches:stack.enter_context(item)
                with self.assertRaisesRegex(RuntimeError,'stop-after-capture'):
                    f4.run(root,'aa'*32,output/'review.json',{})
            self.assertEqual(len(captured_jobs),1)
            calls=spawn.call_args_list
            self.assertEqual(len(calls),10)
            for i,call in enumerate(calls[:5]):
                self.assertEqual(call.args[0],f'app-1-{i}')
                args=call.args[1]
                self.assertNotIn('--create',args)
                self.assertEqual(args[args.index('--reopen-native-history')+1],Path(ready['histories'][str(i)]))
                if i==4:self.assertIn('--financial-admission',args)
            self.assertFalse((output/'register-submission.json').exists())
            self.assertFalse((output/'enroll-submission.json').exists())
            self.assertFalse((output/'bond-submission.json').exists())
            self.assertEqual([c.args[0] for c in owned.finite.call_args_list],['capture-rotate-under-effective-member','rotate'])


if __name__=='__main__':unittest.main()
