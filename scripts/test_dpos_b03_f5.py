"""F5 controller dispatch tests; actors are synthetic and establish no native claim."""
import base64
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('b03_f5_entry_test', Path(__file__).with_name('dpos-b03-f5.py'))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)
f5 = entry.controller


def save(path, value):
    path.write_text(json.dumps(value))


class F5Controller(unittest.TestCase):
    def test_fixed_f2_exporter_and_f5_output(self):
        self.assertEqual(f5.TASK, 'B03-F5')
        self.assertEqual(f5.ROOT, f5.CHECKOUT/'.local/dpos-b03-f2/native-01')
        self.assertEqual(f5.OUTPUT, f5.CHECKOUT/'.local/dpos-b03-f5/continuation-01')
        self.assertEqual(f5.MARKER, f5.OUTPUT.parent/'native-use.json')
        self.assertEqual(f5.environment(f5.ROOT)['CEC_B03_OUTPUT'], str(f5.OUTPUT))
        self.assertEqual(f5.stopped_capture_schema(f5.ROOT), 'cec-b03-f2-stopped-public-history-job-v1')
        self.assertEqual(f5.capture_paths(f5.ROOT, 'successor-E-minus-one'),
                         (f5.ROOT/'captures/f5-successor-E-minus-one', f5.OUTPUT/'capture-job-successor-E-minus-one.json'))
        for root in (f5.OUTPUT, f5.ROOT.parent/'native-02'):
            with self.assertRaisesRegex(ValueError, 'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
                f5.stopped_capture_schema(root)
        with self.assertRaisesRegex(ValueError, 'F5_SINGLE_EXACT_TASK_SELECTION'):
            f5.select_f5()

    def test_selected_rust_dispatch_for_remaining_path(self):
        owned = Mock()
        history = f5.ROOT/'captures/f4-rotate-under-effective-member/v0'
        for name in ('verify-routing','prepare-installed-cut','rotate','rotation-application','anchor-key','key-transfer','complete','replay'):
            f5.phase(owned, f5.ROOT, name, history=history)
            args = owned.finite.call_args.args
            self.assertEqual(args[1][0], f5.OUTPUT/'bin/test')
            self.assertEqual(args[1][2], 'b03_native_tests::retained_f5_phase')
            self.assertEqual(args[3], {'CEC_B03_PHASE':name, 'CEC_B03_HISTORY':str(history)})
        owned.reset_mock()
        for name in ('init','enroll','bond','join-transfer','prepare-member','join-finish','anchor-6'):
            with self.assertRaisesRegex(ValueError, 'F5_FORBIDS_COMPLETED_OR_FRESH_PHASE'):
                f5.phase(owned, f5.ROOT, name)
        owned.finite.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'F5_EXACT_PHASE_ROOT'):
            f5.phase(owned, f5.OUTPUT, 'replay')

    def test_wrong_root_and_consumed_partial_marker_refuse_before_reads(self):
        with self.assertRaisesRegex(ValueError, 'F5_EXACT_RETAINED_INSTANCE_AND_OUTPUT'):
            f5.installed_ready(f5.OUTPUT, '', None, {})
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory)/'native-use.json'
            for content in ('', '{', '{"partial":true}'):
                marker.write_text(content)
                with patch.object(f5, 'MARKER', marker):
                    with self.assertRaisesRegex(ValueError, 'F5_SINGLE_USE_NO_RESUME'):
                        f5.installed_ready(f5.ROOT, '', None, {})

    def fixture(self, checkout):
        root = checkout/'.local/dpos-b03-f2/native-01'; root.mkdir(parents=True)
        output = checkout/'.local/dpos-b03-f5/continuation-01'; output.mkdir(parents=True)
        history = root/'captures/f4-rotate-under-effective-member/v0'; history.mkdir(parents=True)
        for i in range(1,5): (history.parent/f'v{i}').mkdir()
        (output/'bin').mkdir(); (output/'bin/inspector').write_bytes(b'selected-inspector')
        (root/'engine-genesis.json').write_text('{}')
        for stem in ('original','register','enroll','bond','rotate'):
            (root/f'{stem}.candidate').write_bytes(stem.encode())
            if stem != 'original': (root/f'{stem}.entry').write_bytes((stem+'-entry').encode())
        (root/'original.entry').write_bytes(b'original-entry')
        nodes = []
        for i in range(6):
            for suffix in ('engine/config','engine/data','guard'): (root/f'v{i}/{suffix}').mkdir(parents=True,exist_ok=True)
            for name in ('priv_validator_key.json','node_key.json','config.toml'):
                (root/f'v{i}/engine/config/{name}').write_text('private-original-'+name)
            (root/f'v{i}/engine/data/priv_validator_state.json').write_text('complete-native-history')
            (root/f'v{i}/guard/journal.bin').write_bytes(b'complete-own-journal')
            save(root/f'v{i}/engine/config/cec-native-authority.json', {'height':8,'app_hash_hex':'dd'*32})
            nodes.append({'abci':f'127.0.0.1:{i+1}', 'rpc':f'http://127.0.0.1:{i+10}', 'public_key_hex':f'{i+1:02x}'*32})
        save(root/'network.json', {'run_id':'ee'*16, 'nodes':nodes})
        save(root/'public.json', {'app_hash_hex':'00'*32,'config_hash_hex':'ff'*32,'chain_id':'retained-chain'})
        prepared = {'build_id':'aa'*32,'profile':f5.F3_PROFILE,'source_revision':'b'*40,'controller_sha256':'cc'*32,
                    'candidate_sha256':{s:f5.digest(root/f'{s}.candidate') for s in ('original','register','enroll','bond','rotate')}}
        save(output/'prepared.json', prepared)
        save(output/'review.json', {**prepared,'focused_checks':'PASS','independent_review':'PASS'})
        ready = {'history':str(history),'histories':{str(i):str(history.parent/f'v{i}') for i in range(5)},
                 'heads':{str(i):{'height':8,'state_hash':'dd'*32} for i in range(5)}}
        return root, output, ready, nodes

    def test_corrected_role_provenance_rejects_prefixed_test_and_wrong_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.fixture(checkout)
            inputs=['crates/cec-store/src/validation.rs','crates/cec-abci/src/b03_native_tests.rs']
            for p in inputs:
                path=checkout/p;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('corrected-'+p)
            roles={role:{'sha256':str(i)*64,'bytes':i} for i,role in enumerate(('node','test','guard','helper','engine'),1)}
            roles['inspector']={'sha256':f5.F3_INSPECTOR}
            origins={role:{'sha256':roles[role]['sha256'],'profile':f5.F3_PROFILE,
                          'input_source_sha256':{p:f5.digest(checkout/p) for p in inputs[:1 if role=='node' else 2]}}
                     for role in ('node','test')}
            build={'roles':roles,'provenance':{'profile':f5.F3_PROFILE,'role_origins':origins}}
            save(root/'artifact-build.json',{'build':build})
            with patch.object(f5,'CHECKOUT',checkout):
                f5.f5_role_binding(root,build,{'roles':roles,'role_origins':origins})
                for role in ('node','test'):
                    bad=json.loads(json.dumps(build));bad['provenance']['role_origins'][role]['input_source_sha256'][inputs[0]]='00'*32
                    with self.assertRaisesRegex(ValueError,'F5_COMPILED_CORRECTED_INPUT'):
                        f5.f5_role_binding(root,bad)
                bad=json.loads(json.dumps(build));bad['roles']['test']['sha256']=f5.F5_PREFIX_TEST
                bad['provenance']['role_origins']['test']['sha256']=f5.F5_PREFIX_TEST
                with self.assertRaisesRegex(ValueError,'F5_REFUSE_PREFIX_FINANCIAL_TEST'):
                    f5.f5_role_binding(root,bad)
                with self.assertRaisesRegex(ValueError,'F5_REVIEWED_ACTUAL_ROLES_AND_ORIGINS'):
                    f5.f5_role_binding(root,build,{'roles':{},'role_origins':origins})

    def test_released_ready_binds_exact_manifest_reopen_history_and_consumes_once(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.fixture(checkout)
            identity=f5.root_identity(root)
            prepared=json.loads((output/'prepared.json').read_text())
            save(root/'prepared.json',prepared)
            save(root/'result.json',{'status':'FAIL','all_reaped':True,'within_900s':True})
            save(root.parent/'native-use.json',{'new_root':identity})
            priors={}
            for task in ('f3','f4'):
                prior=checkout/f'.local/dpos-b03-{task}/continuation-01';prior.mkdir(parents=True);priors[task]=prior
                save(prior.parent/'native-use.json',{'instance':identity})
                save(prior/'result.json',{'status':'FAIL','all_reaped':True,'within_900s':True})
            f4=priors['f4'];(f4/'observed-all-old.manifest').write_bytes(b'exact-fixture-manifest')
            manifest_sha=f5.digest(f4/'observed-all-old.manifest')
            (root/'original.reserve').write_bytes(b'original-reserve');(root/'admission.public').write_bytes(b'used-original-admission')
            capture=Path(ready['history']).parent
            slots=[]
            for i in range(5):
                path=capture/f'v{i}/block-8.json';path.write_bytes(b'original-signed-H8')
                slots.append({'index':i,'height':8,'app_hash_hex':'dd'*32,
                              'files':[{'path':str(path.relative_to(capture)),'bytes':path.stat().st_size,'sha256':f5.digest(path)}]})
            save(capture/'capture.json',{'schema':'cec-b03-f2-stopped-public-history-capture-v1','sources_unchanged':True,
                 'captured_height':8,'capture_binary_sha256':f5.F3_INSPECTOR,'slots':slots})
            first={'status':'PASS_EXACT_INSTALLED_CUT_RELEASED','height':8,'manifest_sha256':manifest_sha,
                   'manifest_root':f5.F5_MANIFEST_ROOT,'all_old_reports':4,'all_target_acks':5,
                   'missing_v4_ack_refused':True,'same_used_v4_reopened':True,'exact_retry_no_duplicate_effects':True,'all_financial_ready':True}
            save(output/'first-cut.json',first)
            for name in ('rotation-certification.json','handler-preflight.json','source-routing.json'):save(output/name,{'result':'retained-fixture'})
            bindings={'prepared_sha256':root/'prepared.json','f2_result_sha256':root/'result.json',
                      'f2_marker_sha256':root.parent/'native-use.json','f3_result_sha256':priors['f3']/'result.json',
                      'f3_marker_sha256':priors['f3'].parent/'native-use.json','f4_result_sha256':f4/'result.json',
                      'f4_marker_sha256':f4.parent/'native-use.json','genesis_sha256':root/'engine-genesis.json',
                      'public_sha256':root/'public.json','network_sha256':root/'network.json',
                      'reservation_sha256':root/'original.reserve','admission_sha256':root/'admission.public',
                      'manifest_sha256':f4/'observed-all-old.manifest','first_cut_sha256':output/'first-cut.json',
                      'rotation_certification_sha256':output/'rotation-certification.json','handler_preflight_sha256':output/'handler-preflight.json'}
            ready.update({k:f5.digest(path) for k,path in bindings.items()})
            ready.update(schema='cec-b03-f5-retained-ready-v1',status='PASS_RETAINED_H8_RELEASED_READY',root_identity=identity,
                         profile=f5.F3_PROFILE,run_id='ee'*16,candidate_sha256=prepared['candidate_sha256'],
                         completed_entry_sha256={stem:f5.digest(root/f'{stem}.entry') for stem in ('register','enroll','bond','rotate')},
                         capture_sha256=f5.digest(capture/'capture.json'),
                         private_history_sha256={str(path.relative_to(root)):f5.digest(path) for i in range(6) for path in
                             (root/f'v{i}/guard/journal.bin',root/f'v{i}/engine/config/priv_validator_key.json',root/f'v{i}/engine/data/priv_validator_state.json')},
                         phase_receipts={name:f5.digest(output/name) for name in ('first-cut.json','rotation-certification.json','handler-preflight.json','source-routing.json')})
            save(output/'ready.json',ready)
            review={**prepared,'schedule':f5.SCHEDULE,'focused_checks':'PASS','independent_review':'PASS'}
            save(output/'review.json',review)
            prepared.update(ready_sha256=f5.digest(output/'ready.json'),review_sha256=f5.digest(output/'review.json'))
            save(output/'prepared.json',prepared)
            save(output/'artifact-build.json',{'build':'reviewed-selection-fixture'})
            old_markers={str(path):path.read_bytes() for path in (root.parent/'native-use.json',priors['f3'].parent/'native-use.json',f4.parent/'native-use.json')}
            with patch.multiple(f5,CHECKOUT=checkout,EXPECTED_CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json',F5_MANIFEST_SHA256=manifest_sha), \
                 patch.object(f5,'f5_role_binding'):
                self.assertEqual(f5.installed_ready(root,'aa'*32,output/'review.json',{}),ready)
                for mutation,pattern in (({'schema':'cec-b03-f5-capture-v1'},'F5_RETAINED_H8_READY_SCHEMA_IDENTITY'),
                                         ({'histories':{}},'F5_EXACT_F4_H8_HISTORY'),
                                         ({'private_history_sha256':{}},'F5_ALL_ORIGINAL_PRIVATE_HISTORIES')):
                    save(output/'ready.json',{**ready,**mutation})
                    with self.assertRaisesRegex(ValueError,pattern):f5.installed_ready(root,'aa'*32,output/'review.json',{})
                save(output/'ready.json',ready)
                bound=f5.consume_retained_allowance(root,prepared,'aa'*32,100,{},ready,output/'review.json')
                self.assertEqual(bound['schema'],'cec-dpos-b03-f5-native-use-v1')
                self.assertEqual(bound['f5_ready'],ready)
                self.assertTrue(bound['partial_or_spawn_failure_consumes'])
                with self.assertRaises(FileExistsError):f5.consume_retained_allowance(root,prepared,'aa'*32,200,{},ready,output/'review.json')
            self.assertEqual(old_markers,{path:Path(path).read_bytes() for path in old_markers})

    def test_offline_sequence_finishes_cut_then_certifies_without_spawns(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.fixture(checkout)
            owned=Mock();owned.records=[]
            spawn=owned.spawn
            with patch.multiple(f5,CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'), \
                 patch.object(f5,'verify_materialized'),patch.object(f5,'f5_role_binding'), \
                 patch.object(f5.b01,'Owned',return_value=owned),patch.object(f5.b01,'cleanup',return_value=[]):
                f5.prepare_installed_cut(root,'aa'*32,{})
            spawn.assert_not_called()
            self.assertEqual([c.args[0] for c in owned.finite.call_args_list],
                             ['verify-routing','prepare-installed-cut','rotate','rotation-application'])
            self.assertTrue(all(c.args[2]==255 for c in owned.finite.call_args_list))
            self.assertFalse((output.parent/'native-use.json').exists())
            for path in output.glob('installed-cut-preparation-01/*/result.json'):
                result=json.loads(path.read_text());self.assertTrue(result['all_reaped']);self.assertFalse(result['service_spawn'])

    def test_refusal_requires_exact_production_wrapper_and_natural_exit(self):
        reason = 'B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion'
        expected = 'native guard failed closed: ' + reason
        f5.exact_refusal(1, expected + '\n')
        for code, error in ((0, expected), (2, expected), (1, reason),
                            (1, expected + ': setup failed'),
                            (1, expected + '\npermission denied')):
            with self.subTest(code=code, error=error):
                with self.assertRaisesRegex(ValueError, 'F1_EXACT_NATURAL_AUTHENTICATED_REFUSAL'):
                    f5.exact_refusal(code, error)

    def test_actual_run_remaining_tail_uses_f2_inspector_dynamic_schedule_and_final_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory);root,output,ready,nodes=self.fixture(checkout)
            actor=Mock();actor.poll.return_value=None
            rejected=Mock();rejected.poll.return_value=1;rejected.wait.return_value=1
            owned=Mock();owned.records=[]
            jobs=[];height=[8]
            def spawn(label,args):
                if label=='engine-create-rejected-old-key-start':
                    (output/(label+'.stderr')).write_text('native guard failed closed: B03_INELIGIBLE_IDENTITY: authenticated effective native exclusion\n')
                    return rejected
                return actor
            spawn_mock=owned.spawn
            spawn_mock.side_effect=spawn
            def finite(label,args,seconds,extra=None):
                if label=='bind-new-5':return
                if not label.startswith('capture-'):
                    self.assertEqual(args[0],output/'bin/test')
                    self.assertEqual(args[2],'b03_native_tests::retained_f5_phase')
                    self.assertEqual(extra['CEC_B03_PHASE'],label)
                    return
                self.assertEqual(args[0],output/'bin/inspector')
                job_path=Path(extra['CEC_B03_F1_CAPTURE_JOB']);job=json.loads(job_path.read_text());jobs.append(job)
                self.assertEqual(job['schema'],'cec-b03-f2-stopped-public-history-job-v1')
                self.assertEqual(job['run'],str(root))
                self.assertEqual(job['capture_binary_sha256'],f5.digest(output/'bin/inspector'))
                capture=Path(job['output_directory']);self.assertTrue(capture.name.startswith('f5-'))
                save(capture/'capture.json', {'schema':'cec-b03-f2-stopped-public-history-capture-v1',
                     'sources_unchanged':True,'captured_height':height[0],
                     **{k:job[k] for k in ('run_id','config_hash','engine_genesis_sha256','capture_binary_sha256')},
                     'slots':[{'index':s['index'],'height':height[0],'app_hash_hex':s['expected_app_hash'],'files':[]} for s in job['slots']]})
                for slot in job['slots']:(capture/f"v{slot['index']}").mkdir()
                save(capture/'v0/commit-17.json',{'result':{}})
            owned.finite.side_effect=finite
            def rpc(node,path,deadline):
                if path.startswith('/broadcast'):
                    height[0]=11 if (root/'rotate.entry').read_bytes().hex() in path else 19
                    return b'{}',{'code':0}
                if path.startswith('/block?'):
                    h=int(path.split('=')[1]);stem={11:'rotate',19:'original'}.get(h)
                    txs=[base64.b64encode((root/f'{stem}.entry').read_bytes()).decode()] if stem else []
                    return b'{}',{'block':{'data':{'txs':txs}}}
                if path.startswith('/commit?'):
                    addresses=[hashlib.sha256(bytes.fromhex(nodes[i]['public_key_hex'])).digest()[:20].hex() for i in (0,1,2,3,5)]
                    return b'',{'signed_header':{'commit':{'signatures':[{'validator_address':a,'block_id_flag':2} for a in addresses]}}}
                if path.startswith('/validators?'):
                    return b'',{'total':'5','validators':[{'address':hashlib.sha256(bytes.fromhex(nodes[i]['public_key_hex'])).digest()[:20].hex(),
                                                         'voting_power':str(5 if i==5 else 1)} for i in (0,1,2,3,5)]}
                return b'',{'sync_info':{'latest_block_height':str(height[0])}}
            def wait_until(deadline,actors,condition,label):
                if label.startswith('NATIVE_HEIGHT_'):height[0]=int(label.rsplit('_',1)[1])
                self.assertTrue(condition())
            def application(address,path,config,expected,deadline):
                return expected if expected is not None else {'height':height[0],'state_hash':'ab'*32}
            with ExitStack() as stack:
                stack.enter_context(patch.multiple(f5,CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'))
                for item in [patch.object(f5,'installed_ready',return_value=ready),patch.object(f5,'verify_materialized',return_value={}),
                    patch.object(f5,'consume_retained_allowance'),patch.object(f5.b01,'Owned',return_value=owned),
                    patch.object(f5.b01,'cleanup',return_value=[]),patch.object(f5,'original',return_value=['guard','start']),
                    patch.object(f5,'checked_application',side_effect=application),patch.object(f5.s11,'wait_until',side_effect=wait_until),
                    patch.object(f5.s11,'bounded_rpc',side_effect=rpc),patch.object(f5,'live_rpc',side_effect=lambda actors,node,path,deadline:rpc(node,path,deadline)),
                    patch.object(f5.s11,'stop_native',return_value=[]),patch.object(f5.s11,'stop_apps',return_value=[]),
                    patch.object(f5.s08,'trace_records',return_value=[{'sign_height':17,'parent_height':16}]),
                    patch.object(f5.s11,'journal',return_value=([],b'complete-own-journal')),
                    patch.object(f5,'retained_precommit',return_value={'height':17}),patch.object(f5,'transfer_native')]:stack.enter_context(item)
                f5.run(root,'aa'*32,output/'review.json',{})
                f5.collect(root)
            phases=[c.args[0] for c in owned.finite.call_args_list]
            self.assertEqual(phases,['capture-successor-E-minus-one','anchor-key','key-transfer','bind-new-5',
                                     'capture-successor-authenticated-before-original-completion','complete',
                                     'capture-final-named-checkpoint','replay'])
            self.assertEqual([j['expected_height'] for j in jobs],[16,18,20])
            calls=spawn_mock.call_args_list
            for i,call in enumerate(calls[:5]):
                self.assertEqual(call.args[0],f'app-1-{i}')
                args=call.args[1];self.assertNotIn('--create',args)
                self.assertEqual(args[args.index('--reopen-native-history')+1],Path(ready['histories'][str(i)]))
            self.assertFalse((output/'contribution-7.json').exists())
            self.assertFalse((output/'enroll-submission.json').exists())
            selection=json.loads((output/'selection.json').read_text())
            self.assertEqual(selection['key_schedule'],{'request_height':11,'selection':15,'parent':16,'E':17,'follow':18})
            self.assertEqual(selection['final_height'],19)
            self.assertEqual(json.loads((output/'old-key-refusal.json').read_text())['exit_code'],1)
            self.assertTrue(json.loads((output/'result.json').read_text())['all_reaped'])


if __name__=='__main__':unittest.main()
