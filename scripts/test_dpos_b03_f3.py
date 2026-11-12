"""Changed F3 task/retained-F2 joins; no services, writer opens, proofs or signing."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('b03_f3_entry_test', Path(__file__).with_name('dpos-b03-f3.py'))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)
f3 = entry.controller


class F3Controller(unittest.TestCase):
    def test_exact_instance_permit_output_and_correct_capture_schema(self):
        self.assertEqual(f3.TASK, 'B03-F3')
        self.assertEqual(f3.ROOT, f3.CHECKOUT/'.local/dpos-b03-f2/native-01')
        self.assertEqual(f3.OUTPUT, f3.CHECKOUT/'.local/dpos-b03-f3/continuation-01')
        self.assertEqual(f3.MARKER, f3.CHECKOUT/'.local/dpos-b03-f3/native-use.json')
        self.assertEqual(f3.stopped_capture_schema(f3.ROOT), 'cec-b03-f2-stopped-public-history-job-v1')
        for root in (f3.OUTPUT, f3.CHECKOUT/'.local/dpos-b03-f1/native-01', f3.ROOT.parent/'native-02'):
            with self.assertRaisesRegex(ValueError, 'EXACT_TASK_STOPPED_CAPTURE_PAIR'):
                f3.stopped_capture_schema(root)
        self.assertEqual(f3.executable(f3.ROOT, 'inspector'), f3.OUTPUT/'bin/inspector')
        self.assertEqual(f3.capture_paths(f3.ROOT, 'member-E-minus-one'),
                         (f3.ROOT/'captures/f3-member-E-minus-one', f3.OUTPUT/'capture-job-member-E-minus-one.json'))
        for label in ('../outside', '/tmp/capture', ''):
            with self.assertRaisesRegex(ValueError,'EXACT_STOPPED_CAPTURE_LABEL'):
                f3.capture_paths(f3.ROOT,label)
        with self.assertRaisesRegex(ValueError, 'F3_SINGLE_EXACT_TASK_SELECTION'):
            f3.select_f3()

    def test_no_fresh_prepare_or_phase_can_dispatch(self):
        with self.assertRaisesRegex(ValueError, 'F3_FORBIDS_FRESH_PREPARATION'):
            f3.prepare(f3.ROOT, None, '', {})
        owned = Mock()
        for phase in ('init', 'prepare', 'preflight', 'preflight-resume', 'enroll', 'register'):
            with self.assertRaisesRegex(ValueError, 'F3_FORBIDS_FRESH_PHASE_OR_REGISTRATION'):
                f3.phase(owned, f3.ROOT, phase)
        owned.finite.assert_not_called()
        f3.phase(owned, f3.ROOT, 'continue-registered', history=f3.ROOT/'captures/registered-observation-02/v0')
        self.assertEqual(owned.finite.call_args.args[1][0], f3.OUTPUT/'bin/test')
        self.assertEqual(owned.finite.call_args.args[1][2], 'b03_native_tests::retained_f3_phase')

    def test_partial_or_consumed_f3_marker_refuses_before_readiness(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory)/'native-use.json'
            for raw in ('', '{', '{"consumed":true}'):
                marker.write_text(raw)
                with patch.object(f3, 'MARKER', marker):
                    with self.assertRaisesRegex(ValueError, 'F3_SINGLE_USE_NO_RESUME'):
                        f3.retained_ready(f3.ROOT, '', None, {})

    def fixture(self, checkout):
        root = checkout/'.local/dpos-b03-f2/native-01'
        output = checkout/'.local/dpos-b03-f3/continuation-01'
        output.mkdir(parents=True)
        capture = root/'captures/registered-observation-02'
        capture.mkdir(parents=True)
        save = lambda p, value: p.write_text(json.dumps(value))
        roles = {k:{'sha256':str(i)*64,'bytes':i} for i,k in enumerate(('node','guard','helper','engine'),1)}
        build = {'roles':{**roles,'inspector':{'sha256':f3.F3_INSPECTOR}},'provenance':{'profile':f3.F3_PROFILE}}
        candidates = {s:'candidate-'+s for s in ('original','register','enroll','bond','rotate')}
        for stem,raw in candidates.items(): (root/f'{stem}.candidate').write_text(raw)
        candidate_hashes = {s:f3.digest(root/f'{s}.candidate') for s in candidates}
        save(root/'prepared.json', {'profile':f3.F3_PROFILE,'candidate_sha256':candidate_hashes})
        save(root/'result.json', {'all_reaped':True,'within_900s':True,'status':'FAIL'})
        save(root.parent/'native-use.json', {'new_root':f3.root_identity(root)})
        save(root/'artifact-build.json', {'build':{'roles':roles}})
        save(output/'artifact-build.json', {'build':build})
        for name in ('engine-genesis.json','public.json','network.json'): save(root/name,{})
        (root/'original.reserve').write_bytes(b'original-reservation')
        for stem in ('enroll','bond'): (root/f'{stem}.entry').write_text(stem+'-certified-entry')
        save(output/'retained-readiness.json', {'status':'PASS'})
        slots=[]
        heads={}
        for i in range(4):
            (capture/f'v{i}').mkdir()
            file=capture/f'v{i}/block-1.json';file.write_text('retained-block')
            slots.append({'index':i,'height':1,'app_hash_hex':'ab'*32,'tip_post_state_authenticated':False,
                          'files':[{'path':str(file.relative_to(capture)),'bytes':file.stat().st_size,'sha256':f3.digest(file)}]})
            heads[str(i)]={'height':1,'state_hash':'ab'*32}
        save(capture/'capture.json', {'schema':'cec-b03-f2-stopped-public-history-capture-v1',
             'capture_binary_sha256':f3.F3_INSPECTOR,'sources_unchanged':True,'captured_height':1,'slots':slots})
        ready={'status':'PASS_RETAINED_H1_READY','root_identity':f3.root_identity(root),'profile':f3.F3_PROFILE,
               'candidate_sha256':candidate_hashes,'entry_sha256':{s:f3.digest(root/f'{s}.entry') for s in ('enroll','bond')},
               'history':str(capture/'v0'),'capture_sha256':f3.digest(capture/'capture.json'),'heads':heads}
        for key,path in [('prepared_sha256',root/'prepared.json'),('result_sha256',root/'result.json'),
                         ('f2_marker_sha256',root.parent/'native-use.json'),('genesis_sha256',root/'engine-genesis.json'),
                         ('public_sha256',root/'public.json'),('network_sha256',root/'network.json'),
                         ('reservation_sha256',root/'original.reserve'),('retained_readiness_sha256',output/'retained-readiness.json')]:
            ready[key]=f3.digest(path)
        save(output/'ready.json',ready)
        review={'build_id':'cd'*32,'schedule':f3.SCHEDULE,'focused_checks':'PASS','independent_review':'PASS'}
        save(output/'review.json',review)
        prepared={'build_id':'cd'*32,'profile':f3.F3_PROFILE,'candidate_sha256':candidate_hashes,
                  'ready_sha256':f3.digest(output/'ready.json'),'review_sha256':f3.digest(output/'review.json')}
        save(output/'prepared.json',prepared)
        return root,output,ready,prepared,build

    def test_retained_readiness_checks_real_files_profile_roles_and_root(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory)
            root,output,ready,prepared,build=self.fixture(checkout)
            with patch.multiple(f3,CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'):
                self.assertEqual(f3.retained_ready(root,'cd'*32,output/'review.json',build),ready)
                with self.assertRaisesRegex(ValueError,'F3_EXACT_RETAINED_INSTANCE_AND_OUTPUT'):
                    f3.retained_ready(root.parent/'native-02','cd'*32,output/'review.json',build)
                bad={**build,'provenance':{'profile':'ff'*32}}
                with self.assertRaisesRegex(ValueError,'F3_UNCHANGED_AUTHENTICATED_PROFILE'):
                    f3.retained_ready(root,'cd'*32,output/'review.json',bad)
                bad={**build,'roles':{**build['roles'],'node':{'sha256':'ff'*32,'bytes':1}}}
                with self.assertRaisesRegex(ValueError,'F3_REUSED_COMPATIBLE_ROLE_node'):
                    f3.retained_ready(root,'cd'*32,output/'review.json',bad)
                bad={**build,'roles':{**build['roles'],'inspector':{'sha256':'37'*32}}}
                with self.assertRaisesRegex(ValueError,'F3_CORRECTED_INSPECTOR_ROLE'):
                    f3.retained_ready(root,'cd'*32,output/'review.json',bad)
                (root/'original.candidate').write_text('replacement-candidate')
                with self.assertRaisesRegex(ValueError,'F3_UNCHANGED_CANDIDATE_BYTES'):
                    f3.retained_ready(root,'cd'*32,output/'review.json',build)

    def test_exclusive_f3_marker_binds_f2_and_never_changes_f2_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory)
            root,output,ready,prepared,build=self.fixture(checkout)
            marker=output.parent/'native-use.json'
            old=(root.parent/'native-use.json').read_bytes()
            with patch.multiple(f3,CHECKOUT=checkout,EXPECTED_CHECKOUT=checkout,ROOT=root,OUTPUT=output,MARKER=marker):
                bound=f3.consume_retained_allowance(root,prepared,'cd'*32,10,{},ready,output/'review.json')
                self.assertEqual(bound['instance'],f3.root_identity(root))
                self.assertEqual(bound['selection'],f3.root_identity(output))
                self.assertEqual(bound['deadline_monotonic'],910)
                self.assertEqual(bound['work_end_monotonic'],790)
                self.assertEqual(bound['f2_marker_sha256'],f3.digest(root.parent/'native-use.json'))
                with self.assertRaises(FileExistsError):
                    f3.consume_retained_allowance(root,prepared,'cd'*32,20,{},ready,output/'review.json')
                self.assertEqual((root.parent/'native-use.json').read_bytes(),old)

    def test_continuation_starts_h1_apps_then_submits_enrollment_without_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout=Path(directory)
            root,output,ready,prepared,build=self.fixture(checkout)
            prepared.update(controller_sha256='aa'*32,source_revision='b'*40)
            (output/'prepared.json').write_text(json.dumps(prepared))
            review={**prepared,'focused_checks':'PASS','independent_review':'PASS'}
            (output/'review.json').write_text(json.dumps(review))
            nodes=[{'abci':f'127.0.0.1:{i+1}','rpc':f'http://127.0.0.1:{i+10}'} for i in range(6)]
            (root/'network.json').write_text(json.dumps({'nodes':nodes}))
            (root/'public.json').write_text(json.dumps({'app_hash_hex':'00'*32,'config_hash_hex':'11'*32}))
            for i in range(4):
                path=root/f'v{i}/engine/config';path.mkdir(parents=True)
                (path/'cec-native-authority.json').write_text('{}')
            actor=Mock();actor.poll.return_value=None
            owned=Mock();owned.records=[];owned.spawn.return_value=actor
            spawn=owned.spawn
            def wait_until(deadline,actors,ready_check,label):
                self.assertTrue(ready_check())
            with patch.multiple(f3,ROOT=root,OUTPUT=output,MARKER=output.parent/'native-use.json'), \
                 patch.object(f3,'retained_ready',return_value=ready), \
                 patch.object(f3,'verify_materialized',return_value={}), \
                 patch.object(f3,'consume_retained_allowance'), \
                 patch.object(f3.b01,'Owned',return_value=owned), \
                 patch.object(f3.b01,'cleanup',return_value=[]), \
                 patch.object(f3,'original',return_value=['guard','start']), \
                 patch.object(f3,'checked_application',return_value=ready['heads']['0']) as checked, \
                 patch.object(f3.s11,'wait_until',side_effect=wait_until), \
                 patch.object(f3.s11,'bounded_rpc',return_value=(b'',{'sync_info':{}})), \
                 patch.object(f3,'live_rpc',return_value=(b'{"code":1}',{'code':1})) as rpc:
                with self.assertRaisesRegex(ValueError,'EXACT_GUARDED_ENTRY_ADMISSION_enroll'):
                    f3.run(root,'cd'*32,output/'review.json',build)
            self.assertEqual(checked.call_count,4)
            for i,call in enumerate(checked.call_args_list):
                self.assertEqual(call.args[3],ready['heads'][str(i)])
            calls=spawn.call_args_list
            self.assertEqual(len(calls),8)
            for i,call in enumerate(calls[:4]):
                args=call.args[1]
                self.assertEqual(args[0],output/'bin/node')
                self.assertNotIn('--create',args)
                self.assertEqual(args[args.index('--reopen-native-history')+1],Path(ready['history']).parent/f'v{i}')
            self.assertEqual(rpc.call_count,1)
            self.assertIn((root/'enroll.entry').read_bytes().hex(),rpc.call_args.args[2])
            owned.finite.assert_not_called()
            self.assertTrue((output/'result.json').exists())
            self.assertEqual(json.loads((root/'result.json').read_text())['status'],'FAIL')


if __name__=='__main__':
    unittest.main()
