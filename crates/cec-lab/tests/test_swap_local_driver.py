#!/usr/bin/env python3
"""File-only controls: no wallet, native daemon or external RPC is invoked."""
import importlib.util
import json
from pathlib import Path
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('swap_local_driver', ROOT/'scripts/cec-swap-local.py')
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class Controls(unittest.TestCase):
    def arguments(self, path, **changes):
        args = dict(repository=ROOT, run=path, timeout_seconds=5400, cec_delay=1800,
                    validator_count=9, pair='btc', user_role='external', scenario='success', attempt='component01', external_delay=900)
        args.update(changes)
        return SimpleNamespace(**args)

    def test_current_actor_startup_precedes_party_initialization_and_quote(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';run=driver.Driver(self.arguments(path));path.mkdir()
            run.configs={'A':{'role':'CecContributor'},'B':{'role':'ExternalContributor'}}
            events=[]
            run.start_rooted_wallets=lambda:events.append('actors-ready')
            def actor(who,action,**fields):
                events.append((who,action))
                self.assertEqual(events[0],'actors-ready')
                if action=='init':
                    directory=path/f'actor-{who}';directory.mkdir()
                    driver.save(directory/'public.json',{'role':who})
                elif action=='offer':raise driver.Failure('CONTROL_STOP_BEFORE_QUOTE')
                else:self.fail('Unexpected operation before quote')
            run.actor=actor
            with self.assertRaisesRegex(driver.Failure,'CONTROL_STOP_BEFORE_QUOTE'):
                run.lifecycle()
            self.assertEqual(events,['actors-ready',('B','init'),('A','init'),('A','offer')])
            self.assertFalse((path/'swap-lock.bin').exists())

    def test_current_actor_startup_failure_prevents_party_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';run=driver.Driver(self.arguments(path));path.mkdir()
            run.start_rooted_wallets=mock.Mock(side_effect=driver.Failure('CURRENT_STARTUP_REFUSED'))
            run.actor=mock.Mock()
            with self.assertRaisesRegex(driver.Failure,'CURRENT_STARTUP_REFUSED'):
                run.lifecycle()
            run.actor.assert_not_called()
            self.assertEqual(list(path.iterdir()),[])

    def test_fresh_identity_path_is_never_overwritten_or_symlinked(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            original = base/'original'
            original.mkdir()
            for path in (original, base/'alias'):
                if path.name=='alias':path.symlink_to(original, target_is_directory=True)
                with self.assertRaises(driver.Failure):driver.Driver(self.arguments(path))
            self.assertEqual(list(original.iterdir()), [])

    def test_absolute_runtime_keeps_native_cleanup_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'new'
            with self.assertRaises(driver.Failure):
                driver.Driver(self.arguments(path, timeout_seconds=2000))
            run = driver.Driver(self.arguments(path))
            self.assertEqual(run.cleanup_reserve, 300)
            self.assertLessEqual(run.remaining(), 5100)
            self.assertEqual(run.result['required_quorum'], 7)
            small = driver.Driver(self.arguments(path, validator_count=4))
            self.assertEqual(small.result['required_quorum'], 3)
            self.assertFalse(path.exists())

    def test_private_evidence_create_new_preserves_original_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'failed.json'
            driver.save(path, {'status':'FAIL','attempt':1})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):driver.save(path, {'status':'PASS','attempt':2})
            self.assertEqual(json.loads(path.read_text())['status'], 'FAIL')

    def test_bitcoin_bootstrap_requires_canonical_live_clock_envelope(self):
        info={'bestblockhash':'actual','mediantime':970}
        header={'hash':'actual','mediantime':970,'time':1000,'height':108}
        self.assertEqual(driver.bitcoin_clock_preflight(info,header,1000)['median_time_past'],970)
        for changed in ({'mediantime':1003},{'time':1003},{'mediantime':879},{'hash':'other'}):
            candidate={**header,**changed}
            chain={**info,'mediantime':candidate['mediantime']}
            with self.assertRaises(driver.Failure):driver.bitcoin_clock_preflight(chain,candidate,1000)

    def test_crash_retry_retains_original_identity_and_intent(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,fault_action='fund-external',fault_point='after-submit'))
            path.mkdir()
            calls=[]
            def controlled(label,argv,request=None,**options):
                calls.append((argv,request,options))
                return {'accepted':True}
            run.command=controlled
            intent=run.intent('fund-external')
            run.actor('B','fund-external',intent=intent)
            self.assertEqual([c[1]['action'] for c in calls],['fund-external','resume','fund-external'])
            self.assertEqual(calls[0][1]['intent'],calls[2][1]['intent'])
            self.assertEqual(calls[0][0],calls[2][0])
            self.assertEqual(calls[0][2]['expected_exit'],98)
            self.assertEqual(json.loads((path/'swap-fault.json').read_text())['original_state_retained'],True)
            run.actor('B','fund-external',intent=intent)
            self.assertEqual(len(calls),4)

    def test_marker_parent_kills_and_retains_expected_signal(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,fault_case=7))
            path.mkdir()
            (path/'logs').mkdir()
            code="""import os,json,time
p=os.environ['CEC_SWAP_LOCAL_FAULT_MARKER']
fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
os.write(fd,json.dumps({'point':os.environ['CEC_SWAP_LOCAL_FAULT_POINT'],'action':'test'}).encode())
os.fsync(fd);os.close(fd)
while True:time.sleep(1)
"""
            run.command('marker',[sys.executable,'-c',code],marker_point='adapter-submit-before')
            self.assertTrue(run.fault_injected)
            self.assertEqual(run.commands[0]['exit'],-9)
            evidence=json.loads((path/'swap-fault.json').read_text())
            self.assertEqual(evidence['expected_exit'],-9)
            self.assertTrue(evidence['original_state_retained'])

    def test_initializer_failure_survives_absent_and_partial_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary)
            for present in (False,True):
                run=base/f'run-{present}'
                if present:run.mkdir()
                completed=SimpleNamespace(returncode=101,stdout=b'public setup output',stderr=b'failure'*200000)
                evidence=driver.initializer_diagnostics(run,completed)
                directory=Path(evidence['directory'])
                self.assertEqual(directory.stat().st_mode & 0o777,0o700)
                self.assertEqual((directory/'stderr.log').stat().st_mode & 0o777,0o600)
                self.assertTrue(evidence['streams']['stderr']['truncated'])
                self.assertEqual(evidence['streams']['stderr']['retained_bytes'],1024*1024)
                self.assertEqual(json.loads((directory/'result.json').read_text())['exit'],101)
                with self.assertRaises(FileExistsError):driver.initializer_diagnostics(run,completed)

    def test_compatible_queue_reaps_each_cut_and_reopens_same_intent(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,fault_cases=[[6,2,5,1]],fault_case=None))
            path.mkdir()
            (path/'logs').mkdir()
            (path/'bin').mkdir()
            image=path/'bin/cec-swap-lab'
            # Pure process-control stand-in; no wallet, crypto or RPC exists.
            image.write_text(f'#!{sys.executable}\n'+"""import os,json,time,sys
request=json.load(sys.stdin)
if 'CEC_SWAP_LOCAL_FAULT_POINT' in os.environ:
 p=os.environ['CEC_SWAP_LOCAL_FAULT_MARKER']
 fd=os.open(p+'.pending',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
 os.write(fd,json.dumps({'point':os.environ['CEC_SWAP_LOCAL_FAULT_POINT'],'action':'test'}).encode())
 os.fsync(fd);os.close(fd);os.link(p+'.pending',p);os.unlink(p+'.pending')
 while True:time.sleep(1)
print(json.dumps({'intent':request['intent'],'state':'CONTROL_REOPENED'}))
""")
            image.chmod(0o700)
            intent=run.intent('fund-cec')
            result=run.actor('A','fund-cec',intent=intent)
            self.assertEqual(result['intent'],intent)
            self.assertEqual(run.hit_faults,{1,2,5,6})
            self.assertEqual(run.recovered_faults,run.hit_faults)
            self.assertEqual(run.pending_faults,[])
            self.assertEqual([command['exit'] for command in run.commands],[-9,-9,-9,-9,-9,-9,0])
            self.assertEqual(run.hit_cuts,{'01','02','05-seal','06-seal','05-fund','06-fund'})
            self.assertEqual(run.recovered_cuts,run.hit_cuts)
            self.assertEqual([json.loads((path/f'swap-fault-{cut}.json').read_text())['point']
                              for cut in ['01','02','05-seal','06-seal','05-fund','06-fund']],
                             ['intent-before','intent-after','seal-before','seal-after',
                              'fund-resolution-before','fund-resolution-after'])
            for case in run.hit_faults:
                evidence=json.loads((path/f'swap-fault-{case:02}.json').read_text())
                recovery=json.loads((path/f'swap-fault-{case:02}-recovery.json').read_text())
                self.assertEqual(evidence['operation']['intent'],intent)
                self.assertEqual(recovery['same_intent'],intent)
            self.assertEqual(run.env['CEC_LAB_REPOSITORY'],str(ROOT))

    def test_required_fault_cuts_keep_original_cases_and_pair_specific_disclosure(self):
        btc=driver.fault_cuts('btc',[5,6,13,14,19,20])
        base=driver.fault_cuts('base',[5,6,13,14,19,20])
        self.assertEqual(len(btc),8)
        self.assertEqual({value[0] for value in btc.values()},{5,6,13,14,19,20})
        self.assertEqual(btc['13'][3],'adapter-submit-before')
        self.assertEqual(base['13'][3],'adapter-prepare-before')
        self.assertEqual(btc['19'][3],'completion-before')
        self.assertEqual(btc['20'][3],'completion-after')

    def test_offline_interval_requires_reaped_group_and_unchanged_protected_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,offline_seconds=.01))
            path.mkdir();(path/'logs').mkdir();(path/'bin').mkdir()
            actor=path/'actor-B';actor.mkdir();(actor/'journal').write_bytes(b'control ciphertext')
            wallet=path/'wallets/B';wallet.mkdir(parents=True);(wallet/'journal').write_bytes(b'control ciphertext')
            run.configs={'B':{'run':str(path),'directory':str(actor)}}
            image=path/'bin/cec-swap-lab'
            image.write_text(f'#!{sys.executable}\nprint("{{}}")\n');image.chmod(0o700)
            run.command('B-control',[image,run.actor_config('B')])
            run.offline_interval('B')
            evidence=run.result['offline_party']
            self.assertEqual(evidence['protected_state_before'],evidence['protected_state_after'])
            self.assertEqual(evidence['counterparty_commands'],0)
            child=driver.subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True)
            run.commands.append({'argv':[str(image),str(run.actor_config('B'))],'process_group':child.pid})
            try:
                with self.assertRaises(driver.Failure):run.offline_interval('B')
            finally:
                driver.os.killpg(child.pid,driver.signal.SIGKILL);child.wait()

    def test_portable_restore_selects_fresh_config_only_after_reconciliation(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);path=base/'new'
            run=driver.Driver(self.arguments(path,actor_socket_root=base/'sockets'));path.mkdir();(base/'sockets').mkdir()
            run.root=base/'repository';store=run.root/'.local/artifact-store/objects/sha256';store.mkdir(parents=True)
            data=b'public immutable observer control'
            digest=driver.hashlib.sha256(data).hexdigest();observer=store/digest;observer.write_bytes(data)
            run.configs={'A':{'run':str(path),'directory':str(path/'actor-A'),'pair':'btc','role':'CecContributor'}}
            sources=[path/'actor-A',path/'wallets/A',path/'keyrings/A']
            for source in sources:
                source.mkdir(mode=0o700,parents=True);(source/'control').write_bytes(data)
            driver.save(path/'swap-original-A-financial-operation.json',{'action':'claim','intent':run.intent('claim-external')})
            driver.save(path/'swap-wallet-A.json',{'native_observer':str(observer),
                'wallet_dir':str(sources[1]),'keyring_dir':str(sources[2])})
            calls=[]
            run.actor=lambda who,action,**fields: calls.append((who,action,fields)) or {'state':'CONTROL_EXPORTED'}
            def imported(label,argv,request):
                self.assertTrue(all(not source.exists() for source in sources))
                calls.append((label,argv,request))
                return {'state':'PORTABLE_ROOTED_ROLE_BUNDLE_IMPORTED_RESTART_RECONCILIATION_REQUIRED','native_format':'joint'}
            run.command=imported
            run.stop_rooted_daemon=lambda who: calls.append(('stop',who)) or {'exit':0}
            run.repair_rooted_cache=lambda who,result: calls.append(('repair',who)) or {}
            run.start_rooted_daemon=lambda who: calls.append(('start',who)) or {}
            run.rooted_readiness=lambda who: calls.append(('ready',who)) or {}
            run.portable_restore('A')
            self.assertEqual(run.configs['A']['run'],str(base/'new-restored-A'))
            self.assertEqual(run.wallet_config('A'),base/'new-restored-A/swap-wallet-A.json')
            self.assertEqual(run.actor_config('A'),path/'swap-restored-A.json')
            request=json.loads((path/'swap-import-bundle-A.json').read_text())
            self.assertEqual(request['native_observer'],str(observer))
            self.assertNotIn('source_keyring',request)
            self.assertEqual(observer.read_bytes(),data)
            self.assertTrue(run.result['portable_restores']['A']['original_paths_unavailable'])
            for source in sources:
                self.assertEqual((source.with_name(source.name+'.portable-source-retained')/'control').read_bytes(),data)

    def test_fault_queue_parser_preserves_denominator_and_rejects_duplicates(self):
        self.assertEqual(driver.parse_fault_cases('1-16,19,20'),list(range(1,17))+[19,20])
        for invalid in ('1,1','21','5-1','1-4,3','1-1000000000','1-'+'9'*300,'1,'*200):
            with self.assertRaises(Exception):driver.parse_fault_cases(invalid)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(driver.Failure):
                driver.Driver(self.arguments(Path(temporary)/'new',fault_case=[1],fault_cases=[[1,2]]))

    def test_rooted_stop_reaps_original_writer_before_export(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',native_wallet_path='rooted'))
            child=driver.subprocess.Popen([sys.executable,'-c','import sys;sys.stdin.readline()'],
                stdin=driver.subprocess.PIPE,start_new_session=True)
            run.children=[child];run.wallet_daemons={'B':child}
            def stop(who,action):
                self.assertEqual((who,action),('B','actor-stop'))
                child.stdin.write(b'stop\n');child.stdin.flush();child.stdin.close()
                return {'status':'stopped'}
            run.actor=stop
            try:
                evidence=run.stop_rooted_daemon('B')
                self.assertEqual(evidence['exit'],0)
                self.assertTrue(evidence['group_absent'])
                self.assertEqual(run.children,[]);self.assertEqual(run.wallet_daemons,{})
            finally:
                if child.poll() is None:driver.os.killpg(child.pid,driver.signal.SIGKILL);child.wait()

    def test_rooted_repair_uses_signed_prefix_to_exact_protected_height(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);path=base/'network';path.mkdir()
            run=driver.Driver(self.arguments(base/'new',native_wallet_path='rooted'))
            run.run=path;destination=base/'restored';destination.mkdir()
            run.configs={'B':{'run':str(destination)}}
            cache=destination/'history';pages=destination/'pages'
            driver.save(destination/'swap-wallet-B.json',{'history_cache':str(cache),'public_pages_v2':str(pages)})
            original_configuration=(destination/'swap-wallet-B.json').read_bytes()
            pages.mkdir(mode=0o700);driver.save_bytes(pages/'import-created-page',b'original public cache')
            driver.save(path/'manifest.json',{'validators':[{'operator_id':'v001'}]})
            source=path/'evidence/v001';source.mkdir(parents=True)
            cache.mkdir(mode=0o700);files=[];original={}
            for height in (1,2,3):
                for kind in ('block','commit'):
                    driver.save_bytes(source/f'{kind}-{height}.json',f'{kind} {height}'.encode())
                    if height<=2:
                        name=f'{kind}-{height}.json';data=f'original earlier quorum {kind} {height}'.encode()
                        driver.save_bytes(cache/name,data);original[name]=data
                        files.append({'name':name,'bytes':len(data),'sha256':driver.hashlib.sha256(data).hexdigest()})
            driver.save_bytes(cache/'cache.lock',b'')
            imported={'native_report':{'verified_height':2,'private_generation':3},
                      'native_history':{'height':2,'private_generation':3,'files':files,
                                        'source':'ORIGINAL_PROTECTED_PUBLIC_PREFIX'}}
            run.wait=lambda label,predicate:True;calls=[]
            def command(label,argv):
                calls.append(argv)
                self.assertNotIn('verify',argv)
                self.assertEqual(len(list(cache.iterdir())),5)
                self.assertFalse((cache/'block-3.json').exists())
                for name,data in original.items():self.assertEqual((cache/name).read_bytes(),data)
                self.assertEqual(argv[-1],destination/'pages-repaired')
                self.assertFalse(argv[-1].exists())
                self.assertEqual((destination/'swap-wallet-B.json').read_bytes(),original_configuration)
                argv[-1].mkdir(mode=0o700)
                return {'state':'EXACT_PUBLIC_CACHE_REPAIRED','selection':{
                    'verified_height':2,'private_generation':3,'public_cache':'VERIFIED'}}
            run.command=command
            repaired=run.repair_rooted_cache('B',imported)
            self.assertEqual(repaired['protected_height'],2)
            self.assertEqual(len(repaired['public_files']),4)
            self.assertEqual(len(calls),1);self.assertEqual(calls[0][-1],destination/'pages-repaired')
            self.assertFalse(repaired['later_node_commit_recapture_used'])
            self.assertTrue(repaired['original_portable_history_preserved'])
            self.assertEqual((pages/'import-created-page').read_bytes(),b'original public cache')
            self.assertEqual(list(pages.iterdir()),[pages/'import-created-page'])
            self.assertEqual(json.loads((destination/'swap-wallet-B.json').read_text())['public_pages_v2'],
                             str(destination/'pages-repaired'))
            self.assertEqual((destination/'swap-wallet-B.json.before-public-repair').read_bytes(),original_configuration)
            self.assertTrue(all(file.stat().st_mode & 0o777==0o600 for file in cache.iterdir()))

    def test_rooted_repair_wrong_selected_generation_preserves_import_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary);run=driver.Driver(self.arguments(path/'absent',native_wallet_path='rooted'))
            run.run=path;run.configs={'B':{'run':str(path)}}
            cache=path/'history';cache.mkdir(mode=0o700);pages=path/'pages';pages.mkdir(mode=0o700)
            configuration=path/'swap-wallet-B.json'
            driver.save(configuration,{'history_cache':str(cache),'public_pages_v2':str(pages)})
            original=configuration.read_bytes()
            run.command=lambda label,argv:{'state':'EXACT_PUBLIC_CACHE_REPAIRED',
                'selection':{'verified_height':0,'private_generation':4,'public_cache':'VERIFIED'}}
            with self.assertRaisesRegex(driver.Failure,'REPAIR_BINDING'):
                run.repair_rooted_cache('B',{'native_report':{'verified_height':0,'private_generation':3},
                    'native_history':{'height':0,'private_generation':3,'files':[],
                                      'source':'ORIGINAL_PROTECTED_PUBLIC_PREFIX'}})
            self.assertEqual(configuration.read_bytes(),original)
            self.assertEqual(list(pages.iterdir()),[])
            self.assertFalse((path/'swap-wallet-B.json.before-public-repair').exists())

    def test_rooted_repair_refuses_altered_imported_commit_or_report_before_runtime(self):
        for alteration in ('later_commit','report_height','extra_checkpoint'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary);run=driver.Driver(self.arguments(path/'absent',native_wallet_path='rooted'))
                run.run=path;run.configs={'B':{'run':str(path)}}
                cache=path/'history';cache.mkdir(mode=0o700);pages=path/'pages';pages.mkdir(mode=0o700)
                configuration=path/'swap-wallet-B.json'
                driver.save(configuration,{'history_cache':str(cache),'public_pages_v2':str(pages)})
                original=configuration.read_bytes();files=[]
                for kind in ('block','commit'):
                    name=f'{kind}-1.json';data=f'original quorum {kind}'.encode();driver.save_bytes(cache/name,data)
                    files.append({'name':name,'bytes':len(data),'sha256':driver.hashlib.sha256(data).hexdigest()})
                imported={'native_report':{'verified_height':1,'private_generation':3},
                    'native_history':{'height':1,'private_generation':3,'files':files,
                                      'source':'ORIGINAL_PROTECTED_PUBLIC_PREFIX'}}
                if alteration=='later_commit':(cache/'commit-1.json').write_bytes(b'other later quorum vote')
                elif alteration=='report_height':imported['native_history']['height']=2
                else:driver.save_bytes(cache/'commit-2.json',b'later height')
                run.command=mock.Mock()
                with self.assertRaises(driver.Failure):run.repair_rooted_cache('B',imported)
                run.command.assert_not_called();self.assertEqual(configuration.read_bytes(),original)
                self.assertFalse((path/'pages-repaired').exists())

    def test_core_restart_reloads_only_retained_wallet_and_checks_identity(self):
        identity={'walletname':'funder','walletversion':169900,'descriptors':True,'private_keys_enabled':True}
        for already_loaded in (False,True):
            with self.subTest(already_loaded=already_loaded), tempfile.TemporaryDirectory() as temporary:
                run=driver.Driver(self.arguments(Path(temporary)/'new',pair='btc'))
                loaded=['funder'] if already_loaded else [];calls=[]
                def core(method,*args,**options):
                    calls.append((method,args,options))
                    if method=='listwallets':return loaded.copy()
                    if method=='loadwallet':
                        self.assertEqual(args,('funder',));loaded.append('funder');return {'name':'funder'}
                    if method=='getwalletinfo':
                        self.assertEqual(options,{'wallet':'funder'});return {**identity,'scanning':False}
                    self.fail('Unexpected Core operation '+method)
                run.core=core
                result=run.restore_retained_core_wallets({'funder':identity})
                self.assertEqual(result['explicitly_reloaded_wallets'],[] if already_loaded else ['funder'])
                self.assertFalse(result['new_wallet_or_keys_created'])
                self.assertFalse(result['explicit_rescan_requested'])
                self.assertEqual(sum(method=='loadwallet' for method,_,_ in calls),int(not already_loaded))
                altered={**identity,'descriptors':False}
                with self.assertRaisesRegex(driver.Failure,'WALLET_IDENTITY_CHANGED'):
                    run.restore_retained_core_wallets({'funder':altered})
                loaded.append('unrelated')
                with self.assertRaisesRegex(driver.Failure,'WALLET_SET'):
                    run.restore_retained_core_wallets({'funder':identity})
                loaded[:]=['funder'];clock=[1000.0];original_core=run.core
                def slow_core(method,*args,**options):
                    clock[0]+=16
                    return original_core(method,*args,**options)
                run.core=slow_core
                with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]):
                    with self.assertRaisesRegex(driver.Failure,'WALLET_READINESS_DEADLINE'):
                        run.restore_retained_core_wallets({'funder':identity})

    def test_recipient_wait_requires_exact_transaction_checkpoint_before_history_linkage(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new'))
            transaction='ab'*32;request=run.run/'original-request.json';calls=[]
            replies=[{'included':True,'verified_height':81,'private_scan_height':81,
                      'owned_output_count':1,'witness_verified_output_count':0},
                     {'included':True,'verified_height':82,'private_scan_height':82,
                      'owned_output_count':1,'witness_verified_output_count':1}]
            def actor(who,action,**fields):
                calls.append((who,action,fields))
                self.assertEqual((who,action),('recipient','actor-received-spendability'))
                self.assertEqual(fields,{'transaction':transaction})
                return {'status':'observed','error_code':None,'received_spendability':replies.pop(0)}
            run.actor=actor
            def wait(label,predicate):
                self.assertIsNone(predicate())
                self.assertNotIn('recipient_inclusion',run.result)
                return predicate()
            run.wait=wait
            received=run.wait_recipient_inclusion(transaction,request)
            self.assertEqual(received['checkpoint_height_verified'],82)
            self.assertEqual(run.result['recipient_inclusion']['checkpoint_height'],82)
            self.assertFalse(run.result['recipient_inclusion']['receipt_alone_accepted'])
            self.assertEqual(len(calls),2)
            run.wait=lambda label,predicate:predicate()
            for malformed in [
                {'included':True,'verified_height':82,'private_scan_height':81,
                 'owned_output_count':1,'witness_verified_output_count':1},
                {'included':True,'verified_height':82,'private_scan_height':82,
                 'owned_output_count':1,'witness_verified_output_count':2},
            ]:
                run.actor=lambda *args,**kwargs:{'status':'observed','error_code':None,
                    'received_spendability':malformed}
                with self.assertRaisesRegex(driver.Failure,'INCLUSION_EVIDENCE'):
                    run.wait_recipient_inclusion(transaction,request)

    def test_expected_recipient_requires_joined_original_owner_and_exact_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new'))
            transaction='ab'*32;request=run.run/'original-request.json'
            run.result['recipient_inclusion']={'transaction':transaction}
            events=[]
            run.stop_rooted_daemon=lambda who:events.append(('joined',who)) or {'exit':0,'group_absent':True}
            def actor(who,action,**fields):
                self.assertEqual(events,[('joined','recipient')])
                self.assertEqual((who,action),('recipient','verify-received'))
                self.assertEqual(fields,{'request':str(request),'transaction':transaction})
                return {'state':'EXPECTED_PAYMENT_SPENDABLE','tx_id_hex':transaction,'request_matches_verified':True}
            run.actor=actor
            run.verify_expected_recipient(transaction,request)
            self.assertTrue(run.result['recipient_inclusion']['expected_payment']['request_matches_verified'])
            events.clear()
            run.actor=lambda *args,**kwargs:{'state':'EXPECTED_PAYMENT_SPENDABLE',
                'tx_id_hex':'cd'*32,'request_matches_verified':True}
            with self.assertRaisesRegex(driver.Failure,'EXPECTED_PAYMENT'):
                run.verify_expected_recipient(transaction,request)
            run.actor=mock.Mock();run.stop_rooted_daemon=mock.Mock(side_effect=driver.Failure('ORIGINAL_OWNER_LIVE'))
            with self.assertRaisesRegex(driver.Failure,'ORIGINAL_OWNER_LIVE'):
                run.verify_expected_recipient(transaction,request)
            run.actor.assert_not_called()

    def test_recipient_inclusion_post_io_deadline_never_accepts_timeout_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new'));clock=[1000.0]
            run.remaining=lambda:300
            def actor(*args,**kwargs):
                clock[0]+=301
                return {'status':'observed','error_code':None,'received_spendability':{
                    'included':True,'verified_height':82,'private_scan_height':82,
                    'owned_output_count':1,'witness_verified_output_count':1}}
            run.actor=actor;run.wait=lambda label,predicate:predicate()
            with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]):
                with self.assertRaisesRegex(driver.Failure,'INCLUSION_DEADLINE'):
                    run.wait_recipient_inclusion('ab'*32,run.run/'original-request.json')
            self.assertNotIn('recipient_inclusion',run.result)

    def funding_handoff_fixture(self,path):
        run=driver.Driver(self.arguments(path/'absent',native_wallet_path='rooted'))
        run.run=path
        driver.save(path/'swap-signed.json',{'quote':{'terms':{'deadlines':{'max_observation_age':120}}}})
        cursor={'height':8,'block_hash':[1]*32,'parent_hash':[2]*32,'native_time':1000,'undo_digest':[3]*32}
        binding={'agreement_digest':[4]*32,'locator':[5]*32,'cec_branches':[[6]*32,[7]*32],
                 'block_hash':[1]*32,'assurance':'CanonicalFinalized'}
        first={'cec_cursor':cursor,'cec':{'Funded':binding},'swap_id':[4]*32,'latest_new_exposure':2000}
        run.wait=lambda label,predicate:predicate()
        run.actor=mock.Mock();run.core=mock.Mock()
        return run,first

    def test_funding_handoff_retains_lagging_checkpoint_then_accepts_original_lock(self):
        for final_height in (8,9):
            with self.subTest(final_height=final_height), tempfile.TemporaryDirectory() as temporary:
                run,first=self.funding_handoff_fixture(Path(temporary));calls=[]
                behind={**first,'cec':'Preparing','cec_cursor':{**first['cec_cursor'],'height':7}}
                final={**first,'cec_cursor':{**first['cec_cursor'],'height':final_height}}
                if final_height==9:
                    final['cec_cursor']={**final['cec_cursor'],'block_hash':[9]*32,'parent_hash':[1]*32,
                                         'native_time':1015,'undo_digest':[9]*32}
                    final['cec']={'Funded':{**first['cec']['Funded'],'block_hash':[9]*32}}
                pending=[behind,final]
                def observe(who):calls.append(who);return first if who=='A' else pending.pop(0)
                run.observe=observe
                with mock.patch.object(driver.time,'sleep'):
                    result=run.wait_cec_funding_handoff()
                self.assertEqual(result,final);self.assertEqual(calls,['A','B','B'])
                evidence=run.result['cec_funding_handoff']
                self.assertEqual(evidence['first_A_funded_cursor']['height'],8)
                self.assertEqual(evidence['counterparty_observations'][0]['state'],'Preparing')
                self.assertEqual(evidence['counterparty_observations'][0]['cursor']['height'],7)
                self.assertEqual(evidence['counterparty_funded_cursor']['height'],final_height)
                self.assertFalse(evidence['financial_resubmission']);run.actor.assert_not_called();run.core.assert_not_called()

    def test_funding_handoff_rejects_history_lock_or_context_conflicts(self):
        for change in ('same_state','same_history','higher_state','lock','swap','cutoff'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                run,first=self.funding_handoff_fixture(Path(temporary));other={**first}
                if change=='same_state':other['cec']='Preparing'
                elif change=='same_history':other['cec_cursor']={**first['cec_cursor'],'undo_digest':[9]*32}
                elif change=='higher_state':other.update(cec='Preparing',cec_cursor={**first['cec_cursor'],'height':9})
                elif change=='lock':other['cec']={'Funded':{**first['cec']['Funded'],'locator':[9]*32}}
                elif change=='swap':other['swap_id']=[9]*32
                else:other['latest_new_exposure']=2100
                run.observe=lambda who:first if who=='A' else other
                with self.assertRaises(driver.Failure):run.wait_cec_funding_handoff()
                evidence=run.result['cec_funding_handoff']
                self.assertEqual(evidence['status'],'NOT_COMPLETE')
                self.assertEqual(len(evidence['counterparty_observations']),1)
                self.assertEqual(evidence['latest_new_exposure'],2000)
                run.actor.assert_not_called();run.core.assert_not_called()

    def test_funding_handoff_post_io_deadline_never_accepts_late_funded_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            run,first=self.funding_handoff_fixture(Path(temporary));clock=[1000.0]
            def observe(who):
                if who=='B':clock[0]+=121
                return first
            run.observe=observe
            with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]):
                with self.assertRaisesRegex(driver.Failure,'FUNDING_DEADLINE'):run.wait_cec_funding_handoff()
            self.assertEqual(run.result['cec_funding_handoff']['status'],'NOT_COMPLETE')
            run.actor.assert_not_called();run.core.assert_not_called()

    def test_funding_handoff_pre_io_deadline_keeps_initial_lag_without_resubmission(self):
        with tempfile.TemporaryDirectory() as temporary:
            run,first=self.funding_handoff_fixture(Path(temporary));clock=[1000.0];calls=[]
            behind={**first,'cec':'Preparing','cec_cursor':{**first['cec_cursor'],'height':7}}
            def observe(who):calls.append(who);return first if who=='A' else behind
            run.observe=observe
            with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]), \
                 mock.patch.object(driver.time,'sleep',side_effect=lambda seconds:clock.__setitem__(0,clock[0]+121)):
                with self.assertRaisesRegex(driver.Failure,'FUNDING_DEADLINE'):run.wait_cec_funding_handoff()
            self.assertEqual(calls,['A','B'])
            self.assertEqual(run.result['cec_funding_handoff']['counterparty_observations'][0]['state'],'Preparing')
            self.assertEqual(run.result['cec_funding_handoff']['status'],'NOT_COMPLETE')
            run.actor.assert_not_called();run.core.assert_not_called()

    def test_rooted_bundle_waits_for_repair_restart_and_reconciliation(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);path=base/'new';path.mkdir();socket_root=base/'sockets';socket_root.mkdir()
            run=driver.Driver(self.arguments(base/'absent',native_wallet_path='rooted',actor_socket_root=socket_root))
            run.run=path;run.root=base/'repository'
            store=run.root/'.local/artifact-store/objects/sha256';store.mkdir(parents=True)
            data=b'immutable observer';digest=driver.hashlib.sha256(data).hexdigest();observer=store/digest;observer.write_bytes(data)
            run.configs={'B':{'run':str(path),'directory':str(path/'actor-B'),'actor_socket':str(socket_root/'B.sock')}}
            sources=[path/'actor-B',path/'wallets/B',path/'keyrings/B']
            for source in sources:source.mkdir(parents=True,mode=0o700)
            driver.save(path/'swap-wallet-B.json',{'native_observer':str(observer),'wallet_dir':str(sources[1]),'keyring_dir':str(sources[2])})
            driver.save(path/'swap-original-B-financial-operation.json',{'action':'fund-external','intent':run.intent('fund-external')})
            calls=[]
            run.stop_rooted_daemon=lambda who:calls.append('stop') or {'exit':0}
            run.actor=lambda who,action,**fields:calls.append(action) or {'state':'CONTROL'}
            def imported(label,argv,request):
                calls.append('import')
                self.assertTrue(all(not source.exists() for source in sources))
                return {'state':'PORTABLE_ROOTED_ROLE_BUNDLE_IMPORTED_RESTART_RECONCILIATION_REQUIRED','native_format':'joint'}
            run.command=imported
            run.repair_rooted_cache=lambda who,result:calls.append('repair') or {'protected_height':3}
            run.start_rooted_daemon=lambda who:calls.append('start') or {}
            run.rooted_readiness=lambda who:calls.append('ready') or {}
            run.portable_restore('B')
            self.assertEqual(calls,['stop','export-bundle','import','repair','start','ready','resume'])
            self.assertEqual(run.configs['B']['actor_socket'],str(socket_root/'restored-B.sock'))
            self.assertEqual(run.wallet_config('B'),base/'new-restored-B/swap-wallet-B.json')
            self.assertTrue(run.result['portable_restores']['B']['original_paths_unavailable'])

    def test_risk_cut_is_separate_from_original_twenty_case_denominator(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();(path/'logs').mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            code="""import os,json,time
p=os.environ['CEC_SWAP_LOCAL_FAULT_MARKER']
fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
os.write(fd,json.dumps({'point':os.environ['CEC_SWAP_LOCAL_FAULT_POINT'],'action':'ClaimExternal'}).encode())
os.fsync(fd);os.close(fd)
while True:time.sleep(1)
"""
            run.command('risk',[sys.executable,'-c',code],marker_point='exposure-after',marker_case=0,marker_cut='risk-exposure')
            self.assertEqual(run.commands[0]['exit'],-9)
            self.assertEqual(run.hit_faults,set());self.assertEqual(run.hit_cuts,set())
            self.assertTrue((path/'swap-risk-exposure-cut.json').is_file())

    def test_exact_satoshi_conversion_preserves_principal_and_refuses_fractional_sat(self):
        self.assertEqual(driver.satoshis('0.01000000'),1000000)
        self.assertEqual(driver.satoshis('20999999.99999999'),2099999999999999)
        for value in ('0.000000001','-1','NaN','Infinity'):
            with self.assertRaises(driver.Failure):driver.satoshis(value)

    def test_fee_cleanup_preserves_original_Core_locks_and_exact_large_ETH_balance(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new'))
            original=[{'txid':'original','vout':1}];scoped=[{'txid':'probe','vout':2}]
            run.fee_probe_original_locks=original;run.fee_probe_utxo_locks=scoped;calls=[]
            def core(method,*args,**fields):
                calls.append((method,args))
                if method=='listlockunspent':return original+scoped if len(calls)==1 else original
                return True
            run.core=core;run.restore_fee_resources()
            self.assertEqual(json.loads(calls[1][1][1]),scoped)
            self.assertEqual(run.fee_probe_utxo_locks,[])
            self.assertTrue(run.result['actual_fee_reserve_probe']['original_Core_locks_restored'])
            original_hex=hex((1<<100)+19);run.fee_probe_base_balance={'address':'own-B','hex':original_hex}
            rpc=[]
            run.rpc=lambda method,args:rpc.append((method,args)) or original_hex
            run.restore_fee_resources()
            self.assertEqual(rpc[0],('anvil_setBalance',['own-B',original_hex]))
            self.assertIsNone(run.fee_probe_base_balance)

    def test_capability_policy_refusals_use_original_intent_and_both_registered_authorities(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();(path/'logs').mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            run.configs={'A':{'role':'CecContributor'}}
            caps={'native':{'reference':'native-own'},'external':{'reference':'external-own'}}
            run.actor=lambda *args,**kwargs:caps
            def command(label,argv,op,**options):
                request=json.loads(Path(op['request']).read_text())
                error='SWAP_UNSUPPORTED_SIGNER' if request['limit']=='unavailable' else 'SWAP_INSUFFICIENT_FEE_RESERVE'
                self.assertEqual(op['intent'],run.intent('fund-cec'))
                self.assertTrue(options['marker_forbidden'])
                driver.save(Path(op['output']),{'request':request,'intent':op['intent'],
                    'registered_reference':caps[request['authority']]['reference'],
                    'target_provider_calls':1,'error':error,'monitoring_under_withdrawn_policy':True,
                    'disclosure_before':'Private','disclosure_after':'Private',
                    'pending_effects_before':0,'pending_effects_after':0,
                    'cec_after':{'Unfunded':{}},'external_after':{'Unfunded':{}}})
                driver.save_bytes(path/'logs'/f'swap-{label}.log',(error+'\n').encode())
            run.command=command;run.capability_refusals('A','fund-cec')
            proofs=run.result['capability_policy_refusals']
            self.assertEqual(len(proofs),4)
            self.assertEqual({row['proof']['registered_reference'] for row in proofs},{'native-own','external-own'})

    def test_unseen_acknowledged_action_conflicts_but_stale_missing_intent_has_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();(path/'logs').mkdir();(path/'bin').mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent',risk_schedule='unseen-leak'));run.run=path
            receipt={'locator':[1,2],'payload_digest':[3,4]}
            run.result['unseen_bitcoin_claim']={'original_claim_receipt':receipt}
            state={'secret_exposed':True,'disclosure':'PossibleExposure',
                   'cec_cursor':{'native_time':100},'latest_new_exposure':90}
            run.observe=lambda who:dict(state)
            helper=path/'bin/cec-swap-lab'
            helper.write_text('#!/usr/bin/env python3\nimport sys,json\no=json.load(sys.stdin)\n'
                'if "cached" in sys.argv[1]: print(json.dumps({"locator":[1,2],"payload_digest":[3,4]}))\n'
                'else: sys.stderr.write(("SWAP_INTENT_CONFLICT" if "original" in sys.argv[1] else "SWAP_UNSAFE_DEADLINE")+"\\n");sys.exit(1)\n')
            helper.chmod(0o700)
            actual_command=run.command;intents=[]
            def command(label,argv,request,**options):
                intents.append(request['intent'])
                return actual_command(label,argv,request,**options)
            run.command=command
            # Actor configs remain data arguments; fixed test image chooses the
            # outcome without any wallet or RPC, exercising driver orchestration.
            run.actor_config=lambda who:'cached' if len(run.commands)==0 else 'original'
            run.late_claim_refusal('original',new_intent=True)
            self.assertTrue(run.result['unseen_bitcoin_claim']['historical_ack_without_new_secret_write'])
            self.assertEqual(run.result['risk_late_refusals']['original']['error'],'SWAP_INTENT_CONFLICT')
            state['disclosure']='RestoreUncertain';run.actor_config=lambda who:'stale'
            run.late_claim_refusal('stale-restored')
            self.assertEqual(run.result['risk_late_refusals']['stale-restored']['error'],'SWAP_UNSAFE_DEADLINE')
            self.assertEqual(intents,[run.intent('claim-external'),run.intent('risk-new-first-claim'),
                                     run.intent('claim-external')])

    def test_late_refusal_requires_preserved_uncertainty_and_no_external_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();(path/'logs').mkdir();(path/'bin').mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            helper=path/'bin/cec-swap-lab'
            helper.write_text('#!/usr/bin/env python3\nimport sys\nsys.stderr.write("SWAP_UNSAFE_DEADLINE\\n")\nsys.exit(1)\n')
            helper.chmod(0o700)
            state={'secret_exposed':True,'disclosure':'RestoreUncertain',
                   'cec_cursor':{'native_time':100},'latest_new_exposure':90}
            run.observe=lambda who:dict(state)
            run.late_claim_refusal('stale-restored')
            evidence=run.result['risk_late_refusals']['stale-restored']
            self.assertTrue(evidence['same_original_intent']);self.assertFalse(evidence['external_prepare_or_submit_reached'])
            self.assertEqual(run.commands[-1]['exit'],1)
            state['secret_exposed']=False
            with self.assertRaises(driver.Failure):run.late_claim_refusal('guard-lost')

    def test_final_refund_drain_preserves_HTLC_and_does_not_mine_before_refund(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            run.refund_drain_address='B-owned';calls=[]
            funded={'funding_transaction':'HTLC','funding_vout':2}
            def core(method,*args,**kwargs):
                calls.append((method,args,kwargs))
                if method=='getbalances':return {'mine':{'trusted':'1.00000000' if len(calls)==1 else '0'}}
                if method=='sendall':return {'complete':True,'txid':'ordinary-drain'}
                if method=='getrawtransaction':return {'vin':[{'txid':'ordinary-input','vout':0}],
                    'vout':[{'n':0,'value':'0.99990000','scriptPubKey':{'address':'B-owned'}}],
                    'confirmations':1,'blockhash':'drain-block'}
                if method=='gettxout':return {'value':'.01'}
                raise AssertionError('unexpected RPC '+method)
            run.core=core
            run.broadcast_ordinary_wallet_transaction=lambda txid:calls.append(('explicit-broadcast',(txid,),{})) or {'txid':txid}
            run.drain_bitcoin_refund_wallet(funded,final=True)
            self.assertFalse(any(row[0]=='generatetoaddress' for row in calls))
            self.assertEqual(json.loads(calls[1][1][0]),['B-owned'])
            self.assertEqual(calls[1][2]['wallet'],'funder')
            self.assertEqual(calls[2][0],'explicit-broadcast')
            self.assertEqual(calls[3][0],'getrawtransaction')
            proof=run.result['bitcoin_refund_fee_source']
            self.assertEqual(proof['trusted_sat_immediately_before_refund'],'0')
            self.assertTrue(proof['ordinary_drains'][0]['original_HTLC_not_consumed'])
            run.qualify_bitcoin_refund_drains()
            self.assertTrue(proof['all_ordinary_drains_confirmed'])
            proof['ordinary_drains'].clear()
            original=core
            def spends_HTLC(method,*args,**kwargs):
                value=original(method,*args,**kwargs)
                if method=='getrawtransaction':value['vin']=[{'txid':'HTLC','vout':2}]
                return value
            run.core=spends_HTLC;calls.clear()
            with self.assertRaisesRegex(driver.Failure,'HTLC_OR_PAYEE'):
                run.drain_bitcoin_refund_wallet(funded,final=True)

    def test_ordinary_walletbroadcast_disabled_requires_exact_persisted_bytes_and_matching_txid(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            txid='a'*64;raw='01020304';calls=[];reported=[txid]
            def core(method,*args,**kwargs):
                calls.append((method,args,kwargs))
                if method=='gettransaction':return {'txid':txid,'hex':raw}
                self.assertEqual(method,'sendrawtransaction');self.assertEqual(args,(raw,))
                log=path/f'public-broadcast-{len(calls)}.log'
                driver.save_bytes(log,(reported[0]+'\n').encode());run.commands.append({'log':str(log)})
            run.core=core
            proof=run.broadcast_ordinary_wallet_transaction(txid)
            self.assertEqual(calls[0],('gettransaction',(txid,),{'wallet':'funder'}))
            self.assertEqual(proof['signed_payload_sha256'],driver.hashlib.sha256(bytes.fromhex(raw)).hexdigest())
            self.assertTrue(proof['exact_wallet_signed_bytes_broadcast'])
            reported[0]='b'*64
            with self.assertRaisesRegex(driver.Failure,'BROADCAST_ID'):
                run.broadcast_ordinary_wallet_transaction(txid)
            run.core=lambda *args,**kwargs:{'txid':'b'*64,'hex':raw}
            with self.assertRaisesRegex(driver.Failure,'SIGNED_BYTES'):
                run.broadcast_ordinary_wallet_transaction(txid)

    def test_forbidden_risk_boundary_is_killed_and_fails_without_submission(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();(path/'logs').mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            code="""import os,json,time
p=os.environ['CEC_SWAP_LOCAL_FAULT_MARKER']
fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
os.write(fd,json.dumps({'point':os.environ['CEC_SWAP_LOCAL_FAULT_POINT'],'action':'ClaimExternal'}).encode())
os.fsync(fd);os.close(fd)
while True:time.sleep(1)
"""
            with self.assertRaisesRegex(driver.Failure,'SWAP_UNSAFE_RISK_WRITE_REACHED'):
                run.command('forbidden',[sys.executable,'-c',code],expected_exit=1,marker_point='risk-write-before',
                    marker_case=0,marker_cut='risk-forbidden',marker_forbidden=True)
            evidence=json.loads((path/'swap-risk-forbidden-cut.json').read_text())
            self.assertEqual(evidence['exit'],-9)
            self.assertEqual(evidence['point'],'risk-write-before')

    def test_bitcoin_reorg_recovers_exact_original_block_without_refunding_or_refunding_again(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',risk_schedule='funding-reorg'))
            calls=[]
            def core(method,*arguments,**fields):
                calls.append((method,arguments))
                return {'blockhash':'original-funding-block','confirmations':2} if method=='getrawtransaction' else {'bestblockhash':'original-tip'}
            run.core=core;run.reorg_refusal=lambda:{'error':'SWAP_INVALID_STATE'}
            run.wait=lambda label,predicate:True
            self.assertIsNone(run.funding_reorg({'locator':[1]}, {'funding_transaction':'original-tx','funding_vout':3}))
            self.assertEqual([row for row in calls if row[0] in ('invalidateblock','reconsiderblock')],
                [('invalidateblock',('original-funding-block',)),('reconsiderblock',('original-funding-block',))])
            self.assertFalse(run.result['funding_reorg']['fresh_funding_transaction'])
            self.assertTrue(run.result['funding_reorg']['same_original_chain_restored'])

    def test_base_removed_funding_only_refunds_native_liability(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',pair='base',scenario='refund',risk_schedule='funding-reorg'))
            run.base_prefund_snapshot='original-snapshot';calls=[]
            run.rpc=lambda method,args:calls.append((method,args)) or True
            run.reorg_refusal=lambda:{'error':'SWAP_INVALID_STATE'}
            run.observe=lambda who:{'external':{'Reorged':{}},'cec_refund_ready':True}
            run.external_accounting=lambda stage,funding:{'stage':stage,'receipts':[]}
            run.wait=lambda label,predicate:True
            run.actor=lambda who,action,**fields:calls.append((who,action)) or {}
            self.assertEqual(run.funding_reorg({'locator':[1]*32},{}),'A')
            self.assertEqual(calls,[('evm_revert',['original-snapshot']),('A','refund')])
            evidence=run.result['funding_reorg']
            self.assertTrue(evidence['external_funding_canonically_removed'])
            self.assertFalse(evidence['workflow_completed_asserted'])

    def test_rooted_readiness_requires_coherent_non_guarded_scan(self):
        ready={'verified_height':4,'private_scan_height':4,'pending_commands':0,'paused':False,
               'seed_only_guard':False,'contradiction_guard':False,'sync_phase':'verified_target'}
        self.assertTrue(driver.rooted_ready(ready))
        for changed in ({'private_scan_height':3},{'paused':True},{'seed_only_guard':True},
                        {'contradiction_guard':True},{'sync_phase':'catching_up'},{'pending_commands':1}):
            self.assertFalse(driver.rooted_ready({**ready,**changed}))

    def test_portable_A_restores_only_after_original_public_claim(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='base',portable_restore='both'));path.mkdir()
            calls=[]
            def restore(who):
                calls.append(('restore',who))
                run.result.setdefault('portable_restores',{})[who]={}
            def actor(who,action,**fields):
                calls.append((who,action,fields['intent']))
                return {'locator':[1,2],'payload_digest':[3,4]}
            def observe(who):
                calls.append(('observe',who))
                return {'external':{'Claimed':{}}}
            run.portable_restore=restore;run.actor=actor;run.observe=observe
            run.wait=lambda label,predicate:predicate()
            run.success_external_claim()
            self.assertEqual([(row[0],row[1]) for row in calls],
                [('restore','B'),('A','claim'),('observe','A'),('restore','A'),('A','claim')])
            self.assertEqual(calls[1][2],calls[4][2])
            self.assertTrue(run.result['portable_restores']['A']['same_original_claim_receipt'])

    def test_rooted_accounting_binds_signed_history_without_opening_wallet(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir()
            run=driver.Driver(self.arguments(Path(temporary)/'absent',native_wallet_path='rooted'))
            run.run=path;run.native_heights={'B':8}
            driver.save(path/'manifest.json',{'validators':[{'operator_id':'v001'}]})
            calls=[]
            def command(label,argv):
                calls.append(argv)
                return {'status':'PASS','height':8,'evidence':'history',
                        'verified':{'state_hash_hex':'actual-verified-state'}}
            def actor(who,action,**fields):
                self.assertEqual((who,action),('B','accounting'))
                request=json.loads(Path(fields['request']).read_text())
                self.assertEqual(request['height'],8)
                self.assertEqual(request['blocks'],str(path/'history/v001'))
                return {'checkpoint_height':8,'state_hash_hex':'actual-verified-state'}
            run.command=command;run.actor=actor
            run.wait=lambda label,predicate:predicate()
            run.nodes_at_height=lambda height:[height]*9
            run.native_accounting('B')
            self.assertEqual(calls[0][2],ROOT/'scripts/cec-lab')
            self.assertNotIn('cec-wallet',' '.join(map(str,calls[0])))
            run.command=lambda *unused:{'status':'PASS','height':7}
            with self.assertRaises(driver.Failure):run.native_accounting('B')

    def test_halt_pidfd_stops_and_resumes_only_original_recorded_control_process(self):
        # Python process-control fixture only; no CEC daemon or wallet exists.
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,validator_count=1,head_probe='halt'))
            path.mkdir(mode=0o700);(path/'bin').mkdir();(path/'logs').mkdir()
            image=path/'bin/cec-engine-guard'
            image.write_bytes(Path(sys.executable).resolve().read_bytes());image.chmod(0o700)
            argv=[str(image),'-c','import time;time.sleep(60)']
            child=driver.subprocess.Popen(argv,start_new_session=True)
            try:
                fields=(Path('/proc')/str(child.pid)/'stat').read_text().rsplit(')',1)[1].split()
                row={'kind':'engine','operator':'v000','terminal':None,'pid':child.pid,
                     'start_ticks':fields[19],'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                     'executable':str(image),'argv':argv}
                driver.save(path/'manifest.json',{'run_id':'public-control-run','validators':[{'operator_id':'v000'}],
                    'binaries':{'engine_guard':{'sha256':driver.hashlib.sha256(image.read_bytes()).hexdigest()}}})
                driver.save(path/'processes.json',{'run_id':'public-control-run',
                    'manifest_sha256':driver.hashlib.sha256((path/'manifest.json').read_bytes()).hexdigest(),
                    'processes':[row]})
                with self.assertRaisesRegex(driver.Failure,'PID_REUSED'):
                    driver.engine_identity({**row,'start_ticks':str(int(fields[19])+1)},path)
                with self.assertRaisesRegex(driver.Failure,'ARGUMENTS_CHANGED'):
                    driver.engine_identity({**row,'argv':[str(image),'-c','other']},path)
                self.assertEqual(driver.group_members(child.pid),[child.pid])
                run.pause_native_engines()
                self.assertEqual(driver.engine_identity(row,path),'T')
                evidence=json.loads((path/'swap-halt-owned-engine-groups.json').read_text())
                self.assertEqual(evidence[0]['process_group'],child.pid)
                self.assertTrue(evidence[0]['pidfd_bound'])
                with mock.patch.object(driver.subprocess,'run') as stop:
                    def maintained_stop(*args,**kwargs):
                        self.assertNotEqual(driver.engine_identity(row,path),'T')
                        return SimpleNamespace(returncode=0)
                    stop.side_effect=maintained_stop
                    run.cleanup()
                    stop.assert_called_once()
                self.assertFalse(run.paused_engines)
                self.assertEqual(run.result['halt_probe']['resumed_original_engine_pids'],[child.pid])
            finally:
                for entry in run.paused_engines:
                    driver.signal.pidfd_send_signal(entry['pidfd'],driver.signal.SIGCONT)
                    driver.os.close(entry['pidfd'])
                driver.os.killpg(child.pid,driver.signal.SIGKILL);child.wait()

    def test_halt_guard_labels_current_actor_and_signed_replay_and_resumes_on_failure(self):
        for error in (b'SWAP_STALE_OBSERVATION\n',b'SWAP_ADAPTER_FAILURE\n',b'SWAP_HALT_PREFIX_AUTHENTICATION\n'):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary)/'new'
                run=driver.Driver(self.arguments(path,pair='base',head_probe='halt'))
                path.mkdir();(path/'logs').mkdir()
                run.configs={'A':{'role':'CecContributor'},'B':{'role':'ExternalContributor'}}
                cursor={'height':2,'native_time':1000,'undo_digest':[1]*32}
                status={'disclosure':'Private','secret_exposed':False,'cec':{'Funded':{}},
                        'external':{'Funded':{}},'cec_cursor':cursor,
                        'external_cursor':{'native_time':1000},'last_freshness_check':1000,
                        'latest_new_exposure':2000}
                health=[{'operator':'v000','height':2,'state_hash_hex':bytes([1]*32).hex()}]
                driver.save(path/'swap-signed.json',{'quote':{'terms':{'deadlines':{
                    'max_observation_age':120,'cec_clock_lag_max':90,'clock_uncertainty':2,
                    'external_clock_lag_max':60}}}})
                driver.save(path/'manifest.json',{'validators':[{'operator_id':'v000'}]})
                clock=[1025.0];events=[]
                run.remaining=lambda:120
                def observe(who):
                    if 'resume' not in events:return status
                    return {**status,'cec_cursor':{**cursor,'height':3,'native_time':int(clock[0])-20},
                            'external_cursor':{'native_time':int(clock[0])-10},
                            'last_freshness_check':int(clock[0])-20}
                run.observe=observe
                run.native_health=lambda:health
                run.external_head=lambda:{'height':int(clock[0]),'native_time':int(clock[0]),'block_hash':'external'}
                run.pause_native_engines=lambda:events.append('pause')
                run.resume_native_engines=lambda:events.append('resume')
                def prefix(status):
                    events.append('halt-signed-native-history')
                    self.assertEqual(events[0],'pause')
                    if error==b'SWAP_HALT_PREFIX_AUTHENTICATION\n':raise driver.Failure('SWAP_HALT_PREFIX_AUTHENTICATION')
                    return {'status':'PASS','height':2,'blocks_directory':str(path/'signed')}
                run.authenticate_halt_prefix=prefix
                run.actor=lambda who,action:{**status,'observation_scope':'saved'}
                run.wait=lambda label,predicate:predicate()
                def command(label,argv,request=None,**options):
                    events.append(label)
                    if label=='halt-signed-native-history':
                        return {'status':'PASS','height':2,'evidence':'signed',
                                'verified':{'state_hash_hex':bytes([1]*32).hex()}}
                    self.assertTrue(options['marker_forbidden'])
                    self.assertEqual(options['marker_point'],'risk-write-before')
                    value=b'SWAP_STALE_OBSERVATION\n' if request['action']=='claim' else error
                    driver.save_bytes(path/'logs'/f'swap-{label}.log',value)
                run.command=command
                with mock.patch.object(driver.time,'time',side_effect=lambda:clock[0]), \
                     mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]), \
                     mock.patch.object(driver.time,'sleep',side_effect=lambda seconds:clock.__setitem__(0,clock[0]+seconds)):
                    if error==b'SWAP_STALE_OBSERVATION\n':
                        run.halt_probe()
                        evidence=run.result['halt_probe']
                        self.assertTrue(evidence['guard_refusal_qualified'])
                        self.assertEqual(evidence['current_actor_observation']['qualification_scope'],'CURRENT_ACTOR_SIGNED_PREFIX_FRESHNESS_REFUSAL')
                        self.assertFalse(evidence['external_secret_prepare_or_submit_reached'])
                        self.assertEqual(evidence['native_cursor_unchanged'],cursor)
                        self.assertEqual(evidence['initial_signed_freshness']['A']['native_age_seconds'],27)
                    elif error==b'SWAP_HALT_PREFIX_AUTHENTICATION\n':
                        with self.assertRaisesRegex(driver.Failure,'PREFIX_AUTHENTICATION'):run.halt_probe()
                    else:
                        with self.assertRaisesRegex(driver.Failure,'STALE_REFUSAL_CLASS'):run.halt_probe()
                self.assertEqual(events[-1],'resume')
                if error!=b'SWAP_HALT_PREFIX_AUTHENTICATION\n':
                    self.assertLess(events.index('halt-current-actor-first-claim'),events.index('halt-stale-first-claim'))

    def test_halt_freshness_accepts_real_checkpoint_lag_and_refuses_signed_staleness(self):
        policy={'max_observation_age':120,'cec_clock_lag_max':90,
                'external_clock_lag_max':180,'clock_uncertainty':2}
        state={'cec_cursor':{'native_time':1000},'external_cursor':{'native_time':990},
               'last_freshness_check':1000}
        proof=driver.halt_freshness(state,policy,1031.25,30)
        self.assertEqual(proof['native_age_seconds'],34)
        self.assertEqual(proof['remaining_signed_freshness_seconds'],56)
        self.assertIsNone(driver.halt_freshness(state,policy,1090,0))
        self.assertIsNone(driver.halt_freshness(state,policy,1060,30))
        self.assertIsNone(driver.halt_freshness({**state,'external_cursor':{'native_time':800}},policy,1030,0))
        self.assertIsNone(driver.halt_freshness({**state,'last_freshness_check':800},policy,1030,0))
        self.assertIsNone(driver.halt_freshness({**state,'cec_cursor':{'native_time':1040}},policy,1030,0))

    def test_halt_coherence_finishing_after_its_local_deadline_never_pauses_engines(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='base',head_probe='halt'));path.mkdir()
            driver.save(path/'swap-signed.json',{'quote':{'terms':{'deadlines':{
                'max_observation_age':120,'cec_clock_lag_max':90,'external_clock_lag_max':60,'clock_uncertainty':2}}}})
            cursor={'height':2,'native_time':1000,'undo_digest':[1]*32};clock=[1000.0]
            status={'disclosure':'Private','secret_exposed':False,'cec':{'Funded':{}},
                    'external':{'Funded':{}},'cec_cursor':cursor,'latest_new_exposure':2000}
            def observe(who):clock[0]+=46;return status
            run.observe=observe;run.native_health=lambda:[{'height':2,'state_hash_hex':bytes([1]*32).hex()}]
            run.wait=lambda label,predicate:predicate();run.pause_native_engines=mock.Mock()
            with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]), \
                 mock.patch.object(driver.time,'time',side_effect=lambda:clock[0]):
                with self.assertRaisesRegex(driver.Failure,'COHERENCE_DEADLINE'):run.halt_probe()
            run.pause_native_engines.assert_not_called()

    def test_halt_resume_requires_signed_fresh_time_after_higher_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',pair='base'))
            policy={'max_observation_age':120,'cec_clock_lag_max':90,
                    'external_clock_lag_max':180,'clock_uncertainty':2}
            before={'cec_cursor':{'height':11,'native_time':1000}}
            state={'disclosure':'Private','secret_exposed':False,'cec':{'Funded':{}},
                   'external':{'Funded':{}},'cec_cursor':{'height':12,'native_time':1016},
                   'external_cursor':{'native_time':1180},'last_freshness_check':1016,
                   'latest_new_exposure':1600}
            clock=[1200.0];run.observe=lambda who:state
            def wait(label,predicate):
                self.assertIsNone(predicate())  # Genuine higher H, old consensus time.
                state.update(cec_cursor={'height':13,'native_time':1180},last_freshness_check=1180)
                clock[0]+=1
                return predicate()
            run.wait=wait
            with mock.patch.object(driver.time,'monotonic',side_effect=lambda:clock[0]), \
                 mock.patch.object(driver.time,'time',side_effect=lambda:clock[0]):
                proof=run.wait_halt_resume_freshness(before,policy,15)
                self.assertEqual(proof['status'],'PASS')
                self.assertFalse(proof['higher_height_alone_accepted'])
                self.assertEqual(proof['freshness']['A']['native_age_seconds'],23)
                state['latest_new_exposure']=1300
                run.wait=lambda label,predicate:predicate()
                with self.assertRaisesRegex(driver.Failure,'POST_RESUME_CLAIM_MARGIN'):
                    run.wait_halt_resume_freshness(before,policy,15)
                state['latest_new_exposure']=1600
                def slow_observe(who):clock[0]+=46;return state
                run.observe=slow_observe
                with self.assertRaisesRegex(driver.Failure,'RESUME_FRESHNESS_DEADLINE'):
                    run.wait_halt_resume_freshness(before,policy,15)

    def test_halt_replays_exact_protected_prefix_and_rejects_different_verified_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new';path.mkdir();cache=path/'public-history/A';cache.mkdir(parents=True)
            run=driver.Driver(self.arguments(Path(temporary)/'absent'));run.run=path
            driver.save(path/'swap-wallet-A.json',{'history_cache':str(cache)})
            run.configs={'A':{'run':str(path)}}
            identities=[]
            for height in (1,2,3):
                block={'result':{'block':{'header':{'time':'1970-01-01T00:16:40Z'}}}}
                for kind,data in (('block',block),('commit',{'signed':height})):
                    driver.save(cache/f'{kind}-{height}.json',data)
                identities.append({'height':height,'state_hash_hex':bytes([height]*32).hex(),
                    'block_hash_hex':bytes([height+10]*32).hex(),
                    'block_file_sha256':driver.hashlib.sha256((cache/f'block-{height}.json').read_bytes()).hexdigest(),
                    'commit_file_sha256':driver.hashlib.sha256((cache/f'commit-{height}.json').read_bytes()).hexdigest()})
            status={'cec_cursor':{'height':2,'block_hash':[12]*32,'parent_hash':[11]*32,
                                  'undo_digest':[2]*32,'native_time':1000}}
            def command(label,argv):
                self.assertEqual(argv[1],'__replay_identity');self.assertEqual(argv[-1],'2')
                directory=Path(argv[-2]);self.assertEqual(len(list(directory.iterdir())),4)
                self.assertFalse((directory/'block-3.json').exists())
                return {'schema':'cec-authenticated-prefix-v1','context':{},'blocks':identities[:2],
                    'summary':{'status':'VERIFIED_SIGNED_FULL_REPLAY','height':2,'verified_blocks':2,
                               'state_hash_hex':bytes([2]*32).hex(),'native_tip_hex':bytes([12]*32).hex()}}
            run.command=command;proof=run.authenticate_halt_prefix(status)
            self.assertEqual(proof['native_time'],1000);self.assertFalse(proof['live_head_substituted'])
            self.assertEqual(len(proof['captured_files']),4)
            self.assertTrue((cache/'block-3.json').exists())
            # Distinct fresh directory for a failed assertion retains the first
            # successful capture rather than replacing evidence.
            run.run=Path(temporary)/'second';run.run.mkdir();cache2=run.run/'cache';cache2.mkdir()
            run.configs={'A':{'run':str(run.run)}}
            driver.save(run.run/'swap-wallet-A.json',{'history_cache':str(cache2)})
            for source in cache.iterdir():driver.save_bytes(cache2/source.name,source.read_bytes())
            status['cec_cursor']['undo_digest']=[9]*32
            with self.assertRaisesRegex(driver.Failure,'SIGNED_HISTORY_BINDING'):
                run.authenticate_halt_prefix(status)


    def test_eth_addresses_are_fresh_software_eoas_and_local_grants_are_setup_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='eth'));path.mkdir()
            run.configs={who:{'eth_address':None} for who in ('A','B')}
            for who in ('A','B'):driver.save(path/f'swap-{who}.json',run.configs[who])
            balances={};calls=[]
            def rpc(method,params=None):
                calls.append((method,params))
                if method=='eth_accounts':return ['0x'+bytes([9]*20).hex()]
                if method=='anvil_setBalance':balances[params[0]]=params[1];return True
                if method=='eth_getBalance':return balances[params[0]]
                self.fail('unexpected RPC')
            run.rpc=rpc
            peers=[{'eth_address':[1]*20},{'eth_address':[2]*20}]
            run.initialize_eth_addresses(peers)
            self.assertEqual(json.loads((path/'swap-A.json').read_text())['eth_address'],[1]*20)
            self.assertEqual((path/'swap-A.json').stat().st_mode & 0o777,0o600)
            self.assertEqual(run.result['eth_local_faucet']['scope'],'LOCAL_SETUP_ONLY_NOT_PAYMENT_EVIDENCE')
            self.assertFalse(run.result['eth_local_faucet']['unlocked_account_signing'])
            self.assertFalse(any(method in ('eth_sendTransaction','eth_signTransaction') for method,_ in calls))
            for unsafe in ([9]*20,[0]*20,[1]*19,[True]*20):
                with self.assertRaises(driver.Failure):run.initialize_eth_addresses([{'eth_address':unsafe},peers[1]])

    def test_eth_claim_resolves_credit_then_restores_and_withdraws_before_terminal(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='eth',portable_restore='both'));path.mkdir()
            run.configs={who:{'role':role} for who,role in [('A','CecContributor'),('B','ExternalContributor')]}
            credit={'beneficiary':[1]*20,'amount':10**18,'resolution':'Claim','withdrawal':'Unpaid'}
            terminal=[False];calls=[]
            def actor(who,action,**fields):
                calls.append((who,action))
                if action=='withdraw':terminal[0]=True
                return {'locator':[3 if action=='claim' else 4]*32,'payload_digest':[5]*32}
            def restore(who):
                calls.append(('restore',who));run.result.setdefault('portable_restores',{})[who]={}
            run.actor=actor;run.portable_restore=restore
            run.observe=lambda who:{'external':{'Claimed':{}} if terminal[0] else {'WithdrawalCredit':credit}}
            run.wait=lambda label,predicate:predicate()
            run.external_accounting=lambda stage,funding,who:calls.append(('accounting',stage,who)) or {'stage':stage}
            run.success_external_claim()
            self.assertEqual(calls,[('restore','B'),('A','claim'),('accounting','credit','A'),('restore','A'),('A','withdraw')])
            self.assertEqual(run.eth_resolution_receipt['locator'],[3]*32)
            self.assertEqual(run.eth_withdrawal_receipt['locator'],[4]*32)
            self.assertTrue(run.result['portable_restores']['A']['unpaid_ETH_credit_preserved'])
            self.assertEqual(run.result['eth_withdrawal_credits'],[{'stage':'credit'}])

    def test_eth_wrong_resolution_never_reaches_withdraw_or_restore(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',pair='eth'))
            run.observe=lambda who:{'external':{'WithdrawalCredit':{'resolution':'Refund','withdrawal':'Unpaid'}}}
            run.wait=lambda label,predicate:predicate();run.actor=mock.Mock();run.portable_restore=mock.Mock()
            with self.assertRaisesRegex(driver.Failure,'UNPAID_CREDIT_STATE'):
                run.withdraw_eth('A','Claim',restore=True)
            run.actor.assert_not_called();run.portable_restore.assert_not_called()

    def test_eth_accounting_uses_distinct_exact_funding_resolution_withdrawal_locators(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='eth'));path.mkdir()
            run.eth_resolution_receipt={'locator':[2]*32};run.eth_withdrawal_receipt={'locator':[3]*32}
            request=[]
            def actor(who,action,**fields):
                self.assertEqual((who,action),('B','external-accounting'))
                request.append(json.loads(Path(fields['request']).read_text()));return {'stage':'claimed'}
            run.actor=actor
            run.external_accounting('claimed',{'locator':[1]*32})
            self.assertEqual(request,[{'stage':'claimed','funding_locator':[1]*32,
                                      'resolution_locator':[2]*32,'withdrawal_locator':[3]*32}])

    def test_eth_withdrawal_signer_capability_is_bound_to_its_own_address(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=driver.Driver(self.arguments(Path(temporary)/'new',pair='eth'))
            run.configs={'A':{'role':'CecContributor','eth_address':[1]*20}}
            caps={'role':'CecContributor','native':{'actions':['FundCec','RefundCec']},
                  'external':{'actions':['ClaimExternal',{'WithdrawExternal':{'destination':[1]*20}}]}}
            run.actor=lambda who,action:caps
            run.user_capabilities('A')
            caps['external']['actions'][1]['WithdrawExternal']['destination']=[2]*20
            with self.assertRaisesRegex(driver.Failure,'WITHDRAWAL_AUTHORITY'):run.user_capabilities('A')

    def test_eth_helper_native_funding_is_integer_value_and_has_immutable_payees(self):
        spec=importlib.util.spec_from_file_location('eth_local_helper',ROOT/'scripts/cec-swap-eth-local.py')
        eth=importlib.util.module_from_spec(spec);spec.loader.exec_module(eth)
        sender='0x'+bytes([1]*20).hex();recipient='0x'+bytes([2]*20).hex();escrow='0x'+bytes([3]*20).hex()
        calls=[]
        class Rpc:
            def call(self,method,params=None):
                calls.append((method,params));return [sender] if method=='eth_accounts' else '0x'+bytes([4]*32).hex()
            def send(self,*args):calls.append(('send',args));return {'success':True}
        request={'action':'fund','sender':sender,'escrow':escrow,'recipient':recipient,
                 'refund_recipient':sender,'amount':10**18,'hashlock':bytes([5]*32).hex(),
                 'refund_at':2000,'nonce':bytes([6]*32).hex(),'offer':bytes([7]*32).hex()}
        with mock.patch.object(eth,'data',side_effect=lambda signature,words:signature+':'+','.join(words)):
            result=eth.execute(Rpc(),request)
        self.assertTrue(result['success'])
        sent=next(params for method,params in calls if method=='send')
        self.assertEqual(sent[0:2],(sender,escrow));self.assertEqual(sent[3],10**18)
        self.assertTrue(sent[2].startswith('fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)'))
        self.assertFalse(any(method in ('mint','approve') for method,_ in calls))
        for value in (1.0,True,-1,'1000000000000000000',1<<256):
            with self.assertRaises(eth.LocalError):eth.word(value)
        for url in ('https://127.0.0.1:8545','http://example.com','http://127.0.0.1:8545/path'):
            with self.assertRaisesRegex(eth.LocalError,'LOCAL_RPC_REQUIRED'):eth.Rpc(url)


    def test_eth_helper_refuses_redirects_before_any_off_loopback_connection(self):
        import http.client
        import http.server
        import threading
        spec=importlib.util.spec_from_file_location('eth_redirect_helper',ROOT/'scripts/cec-swap-eth-local.py')
        eth=importlib.util.module_from_spec(spec);spec.loader.exec_module(eth)
        received=[];redirect=[302];connections=[]
        class RedirectServer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                received.append(body)
                if body['method']=='eth_chainId':
                    payload=json.dumps({'jsonrpc':'2.0','id':1,'result':'0x7a69'}).encode()
                    self.send_response(200);self.send_header('Content-Length',str(len(payload)))
                    self.end_headers();self.wfile.write(payload)
                else:
                    self.send_response(redirect[0])
                    self.send_header('Location','http://203.0.113.1:9/forbidden')
                    self.send_header('Content-Length','0');self.end_headers()
            def log_message(self,*unused):pass
        server=http.server.HTTPServer(('127.0.0.1',0),RedirectServer)
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        original_connect=http.client.HTTPConnection.connect
        def guarded_connect(connection):
            connections.append((connection.host,connection.port))
            if connection.host!='127.0.0.1':raise AssertionError('off-loopback connection attempted')
            return original_connect(connection)
        try:
            with mock.patch.object(http.client.HTTPConnection,'connect',guarded_connect):
                rpc=eth.Rpc(f'http://127.0.0.1:{server.server_port}')
                for code in (301,302,303,307,308):
                    redirect[0]=code
                    with self.subTest(status=code):
                        with self.assertRaisesRegex(eth.LocalError,'LOCAL_RPC_REDIRECT_REFUSED'):
                            rpc.call('eth_sendRawTransaction',['private-fixture-body'])
            self.assertEqual(len(connections),6)
            self.assertTrue(all(host=='127.0.0.1' and port==server.server_port for host,port in connections))
            self.assertEqual([request['method'] for request in received],
                             ['eth_chainId']+['eth_sendRawTransaction']*5)
        finally:
            server.shutdown();server.server_close();worker.join(timeout=5)
        self.assertFalse(worker.is_alive())


    def test_eth_claim_credit_accounting_keeps_counterparty_offline_through_disclosure(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'new'
            run=driver.Driver(self.arguments(path,pair='eth',offline_party='B'));path.mkdir()
            credit={'beneficiary':[1]*20,'amount':10**18,'resolution':'Claim','withdrawal':'Unpaid'}
            completed=[False];calls=[]
            def actor(who,action,**fields):
                self.assertEqual(who,'A','counterparty helper must remain absent until offline catch-up')
                calls.append((who,action))
                if action=='external-accounting':
                    request=json.loads(Path(fields['request']).read_text())
                    self.assertEqual(request['stage'],'credit')
                    self.assertEqual(request['resolution_locator'],[2]*32)
                    return {'stage':'credit'}
                if action=='withdraw':completed[0]=True
                return {'locator':[2 if action=='claim' else 3]*32,'payload_digest':[4]*32}
            def observe(who):
                self.assertEqual(who,'A','counterparty must not observe secret before its offline interval')
                calls.append((who,'observe'))
                return {'external':{'Claimed':{}} if completed[0] else {'WithdrawalCredit':credit}}
            run.actor=actor;run.observe=observe;run.wait=lambda label,predicate:predicate()
            run.success_external_claim()
            self.assertIn(('A','external-accounting'),calls)
            self.assertIn(('A','withdraw'),calls)
            self.assertEqual(run.result['eth_withdrawal_credits'],[{'stage':'credit'}])
            self.assertTrue(all(who=='A' for who,action in calls))


if __name__=='__main__':unittest.main()
