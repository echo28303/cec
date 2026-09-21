#!/usr/bin/env python3
"""PUBLIC SYNTHETIC fixtures only: zero native processes, APIs, keys or wallets."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from contextlib import nullcontext
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('bootstrap02',HERE/'bootstrap-lifecycle-02.py')
B=importlib.util.module_from_spec(s);s.loader.exec_module(B)

class Fake:
    def __init__(self,path,fail=None,height=2):
        self.path=path;self.events=[];self.active=False;self.fail=fail
        self.manifest={'run_id':'PUBLIC-SYNTHETIC-NOT-A-NATIVE-RUN'}
        self.verified={'status':'PASS','height':height,'validators':4,
                       'verified':{'status':'VERIFIED_SIGNED_FULL_REPLAY','height':height,
                                   'verified_blocks':height,'spent_count':2,'burned_atomic':'0'},
                       'commands':[],'evidence':'evidence/verify-20260920T120000-1234abcd'}
        self.evidence=path/self.verified['evidence'];self.evidence.mkdir(parents=True)
        for v in range(4):
            directory=self.evidence/f'v{v:03}';directory.mkdir()
            for h in range(1,height+1):
                (directory/f'block-{h}.json').write_text(json.dumps({'jsonrpc':'2.0','id':-1,
                    'result':{'block_id':{'hash':'PUBLIC-SYNTHETIC'},'block':{
                    'header':{'height':str(h)},'data':{'txs':[] if (v+h)%2 else None}}}}))
        self.save()
    def save(self): (self.evidence/'result.json').write_text(json.dumps(self.verified))
    def lock(self):return nullcontext()
    def processes(self):return ['FAKE-PROCESS']
    def check_process(self,_):return self.active
    def start(self):
        self.events.append('start');self.active=True
        if self.fail=='start':raise RuntimeError('PUBLIC_FIXTURE')
        return {'ready':True,'nodes':[{'health':{'version_hashes':{}}} for _ in range(4)]}
    def verify(self):
        self.events.append('verify')
        if self.fail=='verify':raise RuntimeError('PUBLIC_FIXTURE')
        return copy.deepcopy(self.verified)
    def report(self,run,_):
        self.events.append('report');assert run.active
        if self.fail=='report':raise RuntimeError('PUBLIC_FIXTURE')
        return {'status':'EXPORTED','private_key_scan':'PASS','output':'/PUBLIC-SYNTHETIC-REPORT'}
    def stop(self):self.events.append('stop');self.active=False;return {'status':'STOPPED'}

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='public-fixture02-',dir=HERE)
        self.addCleanup(self.temp.cleanup);self.f=Fake(Path(self.temp.name))
    def test_genesis_two_spends_and_empty_rpc_arrays_or_null_pass(self):
        result=B.perform(self.f,self.f)
        self.assertEqual(result['status'],'BOOTSTRAPPED_EMPTY_SIGNED_HISTORY')
        self.assertEqual(result['empty_history']['spent_count_descriptive_only'],2)
        self.assertEqual(result['empty_history']['block_files_checked'],8)
        self.assertEqual(self.f.events,['start','verify','report','stop'])
        self.assertFalse(self.f.active)
    def test_nonempty_ordinary_transaction_refused_and_stopped(self):
        path=self.f.evidence/'v003/block-2.json';value=json.loads(path.read_text())
        value['result']['block']['data']['txs']=['UFVCTElDLVNZTlRIRVRJQw=='];path.write_text(json.dumps(value))
        result=B.perform(self.f,self.f)
        self.assertEqual(result['status'],'FAILED');self.assertEqual(result['error'],'ORDINARY_TRANSACTION_PRESENT')
        self.assertEqual(self.f.events,['start','verify','stop']);self.assertFalse(self.f.active)
    def test_missing_txs_and_wrong_types_refused(self):
        path=self.f.evidence/'v000/block-1.json';original=json.loads(path.read_text())
        for value in [{}, {'txs':''}, {'txs':{}}, {'txs':False}]:
            with self.subTest(value=value):
                block=copy.deepcopy(original);block['result']['block']['data']=value;path.write_text(json.dumps(block))
                with self.assertRaises(ValueError):B.verified_empty_history(self.f.path,self.f.verified)
    def test_native_verification_context_required(self):
        changes=[('status','FAIL'),('height',0),('height',513),('height',True),('validators',3),
                 ('verified.status','OTHER'),('verified.height',1),('verified.verified_blocks',1),
                 ('verified.burned_atomic','1')]
        for field,value in changes:
            with self.subTest(field=field,value=value):
                result=copy.deepcopy(self.f.verified)
                if '.' in field:result['verified'][field.split('.')[1]]=value
                else:result[field]=value
                with self.assertRaises(ValueError):B.verified_empty_history(self.f.path,result)
    def test_saved_result_must_equal_returned_native_result(self):
        result=copy.deepcopy(self.f.verified);result['verified']['spent_count']=3
        with self.assertRaisesRegex(ValueError,'VERIFIED_RESULT_JOIN'):B.verified_empty_history(self.f.path,result)
    def test_contiguous_all_four_validator_files_required(self):
        (self.f.evidence/'v003/block-2.json').unlink()
        with self.assertRaises(FileNotFoundError):B.verified_empty_history(self.f.path,self.f.verified)
    def test_no_traversal_symlink_or_hardlink(self):
        result=copy.deepcopy(self.f.verified);result['evidence']='evidence/../verify-20260920T120000-1234abcd'
        with self.assertRaisesRegex(ValueError,'VERIFIED_EVIDENCE_PATH'):B.verified_empty_history(self.f.path,result)
        path=self.f.evidence/'v000/block-1.json';saved=path.with_name('public-copy.json');path.rename(saved)
        path.symlink_to(saved)
        with self.assertRaisesRegex(ValueError,'EVIDENCE_CANONICAL_PATH'):B.verified_empty_history(self.f.path,self.f.verified)
        path.unlink();os.link(saved,path)
        with self.assertRaisesRegex(ValueError,'EVIDENCE_FILE_BOUND'):B.verified_empty_history(self.f.path,self.f.verified)
    def test_file_bounds_and_duplicate_json_keys(self):
        path=self.f.evidence/'v000/block-1.json'
        with self.assertRaisesRegex(ValueError,'EVIDENCE_FILE_BOUND'):B.bounded_public_json(path,1)
        path.write_text('{"result": {}, "result": {}}')
        with self.assertRaisesRegex(ValueError,'DUPLICATE_JSON_KEY'):B.verified_empty_history(self.f.path,self.f.verified)
    def test_every_partial_failure_stops(self):
        for failure in ['start','verify','report']:
            with self.subTest(failure=failure):
                self.f.fail=failure;self.f.events=[]
                result=B.perform(self.f,self.f)
                self.assertEqual(result['status'],'FAILED');self.assertEqual(self.f.events[-1],'stop');self.assertFalse(self.f.active)
    def test_preexisting_active_run_not_stopped(self):
        self.f.active=True;result=B.perform(self.f,self.f)
        self.assertEqual(result['status'],'FAILED');self.assertEqual(self.f.events,[]);self.assertTrue(self.f.active)
    def test_original_controller_and_zero_spend_test_unchanged(self):
        for filename,digest in [('bootstrap-lifecycle.py','cc5551b5bdd447e2506a26cb1d56673a0625c9b14d50996700ec587d80a6b321'),
                                ('test-bootstrap-lifecycle.py','7174c9bedde56f3a55f66ac41dc9a8169766a94bc2b946f28daae9c9e1ce7235')]:
            self.assertEqual(hashlib.sha256((HERE/filename).read_bytes()).hexdigest(),digest)

if __name__=='__main__':unittest.main(verbosity=2)
