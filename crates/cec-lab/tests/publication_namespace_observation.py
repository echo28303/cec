#!/usr/bin/env python3
"""Actual controller observe(), live gate, original observer and final stop.

Public retained socket/pipe children use the qualified adapter fixture. Artifact
bytes are explicitly synthetic, with actual monotonic clock. Namespace entry,
native proof/stage execution and native R1 are NOT_RUN.
"""
import base64
import importlib.util
import json
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
F=load('publication_observation_fixture',ROOT/'crates/cec-lab/tests/publication_delivery_adapter.py')
K=load('publication_observation_controller',ROOT/'scripts/ironwood-publication-namespace.py')
O=load('publication_observation_real',ROOT/'scripts/cec-publication-recovery-observer.py')
S=F.S
METRICS={'native_runs':0,'original_invocations':0,'artifact_calls':0,'children':[]}
class Tests(unittest.TestCase):
 session=F.Adapter.session
 launch=F.Adapter.launch
 def setUp(self):
  F.Adapter.setUp(self)
  K.S,K.G,K.O=S,F.G,O
  self.value['end_ns']=self.value['start_ns']+80*O.NS
  S.PLAN['work_deadline_ns']=self.value['start_ns']+90*O.NS
  S.PLAN['stop_deadline_ns']=self.value['start_ns']+110*O.NS
  self.stage=K.Session.__new__(K.Session)
  self.stage.directory=self.directory/'public-artifacts';self.stage.directory.mkdir()
  self.stage.value={'run_id':self.value['context']['run_id'],'network_id':'ab'*32,
   'config_hash':self.value['context']['config_sha256'],'profile_id':'CEC-IRONWOOD-V3',
   'manifest_sha256':self.value['context']['manifest_sha256'],'source_commit':K.RUNTIME_COMMIT,
   'runtime_plan_sha256':self.value['runtime_plan_sha256']}
  self.stage.fixture_result={'tx_id_hex':'12'*32};self.stage.result={}
  self.seed={'payment':b'PUBLIC T','reservation_certificate':b'PUBLIC RC','publish_vote':b'PUBLIC OWN VOTE'}
  for name,raw in [('exact-payment.bin',self.seed['payment']),('exact-rc.bin',self.seed['reservation_certificate']),
    ('pre-state.json',S.encoded({'members':[{'operator':'v000','publish_vote_hex':self.seed['publish_vote'].hex()}]}))]:
   S.new_file(self.stage.directory/name,raw)
  source=self.directory/'publication-sources';source.mkdir()
  S.new_file(source/'publication_availability.py',(ROOT/K.ORIGINAL).read_bytes())
  self.calls=0;self.cancel=None
 def close_children(self):
  F.Adapter.close_children(self)
  METRICS['children'].extend(dict(i['record']) for i in S.OWNED)
 def request(self,role,query,**budgets):
  self.calls+=1;METRICS['artifact_calls']+=1
  if self.cancel:raise self.cancel
  ready=S.now_ns()>=self.value['release_ns']
  kind=query['kind'];seeded=(role=='v000' and kind!='receipt') or(role in ('v001','v002') and kind=='payment')
  artifact=None
  if kind!='receipt' and (seeded or ready):artifact=self.seed[kind] if kind!='publish_vote' or role=='v000' else ('PUBLIC '+role+' VOTE').encode()
  value={'ok':False,'code':'NOT_FOUND','data':None} if artifact is None else {'ok':True,'code':None,'data':{'tx_id_hex':query['tx_id_hex'],'kind':kind,'artifact_b64':base64.b64encode(artifact).decode()}}
  return O.encoded(value)
 def observe(self,delivery):
  self.stage.delivery=delivery
  def continuity():
   delivery.live_children();self.assertFalse(delivery.stopped);self.assertEqual(delivery.results,{})
   return [{'public':'synthetic-native-identity'}]
  self.stage.continuity=continuity
  deadlines={'pre_deadline_ns':self.value['release_ns']-100_000_000,'release_ns':self.value['release_ns'],
   'release_observed_ns':self.value['release_ns']+2*O.NS,'observation_end_ns':self.value['release_ns']+62*O.NS}
  try:return self.stage.observe(deadlines,{'v000':{'observed_ns':self.value['start_ns']}},continuity(),
   types.SimpleNamespace(guard=types.SimpleNamespace(request=self.request)))
  finally:
   observer=getattr(self.stage,'observer',None)
   if observer:METRICS['original_invocations']+=sum(s.name=='original' for s in observer.scopes)
 def test_controller_actual_live_join_and_final_stop(self):
  with patch.object(S,'start_exec',side_effect=self.launch):
   with self.session() as delivery:
    result=self.observe(delivery)
    self.assertEqual((result['original']['status'],result['recovery']['status']),('PASS','PASS'))
    self.assertEqual(self.calls,48);self.assertEqual(len(list(self.stage.directory.glob('api-*.bin'))),12)
    self.assertGreater(self.stage.result['release']['actual_gate_interval_ns'],0)
    delivery.live_children()
   self.assertTrue(delivery.stopped)
   self.assertEqual(S.parsed(delivery.results['v000'])['gate']['actual_release_ns'],self.stage.result['release']['adapter']['actual_release_ns'])
 def test_controller_cancellation_preserves_primary_and_reaps(self):
  self.cancel=KeyboardInterrupt('PUBLIC_CANCEL')
  with self.assertRaises(KeyboardInterrupt) as caught,patch.object(S,'start_exec',side_effect=self.launch):
   with self.session() as delivery:self.observe(delivery)
  self.assertIs(caught.exception,self.cancel);self.assertEqual(self.calls,1)
  self.assertTrue(all(i['record']['reaped'] for i in S.OWNED))
 def test_controller_wrong_gate_source_prevents_original(self):
  self.behavior='wrong-release-source'
  with self.assertRaisesRegex(F.A.Failure,'DELIVERY_RELEASE_EVENT_IDENTITY'),patch.object(S,'start_exec',side_effect=self.launch):
   with self.session() as delivery:self.observe(delivery)
  self.assertEqual(self.calls,16);self.assertEqual(self.stage.observer.report['original']['status'],'NOT_RUN')
 def test_controller_duplicate_event_refuses_final_composition(self):
  self.behavior='duplicate-release'
  with self.assertRaisesRegex(F.A.Failure,'DELIVERY_RESULT_FIELDS'),patch.object(S,'start_exec',side_effect=self.launch):
   with self.session() as delivery:self.observe(delivery)
  self.assertFalse(delivery.stopped);self.assertEqual(self.stage.observer.report['recovery']['status'],'PASS')
def setUpModule():F.setUpModule()
def tearDownModule():
 F.tearDownModule()
 print(json.dumps({'schema':'cec-publication-controller-observation-tests-v1',**METRICS},sort_keys=True),flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
