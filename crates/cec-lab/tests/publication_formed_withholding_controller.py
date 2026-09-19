#!/usr/bin/env python3
"""Draft public F01 component tests. No native launch, keys or network.

Do not run during a root timing window. Use the actual RAM-only wrapper after
explicit allocation. Fixture rows below are SYNTHETIC structural inputs only.
"""
import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]


def load(name,path):
    spec = importlib.util.spec_from_file_location(name,path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


F = load('formed_controller',ROOT/'scripts/ironwood-formed-withholding.py')
S = load('formed_runtime',ROOT/'scripts/ironwood-native-namespace-smoke.py')
H = lambda n:f'{n:064x}'


def freeze():
    value = {'schema':'cec-formed-withholding-namespace-freeze-v2','source_commit':'a'*40,'run_id':'b'*32,
        'former_image':{'path':'/public/former','sha256':H(1),'bytes':100},
        'tracer_image':{'path':'/public/strace','sha256':H(3),'bytes':100},'formation_job_sha256':H(4),
        'fixture_image':{'path':'/public/fixture','sha256':H(2),'bytes':100}}
    for i,key in enumerate(('controller_sha256','runtime_sha256','client_sha256','runtime_plan_sha256',
        'manifest_sha256','config_hash_hex','profile_id_hex','genesis_sha256','network_id_hex',
        'former_qualification_sha256','inspector_qualification_sha256','client_qualification_sha256',
        'seed_sha256','source_closure_sha256')):
        value[key] = H(100+i)
    return value


def terminal(pid=987654321):
    argv = ['/public/python','-B','/public/client']
    return {'child':SimpleNamespace(pid=pid,returncode=0),'record':{
        'pid':pid,'start_ticks':100,'parent_pid':os.getpid(),'actual_argv':argv,
        'exit_code':0,'reaped':True,'identity_absent':True,'terminal_observed_ns':200,
        'signals':[]}},argv


class ControllerTests(unittest.TestCase):
    def reject(self,code,function):
        with self.assertRaisesRegex(F.Failure,'^'+code+'$'):
            function()

    def test_exact_new_runtime_kind_source_set_entry(self):
        pins = {name:H(1) for name in S.RuntimeContract.FORMED_WITHHOLDING_SOURCES}
        value = S.RuntimeContract('formed-withholding',extra_sources=pins)
        self.assertIs(S.runtime_contract(value),value)
        self.assertEqual(value.entrypoint,'ironwood-formed-withholding.py')
        self.assertEqual(value.input_schema,'cec-ironwood-formed-withholding-namespace-input-v1')
        self.assertEqual(value.schema,'cec-ironwood-formed-withholding-namespace-runtime-v1')
        self.assertEqual(value.directory_name,'ironwood-formed-withholding-namespace-01')
        self.assertEqual(value.child_limit,1536)
        self.assertEqual(value.checkpoint_limit,4096)
        with self.assertRaises(S.Failure): value.kind = 'publication'

    def test_old_runtime_contracts_preserved(self):
        for kind,sources,entry,limit in (
            ('smoke',(), 'ironwood-native-namespace-smoke.py',S.CHILD_LIMIT),
            ('publication',S.RuntimeContract.PUBLICATION_SOURCES,'ironwood-publication-namespace.py',1536),
            ('concurrent',S.RuntimeContract.CONCURRENT_SOURCES,'ironwood-concurrent-namespace.py',S.CHILD_LIMIT)):
            value = S.RuntimeContract(kind,extra_sources={name:H(1) for name in sources})
            self.assertEqual(value.kind,kind); self.assertEqual(value.entrypoint,entry)
            self.assertEqual(value.child_limit,limit)
            self.assertEqual(set(value.extra_sources),set(sources))

    def test_runtime_rejects_source_mixing_and_subclass(self):
        with self.assertRaises(S.Failure):
            S.RuntimeContract('formed-withholding',extra_sources={name:H(1) for name in S.RuntimeContract.PUBLICATION_SOURCES})
        class Pretend(S.RuntimeContract): pass
        with self.assertRaises(S.Failure): S.runtime_contract(Pretend())

    def test_schedule_fixed_no_extension(self):
        times = F.schedule(100*F.NS)
        self.assertEqual([times[step]//F.NS-100 for step in F.STEPS],[185,215,245,275,300])
        self.assertEqual(times['closed']-times['arm'],820*F.NS)
        self.assertEqual(times['release']-times['formed'],120*F.NS)
        self.reject('F01_ARM',lambda:F.schedule(True))

    def test_old_freeze_tag_and_extra_fields_rejected(self):
        value = freeze(); value['schema'] = 'cec-collector-loss-namespace-freeze-v1'
        self.reject('F01_SEPARATE_TAG',lambda:F.freeze_shape(value))
        value = freeze(); value['callback'] = 'not-permitted'
        self.reject('F01_FIELDS',lambda:F.freeze_shape(value))

    def test_native_entry_refuses_before_any_run_access(self):
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None), \
             mock.patch.object(F,'Path',side_effect=AssertionError('must not open run')):
            self.reject('F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED',lambda:F.native_entry(None))

    def test_fixed_native_receipt_wire(self):
        raw = F.fixed_release_request(b'public')
        body = F.json.loads(raw)
        self.assertEqual(body['method'],'broadcast_tx_sync')
        self.assertEqual(F.base64.b64decode(body['params']['tx']),b'\x06\0\0\0public')
        self.assertEqual(F.json.loads(F.fixed_u_request(b'U')),{'operation':'submit_payment','payment_b64':'VQ=='})

    def test_actual_retained_terminal_projection(self):
        item,argv = terminal()
        self.assertEqual(F.terminal_identity(item,os.getpid(),argv),(987654321,100))

    def test_terminal_rejects_unreaped_nonzero_forced_or_wrong_parent(self):
        for key,bad in (('reaped',False),('exit_code',1),('identity_absent',False),
                        ('signals',[{'signal':15}]),('parent_pid',1),('start_ticks',True)):
            item,argv = terminal(); item['record'][key] = bad
            self.reject('F01_ORDINARY_OWNED_EXIT',lambda:F.terminal_identity(item,os.getpid(),argv))

    def test_terminal_popen_status_must_agree(self):
        item,argv = terminal(); item['child'].returncode = 1
        self.reject('F01_ORDINARY_OWNED_EXIT',lambda:F.terminal_identity(item,os.getpid(),argv))

    def test_admission_binds_child_launch_and_exact_body(self):
        child = {'pid':987654321,'start_ticks':100}
        claim = {'child':child,'launch_sha256':H(1)}
        row = {'schema':'cec-formed-withholding-action-result-v1','plan_sha256':H(2),'step':'u-0',
            'request_sha256':H(3),'claim_sha256':F.sha(F.encoded(claim)),'child':child,'status':'U_ADMITTED_ONLY'}
        self.assertIs(F.strict_admission(row,H(2),'u-0',H(3),claim,child,H(1)),row)
        for key,bad in (('request_sha256',H(4)),('child',{'pid':987654322,'start_ticks':100}),
                        ('status','CHECKPOINTED')):
            wrong = {**row,key:bad}
            self.reject('F01_ADMISSION_CHILD_OR_REQUEST_JOIN',lambda:F.strict_admission(wrong,H(2),'u-0',H(3),claim,child,H(1)))

    def test_absence_exact_error_only(self):
        F.absence({'ok':False,'code':'NOT_FOUND','data':None})
        for raw in ({'ok':False,'code':'UNAVAILABLE','data':None},{'ok':True,'code':None,'data':{}}):
            self.reject('F01_RECEIPT_MUST_BE_ABSENT',lambda:F.absence(raw))

    def test_live_stall_demands_health_and_nonfinal_unavailable(self):
        value = {'observed_ns':1,'health':{'ready':True,'signing_halted':False,
            'config_hash_hex':H(1),'profile_id_hex':H(2),'reserve_count':1,'backlog':0},
            'status':{'tx_id_hex':H(3),'status':'UNKNOWN','receipt_b64':None,
                'checkpoint_height':None,'last_error':'UNAVAILABLE'}}
        F.live_stall(value,'v000',H(3),H(1),H(2))
        for field,bad in (('backlog',1),('reserve_count',0),('ready',False)):
            wrong = copy.deepcopy(value); wrong['health'][field] = bad
            self.reject('F01_HEALTHY_STALLED_COUNTS',lambda:F.live_stall(wrong,'v000',H(3),H(1),H(2)))
        value['status']['last_error'] = None
        self.reject('F01_U_NONFINAL_STALL',lambda:F.live_stall(value,'v000',H(3),H(1),H(2)))

    def test_native_identity_census_and_continuity(self):
        ledger = F.OracleLedger(freeze(),F.NS)
        ids = [(100+i,10+i) for i in range(8)]
        ledger.assert_live(ids); ledger.assert_live(ids)
        self.reject('F01_EIGHT_DISTINCT_LIVE',lambda:ledger.assert_live(ids[:-1]+[ids[0]]))
        self.reject('F01_LIVE_IDENTITY_DRIFT',lambda:ledger.assert_live(ids[::-1]))

    def test_no_release_without_verified_empty_prefixes(self):
        ledger = F.OracleLedger(freeze(),F.NS)
        self.reject('F01_RELEASE_GUARD',lambda:ledger.release_allowed(301*F.NS))

    def test_no_aggregate_pass_from_admission_or_component_oracles(self):
        ledger = F.OracleLedger(freeze(),F.NS)
        self.reject('F01_INCLUSION_RECIPIENT_REPLAY_STOPPED_PRIVACY_NOT_EXECUTED',ledger.complete)

    def test_inspector_rejects_old_oracle(self):
        self.reject('F01_FIELDS',lambda:F.inspected({'schema':'cec-publication-conflict-fixture-result-v0'}, {},{},{}))

    def test_preflight_failure_consumed_before_launch(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-f01-parent-') as tmp:
            parent = object.__new__(F.RetainedActions)
            parent.failed = False; parent.sequence = 0
            parent.plan_sha = H(1); parent.owner_pid = os.getpid(); parent.owner_start = 1
            parent.attempt_directory = Path(tmp)
            fake = SimpleNamespace(now_ns=lambda:185*F.NS)
            def write_new(path,raw,mode):
                with path.open('xb') as f:f.write(raw)
                path.chmod(mode)
            fake.new_file = write_new
            parent.S = fake; parent.C = SimpleNamespace()
            parent.check = mock.Mock(side_effect=F.Failure('PUBLIC_PREFLIGHT_REFUSAL'))
            self.reject('PUBLIC_PREFLIGHT_REFUSAL',lambda:parent.invoke('u-0'))
            self.assertTrue((Path(tmp)/'u-0.json').is_file())
            self.assertTrue(parent.failed)
            self.assertEqual(parent.sequence,1)
            self.reject('F01_ACTION_ORDER',lambda:parent.invoke('u-0'))

    def test_obsolete_direct_former_graph_cannot_mint_completion(self):
        self.reject('F01_TRACER_FORMER_GRAPH_ADAPTER_REQUIRED',F.RetainedActions.formation_completion)

    def test_boolean_child_identity_refused(self):
        child = {'pid':987654321,'start_ticks':1}
        claim = {'child':{'pid':987654321,'start_ticks':True},'launch_sha256':H(1)}
        row = {'child':child}
        self.reject('F01_TYPED_CHILD_IDENTITY',lambda:F.strict_admission(row,H(1),'u-0',H(1),claim,child,H(1)))


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ControllerTests)
    assert suite.countTestCases() == 20
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
