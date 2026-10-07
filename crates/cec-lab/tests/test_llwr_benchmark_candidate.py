"""Focused controller/data tests only; no native or wallet initialization."""
import copy
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader('llwr_candidate_test_subject', str(ROOT / 'scripts/cec-llwr-benchmark-candidate.py'))
spec = importlib.util.spec_from_loader(loader.name, loader)
c = importlib.util.module_from_spec(spec)
loader.exec_module(c)


class CandidateTests(unittest.TestCase):
    def test_exact_population_funding_and_ordinary_envelopes(self):
        value = c.shape()
        self.assertEqual((value['measured'],value['warmups'],value['pilot_payments'],value['expected_full_effects']), (1122,5,2,1129))
        self.assertEqual(value['funded_atomic'],112514)
        network = value['network_plan']
        self.assertNotIn('recovery_contract',network)
        self.assertEqual(network['validator_count'],9)
        self.assertEqual(network['consensus_limits']['max_frame_bytes'],65536)
        self.assertEqual(network['local']['checkpoint_interval_ms'],15000)
        self.assertEqual([w['allocations_atomic'] for w in network['wallets'] if w['name'].startswith('m2-s')], [['101','101']]*3)
        bulk = [row for row in c.cells() if row['cell'] in ('M3','M4')]
        for row,count in zip(bulk,(100,1000)):
            plan = c.b.concurrent_plan(row,Path('/private/reference-plan.json'))
            self.assertEqual((plan['measured_actions'],plan['arrival_interval_ms'],plan['offered_interval_ms']), (count,250,count*250))
            self.assertEqual((plan['issuer_workers'],plan['preparation_workers'],plan['drain_seconds']),(2,4,600))
        m5 = c.cells()[-1]
        self.assertEqual(len(m5['actions']),16)
        self.assertEqual(sum(a['depends_on'] is not None for a in m5['actions']),14)
        pilot = c.cells()[0]['actions']
        self.assertEqual([a['amount'] for a in pilot],[100,99])
        self.assertEqual(pilot[1]['sender'],pilot[0]['recipient'])

    def test_all_preparation_before_runtime_and_global_address_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            run = SimpleNamespace(path=base/'run',manifest={'run_id':'1'*32},manifest_hash='2'*64)
            output = base/'evidence';output.mkdir(mode=0o700)
            calls = []
            def address(path):
                calls.append(('address',str(path)))
                return 'disposable-test-address-'+str(len(calls))
            pins = c.prepare_all({},run,output,address)
            # A driver can be invoked only AFTER this complete return/receipt.
            calls.append(('driver',None))
            self.assertTrue(all(stage == 'address' for stage,_ in calls[:-1]))
            expected = {str(run.path / f"wallet-configs/{a['recipient']}.json") for cell in c.cells() for a in cell['actions']}
            self.assertEqual(len(calls)-1,len(expected))
            self.assertEqual({path for _,path in calls[:-1]},expected)
            refs = []
            for cell in c.cells():
                path = output/cell['id']/'plans/reference-plan.json'
                reference = c.read(path)
                self.assertEqual(reference['schema'],'cec-wallet-end-to-end-plan-v4')
                self.assertEqual(len(reference['actions']),len(cell['actions']))
                self.assertFalse(Path(reference['output_directory']).exists())
                refs += reference['actions']
                self.assertEqual(pins[str(path.relative_to(output))],c.digest(path))
            grouped = {}
            for action in refs:
                address = c.read(action['request_file'])['address']
                grouped.setdefault(action['recipient_config'],set()).add(address)
            self.assertTrue(all(len(values) == 1 for values in grouped.values()))
            self.assertEqual(len(refs),1129)

    def test_unknown_partial_preparation_never_regenerates(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory);run = SimpleNamespace(path=base,manifest={'run_id':'1'*32},manifest_hash='2'*64)
            output = base/'evidence';output.mkdir(mode=0o700)
            count = 0
            def failed(_):
                nonlocal count
                count += 1
                raise c.Refused('ADDRESS_REPLY_UNKNOWN')
            with self.assertRaises(c.Refused):c.prepare_all({},run,output,failed)
            with self.assertRaises(FileExistsError):c.prepare_all({},run,output,failed)
            self.assertEqual(count,1)
            self.assertTrue((output/'pilot/plans/requests').exists())

    def test_actual_source_inventory_includes_new_runtime_modules(self):
        pins = c.compiled_inventory()
        self.assertIn('crates/cec-wallet/src/runtime_history.rs',pins)
        self.assertIn('crates/cec-wallet/src/runtime_contract.rs',pins)
        self.assertIn('crates/cec-wallet/src/runtime_ipc.rs',pins)
        self.assertIn(c.DRIVER,pins)
        self.assertIn('Cargo.lock',pins)
        for name in ('scripts/cec-lab','artifacts/crypto-profile.json','artifacts/crypto-lock.json',
                     'artifacts/verification-key.bin','artifacts/abci-observer-lock.json','artifacts/abci-engine-lock.json',
                     'artifacts/native-vectors/payment.bin','artifacts/native-vectors/duplicate-nullifier.bin',
                     'artifacts/native-vectors/roundtrip.json','artifacts/native-vectors/genesis.bin',
                     'artifacts/native-vectors/respend.bin','artifacts/native-vectors/merge.bin'):
            self.assertIn(name,pins)
        self.assertEqual(pins[c.DRIVER],c.digest(ROOT/c.DRIVER))

    def test_descriptor_receipt_requires_exact_qualified_artifact_role(self):
        receipt=dict(executable_sha256='a'*64)
        c.descriptor_role_binding(receipt,dict(roles={'llwr_descriptor_preflight':dict(sha256='a'*64)}))
        for auxiliary in (dict(roles={}),dict(roles={'llwr_descriptor_preflight':dict(sha256='b'*64)})):
            with self.assertRaises(c.Refused):c.descriptor_role_binding(receipt,auxiliary)

    def test_late_witness_does_not_promote_timing(self):
        row = self.success('1'*64)
        self.assertTrue(c.timely(row))
        row['observed_in_late_census'] = True
        self.assertFalse(c.timely(row))
        row['status'] = 'LATE'
        pop = c.population([row],'measured',1)
        self.assertEqual(pop['timely_spendable'],0)
        self.assertEqual(pop['late_spendable'],1)
        self.assertEqual(pop['terminal_partition']['LATE'],1)

    def test_local_acceptance_not_validator_admission_and_bounds_retained(self):
        row = self.success('1'*64)
        row.update(local_admitted=True,dispatched=None,admitted=None,authenticated_final=False,
                   offset_intervals_ns={'first_dispatch':[13,17],'admission':None})
        pop = c.population([row],'measured',1)
        self.assertEqual(pop['lifecycle']['admitted'],dict(observed_true=0,observed_false=0,unknown=1))
        self.assertEqual(pop['lifecycle']['local_admitted']['observed_true'],1)
        self.assertEqual(pop['lifecycle']['authenticated_final']['observed_true'],0)
        self.assertEqual(pop['stage_intervals']['first_dispatch']['driver_origin_bounds_ns'],[[13,17]])
        self.assertEqual(pop['stage_intervals']['admission']['observed'],0)

    def ledger(self):
        value = dict(phase='G5',attempt_id='B1-N9-01',run_directory='/private/run',network_plan_sha256='a'*64)
        row = dict(attempt_id=value['attempt_id'],kind='fresh_initialization',outcome='INITIALIZER_INVOKED',
                   start='2026-10-06T00:00:00Z',end=None,budget_consumed=True,
                   state_identity={'run_directory':value['run_directory']},prospective_plan={'plan_sha256':'b'*64,'network_plan_sha256':'a'*64})
        return value,dict(goal='CEC-LLWR-v1.0',current_phase='G5',attempts=[row],
                    budget=dict(max_fresh_network_initializations=12,max_retained_network_continuations=16))

    def test_ledger_exact_charge_and_separate_budget(self):
        value,ledger = self.ledger()
        ledger['attempts'] += [dict(attempt_id=f'old-fresh-{i}',kind='fresh_initialization') for i in range(11)]
        ledger['attempts'] += [dict(attempt_id=f'old-cont-{i}',kind='retained_continuation') for i in range(16)]
        result = c.ledger_check(value,ledger,'b'*64,charged=True)
        self.assertEqual((result['fresh_initializations'],result['retained_continuations']),(12,16))
        self.assertFalse(result['execution_authorized'])
        ledger['attempts'].append(dict(attempt_id='one-more',kind='fresh_initialization'))
        with self.assertRaises(c.Refused):c.ledger_check(value,ledger,'b'*64,charged=True)

    def test_ledger_rejects_duplicate_id_wrong_phase_unbound_or_uncharged(self):
        value,original = self.ledger()
        variants = []
        ledger = copy.deepcopy(original);ledger['attempts'].append(copy.deepcopy(ledger['attempts'][0]));variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['current_phase']='G0';variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['prospective_plan']['network_plan_sha256']='c'*64;variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['budget_consumed']=False;variants.append(ledger)
        ledger = copy.deepcopy(original);ledger['attempts'][0]['outcome']='NOT_RUN';variants.append(ledger)
        for ledger in variants:
            with self.subTest(ledger=ledger):
                with self.assertRaises(c.Refused):c.ledger_check(value,ledger,'b'*64,charged=True)

    def success(self,tx):
        return dict(sample='measured',status='PASS',timely=True,observed_in_late_census=False,
                    checkpointed=True,spendable=True,started_ns=1,finished_ns=20,deadline_ns=30,tx_id_hex=tx)

    def census_data(self,effects=0):
        value = c.shape()
        observed = [(cell,c.blank_rows(cell)) for cell in c.cells()]
        generated = dict(tree_size=20,issued_atomic='112514')
        verified = dict(status='PASS',validators=9,verified=dict(issued_atomic='112514',burned_atomic=str(effects),
                        spent_count=20+2*effects,tree_size=20+2*effects))
        return value,observed,verified,generated

    def test_partial_signed_census_keeps_denominators_and_dummy_slots(self):
        value,observed,verified,generated = self.census_data(1)
        row = self.success('1'*64);row['sample']='measured'
        observed[1][1][0] = row
        result,actions = c.monetary_census(value,observed,verified,{'1'*64:3},generated)
        self.assertEqual(result['planned_partitions'],dict(pilot=2,measured=1122,warmup=5))
        self.assertEqual(result['partitions'],dict(pilot=0,measured=1,warmup=0))
        self.assertEqual(result['spent_count'],22)
        self.assertEqual(result['burned_atomic'],'1')
        self.assertEqual(len(actions),1129)
        self.assertTrue(result['timely_results_unchanged'])

    def test_census_rejects_unaccounted_missing_duplicate_and_false_slots(self):
        value,observed,verified,generated = self.census_data(1)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)
        observed[1][1][0] = self.success('1'*64)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{},generated)
        observed[2][1][0] = self.success('1'*64)
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)
        observed[2][1][0] = c.blank_rows(observed[2][0])[0]
        verified['verified']['spent_count']=21
        with self.assertRaises(c.Refused):c.monetary_census(value,observed,verified,{'1'*64:2},generated)

    def test_uncertain_action_absent_at_captured_head_stays_unknown(self):
        value,observed,verified,generated = self.census_data()
        observed[1][1][0].update(status='UNKNOWN',dispatched=None)
        result,_ = c.monetary_census(value,observed,verified,{},generated)
        self.assertEqual(result['unknown_monetary_outcomes'],1)
        self.assertEqual(result['unique_effects'],0)
        self.assertEqual(result['expected_full_effects'],1129)

    def test_partial_journal_preserves_id_without_fabricating_timing(self):
        cell = c.cells()[1]
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory);trace = base/'plans/trace';trace.mkdir(parents=True)
            tx = '1'*64
            events = [dict(schema='cec-llwr-runtime-event-v1',index=0,stage='ipc_observed',offset_ns=2,
                           detail={'transaction_id_hex':tx}),
                      dict(schema='cec-llwr-runtime-event-v1',index=0,stage='actual_dispatch_observed',offset_ns=3,detail=None)]
            (trace/'events.jsonl').write_bytes(b''.join(json.dumps(row).encode()+b'\n' for row in events)+b'{partial')
            rows = c.partial_rows(cell,base)
            self.assertEqual(rows[0]['tx_id_hex'],tx)
            self.assertTrue(rows[0]['dispatched'])
            self.assertEqual(rows[0]['status'],'UNKNOWN')
            self.assertFalse(c.timely(rows[0]))

    def test_safe_export_excludes_private_trace_keys(self):
        cell = c.cells()[1]
        row = self.success('1'*64)
        summary = dict(id=cell['id'],status='PASS',included_in_healthy=True,private_address='PRIVATE_CANARY',
                       private_observations=[row],measured=c.population([row],'measured',1),warmup=c.population([],'warmup',0))
        result = dict(status='FAIL',cleanup='STOPPED_REAPED',cells=[summary],private_path='/private/wallet',
                      commands=[{'argv':['PRIVATE_CANARY']}])
        public = json.dumps(c.export_result(result))
        self.assertNotIn('PRIVATE_CANARY',public)
        self.assertNotIn('1'*64,public)
        self.assertNotIn('/private',public)
        self.assertNotIn('private_observations',public)

    def test_atomic_publication_rejects_duplicate_and_regular_reader_refuses_fifo(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);target=base/'marker.json'
            c.atomic(target,{'ready':True})
            self.assertEqual(c.read(target),{'ready':True})
            with self.assertRaises(FileExistsError):c.atomic(target,{'ready':False})
            self.assertTrue(c.read(target)['ready'])
            fifo=base/'pipe';os.mkfifo(fifo,0o600)
            with self.assertRaises(c.Refused):c.read(fifo)
            duplicate=base/'duplicate.json';duplicate.write_text('{"a":1,"a":2}')
            with self.assertRaises(c.Refused):c.read(duplicate)

    def test_cleanup_continues_after_stop_failure(self):
        events=[]
        class Run:
            def stop(self):events.append('stop');raise RuntimeError('safe')
            def processes(self):return [dict(pid=1)]
            def check_process(self,row):return 'terminate' not in events
            def terminate(self,row):events.append('terminate')
        common=SimpleNamespace(reap_daemons=lambda run:events.append('reap'))
        errors=c.stop_owned(Run(),common)
        self.assertEqual(events,['stop','terminate','reap'])
        self.assertEqual(errors,['RUN_STOP_FAILED'])

    def test_signed_input_closure_hashes_all9_corpora_and_detects_changed_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            run=Path(directory);evidence=run/'evidence/verify-disposable';evidence.mkdir(parents=True)
            manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(9)])
            verified=dict(height=2,evidence='evidence/verify-disposable')
            root,operators,paths=c.signed_corpus_paths(run,manifest,verified)
            for path in paths:
                path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                with path.open('xb') as stream:stream.write(b'public-disposable-input')
                path.chmod(0o600)
            before=c.hash_corpus(run,paths)
            self.assertEqual(len(before),9*2*2+9+1)
            self.assertEqual(len(operators),9)
            target=root/'v008/commit-2.json';target.write_bytes(b'changed-public-disposable-input')
            after=c.hash_corpus(run,paths)
            self.assertNotEqual(before,after)
            self.assertEqual(sum(before[name]!=after[name] for name in before),1)

    def test_closed_corpus_calls9_actual_role_paths_and_refuses_input_mutation(self):
        # Mock ONLY process execution: all ordinary file closure/receipt code is
        # real. These public test bytes do not claim native cryptographic validity.
        for mutate in (False,'commit','profile','foreign_manifest','foreign_role'):
            with self.subTest(mutate=mutate),tempfile.TemporaryDirectory() as directory:
                run=Path(directory);output=run/'evidence/output';output.mkdir(parents=True,mode=0o700)
                root=run/'evidence/verify-disposable';root.mkdir(mode=0o700)
                binary=run/'bin/generator';binary.parent.mkdir(mode=0o700);binary.write_bytes(b'not-executed-public-unit-fixture');binary.chmod(0o500)
                observer=run/'bin/helper';observer.write_bytes(b'not-executed-observer');observer.chmod(0o500)
                manifest=dict(validators=[dict(operator_id=f'v{i:03}') for i in range(9)],
                              run_id='1'*32,binaries={'generator':dict(file='bin/generator',sha256=c.digest(binary)),
                              'helper':dict(file='bin/helper',sha256=c.digest(observer))})
                sentinel=run/'RUN-SENTINEL.json';sentinel.write_text(json.dumps(dict(run_id='1'*32,canonical_path=str(run))));sentinel.chmod(0o600)
                manifest['sentinel_sha256']=c.digest(sentinel)
                if mutate=='foreign_role':manifest['binaries']['helper']['sha256']='f'*64
                (run/'manifest.json').write_text(json.dumps(manifest));(run/'manifest.json').chmod(0o600)
                verified=dict(height=1,evidence='evidence/verify-disposable',verified=dict(issued_atomic='112514'))
                c.atomic(output/'prepared.json',dict(status='PREPARED',plan_sha256='b'*64,
                    manifest_sha256='f'*64 if mutate=='foreign_manifest' else c.digest(run/'manifest.json')))
                c.atomic(output/'signed-replay.json',verified)
                for name in ('engine-genesis.json','generated-public.json','network-descriptor.json','app-state.json',
                             'profile/crypto-profile.json','profile/crypto-lock.json','profile/verification-key.bin','profile/Cargo.lock'):
                    path=run/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                    path.write_bytes(b'public-disposable-trust-input');path.chmod(0o600)
                _,_,paths=c.signed_corpus_paths(run,manifest,verified)
                for path in paths:
                    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                    path.write_text(json.dumps(verified) if path.name=='result.json' else '{}');path.chmod(0o600)
                calls=[]
                def execute(common,argv,logs,label,seconds,records,**kwargs):
                    calls.append((argv,seconds,kwargs))
                    if mutate=='commit' and len(calls)==1:(root/'v008/commit-1.json').write_text('{"changed":true}')
                    if mutate=='profile' and len(calls)==1:(run/'profile/crypto-profile.json').write_bytes(b'changed-public-profile')
                    return verified['verified']
                value=dict(network_plan_sha256='a'*64,_scenario_plan_sha256='b'*64,runtime_build='c'*64)
                runtime=dict(roles={role:dict(sha256=c.digest(image),bytes=image.stat().st_size)
                                   for role,image in (('generator',binary),('helper',observer))})
                old=[signal.getsignal(n) for n in (signal.SIGINT,signal.SIGTERM)]
                try:
                    with patch.object(c.b,'supervised_command',execute),patch.object(c,'runtime_for_replay',return_value=runtime):
                        if mutate:
                            with self.assertRaises(c.Refused):c.close_signed_corpus(value,verified,run,manifest,output)
                        else:
                            c.close_signed_corpus(value,verified,run,manifest,output)
                            receipt=c.read(output/'signed-input-closure.json')
                            self.assertTrue(receipt['before_after_equal'])
                            self.assertEqual(receipt['validators'],9)
                finally:
                    for n,handler in zip((signal.SIGINT,signal.SIGTERM),old):signal.signal(n,handler)
                self.assertEqual(len(calls),0 if mutate in ('foreign_manifest','foreign_role') else 9)
                for index,(argv,seconds,kwargs) in enumerate(calls):
                    self.assertEqual(argv,[str(binary),'__replay',str(run),str(root/f'v{index:03}'),'1'])
                    self.assertTrue(0<seconds<=300)
                    self.assertTrue(kwargs['parse_json'])


if __name__ == '__main__':unittest.main()
