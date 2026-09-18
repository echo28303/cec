#!/usr/bin/env python3
"""Standalone public case/build/lease contracts on CPUs20-23; no native evidence."""
from __future__ import annotations
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('collector_phase_fixture',ROOT/'crates/cec-lab/tests/publication_namespace_offline_handoff.py')
O=importlib.util.module_from_spec(spec);sys.modules[spec.name]=O;spec.loader.exec_module(O)
P,S,R,F=O.K,O.S,O.R,O.F
CENSUS=[];BEFORE=RESOURCES=None
FIXTURE='crates/cec-lab/examples/ironwood_publication_conflict_fixture.rs'
PUBLIC_PINS={'source_commit':'77'*20,'source_sha256':'d455e5a20ec8fe21ca185473eba7707d4e7f1923c01deef8fa2b8377ff23a22d',
             'build_sha256':'88'*32,'helper_sha256':'99'*32}


def setUpModule():
    global BEFORE,RESOURCES
    group=Path('/proc/self/cgroup').read_text().strip()[3:];base=Path('/sys/fs/cgroup')/group.lstrip('/')
    RESOURCES={'cgroup':group,'cpus':sorted(os.sched_getaffinity(0)),
        'memory_max_bytes':int((base/'memory.max').read_text()),'tasks_max':int((base/'pids.max').read_text())}
    assert RESOURCES['cpus']==[20,21,22,23] and RESOURCES['memory_max_bytes']==4*1024**3
    BEFORE=F.checked_resources(RESOURCES)
    assert BEFORE=={'max_bytes':0,'current_bytes':0,'peak_bytes':0,'events':{'high':0,'max':0,'fail':0}}


def tearDownModule():
    assert BEFORE==F.checked_resources(RESOURCES)
    assert not Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip()
    print(json.dumps({'schema':'cec-collector-namespace-contract-tests-v1','scope':__doc__,'children':CENSUS,
        'remaining_direct_children':[],'cgroup':RESOURCES['cgroup'],'swap_before':BEFORE,
        'swap_after':F.checked_resources(RESOURCES)},sort_keys=True),flush=True)


class Contract(unittest.TestCase):
    def setUp(self):
        self.fixture=R.RetainedRuntime();self.fixture.setUp();P.S=S;self.addCleanup(self.cleanup)
        old_repo=S.REPO;S.REPO=ROOT;self.addCleanup(setattr,S,'REPO',old_repo)
        self.original_modules=set(sys.modules)
        prior_v=P.V;P.V=None;self.addCleanup(setattr,P,'V',prior_v)
        self.sha=S.sha(P.SELF.read_bytes())
        S.CONTRACT=S.RuntimeContract('publication',extra_sources={**P.PINS,P.SELF.name:self.sha})
        S.PLAN['input'].update(config_hash_hex='ef'*32,mode='cec',build_freeze={'path':'/public/runtime11.json','sha256':P.RUNTIME_BUILD_SHA})
        self.run=types.SimpleNamespace(path=self.fixture.run_path,manifest=self.fixture.manifest,
            manifest_hash=self.fixture.manifest_hash,processes=lambda:S.parsed(S.read(self.fixture.run_path/'processes.json'))['processes'])
        S.new_file(self.run.path/'processes.json',S.encoded({'processes':[]}))
        self.value={'schema':'cec-publication-namespace-freeze-v1','runtime_plan_sha256':S.PLAN['plan_sha256'],
            'controller_sha256':self.sha,'run_id':self.run.manifest['run_id'],'manifest_sha256':self.run.manifest_hash,
            'network_id':'33'*32,'config_hash':'ef'*32,'profile_id':'CEC-IRONWOOD-V3','source_commit':P.RUNTIME_COMMIT,
            'sources':{**P.PINS,'ironwood-native-namespace-smoke.py':P.BASE_SHA,P.SELF.name:self.sha,**P.HELD_INPUTS},
            'fixture_build':{'path':'/public/build.json','sha256':P.FIXTURE_BUILD_SHA},
            'fixture_helper':{'path':'/public/helper','sha256':P.HELPER_SHA},
            'seed_input_sha256':'44'*32,'entry_authority_sha256':'55'*32}

    def cleanup(self):
        items=list(S.OWNED)
        try:self.fixture.tearDown()
        finally:
            CENSUS.extend(copy.deepcopy(item['record'])for item in items)
            self.assertTrue(all(i['record']['reaped'] and i['record']['identity_absent'] and 'cleanup_error' not in i['record'] for i in items))
            self.assertTrue(all(i['pidfd'] is None and all(s is None or s.closed for s in (i['stdout'],i['stderr'],i['child'].stdin,i['child'].stdout)) for i in items))
            for name in set(sys.modules)-self.original_modules:
                if name.startswith('cec_publication_'):sys.modules.pop(name,None)

    def collector(self):
        value=copy.deepcopy(self.value);value['schema']='cec-collector-loss-namespace-freeze-v1'
        value['sources'].update(P.COLLECTOR_INPUTS)
        if hasattr(P,'COLLECTOR_FIXTURE'):
            pin=patch.object(P,'COLLECTOR_FIXTURE',dict(PUBLIC_PINS));pin.start();self.addCleanup(pin.stop)
            value['fixture_build']['sha256']=PUBLIC_PINS['build_sha256'];value['fixture_helper']['sha256']=PUBLIC_PINS['helper_sha256']
        return value

    def template(self,value,collector):
        value={k:v for k,v in value.items()if k not in ('runtime_plan_sha256','entry_authority_sha256')}
        value.update(schema='cec-collector-loss-namespace-template-v1' if collector else 'cec-publication-namespace-template-v1',
            runtime_input_sha256='66'*32,seed_input=str(S.REPO/'.local/public-seed.json'),
            unit='cec-ram-'+('collector-loss' if collector else 'publication-r1')+'-public.service')
        return value

    def test_both_closed_tags_exact_sources_and_unit_projection(self):
        for collector,value in [(False,self.value),(True,self.collector())]:
            self.assertIs(P.freeze_shape(value,S.PLAN,self.sha),value)
            self.assertIs(P.collector_case(value),collector)
            template=self.template(value,collector);raw=S.encoded(template)
            self.assertEqual(P.template(raw,S.sha(raw),'66'*32,self.sha),template)
            group='/public/'+template['unit']
            with patch.object(R.E,'small',return_value=('0::'+group+'\n').encode()):self.assertEqual(R.E.cgroup(),group)
            template['unit']='cec-ram-'+('publication-r1' if collector else 'collector-loss')+'-public.service';raw=S.encoded(template)
            with self.assertRaisesRegex(P.Failure,'TEMPLATE_PATHS'):P.template(raw,S.sha(raw),'66'*32,self.sha)

    def test_typed_forged_tags_refuse_fixed_failure(self):
        for tag in (None,True,0,[],{},'cec-collector-loss-namespace-freeze-v2','cec-ironwood-concurrent-namespace-runtime-v1'):
            value=copy.deepcopy(self.value);value['schema']=tag
            with self.subTest(tag=tag),self.assertRaises(P.Failure):P.collector_case(value)

    def test_extra_missing_mixed_sources_and_profile_fallback_rejected(self):
        for value in (self.value,self.collector()):
            for mutate in ('extra','missing','changed','mixed','profile','mode'):
                altered=copy.deepcopy(value);plan=copy.deepcopy(S.PLAN)
                if mutate=='extra':altered['sources']['unreviewed.py']='00'*32
                elif mutate=='missing':altered['sources'].pop(P.ORIGINAL)
                elif mutate=='changed':altered['sources'][P.ORIGINAL]='00'*32
                elif mutate=='mixed':
                    if P.collector_case(value):altered['sources'].pop(next(iter(P.COLLECTOR_INPUTS)))
                    else:altered['sources'].update(P.COLLECTOR_INPUTS)
                elif mutate=='profile':altered['profile_id']='ORCHARD'
                else:plan['input']['mode']='bft_control'
                with self.subTest(mutate=mutate),self.assertRaises(P.Failure):P.freeze_shape(altered,plan,self.sha)

    def sources(self):
        directory=S.DIRECTORY/'publication-sources';directory.mkdir(mode=0o700)
        for name,pin in P.COLLECTOR_INPUTS.items():
            raw=(ROOT/name).read_bytes();self.assertEqual(S.sha(raw),pin);S.new_file(directory/Path(name).name,raw)
        return directory

    def test_exact_pinned_collector_modules_loaded_once_without_execution(self):
        directory=self.sources();calls=[];original=P.module
        def loaded(name,raw,path):calls.append(name);return original(name,raw,path)
        with patch.object(P,'module',side_effect=loaded):selected=P.collector_session_type()
        self.assertTrue(issubclass(selected,P.Session));self.assertEqual(selected.__name__,'CollectorLossSession')
        self.assertEqual(calls,[Path(name).name for name in P.COLLECTOR_INPUTS]);self.assertEqual(S.OWNED,[])
        self.assertTrue(all(Path(sys.modules['cec_publication_'+name.replace('-','_').replace('.','_')].__file__).parent==directory for name in calls))
        with self.assertRaisesRegex(P.Failure,'MODULE_ONCE'):P.collector_session_type()

    def test_changed_or_missing_module_never_adopts_source(self):
        directory=self.sources();path=directory/Path(next(iter(P.COLLECTOR_INPUTS))).name
        path.chmod(0o600);path.write_bytes(b'raise RuntimeError("PUBLIC_UNREVIEWED")')
        with self.assertRaisesRegex(P.Failure,'HELD_SOURCE_CHANGED'):P.collector_session_type()
        path.unlink()
        with self.assertRaises(FileNotFoundError):P.collector_session_type()
        self.assertEqual(S.OWNED,[])

    def build(self,value):
        return {'schema':'cec-ironwood-publication-conflict-helper-build-v3',
            'status':'COMPONENT_QUALIFIED_NATIVE_NOT_RUN','native_execution':False,
            'production_runtime_checkpoint':P.RUNTIME_COMMIT,'source_checkpoint':PUBLIC_PINS['source_commit'],
            'qualified_runtime_source_reference':copy.deepcopy(S.PLAN['input']['build_freeze']),
            'source_sha256':{FIXTURE:PUBLIC_PINS['source_sha256'],'Cargo.lock':'aa'*32},
            'binary':{**value['fixture_helper'],'bytes':1234},'additional_reviewed_command_evidence':{'public_fixture':True}}

    def test_unfrozen_collector_never_falls_back_to_fixture02(self):
        value=copy.deepcopy(self.value);value['schema']='cec-collector-loss-namespace-freeze-v1';value['sources'].update(P.COLLECTOR_INPUTS)
        with patch.object(P,'COLLECTOR_FIXTURE',None):
            with self.assertRaisesRegex(P.Failure,'FIXTURE_NOT_FROZEN'):P.freeze_shape(value,S.PLAN,self.sha)
            template=self.template(value,True);raw=S.encoded(template)
            with self.assertRaisesRegex(P.Failure,'FIXTURE_NOT_FROZEN'):P.template(raw,S.sha(raw),'66'*32,self.sha)
            self.assertEqual(P.fixture_pins(self.value)['helper_sha256'],P.HELPER_SHA)
            self.assertIsNone(P.COLLECTOR_FIXTURE)

    def test_v3_fixture_join_separates_runtime_and_helper_commit(self):
        value=self.collector();build=self.build(value)
        self.assertEqual(P.fixture_pins(value),PUBLIC_PINS)
        self.assertIs(P.fixture_build_join(build,value),build)
        self.assertNotEqual(build['source_checkpoint'],build['production_runtime_checkpoint'])
        for key,wrong in [('schema','cec-ironwood-publication-conflict-helper-build-v2'),
            ('status','VERIFIED_LOCAL'),('native_execution',0),('source_checkpoint',P.RUNTIME_COMMIT),
            ('production_runtime_checkpoint',PUBLIC_PINS['source_commit']),('qualified_runtime_source_reference',{'sha256':P.RUNTIME_BUILD_SHA})]:
            changed=copy.deepcopy(build);changed[key]=wrong
            with self.subTest(key=key),self.assertRaises(P.Failure):P.fixture_build_join(changed,value)
        for field in ('source_sha256','binary'):
            for mutation in ('missing','wrong','extra'):
                changed=copy.deepcopy(build)
                if field=='source_sha256':
                    if mutation=='missing':changed[field].pop(FIXTURE)
                    elif mutation=='wrong':changed[field][FIXTURE]='00'*32
                    else:changed[field]['../foreign']='11'*32
                else:
                    if mutation=='missing':changed[field].pop('bytes')
                    elif mutation=='wrong':changed[field]['bytes']=True
                    else:changed[field]['extra']=True
                with self.subTest(field=field,mutation=mutation),self.assertRaises(P.Failure):P.fixture_build_join(changed,value)

    def test_r1_v2_original_runtime_helper_join_still_works(self):
        build={'schema':'cec-ironwood-publication-conflict-helper-build-v2',
            'production_runtime_checkpoint':P.RUNTIME_COMMIT,'source_checkpoint':P.RUNTIME_COMMIT,
            'binary':self.value['fixture_helper'],'qualified_runtime_source_reference':S.PLAN['input']['build_freeze']}
        self.assertIs(P.fixture_build_join(build,self.value),build)
        build['source_checkpoint']=PUBLIC_PINS['source_commit']
        with self.assertRaisesRegex(P.Failure,'BUILD_HELPER_RUNTIME_JOIN'):P.fixture_build_join(build,self.value)

    def test_invalid_compile_time_collector_pins_refuse_not_adopted(self):
        value=self.collector()
        for field,wrong in [('source_commit',P.RUNTIME_COMMIT),('source_sha256','00'*32),('build_sha256',None),('helper_sha256','bad')]:
            pins={**PUBLIC_PINS,field:wrong}
            with patch.object(P,'COLLECTOR_FIXTURE',pins),self.subTest(field=field),self.assertRaises(P.Failure):P.fixture_pins(value)

    def prepare_inputs(self):
        value=self.collector();binary=self.fixture.root/'public-helper-image'
        helper_raw=Path(sys.executable).resolve().read_bytes();S.new_file(binary,helper_raw,0o500)
        value['fixture_helper']={'path':str(binary),'sha256':S.sha(helper_raw)}
        build=self.build(value);build['binary']['bytes']=len(helper_raw)
        build_path=self.fixture.root/'public-helper-build.json';raw=S.encoded(build);S.new_file(build_path,raw)
        value['fixture_build']={'path':str(build_path),'sha256':S.sha(raw)}
        pins={**PUBLIC_PINS,'build_sha256':value['fixture_build']['sha256'],'helper_sha256':value['fixture_helper']['sha256']}
        changed=patch.object(P,'COLLECTOR_FIXTURE',pins);changed.start();self.addCleanup(changed.stop)
        seed=S.encoded({'sender':'alice','recipient':'recipient','amount':40,'conflicting_amount':150})
        entry=S.encoded({'public_entry_fixture_only':True});value.update(seed_input_sha256=S.sha(seed),entry_authority_sha256=S.sha(entry))
        freeze=S.encoded(value)
        return value,freeze,seed,entry

    def test_actual_create_only_prepare_copy_load_and_held_elf_without_launch(self):
        value,raw,seed,entry=self.prepare_inputs()
        result=P.prepare_freeze(raw,S.sha(raw),seed,entry)
        self.assertEqual(result['status'],'PREPARED_NATIVE_NOT_RUN')
        self.assertEqual(P.load_freeze(S.sha(raw)),value);self.assertEqual(S.OWNED,[])
        directory=S.DIRECTORY/'publication-sources'
        self.assertEqual({p.name for p in directory.iterdir()},{Path(name).name for name in P.held_inputs(value)})
        for name,pin in P.held_inputs(value).items():self.assertEqual(S.sha(S.read(directory/Path(name).name)),pin)
        with self.assertRaises(FileExistsError):P.prepare_freeze(raw,S.sha(raw),seed,entry)

    def test_build_is_parsed_from_once_held_pinned_bytes(self):
        value,raw,seed,entry=self.prepare_inputs();read=S.read
        def no_second_read(path,*args,**kwargs):
            if path==Path(value['fixture_build']['path']):raise AssertionError('BUILD_RECORD_MUST_USE_HELD_BYTES')
            return read(path,*args,**kwargs)
        with patch.object(S,'read',side_effect=no_second_read):P.prepare_freeze(raw,S.sha(raw),seed,entry)

    def test_readback_size_mismatch_closes_verified_helper_descriptor(self):
        value,raw,seed,entry=self.prepare_inputs();build_path=Path(value['fixture_build']['path'])
        build=S.parsed(S.read(build_path));build['binary']['bytes']+=1;build_path.chmod(0o600);build_path.write_bytes(S.encoded(build))
        value['fixture_build']['sha256']=S.sha(build_path.read_bytes());pins={**P.COLLECTOR_FIXTURE,'build_sha256':value['fixture_build']['sha256']}
        raw=S.encoded(value);before=len(os.listdir('/proc/self/fd'))
        with patch.object(P,'COLLECTOR_FIXTURE',pins),self.assertRaisesRegex(P.Failure,'HELPER_SIZE'):P.prepare_freeze(raw,S.sha(raw),seed,entry)
        self.assertEqual(len(os.listdir('/proc/self/fd')),before)
        self.assertFalse((S.DIRECTORY/'publication-freeze.json').exists())

    def write_rows(self,rows):
        path=self.run.path/'processes.json';path.chmod(0o600);path.write_bytes(S.encoded({'processes':rows}))

    def rows(self,real=False):
        labels=[(role,kind)for role in S.VALIDATORS for kind in ('node','engine')]+[('v001','node'),('v001','engine')]
        rows=[]
        for n,(role,kind) in enumerate(labels):
            row={'operator':role,'kind':kind,'pid':100000000+n,'start_ticks':str(n+1),'boot_id':S.clock()['boot_id'],
                 'terminal':'EXIT_OBSERVED','exit_code':0}
            if real:
                item=S.retain(role+'-'+kind,[sys.executable,'-I','-B','-c','raise SystemExit(0)'])
                self.assertEqual(S.reap(item,time.monotonic()+2),0)
                row.update(pid=item['record']['pid'],start_ticks=str(item['record']['start_ticks']))
                item['native_record']=row
            rows.append(row)
        return rows

    @contextlib.contextmanager
    def live(self,collector=True):
        with P.PublicationPhases(self.run.path,collector_loss=collector) as phases:
            phases.create_marker(self.run);phases.release_for_helper('seed',self.run);phases.reacquire('seed')
            yield phases

    def helper(self):
        item=S.retain('public-offline-helper',[sys.executable,'-I','-B','-c',O.HELPER,str(self.run.path),self.run.manifest_hash])
        return S.reap(item,time.monotonic()+2)

    def test_collector_ten_real_terminal_records_and_independent_offline_lease(self):
        with self.live() as phases:
            self.assertEqual(self.helper(),42)
            self.write_rows(self.rows(True));old=phases.active
            phases.release_for_helper('inspect',self.run)
            self.assertEqual(self.helper(),0)
            held=phases.reacquire('inspect');self.assertIsNot(held,old);held.assert_held(self.run)
            self.assertEqual(len(self.run.processes()),10)

    def test_original_r1_eight_record_interface_remains_unchanged(self):
        with self.live(False) as phases:
            self.write_rows([{'terminal':'EXIT_OBSERVED','exit_code':0}for _ in range(8)])
            phases.release_for_helper('inspect',self.run);self.assertEqual(self.helper(),0);phases.reacquire('inspect')

    def test_case_cannot_be_reassigned_after_construction(self):
        with self.live() as phases:
            with self.assertRaises((AttributeError,P.Failure)):phases.collector_loss=False

    def test_collector_exit_bool_is_not_zero(self):
        with self.live() as phases:
            rows=self.rows(True);rows[0]['exit_code']=False;self.write_rows(rows)
            with self.assertRaisesRegex(P.Failure,'TYPED_TERMINALS'):phases.release_for_helper('inspect',self.run)
            self.assertIsNotNone(phases.active)

    def test_unretained_ten_row_claim_cannot_release_lease(self):
        with self.live() as phases:
            self.write_rows(self.rows())
            with self.assertRaises(P.Failure):phases.release_for_helper('inspect',self.run)
            self.assertIsNotNone(phases.active)

    def test_missing_extra_reordered_restart_or_duplicate_identity_refused(self):
        with self.live() as phases:
            original=self.rows(True)
            cases=[original[:8],original+[copy.deepcopy(original[-1])],original[:8]+original[8:][::-1]]
            duplicate=copy.deepcopy(original);duplicate[-1].update(pid=duplicate[0]['pid'],start_ticks=duplicate[0]['start_ticks']);cases.append(duplicate)
            for rows in cases:
                self.write_rows(rows)
                with self.subTest(size=len(rows)),self.assertRaises(P.Failure):phases.release_for_helper('inspect',self.run)
                self.assertIsNotNone(phases.active)

    def test_collector_typed_pid_start_and_boot_before_lease_release(self):
        with self.live() as phases:
            original=self.rows(True)
            for key,value in [('pid',True),('pid',-1),('start_ticks',1),('start_ticks','01'),('boot_id','foreign')]:
                changed=copy.deepcopy(original);changed[0][key]=value;self.write_rows(changed)
                with self.subTest(key=key,value=value),self.assertRaisesRegex(P.Failure,'TYPED_TERMINALS'):
                    phases.release_for_helper('inspect',self.run)
                self.assertIsNotNone(phases.active)

    def test_terminal_metadata_must_join_actual_retained_exit_and_label(self):
        with self.live() as phases:
            self.write_rows(self.rows(True));item=S.OWNED[0]
            for key,value in [('exit_code',False),('reaped',1),('identity_absent',1),('label','v003-engine')]:
                old=item['record'][key];item['record'][key]=value
                try:
                    with self.subTest(key=key),self.assertRaisesRegex(P.Failure,'OWNED_TERMINALS'):
                        phases.release_for_helper('inspect',self.run)
                    self.assertIsNotNone(phases.active)
                finally:item['record'][key]=old

    def test_history_cannot_change_between_rows_and_held_readback(self):
        with self.live() as phases:
            self.write_rows(self.rows(True));original=self.run.processes
            def changed():
                rows=original();self.write_rows(rows[::-1]);return rows
            with patch.object(self.run,'processes',side_effect=changed),self.assertRaisesRegex(P.Failure,'HISTORY_READBACK'):
                phases.release_for_helper('inspect',self.run)
            self.assertIsNotNone(phases.active)

    def test_bootstrap_exact_original_runtime_and_readonly_transport_contract(self):
        with contextlib.ExitStack() as stack:
            for key in ('S','G','D','O','A'):stack.enter_context(patch.object(P,key,getattr(P,key)))
            contract=P.bootstrap()
            self.assertEqual(contract.kind,'publication')
            self.assertEqual(dict(contract.extra_sources),{**P.PINS,P.SELF.name:self.sha})
            self.assertEqual(contract.child_limit,1536)
            self.assertEqual(P.O.DELIVERY_SHA256,P.PINS['cec-publication-delivery-adapter.py'])
            self.assertEqual(P.S.OWNED,[])

    def test_changed_offline_history_refuses_reacquisition_result(self):
        with self.live() as phases:
            self.write_rows(self.rows(True));phases.release_for_helper('inspect',self.run)
            self.write_rows(self.run.processes()[::-1])
            with self.assertRaisesRegex(P.Failure,'HISTORY_CHANGED'):phases.reacquire('inspect')


if __name__=='__main__':unittest.main(verbosity=2)
