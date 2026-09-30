#!/usr/bin/env python3
"""Finite prospective campaign planning checks; no native initialization or execution."""
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('a5_campaign_plan',ROOT/'scripts/cec-a5-campaign-plan.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)

class Campaign(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.directory=Path(self.temp.name)
        self.output=self.directory/'campaign';self.output.mkdir(mode=0o700)
        self.manifest=M.declaration(self.output)
        network=self.directory/'network.json'
        M.put(network,{'binaries':{role:{'path':str(ROOT/'.local/test-plan-images'/role)}
            for role in ('generator','node','wallet','engine','helper','driver','engine_guard')}})
        reference=M.ref(network)
        self.bindings={'source_commit':self.manifest['planning_current_head'],
            'source_sha256':{name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in (
                'scripts/ironwood-concurrent-namespace.py','scripts/cec-namespace-benchmark-prepare.py',
                'scripts/qualification/native-validation/publish.py')},
            'base':{case:{'build_freeze':reference,'network_freeze':reference,'driver_freeze':reference,
                **({'w08_node_build':reference}if case=='w08'else{})}for case in ('w07','w08')},
            'toolchain':{name:{'path':'/usr/bin/'+name,'sha256':'a'*64}for name in ('python','env','timeout','cargo')},
            'freeze_command':reference,'route':reference,'adoption':reference,'guard_candidate':reference,
            'freeze_operation':{'label':'a5-test-freeze','cpus':'20-23','timeout':600,
                'output':str(self.directory/'published')},
            'supplemental':{name:reference for name in ('w09_authority','w06_authority')}}
        self.patches=[patch.object(M,'FUTURE',self.output),patch.object(M,'CANDIDATE',self.directory)]
        for item in self.patches:item.start()
        self.addCleanup(self.temp.cleanup)
        for item in self.patches:self.addCleanup(item.stop)

    def test_complete_population_and_independent_mode_order(self):
        slots=self.manifest['slots']
        self.assertEqual(len(slots),56)
        self.assertEqual(self.manifest['microbench_slot_cap'],4)
        self.assertEqual([(x['case'],x['measured_actions'])for x in slots[::8]][:2],[('W01',6),('W02',4)])
        for case in M.SCOPE['workloads']:
            rows=[x for x in slots if x['case']==case]
            self.assertEqual(len(rows),4 if case in ('W02','W03-W04') else 8)
            self.assertEqual([(x['mode'],x['repetition'])for x in rows[:4]],
                [('cec',1),('bft-control',1),('bft-control',2),('cec',2)])
            self.assertTrue(all(x['native_status']=='NOT_RUN' and x['performance_replacement_retries']==0 for x in rows))
        self.assertEqual(len({x['run_directory']for x in slots}),56)

    def test_original_dependency_consolidation_and_full_load_definitions(self):
        def load(case):return M.parsed(M.pinned(self.manifest['definition_inputs'][case]['workload'],[self.output]))
        w02=load('W02');self.assertEqual(len(w02['actions']),5)
        self.assertEqual([x['depends_on']for x in w02['actions']],[None,None,1,None,3])
        w03=load('W03-W04');self.assertEqual([x['amount']for x in w03['actions']],[2,10,6,15,4,4,4])
        self.assertEqual([x['sender']for x in w03['actions']],["warm_sender","alice","alice","bob","carol","carol","carol"])
        self.assertEqual(len(load('W05')['actions']),61)
        w06=load('W06');self.assertEqual(w06['malformed']['attempts'],640)
        self.assertEqual(w06['honest']['measured_actions'],60)
        self.assertEqual(w06['actions'][-1]['scheduled_offset_ms'],118000)
        self.assertEqual(load('W08')['release_policy']['slot_capacity'],3)
        w09=load('W09');self.assertEqual(len(w09['actions']),5)
        self.assertEqual(w09['purpose'],'A5_MEASURED_POPULATION')

    def test_network_commands_are_fixed_and_runtime_bindings_have_no_argv_holes(self):
        rows=M.commands(self.manifest,self.bindings)
        self.assertEqual(len(rows),56)
        for row in rows:
            argv=row['initializer_argv'];self.assertEqual(argv[:3],['python3','-B','scripts/cec-ram-only.py'])
            self.assertIn('--engine-guard-candidate',argv)
            self.assertEqual(argv[argv.index('--engine-guard-candidate')+1],self.bindings['guard_candidate']['path'])
            self.assertFalse(any('DERIVE_'in x or '{'in x for x in argv))
            recipe=row['preparation_recipe']
            self.assertEqual(recipe['freeze_output'],self.bindings['freeze_operation']['output'])
            self.assertNotIn('run_id',recipe);self.assertNotIn('manifest_sha256',recipe)
            self.assertNotIn('initializer',recipe['references'])
            self.assertTrue(all(len(recipe[k])<=39 for k in ('name','initializer_label','freeze_label')))
            self.assertEqual(row['runtime_binding']['manifest'],str(Path(recipe['run'])/'manifest.json'))
        for row in rows:
            if row['preparation_recipe']['case']=='W08':
                self.assertIn('w08_node_build',row['preparation_recipe']['references'])
            if row['preparation_recipe']['case']=='W09':self.assertIn('w09_authority',row['preparation_recipe']['references'])
            if row['preparation_recipe']['case']=='W06':self.assertIn('w06_authority',row['preparation_recipe']['references'])

    def test_pinned_reader_detects_changed_content_links_and_nonfinite_json(self):
        path=self.directory/'record.json';M.put(path,{'state':'NOT_RUN'})
        pin=M.ref(path);self.assertEqual(M.parsed(M.pinned(pin,[self.directory]))['state'],'NOT_RUN')
        path.write_bytes(b'{}')
        with self.assertRaises(M.Refused):M.pinned(pin,[self.directory])
        pin=M.ref(path);os.link(path,self.directory/'alias')
        with self.assertRaises(M.Refused):M.pinned(pin,[self.directory])
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e999}'):
            with self.assertRaises(M.Refused):M.parsed(raw)

    def test_create_only_retains_prior_declaration(self):
        path=self.directory/'immutable.json';M.put(path,{'count':56})
        before=path.read_bytes()
        with self.assertRaises(FileExistsError):M.put(path,{'count':0})
        self.assertEqual(path.read_bytes(),before)

    def test_actual_generator_and_validator_reject_changed_commands_and_population(self):
        output=self.directory/'generated'
        for name in ('native_microbench','durable_microbench'):
            self.bindings['supplemental'][name]={'binary':{'path':str(ROOT/'.local/component-test-images'/name),'sha256':'b'*64}}
        # Only the unavailable final qualification reader is replaced. Actual vector
        # generation, immutable publication, commands and campaign validation run.
        with patch.object(M,'FUTURE',output),patch.object(M,'validate_bindings',return_value=self.bindings):
            result=M.generate({'path':str(self.directory/'future-bindings.json'),'sha256':'c'*64},output)
            self.assertEqual(result['network_slots'],56);self.assertEqual(result['microbench_slots'],4)
            manifest=M.parsed(M.pinned(result['campaign'],[output]))
            self.assertTrue(M.validate_campaign(manifest,self.bindings))
            bad=copy.deepcopy(manifest);bad['slots'][0]['repetition']=2
            with self.assertRaises(M.Refused):M.validate_campaign(bad,self.bindings)
            bad=copy.deepcopy(manifest);bad['slots'][0]['measured_actions']=0
            with self.assertRaises(M.Refused):M.validate_campaign(bad,self.bindings)
            rows=M.parsed(M.pinned(manifest['commands'],[output]))
            rows[0]['initializer_argv'].append('--unreviewed-option')
            changed=output/'changed-commands.json';M.put(changed,rows)
            bad=copy.deepcopy(manifest);bad['commands']=M.ref(changed)
            with self.assertRaises(M.Refused):M.validate_campaign(bad,self.bindings)
            with self.assertRaises(M.Refused):M.generate(result['campaign'],output)

    def test_readiness_adoption_cannot_authorize_a_measured_campaign(self):
        sources={name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest()for name in (
            'scripts/cec-a5-campaign-plan.py','scripts/cec-a5-successor-inputs.py',
            'scripts/cec-a5-w06-malformed-inputs.py','scripts/cec-w05-workload-plan.py',
            'scripts/cec-namespace-benchmark-prepare.py','scripts/qualification/native-validation/publish.py',
            'scripts/qualification/native-validation/build.py','artifacts/crypto-tooling-locks/schema-requirements.txt',
            'scripts/cec-ram-only.py','scripts/ironwood-concurrent-namespace.py','scripts/cec-concurrent-export.py',
            'crates/cec-lab/tests/a5_conflict_native.py','crates/cec-lab/examples/a5_conflict_fixture.rs',
            'crates/cec-network/examples/a5_conflict_delivery.rs','crates/cec-wallet/examples/native_microbench.rs',
            'crates/cec-store/examples/durable_microbench.rs')}
        route=self.directory/'route.json';M.put(route,{'source_commit':self.bindings['source_commit'],'source_sha256':sources})
        adoption=self.directory/'readiness-adoption.json';M.put(adoption,{
            'source_commit':self.bindings['source_commit'],'route':M.ref(route),
            'state':'APPROVED_BUILD_FOR_W09_SUCCESSOR_READINESS','native':'NOT_RUN',
            'requirements_promoted':[],'readiness_scope':{'maximum_initializations':4,'performance_population':False}})
        binding=self.directory/'measured-bindings.json'
        M.put(binding,{'schema':'cec-a5-measured-campaign-bindings-v1',
            'state':'REVIEWED_FOR_FUTURE_MEASUREMENT_NATIVE_NOT_RUN',
            'source_commit':self.bindings['source_commit'],'source_sha256':sources,
            'route':M.ref(route),'adoption':M.ref(adoption),'freeze_command':M.ref(route),
            'freeze_operation':{},'guard_candidate':M.ref(route),'base':{},'toolchain':{},
            'schema_environment':M.ref(route),'supplemental':{}})
        with self.assertRaisesRegex(M.Refused,'MEASURED_ADOPTION_REQUIRED'):M.validate_bindings(M.ref(binding))

    def test_privacy_binding_rejects_wrong_run_failed_scan_and_foreign_output(self):
        # Component-only collection fixture. No core/combined scan is executed or
        # claimed; the binder must reject every unearned transition below.
        order=self.output/'order-01';order.mkdir(mode=0o700)
        campaign=self.output/'FULL-DOC12-CAMPAIGN.json'
        M.put(campaign,{**self.manifest,'bindings':{'path':str(self.directory/'binding'),'sha256':'d'*64}})
        M.put(order/'preparation-plan.json',{'references':{}})
        M.put(order/'COLLECTION-COMMANDS.json',{'run_id':'a'*32})
        combined=order/'combined-result.json'
        states=(
            {'status':'PASS','run_id':'b'*32,'private_key_scan':'PASS','wallet_derived_scan':'NOT_RUN_FOR_THIS_EXPORT'},
            {'status':'PASS','run_id':'a'*32,'private_key_scan':'FAIL','wallet_derived_scan':'NOT_RUN_FOR_THIS_EXPORT'},
            {'status':'PASS','run_id':'a'*32,'private_key_scan':'PASS','wallet_derived_scan':'NOT_RUN_FOR_THIS_EXPORT',
             'output':str(self.directory)})
        with patch.object(M,'validate_bindings',return_value=self.bindings),patch.object(M,'validate_campaign',return_value=True):
            for index,state in enumerate(states):
                if index:combined.unlink()  # Only this test's fabricated component input.
                M.put(combined,state)
                with self.assertRaises(M.Refused):M.bind_privacy(campaign,1)

    def actual_schema_tools(self):
        build=M.module('scripts/qualification/native-validation/build.py')
        output=ROOT.parent/'cec-support/evidence/native-validation-successor-a4-a5-20260930-candidate-01'
        build.configure(ROOT,ROOT.parent/'cec-support',output,
            ROOT/'.local/combined-w07-w08-canonical-build-01/target',
            ROOT/'.local/a5-schema-component/w07',ROOT/'.local/a5-schema-component/w08',
            output/'w07',output/'w08')
        return build.tool_snapshot({})

    def test_actual_isolated_venv_observation_joins_qualified_tool_snapshot(self):
        tools=self.actual_schema_tools()
        image=M.ref(ROOT/'.local/schema-venv/bin/cec-schema-python')
        result=M.schema_python_observation(image,tools['schema_python'])
        self.assertEqual(result['prefix'],str(ROOT/'.local/schema-venv'))
        self.assertEqual(result['isolated'],1)
        self.assertEqual(set(result['versions']),M.SCHEMA_DISTRIBUTIONS)
        self.assertEqual(result['versions'],tools['schema_python']['installed_versions'])
        self.assertEqual(result['validator'],'Draft202012Validator')

    def test_same_elf_without_venv_wrong_dependency_record_or_metadata_is_refused(self):
        record=self.actual_schema_tools()['schema_python']
        image=M.ref(ROOT/'.local/schema-venv/bin/cec-schema-python')
        system=M.ref(Path(record['path']))
        self.assertEqual(system['sha256'],image['sha256'])
        with self.assertRaisesRegex(M.Refused,'SCHEMA_INTERPRETER_INVOCATION'):
            M.schema_python_observation(system,record)
        wrong=copy.deepcopy(record);wrong['installed_versions']['jsonschema']='0.0.0'
        with self.assertRaisesRegex(M.Refused,'SCHEMA_DEPENDENCY_QUALIFICATION'):
            M.schema_python_observation(image,wrong)
        wrong=copy.deepcopy(record);wrong['venv_config']=M.ref(ROOT/'Cargo.toml')
        with self.assertRaisesRegex(M.Refused,'SCHEMA_METADATA_SCOPE'):
            M.schema_python_observation(image,wrong)
        wrong=copy.deepcopy(record);wrong['bytes']+=1
        with self.assertRaisesRegex(M.Refused,'SCHEMA_INTERPRETER_IMAGE_JOIN'):
            M.schema_python_observation(image,wrong)

    def test_isolated_import_with_foreign_prefix_is_not_an_environment_pass(self):
        record=self.actual_schema_tools()['schema_python']
        image=M.ref(ROOT/'.local/schema-venv/bin/cec-schema-python')
        observed={'prefix':'/usr','base_prefix':'/usr','isolated':1,
            'validator':'Draft202012Validator','versions':record['installed_versions']}
        process=M.subprocess.CompletedProcess([],0,M.json.dumps(observed).encode(),b'')
        with patch.object(M.subprocess,'run',return_value=process):
            with self.assertRaisesRegex(M.Refused,'SCHEMA_ISOLATED_ENVIRONMENT_JOIN'):
                M.schema_python_observation(image,record)

    def test_unrelated_terminal_stage_cannot_supply_schema_environment(self):
        stage_root=self.directory/'stages';stage_root.mkdir(mode=0o700)
        stage=stage_root/'format.json';M.put(stage,{'state':'TERMINAL','exit_code':0})
        qualification=stage_root/'QUALIFICATION.json'
        M.put(qualification,{'schema':'cec-w07-w08-direct-qualification-v1',
            'source_commit':self.bindings['source_commit'],'route_sha256':'d'*64,
            'stage_records':{'format':M.ref(stage)}})
        value={'schema_environment':{'path':str(stage_root/'unrelated.json'),'sha256':'e'*64},
            'source_commit':self.bindings['source_commit'],'route':{'sha256':'d'*64}}
        with self.assertRaisesRegex(M.Refused,'SCHEMA_ACTUAL_STAGE_BINDING'):
            M.validate_schema_environment(value,{'stage_evidence_root':str(stage_root)},
                {'qualification':M.ref(qualification)})

if __name__=='__main__':unittest.main()
