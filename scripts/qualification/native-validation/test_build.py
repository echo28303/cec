"""Focused tests for the reusable native qualification contract."""
import argparse
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location('native_validation_build',HERE/'build.py')
BUILD=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)
STAGE_SPEC=importlib.util.spec_from_file_location('native_validation_stages',HERE/'run_stages.py')
STAGE_RUNNER=importlib.util.module_from_spec(STAGE_SPEC)
STAGE_SPEC.loader.exec_module(STAGE_RUNNER)


class NativeBuildTests(unittest.TestCase):
    def test_node_public_results_match_their_persisted_json_shape(self):
        text=('test w08_gate::first ... ok\n'
              'test w08_gate::second ... ok\n'
              'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; '
              '55 filtered out; finished in 0.02s\n')
        result=BUILD.public_results('node-public',text,{})
        self.assertEqual(result,json.loads(BUILD.encoded(result)))
        self.assertEqual(result['summary'],[2,0,0,0,55])
        for broken in (text.replace('0 ignored','1 ignored'),
                       text.replace('w08_gate::second','w08_gate::native_entry')):
            with self.subTest(broken=broken),self.assertRaisesRegex(ValueError,'NODE_PUBLIC_TESTS'):
                BUILD.public_results('node-public',broken,{})

    def test_fixed_graph_keeps_all_nineteen_stages_and_w07_public_rows(self):
        self.assertEqual(len(BUILD.STAGES),19)
        self.assertEqual(len(set(BUILD.STAGES)),19)
        self.assertEqual(len(BUILD.W07_PUBLIC),8)
        self.assertEqual(BUILD.STAGES[:11],('format','check','node-check','clippy','node-clippy',
            'release','node-no-run','node-public','examples-public','python-release','python-namespace'))
        self.assertEqual(BUILD.STAGES[11:],('w07-bootstrap','w07-preparation','w07-concurrent',
            'w07-coordinator','w07-export','w07-outage','w07-accounting','w07-cleanup'))
        self.assertEqual(set(BUILD.REQUIRED_COMBINED_PATHS),
                         BUILD.REQUIRED_W08_PATHS|BUILD.REQUIRED_W07_PATHS|BUILD.REQUIRED_NAMESPACE_PATHS)

    def test_actual_cargo_origins_keep_production_and_instrumented_node_separate(self):
        origins={role:{'image':{'path':'/tmp/'+role}} for role in BUILD.LEAVES}
        origins['production_node']={'image':{'path':'/tmp/production-node'}}
        w07=BUILD.bundle_sources(origins,'W07')
        w08=BUILD.bundle_sources(origins,'W08')
        self.assertEqual(w07['node']['image']['path'],'/tmp/production-node')
        self.assertEqual(w08['node']['image']['path'],'/tmp/node')
        self.assertEqual(set(w07),set(BUILD.LEAVES))
        self.assertEqual(set(w08),set(BUILD.LEAVES))
        with self.assertRaisesRegex(ValueError,'DISTINCT_NODE_CARGO_ORIGINS'):
            same=dict(origins,production_node=origins['node'])
            BUILD.bundle_sources(same,'W08')

    def test_source_identity_is_dynamic_but_rejects_dirty_or_divergent_sources(self):
        agents=b'current owner-reviewed AGENTS bytes'
        row=BUILD.source_identity_record(b'',agents,agents,agents,b'',b'')
        self.assertEqual(row['committed_agents_sha256'],BUILD.sha(agents))
        self.assertEqual(row['index_agents_sha256'],row['worktree_agents_sha256'])
        cases=(
            (b'M  AGENTS.md\n',agents,agents,agents,b'',b'','SOURCE_TREE_DIRTY'),
            (b'',agents,agents,agents,b'patch',b'','SOURCE_PATCH_NONEMPTY'),
            (b'',agents,b'index',agents,b'',b'','SOURCE_AGENTS_DIVERGED'),
        )
        for args in cases:
            with self.subTest(code=args[-1]),self.assertRaisesRegex(ValueError,args[-1]):
                BUILD.source_identity_record(*args[:-1])

    def test_clean_source_maps_bind_their_current_digest_without_cross_commit_exception(self):
        source={'AGENTS.md':'a'*64,'src/lib.rs':'b'*64}
        digest=BUILD.sha(BUILD.encoded(source))
        self.assertEqual(BUILD.validate_clean_source_maps(source,dict(source),digest),digest)
        with self.assertRaisesRegex(ValueError,'CLEAN_SOURCE_MAP_REQUIRED'):
            BUILD.validate_clean_source_maps(source,{'AGENTS.md':'a'*64},digest)
        with self.assertRaisesRegex(ValueError,'SOURCE_MAP_DIGEST'):
            BUILD.validate_clean_source_maps(source,dict(source),'0'*64)

    def test_formal_operations_use_scoped_guard_and_explicit_selected_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            evidence=root/'evidence'
            evidence.mkdir(mode=0o700)
            route=evidence/'ROUTE.json'
            route.write_text('{"reviewed":true}\n')
            stage_root=evidence/'stages'
            stage_root.mkdir(mode=0o700)
            qualification=stage_root/'QUALIFICATION.json'
            qualification.write_text('{"qualified":true}\n')
            values={'R':root/'cec','SUPPORT_ROOT':root/'cec-support','ROUTE':root/'evidence'/'ROUTE.json',
                'ROUTE_SHA256':BUILD.file_hash(route),'EVIDENCE':root/'evidence','STAGE_EVIDENCE':stage_root,
                'TARGET':root/'target',
                'ARTIFACT_W07':root/'w07-artifacts','ARTIFACT':root/'w08-artifacts',
                'CANDIDATE_W07':root/'w07-candidate','CANDIDATE':root/'w08-candidate'}
            with patch.multiple(BUILD,**values):
                qualify=BUILD.operation_argv('qualify')
                freeze=BUILD.operation_argv('freeze',qualification,BUILD.file_hash(qualification))
            for command,label,timeout in ((qualify,'nv-qualify','300'),(freeze,'nv-freeze','600')):
                self.assertIn('--label',command)
                self.assertEqual(command[command.index('--label')+1],label)
                self.assertEqual(command[command.index('--timeout')+1],timeout)
                self.assertEqual(command[command.index('--memory-gib')+1],'16')
                self.assertEqual(command[command.index('--cpus')+1],'0-3')
                self.assertIn('--route-sha256',command)
                self.assertIn('--candidate-w07',command)
                self.assertIn('--candidate-w08',command)
            self.assertEqual(freeze[freeze.index('freeze')+1:freeze.index('freeze')+3],
                ['--qualification',str(qualification)])

    def test_process_tree_zero_swap_requires_complete_census(self):
        good={'process_count':2,'vm_swap_kib_by_process':[0,0],
              'total_vm_swap_kib':0,'max_vm_swap_kib':0}
        self.assertEqual(BUILD.validate_process_tree_observation(good),good)
        nonzero=dict(good,vm_swap_kib_by_process=[0,1],total_vm_swap_kib=1,max_vm_swap_kib=1)
        with self.assertRaisesRegex(ValueError,'PROCESS_TREE_SWAP_NONZERO_OR_INCOMPLETE'):
            BUILD.validate_process_tree_observation(nonzero)
        incomplete=dict(good,process_count=3)
        with self.assertRaisesRegex(ValueError,'PROCESS_TREE_SWAP_NONZERO_OR_INCOMPLETE'):
            BUILD.validate_process_tree_observation(incomplete)

    def test_module_cli_requires_explicit_checkout_support_route_and_output_paths(self):
        parser=argparse.ArgumentParser()
        BUILD.add_common_arguments(parser)
        args=parser.parse_args(['--checkout','/tmp/cec','--support','/tmp/cec-support',
            '--route','/tmp/cec-support/evidence/run/ROUTE.json','--route-sha256','c'*64,
            '--output','/tmp/cec-support/evidence/run','--target-dir','/tmp/cec/.local/cache/target',
            '--artifact-w07','/tmp/cec/.local/run-w07','--artifact-w08','/tmp/cec/.local/run-w08',
            '--candidate-w07','/tmp/cec-support/evidence/run/w07',
            '--candidate-w08','/tmp/cec-support/evidence/run/w08'])
        self.assertEqual(args.checkout,Path('/tmp/cec'))
        self.assertEqual(args.support,Path('/tmp/cec-support'))
        self.assertEqual(args.output,Path('/tmp/cec-support/evidence/run'))
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            parser.parse_args([])

    def test_stage_runner_timeout_terminates_its_owned_process_group(self):
        command=[sys.executable,'-B','-c','import time; time.sleep(30)']
        code,output,timed_out=STAGE_RUNNER.run_process_group(command,Path.cwd(),0.05)
        self.assertTrue(timed_out)
        self.assertNotEqual(code,0)
        self.assertEqual(output,b'')

    def test_ignored_test_census_allows_only_reviewed_snapshot_lifecycle(self):
        expected=(b'#[test]\n#[ignore = "requires a public fixture"]\n'
                  b'fn '+BUILD.SNAPSHOT_LIFECYCLE_TEST.encode()+b'() {}\n')
        census=BUILD.example_ignored_census_from_bytes({BUILD.SNAPSHOT_LIFECYCLE_SOURCE:expected})
        self.assertEqual(census['ignored'][0]['path'],BUILD.SNAPSHOT_LIFECYCLE_SOURCE)
        self.assertEqual(census['ignored'][0]['test'],BUILD.SNAPSHOT_LIFECYCLE_TEST)
        self.assertEqual(set(census['test_names']),{'concurrent_load','end_to_end'})
        unrelated=b'#[test]\n#[ignore]\nfn unrelated_native_test() {}\n'
        with self.assertRaisesRegex(ValueError,'EXAMPLE_IGNORED_TEST_CENSUS'):
            BUILD.example_ignored_census_from_bytes({
                BUILD.SNAPSHOT_LIFECYCLE_SOURCE:expected,
                'crates/cec-wallet/examples/other.rs':unrelated})
        wrong=b'#[test]\n#[ignore]\nfn w07_other_ignored_test() {}\n'
        with self.assertRaisesRegex(ValueError,'EXAMPLE_IGNORED_TEST_CENSUS'):
            BUILD.example_ignored_census_from_bytes({BUILD.SNAPSHOT_LIFECYCLE_SOURCE:wrong})

    def test_fixture_module_bytes_are_source_pinned_before_execution(self):
        route={'source_sha256':{BUILD.PUBLIC_FIXTURE_MODULE:'0'*64}}
        with patch.object(BUILD.types,'ModuleType') as module_type:
            with self.assertRaisesRegex(ValueError,'PUBLIC_FIXTURE_SOURCE_HASH'):
                BUILD.load_public_fixture_module(route)
            module_type.assert_not_called()

    def test_fixture_cargo_environment_is_one_assignment_and_scoped_to_example_stage(self):
        cargo=Path('/tmp/rust-toolchain/bin/cargo')
        route={'source_commit':'e'*40,'target':'/tmp/target',
               'toolchain':{'clang':'/tmp/clang'}}
        with patch.multiple(BUILD,CARGO=cargo,TOOLROOT=Path('/tmp/rust-toolchain'),
                            LIBCLANG=Path('/tmp/libclang'),TOOLCHAIN_VERSION='1.98.1'):
            example=BUILD.cargo_argv(route,'examples-public')
            regular=BUILD.cargo_argv(route,'check')
        fixture_path=str(BUILD.R/BUILD.PUBLIC_FIXTURE_PARENT/('e'*40)/BUILD.PUBLIC_FIXTURE_NAME)
        self.assertFalse(Path(fixture_path).exists())
        for command,expected in ((example,fixture_path),(regular,'')):
            cargo_index=command.index(str(cargo))
            prefix=command[1:cargo_index]
            self.assertTrue(all('=' in item for item in prefix))
            fixture=[item for item in prefix if item.startswith('CEC_W07_SNAPSHOT_FIXTURE=')]
            self.assertEqual(fixture,['CEC_W07_SNAPSHOT_FIXTURE='+expected])
        self.assertIn('--include-ignored',example)
        self.assertNotIn('--include-ignored',regular)

    def test_tracked_public_snapshot_binds_fixture_helper_inputs_and_result_names(self):
        local=BUILD.R/'.local'
        with tempfile.TemporaryDirectory(prefix='qualification-fixture-test-',dir=local) as temp:
            scratch=Path(temp)
            observer=scratch/'public-observer'
            observer.write_bytes(b'inert public observer used only for descriptor hashing\n')
            observer.chmod(0o500)
            input_root=Path(__file__).with_name('fixture-inputs')/'w07-signed-history-v1'
            source_paths={BUILD.R/'Cargo.lock',BUILD.R/BUILD.PUBLIC_FIXTURE_MODULE,
                          input_root/'manifest.json',*input_root.rglob('*')}
            examples_root=BUILD.R/'crates/cec-wallet/examples'
            source_paths.update(path for path in examples_root.rglob('*.rs') if path.is_file())
            source_map={path.relative_to(BUILD.R).as_posix():BUILD.file_hash(path)
                        for path in source_paths if path.is_file()}
            route={'source_commit':'d'*40,'source_sha256':source_map,
                   'external_images':{'helper':BUILD.ref(observer)}}
            fixture_path=scratch/'w07-snapshot.json'
            with patch.object(BUILD,'public_snapshot_fixture_path',return_value=fixture_path):
                binding=BUILD.public_snapshot_fixture(route,create=True)
                self.assertEqual(BUILD.validate_public_snapshot_fixture(route,binding),binding)
                self.assertEqual(binding['helper'],route['external_images']['helper'])
                self.assertEqual(binding['descriptor']['native_observer'],str(observer))
                self.assertEqual(binding['source_inputs']['files']['cargo_lock']['sha256'],
                                 source_map['Cargo.lock'])
                self.assertEqual(binding['source_inputs']['files']['history']['heights'],[5,6,7])
                self.assertEqual([row['height'] for row in
                                  binding['source_inputs']['files']['history']['checkpoints']],
                                 list(range(1,8)))

                selected={'concurrent_tests':{'image':{'path':'/tmp/concurrent-test-image'}},
                          'sequential_tests':{'image':{'path':'/tmp/sequential-test-image'}}}
                lines=[]
                for example,image_role in (('concurrent_load','concurrent_tests'),
                                           ('end_to_end','sequential_tests')):
                    lines.extend((f'Running unittests examples/{example}.rs ({selected[image_role]["image"]["path"]})',
                        f'test {binding["ignored_test_census"]["test_names"][example]} ... ok',
                        'test result: ok. 126 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.0s'))
                result=BUILD.public_results('examples-public','\n'.join(lines),selected,binding)
                self.assertEqual(result['public_fixture'],binding)
                self.assertEqual(result['concurrent_load']['passed'],126)
                self.assertEqual(result['end_to_end']['passed'],126)
                missing='\n'.join(line for line in lines if BUILD.SNAPSHOT_LIFECYCLE_TEST not in line)
                with self.assertRaisesRegex(ValueError,'EXAMPLE_SNAPSHOT_LIFECYCLE_SUCCESS_concurrent_load'):
                    BUILD.public_results('examples-public',missing,selected,binding)
                failed='\n'.join(lines).replace('... ok\ntest result','... FAILED\ntest result',1)
                with self.assertRaisesRegex(ValueError,'EXAMPLE_SNAPSHOT_LIFECYCLE_SUCCESS_concurrent_load'):
                    BUILD.public_results('examples-public',failed,selected,binding)
                changed=copy.deepcopy(binding)
                changed['source_inputs']['files']['crypto_lock']['sha256']='0'*64
                with self.assertRaisesRegex(ValueError,'PUBLIC_FIXTURE_BINDING'):
                    BUILD.validate_public_snapshot_fixture(route,changed)


class SourceViewProducerTests(unittest.TestCase):
    @contextlib.contextmanager
    def configured(self, v2=True):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); evidence=root/'evidence'; evidence.mkdir(mode=0o700)
            stage_root=evidence/'stages'; stage_root.mkdir(mode=0o700)
            route_path=evidence/'ROUTE.json'; route_path.write_text('{}\n')
            values={'R':root/'cec','SUPPORT_ROOT':root/'cec-support','S':root,
                'HERE':HERE,'ROUTE':route_path,'ROUTE_SHA256':BUILD.file_hash(route_path),
                'EVIDENCE':evidence,'STAGE_EVIDENCE':stage_root,'TARGET':root/'target',
                'ARTIFACT_W07':root/'art07','ARTIFACT':root/'art08',
                'CANDIDATE_W07':root/'cand07','CANDIDATE':root/'cand08',
                'CARGO':root/'tools/cargo','TOOLROOT':root/'tools','LIBCLANG':root/'libclang',
                'TOOLCHAIN_VERSION':'1.98.1',
                'SOURCE_VIEW_REFERENCE':({'path':str(root/'binding.json'),'sha256':'a'*64} if v2 else None)}
            route={'schema':BUILD.ROUTE_V2 if v2 else 'cec-w07-w08-successor-route-v1',
                'stage_evidence_root':str(stage_root),'source_commit':'e'*40,
                'source_view':values['SOURCE_VIEW_REFERENCE'],'target':str(root/'target'),
                'toolchain':{'clang':'/usr/bin/clang'},'source_sha256':{
                    'scripts/qualification/native-validation/run_stages.py':BUILD.file_hash(HERE/'run_stages.py')}}
            with patch.multiple(BUILD,**values): yield root,route

    def test_v1_receipt_argv_is_exact_legacy_command(self):
        with self.configured(False):
            command=BUILD.receipt_argv('format')
            self.assertEqual(command[:14],['python3','-B',str(BUILD.R/'scripts/cec-ram-only.py'),
                '--label','combined-canonical-format','--timeout','300','--memory-gib','16',
                '--cpus','0-3','--','/usr/bin/python3','-B'])
            self.assertNotIn('--source-view-binding',command)

    def test_v2_actual_flags_precede_wrapper_separator_and_reach_child(self):
        with self.configured():
            flags=BUILD.source_view_argv()
            for command in (BUILD.receipt_argv('format'),BUILD.operation_argv('qualify')):
                separator=command.index('--')
                self.assertEqual(command[separator-4:separator],flags)
                self.assertEqual(command.count('--source-view-binding'),2)
                self.assertEqual(command[command.index('--source-view-binding',separator)+1],flags[1])
                self.assertEqual(json.loads(BUILD.encoded({'command':command}))['command'],command)

    def test_v2_manifest_has_nineteen_exact_commands_and_bound_provenance(self):
        with self.configured() as (_,route):
            producer=BUILD.ref(HERE/'build.py'); emitter=BUILD.ref(HERE/'run_stages.py')
            source={'commit':'e'*40,'source_map_sha256':'b'*64}
            manifest=BUILD.command_manifest(route,source,producer,emitter)
            row=BUILD.write_new(BUILD.EVIDENCE/'STAGE-COMMANDS.json',manifest)
            self.assertEqual(BUILD.validate_command_manifest(route,source,producer),row)
            self.assertEqual(len(manifest['commands']),19)
            self.assertEqual(manifest['stage_order'],list(BUILD.STAGES))
            self.assertEqual(manifest['source_view'],route['source_view'])
            for name,command in manifest['commands'].items():
                self.assertEqual(command[command.index('--')+1:],BUILD.receipt_argv(name))
            changed=dict(source,commit='f'*40)
            with self.assertRaisesRegex(ValueError,'FORMAL_STAGE_COMMAND_MANIFEST'):
                BUILD.validate_command_manifest(route,changed,producer)

    def test_v2_qualification_rejects_missing_stage_old_schema_and_swapped_pin(self):
        with self.configured() as (_,route):
            source={'commit':'e'*40}; producer=BUILD.ref(HERE/'build.py')
            BUILD.write_new(BUILD.EVIDENCE/'STAGE-COMMANDS.json',
                BUILD.command_manifest(route,source,producer,BUILD.ref(HERE/'run_stages.py')))
            refs={name:{'path':str(BUILD.STAGE_EVIDENCE/(name+'.json')),'sha256':'c'*64} for name in BUILD.STAGES}
            value=BUILD.qualification_value(route,refs,source,producer)
            self.assertEqual(BUILD.validate_qualification(route,value,source,producer),value)
            cases=[]
            missing=copy.deepcopy(value);missing['stage_records'].pop('w07-cleanup');cases.append(missing)
            old=copy.deepcopy(value);old['schema']='cec-w07-w08-direct-qualification-v1';cases.append(old)
            swap=copy.deepcopy(value);swap['source_view']['sha256']='d'*64;cases.append(swap)
            stale=copy.deepcopy(value);stale['producer']['sha256']='0'*64;cases.append(stale)
            for broken in cases:
                with self.subTest(broken=broken),self.assertRaisesRegex(ValueError,'QUALIFICATION_FIELDS'):
                    BUILD.validate_qualification(route,broken,source,producer)

    def test_v1_qualification_shape_stays_unchanged(self):
        with self.configured(False) as (_,route):
            refs={name:{'path':'/public/'+name,'sha256':'c'*64} for name in BUILD.STAGES}
            value=BUILD.qualification_value(route,refs,{'synthetic':True},{'synthetic':True})
            self.assertEqual(set(value),{'schema','route_sha256','source_commit','stage_records'})
            BUILD.validate_qualification(route,value,{}, {})

    def test_full_receipt_keeps_flags_and_checks_sources_resources_and_closure(self):
        with self.configured() as (_,route):
            snapshot={'commit':'e'*40,'source_map_sha256':'b'*64}; runner=BUILD.ref(HERE/'build.py')
            command=BUILD.receipt_argv('format'); cargo=BUILD.cargo_argv(route,'format')
            process_swap={'process_count':1,'vm_swap_kib_by_process':[0],
                          'total_vm_swap_kib':0,'max_vm_swap_kib':0}
            guard={'cpus':list(range(4)),'memory_max_bytes':16*1024**3,'swap_bytes':0,
                   'process_tree_swap':process_swap}
            unit='cec-ram-combined-canonical-format-1234abcd.service'
            outer={'schema':'cec-zero-swap-command-v1','stage':'before','cpus':list(range(4)),
                'memory_max_bytes':16*1024**3,'unit':unit,
                'swap':{'max_bytes':0,'current_bytes':0,'peak_bytes':0}}
            inner={'schema':'cec-w07-w08-direct-stage-v1','phase':'before','stage':'format',
                'source':snapshot,'runner':runner,'guard':guard,'tools':{'public':'toolpin'},
                'command':cargo,'public_fixture':None}
            rows=[outer,inner,dict(inner,phase='after',exit_code=0,
                cargo_output_sha256=BUILD.sha(b''),selected={}),dict(outer,stage='after',exit_code=0)]
            receipt=BUILD.STAGE_EVIDENCE/'format.json';log=receipt.with_suffix('.log')
            record={'state':'TERMINAL','exit_code':0,'timed_out':False,'cwd':str(BUILD.R),
                'command':command,'timeout_seconds':360}
            def store(record,rows):
                log.write_bytes(b''.join(BUILD.encoded(row).replace(b'\n',b'')+b'\n' for row in rows))
                record=dict(record,log_sha256=BUILD.file_hash(log))
                receipt.write_bytes(BUILD.encoded(record));return {'path':str(receipt),'sha256':BUILD.file_hash(receipt)}
            refrow=store(record,rows)
            closed='MainPID=0\nControlGroup=\nActiveState=inactive\nSubState=dead\n'
            with patch.object(BUILD.subprocess,'check_output',return_value=closed) as observed:
                result=BUILD.validate_stage_receipt(route,'format',refrow,snapshot,runner)
                self.assertEqual(result['closure']['unit'],unit)
                self.assertEqual(observed.call_args.args[0][:4],['systemctl','--user','show',unit])
            self.assertEqual(json.loads(receipt.read_bytes())['command'],command)
            broken=dict(record,command=[x for x in command if x not in BUILD.source_view_argv()])
            with self.assertRaisesRegex(ValueError,'STAGE_TERMINAL_COMMAND_format'):
                BUILD.validate_stage_receipt(route,'format',store(broken,rows),snapshot,runner)
            for key,code,value in [('source','STAGE_SOURCE_format',{'commit':'0'*40}),
                                   ('runner','STAGE_SOURCE_format',{'sha256':'0'*64}),
                                   ('guard','STAGE_RESOURCE_GUARD_format',dict(guard,swap_bytes=1))]:
                changed=copy.deepcopy(rows);changed[1][key]=value
                with self.subTest(key=key),self.assertRaisesRegex(ValueError,code):
                    BUILD.validate_stage_receipt(route,'format',store(record,changed),snapshot,runner)
            with patch.object(BUILD.subprocess,'check_output',return_value=closed.replace('inactive','active')):
                with self.assertRaisesRegex(ValueError,'UNIT_NOT_CLOSED'):
                    BUILD.validate_stage_receipt(route,'format',store(record,rows),snapshot,runner)

    def test_runner_emits_inside_service_then_exits_without_launch(self):
        with self.configured() as (_,route):
            BUILD.STAGE_EVIDENCE.rmdir()
            emitter=BUILD.ref(HERE/'run_stages.py'); producer=BUILD.ref(HERE/'build.py')
            with patch.object(STAGE_RUNNER,'B',BUILD),patch.object(BUILD,'configure_arguments'),\
                    patch.object(BUILD,'load_route',return_value=route),\
                    patch.object(BUILD,'source_check',return_value={'commit':'e'*40}),\
                    patch.object(sys,'argv',['run_stages.py','--emit-only']),\
                    patch.object(BUILD,'add_common_arguments'),\
                    patch.dict('os.environ',{'INVOCATION_ID':'public-synthetic-service'}),\
                    patch.object(STAGE_RUNNER,'run_process_group') as launch,\
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(STAGE_RUNNER.main(),0)
                launch.assert_not_called()
            manifest=json.loads((BUILD.EVIDENCE/'STAGE-COMMANDS.json').read_bytes())
            self.assertEqual(manifest['producer'],producer)
            self.assertEqual(manifest['emitter'],emitter)
            self.assertEqual(len(manifest['commands']),19)

    def test_v2_runner_refuses_dispatch_before_creating_stage_root(self):
        with self.configured() as (_,route):
            BUILD.STAGE_EVIDENCE.rmdir()
            with patch.object(STAGE_RUNNER,'B',BUILD),patch.object(BUILD,'configure_arguments'),\
                    patch.object(BUILD,'load_route',return_value=route),\
                    patch.object(sys,'argv',['run_stages.py']),patch.object(BUILD,'add_common_arguments'):
                with self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_EMIT_ONLY_REQUIRED'):
                    STAGE_RUNNER.main()
            self.assertFalse(BUILD.STAGE_EVIDENCE.exists())

    def test_formal_binding_rejects_missing_or_swapped_explicit_reference_before_loading(self):
        with self.configured() as (_,route):
            for row in (None,{},dict(route['source_view'],sha256='0'*64),
                        dict(route['source_view'],extra=True)):
                with self.subTest(row=row),self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_EXPLICIT_REFERENCE'):
                    BUILD.formal_source_view(dict(route,source_view=row))

    def test_formal_authority_is_separate_from_measurement_and_native_funding(self):
        with self.configured() as (root,route):
            issuer_path=root/'review.json'
            source_map=route['source_sha256']
            issuer={'schema':'cec-current-source-review-v1','source_commit':route['source_commit'],
                    'source_tree':'f'*40,'source_map_sha256':BUILD.sha(BUILD.encoded(source_map)),
                    'scope':'SOURCE_QUALIFICATION_ONLY',
                    'review_result':'PASS: public synthetic review','primary_review':'PASS: independent public fixture'}
            issuer_path.write_bytes(BUILD.encoded(issuer))
            route.update(source_review={'path':str(issuer_path),'sha256':BUILD.file_hash(issuer_path)},
                         source_tree='f'*40,source_count=len(source_map),source_map_sha256=issuer['source_map_sha256'],
                         source_archive={'path':'/public/archive.tar','sha256':'b'*64})
            binding={'schema':BUILD.FORMAL_VIEW_SCHEMA,'state':'REVIEWED_FORMAL_QUALIFICATION_SOURCE_ONLY',
                     'purpose':'fixed-nineteen-stage-public-qualification','issuer':route['source_review'],
                     'source_commit':route['source_commit'],'source_tree':route['source_tree'],
                     'source_count':route['source_count'],'source_sha256':source_map,
                     'source_map_sha256':route['source_map_sha256'],
                     'operational_source_archive':{'path':'/public/archive.tar','sha256':'b'*64},
                     'operational_source_view':{'synthetic':'wrapper checks this before binding validation'}}
            self.assertEqual(BUILD.validate_formal_source_view_binding(route,binding),binding)
            for change in ({'schema':'cec-owner-direct-measurement-operational-binding-v2'},
                           {'purpose':'native-initialization'}, {'purpose':'real-funds'},
                           {'native_budget':1}, {'state':'REVIEWED_OPERATIONAL_MEASUREMENT_ONLY'}):
                with self.subTest(change=change),self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_AUTHORITY'):
                    BUILD.validate_formal_source_view_binding(route,dict(binding,**change))
            for change in ({'source_commit':'0'*40},{'source_tree':'0'*40},
                           {'source_count':0},{'source_sha256':{}},{'source_map_sha256':'0'*64},
                           {'operational_source_archive':{'path':'/public/archive.tar','sha256':'0'*64}},
                           {'issuer':dict(route['source_review'],sha256='0'*64)}):
                with self.subTest(change=change),self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_SOURCE_JOIN'):
                    BUILD.validate_formal_source_view_binding(route,dict(binding,**change))
            for bad_scope in (None,True,'REVIEWED_OPERATIONAL_MEASUREMENT_ONLY','REAL_FUNDS',
                              'SOURCE_QUALIFICATION_ONLY_AND_NATIVE'):
                issuer['scope']=bad_scope;issuer_path.write_bytes(BUILD.encoded(issuer))
                route['source_review']['sha256']=BUILD.file_hash(issuer_path)
                with self.subTest(scope=bad_scope),self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_ISSUER'):
                    BUILD.validate_formal_source_view_binding(route,binding)
            issuer['scope']='SOURCE_QUALIFICATION_ONLY'
            issuer['primary_review']='FAIL: synthetic review';issuer_path.write_bytes(BUILD.encoded(issuer))
            route['source_review']['sha256']=BUILD.file_hash(issuer_path)
            with self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_ISSUER'):
                BUILD.validate_formal_source_view_binding(route,binding)

    def test_publisher_keeps_old_producer_signature_and_passes_only_explicit_v2_pin(self):
        spec=importlib.util.spec_from_file_location('public_publisher_compatibility',HERE/'publish.py')
        publisher=importlib.util.module_from_spec(spec);spec.loader.exec_module(publisher)
        route={'schema':'cec-w07-w08-successor-route-v1','stage_evidence_root':'/public/output/stages',
               'target':'/public/target','artifact_root_w07':'/public/art07','artifact_root':'/public/art08',
               'candidate_root_w07':'/public/cand07','candidate_root':'/public/cand08',
               'source_review':{'path':'/public/review.json','sha256':'1'*64},
               'external_manifest':{'path':'/public/external.json','sha256':'2'*64},
               'guard_candidate':{'path':'/public/guard.json','sha256':'3'*64},
               'toolchain':{'cargo':'/public/cargo'}}
        # Public inert interface fixture: no source validation or execution is claimed.
        signature=('checkout,support,output,target_dir,artifact_w07,artifact_w08,candidate_w07,candidate_w08,'
                   '*,route_path,route_sha256,source_review,source_review_sha256,external_manifest,'
                   'external_manifest_sha256,guard_candidate,guard_candidate_sha256,cargo')
        old_raw=('def configure('+signature+'):\n    pass\n'
                 'def load_route():\n    return '+repr(route)+'\n').encode()
        publisher.load_producer(route,old_raw)
        route.update(schema=BUILD.ROUTE_V2,source_view={'path':'/public/formal.json','sha256':'4'*64})
        new_raw=('def configure('+signature+',source_view_binding,source_view_binding_sha256):\n'
                 '    global actual_pair\n    actual_pair=(source_view_binding,source_view_binding_sha256)\n'
                 'def load_route():\n    return '+repr(route)+'\n').encode()
        producer=publisher.load_producer(route,new_raw)
        self.assertEqual(producer.actual_pair,('/public/formal.json','4'*64))

    def test_wrapper_pin_is_checked_before_any_authenticated_code_executes(self):
        with self.configured() as (root,route):
            wrapper=BUILD.R/'scripts/cec-ram-only.py';wrapper.parent.mkdir(parents=True)
            wrapper.write_text('raise RuntimeError("must never execute")\n')
            binding=Path(route['source_view']['path']);binding.write_text('{}\n')
            route['source_view']['path']=str(binding)
            route['source_sha256']['scripts/cec-ram-only.py']='0'*64
            with self.assertRaisesRegex(ValueError,'FORMAL_SOURCE_VIEW_WRAPPER_PIN'):
                BUILD.formal_source_view(route)


if __name__=='__main__':
    unittest.main()
