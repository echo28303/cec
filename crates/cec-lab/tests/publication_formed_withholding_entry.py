#!/usr/bin/env python3
"""Synthetic F01 entry/cleanup tests; no namespace or native launch authority."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('f01_entry_subject',ROOT/'scripts/ironwood-formed-withholding.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
H = lambda n:f'{n:064x}'


class EntryTests(unittest.TestCase):
    def fixture(self):
        directory = Path('/public/ironwood-formed-withholding-namespace-01')
        image = {'device':1,'inode':2,'sha256':H(3)}  # actual verified_executable return shape
        plan = {'plan_sha256':H(4),'input_sha256':H(5),'resources':{'cgroup':'/public/unit'},
                'input':{'tool_images':{'python':{'path':'/public/python','sha256':H(3),'bytes':100}}}}
        process = {'pid':os.getpid(),'start_ticks':123,'parent_pid':os.getppid()}
        entry = {'schema':'cec-formed-same-pid-entry-v1','process':copy.deepcopy(process),'clock':{'boot_id':'public'},
                 'cgroup':'/public/unit','runtime_plan_sha256':H(4),'controller_sha256':H(6),
                 'template_sha256':H(7),'invocation_id':'a'*32,'python_fd':10,'python_image':image,
                 'service':{'properties':{'Id':'public-unit','MainPID':str(os.getpid())},
                            'probe':{'reaped':True,'identity_absent':True,'exit_code':0}}}
        holder = {'entry':entry}
        def read(path,maximum):
            return F.encoded(holder['entry']) if path.name=='formed-same-pid-entry.json' else b'public-template'
        runtime = SimpleNamespace(DIRECTORY=directory,PLAN=plan,CONTRACT=SimpleNamespace(extra_sources={F.SELF.name:H(6)}),
            read=read,parsed=lambda raw,bound:json.loads(raw),process=lambda pid:process,clock=lambda:{'boot_id':'public'},
            remaining=lambda limit:limit,isolated=lambda:{'net':10,'user':20})
        execution = SimpleNamespace(verified_executable=mock.Mock(return_value=(11,image)),small=mock.Mock())
        runtime.mod=lambda name:execution
        return holder,runtime,execution

    def bridge(self, change=None):
        holder,runtime,execution = self.fixture()
        if change:change(holder['entry'])
        entry=holder['entry'];entry_sha=F.sha(F.encoded(entry))
        args=[H(7),entry_sha,'10']
        wanted=[f'/proc/self/fd/10','-I','-B',str(F.SELF),'--bridge',str(runtime.DIRECTORY),H(4),H(7),entry_sha,'10']
        execution.small.return_value=b'\0'.join(v.encode() for v in wanted)+b'\0'
        info=SimpleNamespace(st_dev=1,st_ino=2,st_size=100)
        with mock.patch.object(F,'S',runtime),mock.patch.dict(os.environ,{'INVOCATION_ID':'a'*32}), \
             mock.patch.object(F.os,'stat',return_value=info),mock.patch.object(F.os,'fstat',return_value=info), \
             mock.patch.object(F.os,'close') as closed,mock.patch.object(F.Path,'read_text',return_value=''), \
             mock.patch.object(F,'template',return_value=({'unit':'public-unit'},{'schema':'public-freeze'})):
            result=F.authenticate_bridge(args)
            self.assertEqual(closed.call_args_list,[mock.call(11),mock.call(10)])
            return result

    def test_same_pid_entry_positive_actual_three_field_image_metadata(self):
        entry,namespace,freeze=self.bridge()
        self.assertEqual(entry['process']['pid'],os.getpid())
        self.assertEqual(namespace,{'net':10,'user':20})
        self.assertEqual(freeze,{'schema':'public-freeze'})

    def test_same_pid_rejects_identity_clock_source_or_runtime_substitution(self):
        changes=[lambda e:e['process'].update(pid=os.getpid()+1),lambda e:e['process'].update(start_ticks=True),
            lambda e:e.update(controller_sha256=H(9)),lambda e:e.update(runtime_plan_sha256=H(9)),
            lambda e:e.update(template_sha256=H(9)),lambda e:e.update(clock={'boot_id':'changed'}),lambda e:e.update(invocation_id='b'*32),
            lambda e:e.update(python_fd=True),lambda e:e.update(cgroup='/other')]
        for change in changes:
            with self.subTest(change=change),self.assertRaisesRegex(F.Failure,'F01_SAME_SERVICE_MAINPID'):
                self.bridge(change)

    def test_same_pid_rejects_image_metadata_substitution(self):
        for change in (lambda e:e['python_image'].update(inode=3),lambda e:e['python_image'].update(sha256=H(9)),
                       lambda e:e['python_image'].update(path='/invented')):
            with self.subTest(change=change),self.assertRaises(F.Failure):self.bridge(change)

    def test_same_pid_rejects_unclosed_service_probe(self):
        for field,bad in (('reaped',False),('identity_absent',False),('exit_code',True),('exit_code',1)):
            with self.subTest(field=field,bad=bad),self.assertRaisesRegex(F.Failure,'F01_SERVICE_PROBE_CLOSED'):
                self.bridge(lambda e:e['service']['probe'].update({field:bad}))

    def test_bridge_refuses_unbounded_or_duplicate_descriptor_arguments(self):
        for args in ([],[H(1),H(2),'0'],[H(1),H(2),'-1'],[H(1),H(2),'3','extra']):
            with self.subTest(args=args),self.assertRaisesRegex(F.Failure,'F01_BRIDGE_ARGUMENTS'):
                F.authenticate_bridge(args)

    def test_native_prerequisite_refusal_has_zero_downstream_reads(self):
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None), \
             mock.patch.object(F,'captured',side_effect=AssertionError),mock.patch.object(F,'bootstrap',side_effect=AssertionError):
            with self.assertRaisesRegex(F.Failure,'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED'):
                F.native_entry(None)

    def test_independent_source_authority_not_adopted_from_input(self):
        with mock.patch.object(F,'captured',side_effect=AssertionError):
            for pins in (None,{}, {'ironwood-native-namespace-smoke.py':H(1)},
                         {'ironwood-native-namespace-smoke.py':H(1),'cec-formed-withholding-client.py':True}):
                with self.subTest(pins=pins),mock.patch.object(F,'ENTRY_DEPENDENCIES',pins),self.assertRaisesRegex(F.Failure,'F01_ENTRY_SOURCES_NOT_QUALIFIED'):
                    F.bootstrap(H(2))

    def test_partial_topology_cleanup_preserves_original_failure(self):
        original=F.Failure('PUBLIC_READINESS_REFUSED')
        runtime=SimpleNamespace(PLAN={'plan_sha256':H(1),'resources':{},'input':{'run':'/public/run'},
            'work_deadline_ns':1000*F.NS},now_ns=lambda:1,DIRECTORY=Path('/public'),
            new_file=mock.Mock(),begin_cleanup=mock.Mock(),close_all=mock.Mock(return_value=[]),closed_census=mock.Mock(return_value={}),
            mod=lambda name:SimpleNamespace(checked_resources=lambda value:{'max_bytes':0}),save=mock.Mock())
        def partial(holders,descriptors):
            holders['v000']=object();descriptors.extend([10,11]);raise original
        def coordinator(freeze,phases,holders,descriptors):
            return SimpleNamespace(items=[],client=None,forwarders={},stopped=False,
                execute=lambda:partial(holders,descriptors))
        with mock.patch.object(F,'S',runtime),mock.patch.object(F,'NativeCoordinator',side_effect=coordinator), \
             mock.patch.object(F,'FormedPhases'), \
             mock.patch.object(F.os,'close',side_effect=OSError('private exception text')) as close:
            with self.assertRaises(F.Failure) as raised:
                F.compose_topology({'process':{},'clock':{},'cgroup':'public','controller_sha256':H(2)}, {}, {})
            self.assertIs(raised.exception,original)
            self.assertEqual(close.call_args_list,[mock.call(11),mock.call(10)])
            runtime.close_all.assert_called_once()
            result=runtime.save.call_args.args[1]
            self.assertEqual(result['secondary_failures'],['DESCRIPTOR_CLOSE_FAILED']*2)
            self.assertFalse(result['native_started'])

    def test_completed_topology_still_refuses_unqualified_coordinator(self):
        runtime=SimpleNamespace(PLAN={'plan_sha256':H(1),'resources':{},'input':{'run':'/public/run'},
            'work_deadline_ns':1000*F.NS},now_ns=lambda:1,DIRECTORY=Path('/public'),
            new_file=mock.Mock(),begin_cleanup=mock.Mock(),close_all=mock.Mock(return_value=[]),closed_census=mock.Mock(return_value={}),
            mod=lambda name:SimpleNamespace(checked_resources=lambda value:{}),save=mock.Mock())
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',None), \
             mock.patch.object(F,'S',runtime),mock.patch.object(F,'topology',return_value=({},1)), \
             mock.patch.object(F,'FormedPhases'),mock.patch.object(F,'FixtureStages') as fixture:
            fixture.return_value.invoke.return_value=({},b'{}',{})
            with self.assertRaisesRegex(F.Failure,'F01_GENUINE_STOPPED_INSPECTOR_NOT_QUALIFIED'):
                F.compose_topology({'process':{},'clock':{},'cgroup':'public','controller_sha256':H(2)}, {}, {})
            self.assertEqual(runtime.save.call_args.args[1]['status'],'FAIL')

    def test_helper_modes_are_closed_before_bootstrap(self):
        with mock.patch.object(F,'bootstrap',side_effect=AssertionError):
            for mode in ('--coordinator','--control-server','--artifact-request','--execute','--release'):
                with self.subTest(mode=mode),self.assertRaisesRegex(F.Failure,'F01_HELPER_ENTRY_ONLY'):
                    F.helper_entry([mode,'/public',H(1)])

    def test_qualified_prerequisite_check_can_precede_template_read_without_keyerror(self):
        with mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',H(1)),mock.patch.object(F,'F01_CLIENT_QUALIFICATION_SHA256',H(2)):
            F.qualification_required()
            with self.assertRaisesRegex(F.Failure,'F01_QUALIFICATION_PIN'):
                F.qualification_required({'inspector_qualification_sha256':H(2),'client_qualification_sha256':H(2)})

    def test_template_joins_frozen_input_sources_network_and_exact_tag(self):
        value={'schema':'cec-formed-withholding-namespace-template-v2','source_commit':'a'*40,'run_id':'b'*32,
            'former_image':{'path':'/public/former','sha256':H(1),'bytes':100},
            'tracer_image':{'path':'/public/strace','sha256':H(3),'bytes':100},'formation_job_sha256':H(4),
            'fixture_image':{'path':'/public/fixture','sha256':H(2),'bytes':100},
            'runtime_input_sha256':H(3),'unit':'cec-ram-formed-withholding-public01.service'}
        for i,key in enumerate(('controller_sha256','runtime_sha256','client_sha256','manifest_sha256',
            'config_hash_hex','profile_id_hex','genesis_sha256','network_id_hex','former_qualification_sha256',
            'inspector_qualification_sha256','client_qualification_sha256','seed_sha256','source_closure_sha256')):
            value[key]=H(10+i)
        sources={'ironwood-native-namespace-smoke.py':value['runtime_sha256'],F.SELF.name:value['controller_sha256'],
                 'cec-formed-withholding-client.py':value['client_sha256']}
        value['source_closure_sha256']=F.sha(F.encoded(sources))
        generated=F.encoded({'network_id_hex':value['network_id_hex']})
        build_raw=F.encoded({'source_commit':value['source_commit'],'source_files':{'scripts/'+name:pin for name,pin in sources.items()}})
        input_value={'build_freeze':{'path':'/public/build.json','sha256':F.sha(build_raw)},'mode':'cec','run':'/public/run','run_id':value['run_id'],'manifest_sha256':value['manifest_sha256'],
            'config_hash_hex':value['config_hash_hex'],'engine_genesis_sha256':value['genesis_sha256'],
            'profile_identity':{'profile_id_hex':value['profile_id_hex']},'source_sha256':sources,
            'generated_public_sha256':F.sha(generated)}
        runtime=SimpleNamespace(PLAN={'plan_sha256':H(50),'input_sha256':H(3),'input':input_value},
            CONTRACT=SimpleNamespace(extra_sources={F.SELF.name:value['controller_sha256']}),
            parsed=lambda raw,bound:json.loads(raw),read=lambda path,bound,*rest:build_raw if path.name=='build.json' else generated,FILE_LIMIT=65536)
        pins={name:sources[name] for name in ('ironwood-native-namespace-smoke.py','cec-formed-withholding-client.py')}
        with mock.patch.object(F,'S',runtime),mock.patch.object(F,'ENTRY_DEPENDENCIES',pins), \
             mock.patch.object(F,'F01_INSPECTOR_QUALIFICATION_SHA256',value['inspector_qualification_sha256']), \
             mock.patch.object(F,'F01_CLIENT_QUALIFICATION_SHA256',value['client_qualification_sha256']):
            raw=F.encoded(value)
            original,freeze=F.template(raw,F.sha(raw),H(3),value['controller_sha256'])
            self.assertEqual(original,value);self.assertEqual(freeze['runtime_plan_sha256'],H(50))
            for field,bad in (('schema','cec-publication-namespace-template-v1'),('unit','cec-ram-publication-r1-public01.service'),
                ('runtime_input_sha256',H(99)),('runtime_sha256',H(99)),('client_sha256',H(99)),('network_id_hex',H(99)),
                ('genesis_sha256',H(99)),('source_commit','c'*40),('source_closure_sha256',H(99)),('runtime_plan_sha256',H(99)),('callback','arbitrary')):
                changed={**value,field:bad};raw=F.encoded(changed)
                with self.subTest(field=field),self.assertRaises(F.Failure):
                    F.template(raw,F.sha(raw),H(3),value['controller_sha256'])

    def test_helper_bridge_deadline_cannot_extend_or_override_runtime(self):
        runtime=SimpleNamespace(PLAN={'work_deadline_ns':100},install_signals=mock.Mock(),
            context_from_plan=mock.Mock(),now_ns=lambda:10,holder=mock.Mock())
        with mock.patch.object(F,'S',runtime),mock.patch.object(F,'qualification_required'), \
             mock.patch.object(F,'ENTRY_DEPENDENCIES',{}),mock.patch.object(F,'captured',return_value=b'public'), \
             mock.patch.object(F,'bootstrap',return_value=object()):
            for mode,deadline in (('--bridge','99'),('--holder','101'),('--holder','10')):
                with self.subTest(mode=mode,deadline=deadline),self.assertRaisesRegex(F.Failure,'F01_HELPER_ABSOLUTE_DEADLINE'):
                    F.helper_entry([mode,'/public',H(1),'v000','--work-deadline-ns',deadline])
            runtime.holder.assert_not_called()

    def test_arbitrary_exception_payload_not_printed(self):
        with mock.patch.object(F,'main',side_effect=ValueError('PRIVATE_PAYLOAD')),mock.patch.object(F.sys,'stderr') as err:
            self.assertEqual(F.entrypoint(),1)
            emitted=''.join(call.args[0] for call in err.write.call_args_list)
            self.assertNotIn('PRIVATE_PAYLOAD',emitted)
            self.assertIn('F01_ENTRY_REFUSED',emitted)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(EntryTests)
    assert suite.countTestCases()==14
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
