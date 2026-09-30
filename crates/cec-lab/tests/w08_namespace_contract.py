"""Public W08 Python integration contracts; no node, wallet, keys or networking."""
import copy
import hashlib
import contextlib
import json
import io
import os
import tempfile
import types
from unittest.mock import Mock, patch
import importlib.util
from pathlib import Path
import unittest
import ast

ROOT = Path(__file__).resolve().parents[3]

def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

B = module('w08_namespace_supervisor', 'scripts/cec-bench-concurrent.py')
S = module('w08_namespace_runtime', 'scripts/ironwood-native-namespace-smoke.py')
BUILD = module('w08_namespace_build_producer', 'scripts/qualification/native-validation/build.py')
PUBLISH = module('w08_namespace_build_publisher', 'scripts/qualification/native-validation/publish.py')


def exporter_fixture():
    # Load the integrated source and its exact supervisor pin unchanged.
    return module('w08_public_exporter', 'scripts/cec-concurrent-export.py')


def public_source_fixture():
    # Only public source bytes. This in-memory shape grants no image qualification.
    paths = ['Cargo.lock', 'Cargo.toml', 'artifacts/crypto-lock.json', 'artifacts/crypto-profile.json',
        'crates/cec-wallet/Cargo.toml', 'crates/cec-wallet/examples/end_to_end.rs',
        'crates/cec-wallet/examples/concurrent_load.rs']
    paths += ['crates/' + p for p in ('cec-wallet/src/lib.rs', 'cec-wallet/src/cli.rs',
        'cec-wallet/src/timings.rs', 'cec-wallet/src/secret_store.rs', 'cec-crypto/src/lib.rs',
        'cec-crypto/src/timings.rs', 'cec-ledger/src/lib.rs', 'cec-core/src/certificate.rs',
        'cec-abci/src/genesis.rs', 'cec-abci/src/observer.rs', 'cec-api/src/http.rs')]
    paths += ['crates/cec-wallet/examples/concurrent_driver/' + n for n in
        ('mod.rs', 'records.rs', 'workers.rs', 'plan.schema.json', 'plan-v2.schema.json',
         'plan-v3.schema.json', 'plan-v4.schema.json', 'w08.rs', 'release.rs')]
    source = {n: hashlib.sha256((ROOT / n).read_bytes()).hexdigest() for n in paths}
    driver = {'binaries': {'driver': {'sha256': 'a' * 64}}, 'source_sha256': source, 'profile': {}}
    network = {'source_sha256': dict(source), 'profile': {}}
    return driver, network


def public_w08_build_documents():
    """Exercise the real descriptor producer with inert, public-only inputs.

    This intentionally constructs no image, receipt, wallet, or native result.
    The generated descriptor remains a synthetic candidate; its source map uses
    the real current public source bytes so producer/consumer digest drift is
    observable.
    """
    source_paths = set(BUILD.REQUIRED_W08_PATHS) | set(BUILD.PROFILE) | {
        'artifacts/abci-engine-lock.json',
        'crates/cec-node/src/lib.rs',
        'scripts/ironwood-native-namespace-smoke.py',
    }
    source = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
              for name in sorted(source_paths)}
    image_names = ('generator', 'node', 'wallet', 'engine', 'helper', 'engine_guard',
                   'driver', 'concurrent_driver', 'concurrent_tests',
                   'sequential_driver', 'sequential_tests')
    images = {name: {'path': f'/public/frozen/{name}',
                     'sha256': f'{index:x}' * 64, 'bytes': 128}
              for index, name in enumerate(image_names, 1)}
    original_node = {**images['node'], 'path': '/public/cargo/cec_node'}
    cargo = {'reason': 'compiler-artifact',
        'target': {'name': 'cec_node', 'kind': ['lib'],
                   'src_path': str(ROOT / 'crates/cec-node/src/lib.rs')},
        'manifest_path': str(ROOT / 'crates/cec-node/Cargo.toml'),
        'profile': {'test': True, 'opt_level': '3'}, 'features': [], 'fresh': False,
        'executable': original_node['path']}
    stage_refs = {
        'release': {'path': '/public/evidence/release.json', 'sha256': 'd' * 64},
        'node-no-run': {'path': '/public/evidence/node-no-run.json', 'sha256': 'e' * 64},
    }
    stages = {
        'release': {'selected': {name: {'image': images[name]}
                                for name in ('generator', 'wallet')},
                    'tools': {'toolchain': 'public-synthetic'}},
        'node-no-run': {'selected': {'node': {'compiler_artifact': cargo,
                                               'image': original_node}}},
        'examples-public': {'public': {
            'concurrent_load': {'passed': 24, 'failed': 0, 'executable': '/public/tests/concurrent'},
            'end_to_end': {'passed': 1, 'failed': 0, 'executable': '/public/tests/sequential'}}},
        'python-release': {'public': {'status': 'SYNTHETIC_PUBLIC_FIXTURE'}},
        'python-namespace': {'public': {'status': 'SYNTHETIC_PUBLIC_FIXTURE'}},
    }
    route = {'operational_source_sha256': source, 'source_commit': 'c' * 40,
        'source_review': {'sha256': 'a' * 64}, 'guard_candidate': {'sha256': 'b' * 64}}
    archive = {'path': '/public/source.tar', 'sha256': '1' * 64}
    operational_archive = {'path': '/public/operational-source.tar', 'sha256': '2' * 64}
    disposition = {'path': '/public/SOURCE-DISPOSITION.json', 'sha256': '3' * 64,
                   'state': 'SYNTHETIC_PUBLIC_FIXTURE'}
    origin = {'path': '/public/ORIGIN-BINDING.json', 'sha256': '4' * 64,
              'state': 'SYNTHETIC_PUBLIC_FIXTURE'}
    producer = {'path': '/public/freeze-producer.py', 'sha256': '5' * 64}
    documents = BUILD.documents(route, stage_refs, stages, images, archive,
        operational_archive, disposition, origin, producer, 'W08')
    return documents, source, images


class W08Namespace(unittest.TestCase):
    def test_persisted_initializer_resources_reach_namespace_runtime_guard(self):
        coordinator = module('w08_resource_namespace', 'scripts/ironwood-concurrent-namespace.py')
        common = module('w08_resource_common', 'scripts/cec-bench-closed-loop.py')
        inputs = ROOT / 'scripts/qualification/native-validation/inputs'
        contract = S.RuntimeContract('concurrent', extra_sources={
            name: hashlib.sha256((ROOT / 'scripts' / name).read_bytes()).hexdigest()
            for name in S.RuntimeContract.CONCURRENT_SOURCES})
        cases = [('w08', coordinator.W08_SCHEMA, 3, True),
                 ('w08-one', coordinator.W08_SCHEMA, 1, False),
                 ('w07', coordinator.W07_SCHEMA, 1, True),
                 ('ordinary', 'ordinary', 1, True),
                 ('ordinary-three', 'ordinary', 3, False)]
        for name, schema, collectors, accepted in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=ROOT / '.local') as temporary:
                root = Path(temporary)
                initializer = json.loads((inputs / ('w08-initializer-plan.json'
                    if schema == coordinator.W08_SCHEMA else 'cec-initializer-plan.json')).read_text())
                initializer['local']['collector_workers'] = collectors
                manifest_path = root / 'manifest.json'
                manifest_path.write_text(json.dumps({'resources': initializer['local']}))
                manifest_path.chmod(0o600)
                workload_schema = ('cec-w08-workload-v1' if schema == coordinator.W08_SCHEMA else
                    'cec-w07-workload-v1' if schema == coordinator.W07_SCHEMA else 'cec-closed-loop-workload-v0')
                workload_path = root / 'workload.json'
                workload_path.write_text(json.dumps({'schema': workload_schema}))
                workload_path.chmod(0o600)
                value = {'schema': schema, 'name': name, 'run_id': '1'*32, 'kind': 'real_wallet',
                    'manifest_sha256': '2'*64, 'cgroup_io_mode': 'required',
                    'workload_sha256': hashlib.sha256(workload_path.read_bytes()).hexdigest(),
                    'workload': str(workload_path)}
                lab = types.SimpleNamespace(new_directory=lambda path: path.mkdir(parents=True),
                    encoded=lambda value: json.dumps(value).encode(), write_new=lambda *_: None,
                    Run=lambda *_args, **_kwargs: types.SimpleNamespace(path=root,
                        manifest=json.loads(manifest_path.read_text())), RunContext=lambda ops: ops)
                runtime = types.SimpleNamespace(mod=lambda _: lab, REPO=ROOT,
                    PLAN={'input': {'run': str(root), 'mode': 'cec'}, 'resources': {'cgroup': '/public.service'},
                          'plan_sha256': '3'*64}, CONTRACT=contract,
                    lease=lambda _: contextlib.nullcontext(types.SimpleNamespace(path=root)), Failure=common.Failure,
                    read=lambda path, _: path.read_bytes(), parsed=lambda raw, _: json.loads(raw),
                    sha=lambda raw: hashlib.sha256(raw).hexdigest())
                # No process exists: bypass teardown/measurement, stop immediately after the real guard.
                stopped = Mock(side_effect=coordinator.Refused('PUBLIC_RESOURCE_GUARD_PASSED'))
                with patch.multiple(coordinator, S=runtime, B=B, C=common), \
                     patch.object(coordinator, 'operations', return_value=None), \
                     patch.object(common, 'cleanup_guard', side_effect=lambda _: lambda: None), \
                     patch.object(B, 'topology', return_value={}), patch.object(B, 'host_ram_headroom', return_value={}), \
                     patch.object(B, 'resource_contract', return_value={'relative_path': '/public.service'}) as resource, \
                     patch.object(B, 'canonical', side_effect=stopped), \
                     patch.object(coordinator, 'checked_failure', wraps=coordinator.checked_failure) as failures, \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(coordinator.execute(value, types.SimpleNamespace()), 1)
                resource.assert_called_once_with('cec-bench-concurrent-' + name + '.service',
                    io_mode='required', expected_service_seconds=contract.service_seconds)
                self.assertEqual(contract.service_seconds, 1250)
                self.assertEqual(json.loads(output.getvalue())['status'], 'FAIL')
                self.assertEqual(stopped.call_count, int(accepted))
                self.assertEqual(str(failures.call_args_list[0].args[0]),
                    'PUBLIC_RESOURCE_GUARD_PASSED' if accepted else 'MATCHED_NATIVE_RESOURCES')

    def test_support_parent_and_explicit_w08_preparation_reference(self):
        P=module('w08_public_preparer','scripts/cec-namespace-benchmark-prepare.py')
        support=Path('/media/echo/WD4TB1/privacy_coin/cec-support')
        self.assertEqual(P.SUPPORT,support);self.assertEqual(B.SUPPORT,support)
        p={'schema':P.W08_PLAN_SCHEMA,'execution':'concurrent','kind':'real_wallet','mode':'cec',
            'run':str(P.ROOT/'.local/runs/public'), 'run_id':'1'*32,'manifest_sha256':'2'*64,'source_commit':'3'*40,
            'controller_sha256':'4'*64,'self_sha256':'5'*64,'name':'public','destination':str(P.ROOT/'.local/public-input'),
            'prepared_output':str(support/'evidence/public-prepared.json'),'initializer_label':'public-init','initializer_cpus':'0-3',
            'freeze_label':'public-freeze','freeze_timeout':100,'freeze_cpus':'20-23',
            'references':{key:{'path':str(support/('evidence/public-'+key+('.py' if key=='freeze_producer' else '.json'))),
                               'sha256':'6'*64} for key in P.W08_REFS}}
        P.plan_shape(p)
        for changed in (dict(p,execution='sequential'),dict(p,schema='cec-namespace-benchmark-preparation-plan-v1'),
                        {**p,'references':{k:v for k,v in p['references'].items() if k!='w08_node_build'}}):
            with self.assertRaises(P.Refused): P.plan_shape(changed)
        ordinary={**p,'schema':'cec-namespace-benchmark-preparation-plan-v1',
                  'references':{k:v for k,v in p['references'].items() if k!='w08_node_build'}}
        P.plan_shape(ordinary)
    def test_exact_v4_rust_provenance(self):
        driver, network = public_source_fixture()
        value = B.expected_provenance(driver, network, 'cec-concurrent-load-plan-v4')
        root = 'crates/cec-wallet/examples/concurrent_driver/'
        self.assertEqual(value['concurrent_plan_schema_sha256'], driver['source_sha256'][root + 'plan-v4.schema.json'])
        self.assertEqual(value['w08_driver_sha256'], driver['source_sha256'][root + 'w08.rs'])
        self.assertEqual(value['w08_policy_sha256'], driver['source_sha256'][root + 'release.rs'])

    def test_earlier_provenance_does_not_acquire_v4_fields(self):
        driver, network = public_source_fixture()
        for version in (1, 2, 3):
            with self.subTest(version=version):
                value = B.expected_provenance(driver, network, f'cec-concurrent-load-plan-v{version}')
                self.assertNotIn('w08_driver_sha256', value)
                self.assertNotIn('w08_policy_sha256', value)

    def test_v4_requires_both_full_source_maps(self):
        driver, network = public_source_fixture()
        root = 'crates/cec-wallet/examples/concurrent_driver/'
        for leaf in ('w08.rs', 'release.rs'):
            for side in ('driver', 'network'):
                d, n = copy.deepcopy(driver), copy.deepcopy(network)
                (d if side == 'driver' else n)['source_sha256'].pop(root + leaf)
                with self.subTest(leaf=leaf, side=side), self.assertRaisesRegex(B.Failure, 'W08_FULL_SOURCE_PROVENANCE'):
                    B.expected_provenance(d, n, 'cec-concurrent-load-plan-v4')
            n = copy.deepcopy(network)
            n['source_sha256'][root + leaf] = 'b' * 64
            with self.subTest(leaf=leaf, drift=True), self.assertRaisesRegex(B.Failure, 'TRACE_SOURCE_FREEZE_MISMATCH'):
                B.expected_provenance(driver, n, 'cec-concurrent-load-plan-v4')

    def test_unqualified_preparation_refuses_before_private_output(self):
        workload = json.loads((ROOT / 'crates/cec-lab/tests/w08_workload.json').read_text())
        for value in (None, True, {}, {'qualified': True}):
            with self.subTest(value=value), self.assertRaisesRegex(B.Failure, 'W08_QUALIFICATION_REQUIRED'):
                B.prepare(None, None, None, None, workload, 'real_wallet', w08_qualification=value)


@contextlib.contextmanager
def runtime_fixture(mode='cec', role='v000', kind='real_wallet'):
    parent = Path(os.environ.get('CEC_W08_PUBLIC_FIXTURE_ROOT',
        '/media/echo/WD4TB1/privacy_coin/cec-support/evidence/a5-w08-namespace-astra-20260923'))
    with tempfile.TemporaryDirectory(prefix='public-runtime-', dir=parent) as temporary:
        root = Path(temporary)
        def write(path, value):
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            raw = json.dumps(value, sort_keys=True).encode()
            path.write_bytes(raw); path.chmod(0o600)
            return hashlib.sha256(raw).hexdigest()
        config = root / 'validators' / role / 'node.json'
        config_pin = write(config, {'public_fixture_only': True})
        operator = {'operator_id': role, 'node_config': f'validators/{role}/node.json'}
        manifest = {'run_id': '1'*32, 'mode': mode, 'network_id_hex': '2'*64,
            'config_hash_hex': '3'*64, 'profile_id_hex': '4'*64, 'engine_genesis_sha256': '5'*64,
            'binaries': {'node': {'sha256': '6'*64}}, 'validators': [operator],
            'immutable_files_sha256': {operator['node_config']: config_pin},
            'resources': {'node_proof_threads': 1, 'engine_workers': 1}}
        run = types.SimpleNamespace(path=root, manifest=manifest, manifest_hash='7'*64,
            binary=lambda label: str(root/'bin'/label), check_process=lambda _: True)
        run.launch_arguments = lambda op, proc: [run.binary(proc), '--config', str(root/op['node_config'])]
        saved = []; run.save_processes = saved.append
        context = {'schema': 'cec-w08-test-runtime-context-v1', 'run_directory': str(root),
            'run_id': manifest['run_id'], 'manifest_sha256': run.manifest_hash,
            'node_config': str(config), 'node_config_sha256': config_pin, 'node_image_sha256': '6'*64,
            'network_id_hex': '2'*64, 'config_hash_hex': '3'*64, 'profile_id_hex': '4'*64,
            'engine_genesis_sha256_hex': '5'*64, 'transport_peer_id': 'public-peer',
            'kind': kind, 'mode': mode, 'operator_id': role, 'signer_index': int(role[1:]),
            'gate_context_sha256': None}
        if mode == 'cec' and role == 'v000':
            gate = {k:v for k,v in context.items() if k not in ('schema','gate_context_sha256')}
            gate['schema'] = 'cec-w08-node-gate-context-v1'
            context['gate_context_sha256'] = write(root/'w08-node-gate/v000/context.json', gate)
        path = root/'w08-runtime'/role/'context.json'; pin = write(path, context)
        (root/'logs').mkdir(mode=0o700)
        class Held:
            def assert_held(self, checked=None, **kwargs):
                if checked is not None and checked is not run: raise AssertionError('foreign fixture run')
        plan = {'input': {'run': str(root), 'manifest_sha256': run.manifest_hash, 'run_id': manifest['run_id'],
                         'mode': mode, 'binary_sha256': {'node': '6'*64}},
                'routes': {'roster': [{'operator_id': role, 'cec_peer_id': 'public-peer'}]},
                'clock': {'boot_id': 'public-boot'}}
        contract = types.SimpleNamespace(kind='concurrent', child_limit=256)
        with patch.object(S,'PLAN',plan), patch.object(S,'CONTRACT',contract), patch.object(S,'HeldRunLease',Held), \
             patch.object(S,'DIRECTORY',root), patch.object(S,'DRIVER_COMMON',None), patch.object(S,'OWNED',[]), \
             patch.object(S,'remaining',return_value=10):
            binding = S.W08NodeRuntime(run, operator, Held(), path, pin,
                plan_version='cec-concurrent-load-plan-v4', kind=kind)
            yield types.SimpleNamespace(run=run, operator=operator, binding=binding, context=context,
                path=path, write=write, saved=saved, plan=plan)


class W08RuntimeLaunch(unittest.TestCase):
    def test_same_closed_entry_for_both_modes_and_four_roles(self):
        for mode in ('cec','bft-control'):
            for role in ('v000','v001','v002','v003'):
                for kind in ('real_wallet','consensus_only'):
                    with self.subTest(mode=mode,role=role,kind=kind), runtime_fixture(mode,role,kind) as f:
                        self.assertEqual(f.binding.argv[1:], list(S.W08NodeRuntime.SELECTOR))
                        self.assertEqual(f.context['gate_context_sha256'] is not None, mode=='cec' and role=='v000')
                        f.binding.check()

    def test_context_mismatch_and_unsupported_fields_refused(self):
        for name, value in [('operator_id','v003'),('mode','bft-control'),('node_image_sha256','8'*64),
                            ('signer_index',True),('command','arbitrary'),('gate_context_sha256',None)]:
            with self.subTest(field=name), runtime_fixture() as f:
                changed = dict(f.context); changed[name] = value
                f.binding.pin = f.write(f.path,changed)
                with self.assertRaises(S.Failure): f.binding.check()
        with runtime_fixture('bft-control','v001') as f:
            changed = dict(f.context); changed['gate_context_sha256'] = '8'*64
            f.binding.pin = f.write(f.path,changed)
            with self.assertRaisesRegex(S.Failure,'W08_NONGATED_ROLE'): f.binding.check()

    def test_context_byte_drift_and_argv_drift_refused(self):
        with runtime_fixture() as f:
            f.write(f.path,{**f.context,'kind':'consensus_only'})
            with self.assertRaisesRegex(S.Failure,'W08_RUNTIME_CONTEXT_CHANGED'): f.binding.check()
        with runtime_fixture() as f:
            f.binding.argv.append('--unsupported')
            with self.assertRaisesRegex(S.Failure,'W08_FIXED_RUNTIME_ENTRY'): f.binding.check()

    def test_ordinary_and_selected_daemon_use_same_retained_accounting(self):
        for selected in (False,True):
            with self.subTest(selected=selected), runtime_fixture() as f:
                argv_calls = []
                ordinary = f.run.launch_arguments
                def command(operator,kind):
                    argv_calls.append((operator,kind)); return ordinary(operator,kind)
                f.run.launch_arguments = command
                item = {'child':types.SimpleNamespace(pid=123), 'record':{'start_ticks':456},
                        'stdout':types.SimpleNamespace(name=str(f.run.path/'logs/public.stdout'))}
                with patch.object(S,'persisted_owned') as census, patch.object(S,'start_exec',return_value=item) as launch:
                    items=[];result=S.start_daemon(f.run,f.operator,'node',10,11,items,
                        **({'w08_runtime':f.binding} if selected else {}))
                    self.assertIs(result,item); self.assertEqual(len(argv_calls),1)
                    self.assertEqual(items,[item]);self.assertEqual(f.saved,[[item['native_record']]])
                    self.assertEqual(item['native_record']['pid'],123)
                    self.assertEqual(item['native_record']['start_ticks'],'456')
                    self.assertEqual(launch.call_args.args[3],f.binding.argv if selected else ordinary(f.operator,'node'))
                    self.assertEqual('w08_runtime' in launch.call_args.kwargs,selected)
                    census.assert_called_once_with(f.run,items)

    def test_closed_environment_has_only_two_selected_additions(self):
        environments=[]
        class NoChild(Exception): pass
        def refuse(*args,**kwargs):
            environments.append(kwargs['env']);raise NoChild()
        for selected in (False,True):
            with runtime_fixture() as f, patch.object(S.subprocess,'Popen',side_effect=refuse):
                with self.assertRaises(NoChild):
                    S.retain('v000-node',['public-no-exec'],workers=1,daemon_logs=True,
                        **({'w08_runtime':f.binding} if selected else {}))
        before,after=environments
        self.assertEqual(set(after)-set(before),{'CEC_W08_NODE_CONTEXT','CEC_W08_NODE_CONTEXT_SHA256'})
        self.assertEqual({k:after[k] for k in before},before)

    def test_untyped_or_wrong_role_cannot_reach_start_exec(self):
        with runtime_fixture() as f:
            for value in ({},types.SimpleNamespace()):
                with self.assertRaisesRegex(S.Failure,'W08_EXEC_NODE_ONLY'):
                    S.start_exec('v000-node',1,2,[], '6'*64,workers=1,daemon_logs=True,w08_runtime=value)
            with self.assertRaisesRegex(S.Failure,'W08_EXEC_NODE_ONLY'):
                S.start_exec('v001-node',1,2,f.binding.argv, '6'*64,workers=1,daemon_logs=True,w08_runtime=f.binding)


class W08PublicMetadata(unittest.TestCase):
    def test_warmup_slot_cutoff_is_not_the_earlier_setup_marker(self):
        E=exporter_fixture()
        bridge={'clock_name':'CLOCK_MONOTONIC','boot_id':'1'*8+'-'+'2'*4+'-'+'3'*4+'-'+'4'*4+'-'+'5'*12,
            'time_namespace_inode':123,'rust_relative_marker_ns':0,'monotonic_before_ns':1000,
            'monotonic_after_ns':1010,'bracket_width_ns':10}
        slot={'schema':'cec-w08-driver-warmup-slot-v1','context_sha256':'','action':0,
              'scheduled_mono_ns':2010,'admitted_mono_ns':2010,'deadline_mono_ns':2010+120*E.NS}
        def timing(name,start,finish):
            value={'schema':'cec-wallet-command-timings-v1','clock':'shared-process-monotonic-offsets',
                'command':name,'succeeded':True,'error_code':None,'tx_id_hex':None,
                'offsets_ns':dict.fromkeys(E.H.COMMAND_STAGES)}
            value['offsets_ns'].update(command_started=start,command_finished=finish);return value
        prep={'schema':'cec-w08-native-preparation-observation-v1','action':0,
            'scope':'genuine wallet preparation and signed scan, not a CLI send or HTTP submission',
            'started_ns':1100,'finished_ns':1200,'scan':timing('scan',1100,1120),
            'offsets_ns':dict.fromkeys(E.L.WALLET_STAGES),'tx_id_hex':'a'*64,'error':None}
        retry=timing('retry',1250,1300);retry['tx_id_hex']='a'*64;retry['offsets_ns']['submit_request_started']=1260
        action={'sample':'warmup','depends_on':None,'started_ns':100,'deadline_ns':1000+120*E.NS,'finished_ns':1500,
            'outcome':'PASS','failure_code':None,'tx_id_hex':'a'*64,'attempted':True,'exact_retries':0,'poll_count':1,
            'in_flight_command':None,'offsets_ns':dict.fromkeys(E.H.OBS),'commands':[prep,retry],'polls':[],
            'artifact_sha256':{},'artifact_bytes':{},'checkpoint':None}
        trace={'arrival_start_ns':2000,'mode':'bft-control','kind':'real_wallet','w08_context':{'clock_bridge':bridge}}
        original=copy.deepcopy(action)
        # Only isolate common legacy tail validation; actual W08 prefix and
        # authenticated clock-bound construction execute unchanged here.
        with patch.object(E.L,'action_check') as tail:
            E.w08_setup_action(action,trace,slot)
            self.assertEqual(tail.call_args.args[0]['started_ns'],1000)
            self.assertEqual(action,original)
            with self.assertRaises(E.Failure): E.w08_setup_action(dict(action,deadline_ns=action['deadline_ns']+1),trace,slot)

    def test_node_contract_connects_producer_publisher_runtime_and_exporter(self):
        # This is one synthetic public descriptor path. BUILD.documents,
        # publisher digest validation, supervisor validation, and exporter
        # identity projection are production functions; build receipts and
        # images below remain inert synthetic fixtures, not native acceptance.
        self.assertEqual(B.W08_NODE_CONTRACT_PATHS, frozenset(BUILD.REQUIRED_W08_PATHS))
        E = exporter_fixture()
        self.assertEqual(E.S.W08_NODE_CONTRACT_PATHS, B.W08_NODE_CONTRACT_PATHS)
        documents, sources, _images = public_w08_build_documents()
        candidate = documents['w08-node-build.candidate.json']
        producer_bytes = BUILD.encoded(candidate)
        value = json.loads(producer_bytes)
        self.assertEqual(BUILD.encoded(value), producer_bytes)

        # The publisher checks the producer's exact seven-path source map and
        # encoding. Its reviewed-state transition is modeled after that check.
        with patch.object(PUBLISH, 'B', BUILD):
            self.assertEqual(PUBLISH.expected_w08_contract_sha256(value['source_sha256']),
                             value['contract_sha256'])
            for malformed in (
                    {path: digest for path, digest in value['source_sha256'].items()
                     if path != sorted(B.W08_NODE_CONTRACT_PATHS)[0]},
                    {**value['source_sha256'], sorted(B.W08_NODE_CONTRACT_PATHS)[0]: 'G' * 64}):
                with self.subTest(source_map='malformed'), self.assertRaisesRegex(
                        PUBLISH.Refused, 'W08_CONTRACT_SOURCE_MAP'):
                    PUBLISH.expected_w08_contract_sha256(malformed)
                with self.subTest(source_map='malformed-runtime'), self.assertRaisesRegex(
                        B.Failure, 'W08_CONTRACT_SOURCE_MAP'):
                    B.w08_node_contract_sha256(malformed)
        value['state'] = 'REVIEWED_LOCAL_BUILD'
        reviewed_bytes = BUILD.encoded(value)
        value = json.loads(reviewed_bytes)

        driver = copy.deepcopy(documents['concurrent-driver-freeze.candidate.json'])
        network = copy.deepcopy(documents['network-build-freeze.candidate.json'])
        self.assertEqual(driver['git_head'], value['source_commit'])
        self.assertEqual(driver['source_sha256'], network['source_sha256'])
        self.assertEqual(driver['source_sha256'], value['source_sha256'])
        self.assertEqual(value['contract_sha256'],
                         B.w08_node_contract_sha256(value['source_sha256']))

        projection = E.w08_qualification_projection(
            hashlib.sha256(reviewed_bytes).hexdigest(),
            {'source_sha256': value['source_sha256'],
             'binary_sha256': {'node': value['binary']['sha256']}})
        self.assertEqual(projection, {
            'descriptor_sha256': hashlib.sha256(reviewed_bytes).hexdigest(),
            'node_image_sha256': value['binary']['sha256'],
            'contract_sha256': value['contract_sha256'],
            'test_entry': B.W08_NODE_ENTRY,
            'same_image_all_four_roles_both_modes_required': True})

        guards=[{'schema':'cec-zero-swap-command-v1','stage':'before','unit':'cec-public-fixture.service',
                 'swap':dict.fromkeys(('max_bytes','current_bytes','peak_bytes'),0)},
                {'schema':'cec-zero-swap-command-v1','stage':'after','exit_code':0,
                 'swap':dict.fromkeys(('max_bytes','current_bytes','peak_bytes'),0)}]
        log='\n'.join(json.dumps(row) for row in [guards[0],value['cargo_artifact'],
            {'reason':'build-finished','success':True},guards[1]]).encode()
        with patch.object(B,'pinned_evidence'),patch.object(B,'canonical',side_effect=lambda path,*args:path), \
             patch.object(B,'read_json',return_value={'cwd':str(ROOT),'log_sha256':'e'*64}), \
             patch.object(B,'reviewed_source',return_value=log), \
             patch.object(B,'systemd_properties',return_value={'MainPID':'0','ActiveState':'inactive','ControlGroup':''}) as closed:
            self.assertEqual(B.validate_w08_node_build(value,driver,network),value)
            for field,changed in [('test_entry','other'),('contract_sha256','f'*64),
                                  ('source_commit','f'*40),('state','PENDING')]:
                with self.subTest(field=field),self.assertRaises(B.Failure):
                    B.validate_w08_node_build(dict(value,**{field:changed}),driver,network)
            for changed in (dict(value['cargo_artifact'],features=['unqualified']),
                            dict(value['cargo_artifact'],profile={'test':False,'opt_level':'3'}),
                            dict(value['cargo_artifact'],profile={'test':True,'opt_level':'0'})):
                with self.assertRaises(B.Failure): B.validate_w08_node_build(dict(value,cargo_artifact=changed),driver,network)

            drifted_source = dict(value['source_sha256'])
            drifted_source[sorted(B.W08_NODE_CONTRACT_PATHS)[0]] = 'f' * 64
            with self.assertRaisesRegex(B.Failure, 'W08_NODE_FULL_SOURCE_JOIN'):
                B.validate_w08_node_build(dict(value,source_sha256=drifted_source),driver,network)

            changed_source = dict(value['source_sha256'])
            changed_path = sorted(B.W08_NODE_CONTRACT_PATHS)[0]
            changed_source[changed_path] = hashlib.sha256(b'public synthetic source revision').hexdigest()
            changed_commit = 'd' * 40
            changed_driver = dict(driver, git_head=changed_commit, source_sha256=changed_source)
            changed_network = dict(network, source_sha256=changed_source)
            stale = dict(value, source_commit=changed_commit, source_sha256=changed_source)
            with self.assertRaisesRegex(B.Failure, 'W08_NODE_CONTRACT_SOURCE_JOIN'):
                B.validate_w08_node_build(stale,changed_driver,changed_network)
            fresh_digest = B.w08_node_contract_sha256(changed_source)
            with patch.object(PUBLISH, 'B', BUILD):
                self.assertEqual(PUBLISH.expected_w08_contract_sha256(changed_source),fresh_digest)
            corrected = dict(stale,contract_sha256=fresh_digest)
            self.assertEqual(B.validate_w08_node_build(corrected,changed_driver,changed_network),corrected)
            updated_projection = E.w08_qualification_projection(
                hashlib.sha256(BUILD.encoded(corrected)).hexdigest(),
                {'source_sha256': changed_source,
                 'binary_sha256': {'node': corrected['binary']['sha256']}})
            self.assertEqual(updated_projection['contract_sha256'],fresh_digest)

            closed.return_value={'MainPID':'123','ActiveState':'active','ControlGroup':'public-fixture'}
            with self.assertRaisesRegex(B.Failure,'W08_NODE_BUILD_UNIT_NOT_CLOSED'): B.validate_w08_node_build(value,driver,network)

    def test_all_owned_python_sources_parse(self):
        for name in ('cec-bench-concurrent.py','cec-concurrent-export.py','cec-namespace-benchmark-prepare.py',
                     'ironwood-concurrent-namespace.py','ironwood-native-namespace-smoke.py'):
            with self.subTest(source=name): ast.parse((ROOT/'scripts'/name).read_text(), filename=name)

    def test_observation_shapes_and_actual_work_closeout(self):
        accepted = [
            {'kind':'intent','action':1,'operation':'offer','sha256':'a'*64},
            {'kind':'persisted','action':1,'operation':'offer','sha256':'a'*64,'monotonic_ns':100},
            {'kind':'work','action':1,'started':True,'monotonic_ns':100},
            {'kind':'closeout','actual_local_work_inflight':False,'node_process_closeout_required':True,'unresolved_node_calls':0},
            {'kind':'recipient_closeout','received':[1,2],'late_nonactivated':[2],'activated':[1],'terminal':[1]}]
        for value in accepted: self.assertEqual(B.validate_w08_observation(value),value)
        rejected = [dict(accepted[0],action=True),dict(accepted[0],operation='unsupported'),
            dict(accepted[2],action=0),dict(accepted[3],actual_local_work_inflight=True),
            dict(accepted[3],unresolved_node_calls=1),dict(accepted[4],terminal=[]),dict(accepted[0],payload='hidden')]
        for value in rejected:
            with self.subTest(value=value),self.assertRaises(B.Failure): B.validate_w08_observation(value)

    def test_intent_is_not_an_observed_invocation(self):
        event={'schema':'cec-w08-node-event-v1','context_sha256':'a'*64,'sequence':0,'action':1,
            'tx_id_hex':'b'*64,'kind':'PUBLISH_INTENT','monotonic_ns':100,'invocation_mono_ns':None,
            'phase_attempt':0,'peer_index':0,'local':True,'code':None,'action_phase':'dispatching',
            'reference_sha256':None,'slot_occupancy':1,'ready_waiting':0,'held':0}
        B.w08_node_record(event,'event')
        for changed in (dict(event,invocation_mono_ns=99),dict(event,sequence=True),dict(event,phase_attempt=3)):
            with self.assertRaises(B.Failure): B.w08_node_record(changed,'event')
        B.w08_node_record(dict(event,kind='PUBLISH_CALL',invocation_mono_ns=99),'event')
        with self.assertRaises(B.Failure): B.w08_node_record(dict(event,kind='PUBLISH_CALL',invocation_mono_ns=101),'event')

    def test_independent_census_retains_unsubmitted_outcomes(self):
        indices=list(range(1,7))
        census={'schema':'cec-w08-independent-recipient-census-v1','assigned_indices':indices,'scheduler_rejected':[],
            'issuer_terminal_without_task':indices,'task_received_indices':[],'task_received_late_nonactivated':[],
            'activated_indices':[],'task_received_activated_terminal':[],
            'recipient_layout':'independent action recipients; wallet dropped before recipient closeout'}
        actions=[{'index':i,'offered_ns':1,'dequeued_ns':2,'enqueue_bracket':[1,2,True],'finished_ns':3,
                  'outcome':'NOT_DISPATCHED_BEFORE_DEADLINE','prepared':None} for i in indices]
        journals={'observations':{i:{'observation_enqueue_bracket':None,'observation_dequeued_ns':None,
                                    'observation_queue_intent_ns':None} for i in indices},
                  'w08':[{'kind':'recipient_closeout','received':[],'late_nonactivated':[],'activated':[],'terminal':[]}]}
        counts=B.validate_w08_census(census,actions,copy.deepcopy(census),journals)
        self.assertEqual(counts['issuer_terminal_without_task'],6)
        for bad in (dict(census,issuer_terminal_without_task=[1,2,3,4,5]),dict(census,activated_indices=[1]),
                    {**census,'recipient_owners':[]}):
            with self.assertRaises(B.Failure): B.validate_w08_census(bad,actions,bad,journals)

    def test_missing_node_return_is_not_shutdown_proof(self):
        with runtime_fixture() as f:
            value=B.w08_gate_closeout(f.run.path,f.context['gate_context_sha256'])
            self.assertIsNone(value['node_return']);self.assertEqual(value['events'],[])
            self.assertEqual(value['process_closure_authority'],'OWNED_PID_WAIT4_CENSUS')
            returned={'schema':'cec-w08-node-closed-v1','context_sha256':f.context['gate_context_sha256'],
                      'closed_mono_ns':123,'runtime_code':'public ordinary error','primary_error':None,
                      'cleanup_scope':'RUNTIME_RETURNED_EXTERNAL_CENSUS_REQUIRED'}
            f.write(f.run.path/'w08-node-gate/v000/closed.json',returned)
            self.assertEqual(B.w08_gate_closeout(f.run.path,f.context['gate_context_sha256'])['node_return']['observation'],returned)

    def test_exporter_has_separate_preparation_and_observation_projection(self):
        E=exporter_fixture()
        self.assertEqual(E.experiment_version({'schema':'cec-concurrent-load-trace-v4'}),'cec-concurrent-load-trace-v4')
        self.assertEqual(E.wallet_scan_groups(6),[7,7])
        source={'kind':'closeout','actual_local_work_inflight':False,'node_process_closeout_required':False,'unresolved_node_calls':0}
        self.assertEqual(E.w08_observation(source),source)
        self.assertEqual(E.journal_record({'role':'issuer','sequence':1,'recorded_ns':10,
            'event':{'event':'w08','observation':source}},6,version=4)['event']['observation'],source)
        with self.assertRaises(E.Failure): E.journal_record({'role':'issuer','sequence':1,'recorded_ns':10,
            'event':{'event':'w08','observation':source}},6,version=3)
        self.assertTrue(any('first-wire-byte' in s for s in E.experiment_limitations({'schema':'cec-concurrent-load-trace-v4'})))

    def test_actual_preparation_projection_preserves_proof_and_no_send(self):
        E=exporter_fixture()
        scan={'schema':'cec-wallet-command-timings-v1','clock':'shared-process-monotonic-offsets',
              'command':'scan','succeeded':True,'error_code':None,'tx_id_hex':None,
              'offsets_ns':dict.fromkeys(E.H.COMMAND_STAGES)}
        scan['offsets_ns'].update(command_started=10,command_finished=20)
        preparation={'schema':'cec-w08-native-preparation-observation-v1','action':1,
            'scope':'genuine wallet preparation and signed scan, not a CLI send or HTTP submission',
            'started_ns':10,'finished_ns':50,'scan':scan,'offsets_ns':dict.fromkeys(E.L.WALLET_STAGES),
            'tx_id_hex':'a'*64,'error':None}
        preparation['offsets_ns'].update(native_proof_started=30,native_proof_complete=40,wallet_journal_sync_complete=45)
        retained=copy.deepcopy(preparation)
        projected=E.command(preparation,w08=True)
        self.assertEqual(preparation,retained)
        self.assertNotIn('command',projected)
        self.assertEqual(projected['offsets_ns']['native_proof_complete'],40)
        with self.assertRaises(E.Failure): E.command(preparation)
        for changed in (dict(preparation,action=True),dict(preparation,finished_ns=35),dict(preparation,address='not-public')):
            with self.assertRaises(E.Failure): E.command(changed,w08=True)

    def test_actual_v4_trace_join_and_terminal_resource_append(self):
        with public_trace_fixture() as f:
            before=f.validate()
            self.assertFalse(before['all_measured_complete'])
            self.assertEqual(before['w08']['producer_recipient_counts']['issuer_terminal_without_task'],6)
            f.resource['lifecycle_task_io']={'complete':True,'public_fixture_only':True}
            f.write(f.directory/'resources.json',f.resource)
            self.assertEqual(before,f.validate())
            f.resource['node_metric_observations'][1]['sample_finished_elapsed_ns']+=1
            f.write(f.directory/'resources.json',f.resource)
            self.assertNotEqual(before['w08']['resource_observations_sha256'],f.validate()['w08']['resource_observations_sha256'])

    def test_v4_persisted_producer_bounds_are_required_and_typed(self):
        with public_trace_fixture() as f:
            before = f.validate()
            path = f.directory / 'driver/trace.json'
            persisted = B.read_json(path, private=True)
            self.assertEqual(persisted['bounds']['artifact_timeout_ms'], 2000)
            self.assertEqual(set(persisted['bounds']['initial_shared_history']),
                {'height', 'verified_ns', 'state_hash_hex', 'native_tip_hex'})
            original = copy.deepcopy(persisted['bounds'])
            mutations = []
            for key in ('artifact_timeout_ms', 'initial_shared_history'):
                changed = copy.deepcopy(original); del changed[key]; mutations.append(changed)
            mutations.append({**original, 'unrecognized_bound': 1})
            mutations.extend({**original, 'artifact_timeout_ms': value} for value in (None, True, '2000', 1000))
            mutations.extend({**original, 'initial_shared_history': value} for value in (None, {}, []))
            history = original['initial_shared_history']
            for key, value in [('height', True), ('height', '1'), ('height', -1), ('height', 4097),
                    ('verified_ns', True), ('verified_ns', -1), ('verified_ns', f.trace['arrival_start_ns'] + 1),
                    ('state_hash_hex', 'A'*64), ('native_tip_hex', 'bad')]:
                mutations.append({**original, 'initial_shared_history': {**history, key: value}})
            for key in history:
                changed = dict(history); del changed[key]
                mutations.append({**original, 'initial_shared_history': changed})
            mutations.append({**original, 'initial_shared_history': {**history, 'unrecognized': 1}})
            for index, bounds in enumerate(mutations):
                with self.subTest(mutation=index):
                    f.trace['bounds'] = bounds; f.write(path, f.trace)
                    with self.assertRaisesRegex(B.Failure, '^TRACE_PLAN_BOUNDS$'): f.validate()
            f.trace['bounds'] = original; f.write(path, f.trace)
            self.assertEqual(f.validate(), before)

    def test_gate_bridge_not_later_bridge_controls_deadlines(self):
        with public_trace_fixture() as f:
            f.trace['actions'][0]['deadline_ns']+=10
            f.write(f.directory/'driver/trace.json',f.trace)
            with self.assertRaisesRegex(B.Failure,'ACTION_CENSUS_OR_DEADLINE'): f.validate()
        with public_trace_fixture() as f:
            f.trace['w08_context']['clock_bridge']=copy.deepcopy(f.trace['clock_bridge'])
            f.summary['w08_context']=f.trace['w08_context']
            f.write(f.directory/'driver/trace.json',f.trace);f.write(f.directory/'driver/summary.json',f.summary)
            with self.assertRaises(B.Failure): f.validate()


@contextlib.contextmanager
def public_trace_fixture():
    parent=Path('/media/echo/WD4TB1/privacy_coin/cec-support/evidence/a5-w08-namespace-astra-20260923')
    with tempfile.TemporaryDirectory(prefix='public-trace-',dir=parent) as temporary:
        root=Path(temporary);run=root/'.local/public-run';directory=run/'evidence/concurrent-public'
        def write(path,value):
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode();path.write_bytes(raw);path.chmod(0o600)
            return hashlib.sha256(raw).hexdigest()
        bridge={'clock_name':'CLOCK_MONOTONIC','boot_id':'1'*8+'-'+'2'*4+'-'+'3'*4+'-'+'4'*4+'-'+'5'*12,
            'time_namespace_inode':123,'rust_relative_marker_ns':1000,'monotonic_before_ns':1_000_000_000_000,
            'monotonic_after_ns':1_000_000_000_010,'bracket_width_ns':10}
        later={**bridge,'rust_relative_marker_ns':1100,'monotonic_before_ns':1_000_000_000_100,
               'monotonic_after_ns':1_000_000_000_120,'bracket_width_ns':20}
        epoch=1_000_000_010_000;start=11000;stop=start-10+180_000_000_000
        context={'schema':'cec-w08-driver-context-v1','node_context_sha256':None,'node_ready':None,'node_started':None,
            'clock_bridge':bridge,'arrival_start_mono_ns':epoch,'authority':'BFT_DRIVER_PURE_POLICY','slot_capacity':3,
            'hold_ns':30_000_000_000,'max_attempts':3,'slot_occupancy_is_actual_work_stopped':False,
            'dispatch_boundary':'ordinary request invocation, not first wire byte'}
        ref={'schema':'cec-wallet-end-to-end-plan-v1','run_directory':str(run),'run_id':'1'*32,
            'run_manifest_sha256':'2'*64,'output_directory':str(directory/'driver'),'poll_interval_ms':1000,
            'max_polls_per_action':120,'artifact_timeout_ms':2000,'max_exact_retries':2,'actions':[]}
        for i in range(7):
            for role in ('s','r'): write(run/f'wallet-configs/{role}{i:02}.json',{'public_fixture_only':True})
            request=directory/f'private/request-{i}.json';write(request,{'address':'public-fixture-address','amount':40})
            ref['actions'].append({'sample':'warmup' if i==0 else 'measured','sender_config':str(run/f'wallet-configs/s{i:02}.json'),
                'recipient_config':str(run/f'wallet-configs/r{i:02}.json'),'request_file':str(request),'deadline_seconds':120,'depends_on':None})
        write(directory/'private/reference-plan.json',ref)
        plan={'schema':'cec-concurrent-load-plan-v4','reference_plan_file':str(directory/'private/reference-plan.json'),
            'kind':'real_wallet','measured_actions':6,'arrival_interval_ms':10000,'offered_interval_ms':60000,'drain_seconds':120,
            'artifact_poll_interval_ms':1000,'history_poll_interval_ms':1000,'observer_roles':2,'retry_rounds':2}
        plan_hash=write(directory/'private/concurrent-plan.json',plan)
        records={role:[] for role in ('scheduler','issuer','history','recipient')};ordered=[]
        def emit(role,now,event):
            row={'role':role,'sequence':len(records[role])+1,'recorded_ns':now,'event':event}
            records[role].append(row);ordered.append(row)
        actions=[]
        for i in range(1,7):
            scheduled=start+(i-1)*10_000_000_000
            emit('scheduler',scheduled,{'event':'offered','index':i,'scheduled_ns':scheduled})
            emit('scheduler',scheduled+2,{'event':'enqueued','index':i,'started_ns':scheduled,'finished_ns':scheduled+1,'accepted':True})
            actions.append({'index':i,'scheduled_ns':scheduled,'deadline_ns':min(scheduled+120_000_000_000-10,stop),
                'offered_ns':scheduled,'enqueue_bracket':[scheduled,scheduled+1,True],'dequeued_ns':stop+i*10,
                'command_in_flight':False,'commands':[],'http':{},'direct_http_intents':{},'tx_id_hex':None,'prepared':None,
                'marks':{},'outcome':'NOT_DISPATCHED_BEFORE_DEADLINE','failure_code':None,'finished_ns':stop+i*10+1,
                'outcome_observations':[{'role':'issuer','outcome':'NOT_DISPATCHED_BEFORE_DEADLINE','code':None,'recorded_ns':stop+i*10+1}],
                'observation_queue_intent_ns':None,'observation_enqueue_bracket':None,'observation_dequeued_ns':None,
                'observer_turns':[],'next_observer_due_ns':None,'phases':[],'artifacts':{},'checkpoint':None})
        emit('scheduler',start+50_000_000_010,{'event':'complete'})
        for row in actions:
            emit('issuer',row['dequeued_ns'],{'event':'dequeued','index':row['index']})
            emit('issuer',row['finished_ns'],{'event':'outcome','index':row['index'],'outcome':row['outcome'],'code':None})
        observations=[{'kind':'closeout','actual_local_work_inflight':False,'node_process_closeout_required':False,'unresolved_node_calls':0},
                      {'kind':'recipient_closeout','received':[],'late_nonactivated':[],'activated':[],'terminal':[]}]
        emit('issuer',stop+100,{'event':'w08','observation':observations[0]});emit('issuer',stop+110,{'event':'complete'})
        emit('recipient',stop+120,{'event':'w08','observation':observations[1]});emit('recipient',stop+130,{'event':'complete'})
        emit('history',stop+140,{'event':'complete'})
        for role,rows in records.items():
            path=directory/f'driver/{role}.jsonl';path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            path.write_text(''.join(json.dumps(row)+'\n' for row in rows));path.chmod(0o600)
        census={'schema':'cec-w08-independent-recipient-census-v1','assigned_indices':list(range(1,7)),
            'scheduler_rejected':[],'issuer_terminal_without_task':list(range(1,7)),'task_received_indices':[],
            'task_received_late_nonactivated':[],'activated_indices':[],'task_received_activated_terminal':[],
            'recipient_layout':'independent action recipients; wallet dropped before recipient closeout'}
        bounds={'calibration_only':False,'measured_actions':6,'spacing_ns':10_000_000_000,'per_action_limit_ns':120_000_000_000,
            'drain_limit_ns':120_000_000_000,'issuer_census_grace_ns':120_000_000_000,'issuer_census_deadline_ns':stop+120_000_000_000,
            'observer_roles':2,'issuer_roles':1,'arrival_roles':1,'reducer_roles':1,'rayon_threads':2,'history_helpers_from_history_role':1,
            'native_helper_go_threads':2,'whole_descendant_cpu_enforcement':'external root supervisor required; logical role counts are not CPU quotas',
            'max_polls_per_action':120,'max_history_polls':240,'artifact_poll_interval_ms':1000,'history_poll_interval_ms':1000,
            'max_retained_snapshots':2,'event_queue':1024,'arrival_queue':6,'observation_queue':7,'role_journal_max_bytes':4*1024**2,
            'event_max_bytes':65536,'trace_max_bytes':16*1024**2,'history_max_height':4096,'history_max_bytes':16*1024**2,
            'status_is_finality':False,'capacity_or_steady_state_claim':False,'artifact_timeout_ms':2000,
            'initial_shared_history':{'height':1,'verified_ns':100,'state_hash_hex':'a'*64,'native_tip_hex':'b'*64}}
        trace={'schema':'cec-concurrent-load-trace-v4','state':'PASS','clock':'single-process-Instant-origin-nanoseconds',
            'run_id':'1'*32,'run_manifest_sha256':'2'*64,'mode':'bft-control','kind':'real_wallet','plan_sha256':plan_hash,
            'provenance':{'w08_policy_sha256':'3'*64},'bounds':bounds,'arrival_start_ns':start,'arrival_window_end_ns':start-10+60_000_000_000,
            'global_drain_deadline_ns':stop,'finished_ns':stop+1000,'role_sequences':{r:len(v) for r,v in records.items()},
            'role_recorded_ns':{r:v[-1]['recorded_ns'] for r,v in records.items()},'completed_roles':list(records),
            'actions':actions,'history':[],'role_phases':[],'failures':[],'journal_event_count':len(ordered),
            'journal_deliveries':[{k:row[k] for k in ('role','sequence','recorded_ns')}|{'persisted_ns':row['recorded_ns'],
                'reducer_received_ns':row['recorded_ns']} for row in ordered],
            'clock_bridge':later,'producer_recipient_census':census,'w08_context':context,'w08_observations':observations}
        summary={'schema':'cec-concurrent-load-summary-v4','state':'PASS','kind':'real_wallet','planned':6,'warmup':1,
            'submission_event_census_complete':True,'offers_recorded':6,'enqueues_recorded':6,'issuer_dequeues_recorded':6,
            **dict.fromkeys(('known_logical_submissions','known_http_attempts','known_retry_attempts','known_unresolved_submitted',
                'reserved','pc_observed','final','checkpointed','spendable','invalid_evidence','locally_rejected','timed_out','stalled_poll_limit'),0),
            'producer_recipient_census':census,'w08_context':context,'w08_observations':observations}
        resource={'schema':'cec-concurrent-resource-observations-v8','cgroup_io_mode':'unavailable','run_id':'1'*32,'scope':'public-fixture',
            'process_observations':[],'node_metric_observations':[{'elapsed_ns':0,'sample_finished_elapsed_ns':1,'nodes':[]},
                {'elapsed_ns':5_000_000_001,'sample_finished_elapsed_ns':5_000_000_002,'nodes':[],'sequence':1,'scheduled_elapsed_ns':5_000_000_001},
                {'elapsed_ns':6_000_000_000,'sample_finished_elapsed_ns':6_000_000_001,'nodes':[]}],
            'storage_observations':None,'native_storage_observations':None,'network_accounting':None,'clock_ticks_per_second':100,
            'storage_before':{},'limitations':[],'boot_id':bridge['boot_id'],'time_namespace_inode':123,'monotonic_origin_ns':0}
        write(directory/'driver/trace.json',trace);write(directory/'driver/summary.json',summary)
        write(directory/'resources.json',resource);write(directory/'driver/setup/trace.json',{'public_trace_join_fixture_only':True})
        def validate(): return B.validate_trace(directory,'1'*32,'2'*64,'bft-control','real_wallet',plan_hash,trace['provenance'])
        with patch.object(B,'ROOT',root):
            yield types.SimpleNamespace(directory=directory,trace=trace,summary=summary,resource=resource,write=write,validate=validate)




# Regressions retained from the independent ordinary W08 interface review.
# Only the unchanged legacy monetary tail is isolated in these public fixtures.
JOIN_EXPORTER = exporter_fixture()

def w08_join_timing(command, start, finish):
    value = {'schema': 'cec-wallet-command-timings-v1', 'clock': 'shared-process-monotonic-offsets',
             'command': command, 'succeeded': True, 'error_code': None, 'tx_id_hex': None,
             'offsets_ns': dict.fromkeys(JOIN_EXPORTER.H.COMMAND_STAGES)}
    value['offsets_ns'].update(command_started=start, command_finished=finish)
    return value

def public_w08_setup(*, polls=0, absent_index=None):
    bridge = {'clock_name': 'CLOCK_MONOTONIC', 'boot_id': '1'*8+'-'+'2'*4+'-'+'3'*4+'-'+'4'*4+'-'+'5'*12,
              'time_namespace_inode': 123, 'rust_relative_marker_ns': 0,
              'monotonic_before_ns': 1000, 'monotonic_after_ns': 1010, 'bracket_width_ns': 10}
    slot = {'schema': 'cec-w08-driver-warmup-slot-v1', 'context_sha256': '', 'action': 0,
            'scheduled_mono_ns': 2010, 'admitted_mono_ns': 2010,
            'deadline_mono_ns': 2010 + 120*JOIN_EXPORTER.NS}
    prep = {'schema': 'cec-w08-native-preparation-observation-v1', 'action': 0,
            'scope': 'genuine wallet preparation and signed scan, not a CLI send or HTTP submission',
            'started_ns': 1100, 'finished_ns': 1200, 'scan': w08_join_timing('scan', 1100, 1120),
            'offsets_ns': dict.fromkeys(JOIN_EXPORTER.L.WALLET_STAGES), 'tx_id_hex': 'a'*64, 'error': None}
    retry = w08_join_timing('retry', 1250, 1300)
    retry['tx_id_hex'] = 'a'*64
    retry['offsets_ns']['submit_request_started'] = 1260
    commands = [prep, retry]
    for i in range(polls):
        commands.extend([w08_join_timing('receive', 1310+i*40, 1320+i*40),
                         w08_join_timing('scan', 1330+i*40, 1340+i*40)])
    warmup = {'sample': 'warmup', 'depends_on': None, 'started_ns': 100,
              'deadline_ns': 1000+120*JOIN_EXPORTER.NS, 'finished_ns': 2000, 'outcome': 'PASS',
              'failure_code': None, 'tx_id_hex': 'a'*64, 'attempted': True, 'exact_retries': 0,
              'poll_count': max(1, polls), 'in_flight_command': None,
              'offsets_ns': dict.fromkeys(JOIN_EXPORTER.H.OBS), 'commands': commands, 'polls': [],
              'artifact_sha256': {}, 'artifact_bytes': {}, 'checkpoint': None}
    provenance = dict.fromkeys(('executing_binary_sha256', 'embedded_source_sha256', 'compiler_and_features'), 'public')
    trace = {'schema': 'cec-concurrent-load-trace-v4', 'clock': 'single-process-Instant-origin-nanoseconds',
             'run_id': 'b'*32, 'run_manifest_sha256': 'c'*64, 'mode': 'bft-control', 'kind': 'consensus_only',
             'arrival_start_ns': 20000, 'provenance': provenance,
             'w08_context': {'clock_bridge': bridge},
             'actions': [{'tx_id_hex': None if i == absent_index else f'{i:064x}',
                          'outcome': 'NOT_DISPATCHED_BEFORE_DEADLINE' if i == absent_index else 'PASS',
                          'prepared': None if i == absent_index else {'public_fixture': True},
                          'http': {}, 'direct_http_intents': {}} for i in range(1, 7)]}
    setup = {key: trace[key] for key in ('clock', 'run_id', 'run_manifest_sha256', 'mode', 'provenance')}
    setup.update(schema='cec-concurrent-load-setup-v1', state='PASS',
                 bounds={'warmup': 1, 'measured': 6, 'setup_is_measured': False}, summary=None,
                 initial_empty_wallet_checks=list(range(7)),
                 actions=[warmup]+[{'outcome': 'NOT_STARTED'} for _ in range(6)],
                 setup_commands=[{'kind': 'w08_warmup_offer_intent', 'recorded_ns': 100},
                                 {'kind': 'w08_warmup_slot', 'slot': slot}])
    for i in range(1, 7):
        setup['setup_commands'].append({'kind': 'genuine_pregeneration', 'action': i,
            'scope': 'native proof and durable bytes before arrivals, consensus-only preparation',
            'timings': {'schema': 'cec-wallet-preparation-timings-v1',
                        'clock': 'shared-process-monotonic-offsets', 'tx_id_hex': f'{i:064x}',
                        'offsets_ns': dict.fromkeys(JOIN_EXPORTER.L.WALLET_STAGES, 3000+i)}})
    return setup, trace, slot

class W08ExporterJoins(unittest.TestCase):
    def test_control_measured_identities_join_all_six_pregeneration_rows(self):
        setup, trace, _ = public_w08_setup()
        with patch.object(JOIN_EXPORTER.L, 'action_check'):
            projected = JOIN_EXPORTER.setup_projection(setup, trace)
        self.assertEqual(len(projected['consensus_only_preparation']), 6)

    def test_censored_unacquired_action_retains_setup_identity_without_invention(self):
        setup, trace, _ = public_w08_setup(absent_index=6)
        original = copy.deepcopy((setup, trace))
        with patch.object(JOIN_EXPORTER.L, 'action_check'):
            projected = JOIN_EXPORTER.setup_projection(setup, trace)
        self.assertEqual(projected['consensus_only_preparation'][5]['tx_id_hex'], f'{6:064x}')
        self.assertIsNone(trace['actions'][5]['tx_id_hex'])
        self.assertEqual((setup, trace), original)

    def test_control_present_mismatched_measured_identity_is_refused(self):
        setup, trace, _ = public_w08_setup()
        trace['actions'][5]['tx_id_hex'] = 'f'*64
        with patch.object(JOIN_EXPORTER.L, 'action_check'), self.assertRaisesRegex(JOIN_EXPORTER.Failure, 'PREGENERATION_IDENTITY'):
            JOIN_EXPORTER.setup_projection(setup, trace)

    def test_successful_four_poll_warmup_projects_all_ten_commands(self):
        setup, trace, slot = public_w08_setup(polls=4)
        warmup = setup['actions'][0]
        original = copy.deepcopy(warmup)
        with patch.object(JOIN_EXPORTER.L, 'action_check'):
            JOIN_EXPORTER.w08_setup_action(warmup, trace, slot)
        projected = JOIN_EXPORTER.safe_actions([warmup], w08=True)
        self.assertEqual(len(projected[0]['commands']), 10)
        self.assertEqual(warmup, original)


    def test_unused_setup_payment_requires_unprepared_unsubmitted_expiry(self):
        for field, value in [('outcome', 'PASS'), ('prepared', {'public_fixture': True}),
                             ('http', {'0': {}}), ('direct_http_intents', {'0': 1})]:
            with self.subTest(field=field):
                setup, trace, _ = public_w08_setup(absent_index=6)
                trace['actions'][5][field] = value
                with patch.object(JOIN_EXPORTER.L, 'action_check'), self.assertRaisesRegex(
                        JOIN_EXPORTER.Failure, 'PREGENERATION_UNUSED_ACTION'):
                    JOIN_EXPORTER.setup_projection(setup, trace)

    def test_warmup_projection_remains_bounded(self):
        setup, _, _ = public_w08_setup()
        warmup = setup['actions'][0]
        warmup['commands'] = [warmup['commands'][1]] * 401
        with self.assertRaisesRegex(JOIN_EXPORTER.Failure, 'LIST_BOUND'):
            JOIN_EXPORTER.safe_actions([warmup], w08=True)


if __name__ == '__main__':
    unittest.main()
