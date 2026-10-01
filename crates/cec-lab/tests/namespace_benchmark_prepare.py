"""Public structural preparation tests. No native/init/key/DB/image execution."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('prepare_namespace', ROOT/'scripts/cec-namespace-benchmark-prepare.py')
P = importlib.util.module_from_spec(spec); spec.loader.exec_module(P)
artifact_spec=importlib.util.spec_from_file_location('structural_real_artifacts',ROOT/'scripts/cec_artifacts.py')
A=importlib.util.module_from_spec(artifact_spec);artifact_spec.loader.exec_module(A)


def plan():
    refs = {k:{'path':str(P.SUPPORT/'evidence'/(k+'.json')), 'sha256':'a'*64} for k in P.REFS}
    refs['freeze_producer']['path']=str(P.SUPPORT/'evidence/freeze-producer.py')
    return {'schema':'cec-namespace-benchmark-preparation-plan-v1', 'execution':'concurrent', 'kind':'real_wallet',
            'mode':'cec', 'run':str(P.ROOT/'.local/runs/fresh-run'), 'run_id':'a'*32, 'manifest_sha256':'b'*64,
            'source_commit':'c'*40, 'controller_sha256':'d'*64, 'self_sha256':'e'*64, 'name':'fresh-benchmark',
            'destination':str(P.ROOT/'.local/fresh-input'), 'prepared_output':str(P.SUPPORT/'evidence/fresh-prepared.json'),
            'initializer_label':'fresh-init', 'initializer_cpus':'0-3', 'freeze_label':'fresh-freeze',
            'freeze_timeout':165, 'freeze_cpus':'20-23', 'references':refs}


def command_evidence():
    before = {'schema':'cec-zero-swap-command-v1', 'stage':'before', 'unit':'cec-ram-fresh-init-01234567.service',
              'memory_max_bytes':32*1024**3, 'cpus':[0,1,2,3], 'swap':P.ZERO}
    after = {'schema':'cec-zero-swap-command-v1','stage':'after','exit_code':0,'swap':P.ZERO}
    log=P.encoded(before)+P.encoded(after)
    return {'state':'TERMINAL','exit_code':0,'timed_out':False,'cwd':str(P.ROOT),'duration_seconds':1.25,
            'log_sha256':P.sha(log),'command':[]}, log


class Preparation(unittest.TestCase):
    def test_explicit_w08_initializer_resources_and_ordinary_unchanged(self):
        for schema in ('cec-namespace-benchmark-preparation-plan-v1', P.VALIDATION_PLAN_SCHEMA,
                       P.W08_PLAN_SCHEMA, P.VALIDATION_W08_PLAN_SCHEMA):
            p = plan(); p['schema'] = schema
            expected = P.W08_LOCAL if P.is_w08(p) else P.LOCAL
            init = {'mode': p['mode'], 'validator_count': 4, 'local': dict(expected)}
            P.validate_initializer_plan(p, init)
            self.assertEqual(expected['collector_workers'], 3 if P.is_w08(p) else 1)
            other = copy.deepcopy(init)
            other['local']['collector_workers'] = 1 if P.is_w08(p) else 3
            with self.subTest(schema=schema), self.assertRaisesRegex(P.Refused, '^INITIALIZER_PLAN_JOIN$'):
                P.validate_initializer_plan(p, other)
        ordinary = dict(P.W08_LOCAL); ordinary['collector_workers'] = 1
        self.assertEqual(ordinary, P.LOCAL)

    def test_live_resource_guard_still_refuses_an_unowned_group(self):
        with patch.object(Path, 'read_text', return_value='0::/ordinary-development\n'):
            with self.assertRaisesRegex(P.Refused, 'CEC_CGROUP'):
                P.zero_swap()

    def test_three_execution_kind_combinations(self):
        for execution,kind in [('concurrent','real_wallet'),('concurrent','consensus_only'),('sequential','real_wallet')]:
            p=plan();p.update(execution=execution,kind=kind);P.plan_shape(p)
        p=plan();p.update(execution='sequential',kind='consensus_only')
        with self.assertRaisesRegex(P.Refused,'EXECUTION_KIND'):P.plan_shape(p)

    def test_strict_plan_and_nested_references(self):
        for key,value in [('schema','old'),('mode','orchard'),('source_commit','f'*39),('initializer_cpus','0-11'),
                          ('freeze_timeout',True),('name','x;sh'),('extra',1),('manifest_sha256','A'*64)]:
            p=plan();p[key]=value
            with self.subTest(key=key),self.assertRaises(P.Refused):P.plan_shape(p)
        p=plan();p['references']['workload']['command']='sh'
        with self.assertRaises(P.Refused):P.plan_shape(p)

    def test_paths_alias_and_scope(self):
        for value in ['x','/a/../b','/a//b','/a/./b','/a/','/a/é']:
            with self.subTest(value=value),self.assertRaises(P.Refused):P.path(value)
        for key,value in [('run',str(P.ROOT/'.local/old')),('destination',str(P.ROOT/'.local/runs')),
                          ('prepared_output',str(P.ROOT/'output.json'))]:
            p=plan();p[key]=value
            with self.subTest(key=key),self.assertRaises(P.Refused):P.plan_shape(p)
        p=plan();p['references']['workload']=p['references']['initializer']
        with self.assertRaises(P.Refused):P.plan_shape(p)

    def test_duplicate_json_and_nonfinite_refused(self):
        for raw in [b'{"a":1,"a":2}',b'{"a":{"x":1,"x":2}}',b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}']:
            with self.assertRaises(P.Refused):P.parsed(raw)
        self.assertEqual(P.parsed(b'{"duration_seconds":1.25}')['duration_seconds'],1.25)

    def test_closed_initializer_and_swap_evidence(self):
        v,log=command_evidence();self.assertEqual(P.closed(P.encoded(v),log,'0-3',32),v)
        for key,value in [('exit_code',1),('exit_code',False),('state','RUNNING'),('timed_out',True),('cwd','/tmp')]:
            x=copy.deepcopy(v);x[key]=value
            with self.subTest(key=key),self.assertRaises(P.Refused):P.closed(P.encoded(x),log,'0-3',32)
        with self.assertRaises(P.Refused):P.closed(P.encoded(v),log+b'changed','0-3',32)
        for key,value in [('cpus',[4,5,6,7]),('memory_max_bytes',4*1024**3),('swap',{**P.ZERO,'peak_bytes':1})]:
            rows=[P.parsed(l) for l in log.splitlines()];rows[0][key]=value;b=b''.join(P.encoded(r) for r in rows)
            x={**v,'log_sha256':P.sha(b)}
            with self.subTest(key=key),self.assertRaises(P.Refused):P.closed(P.encoded(x),b,'0-3',32)
        b=log+log;x={**v,'log_sha256':P.sha(b)}
        with self.assertRaises(P.Refused):P.closed(P.encoded(x),b,'0-3',32)

    def test_initializer_is_fixed_exact_argv(self):
        p=plan();n={'binaries':{k:{'path':str(P.ROOT/'.local/build/bin'/k)} for k in
                             ['generator','node','wallet','engine','helper']}}
        argv=P.initializer_argv(p,n)
        self.assertEqual(argv[:12],P.wrapper('fresh-init',600,32,'0-3'))
        self.assertEqual(argv.count('init'),1)
        self.assertEqual(argv[argv.index('--run-dir')+1],p['run'])
        self.assertEqual(argv[argv.index('--input')+1],p['references']['initializer_plan']['path'])
        self.assertIn('GOMAXPROCS=1',argv)
        self.assertNotIn('sh',argv)

    def test_fixed_native_command_has_full_budget_and_both_modes(self):
        for mode in ['cec','bft-control']:
            p=plan();p['mode']=mode;unit,argv=P.command(p,Path(p['destination']),b'input',b'bench')
            self.assertEqual(unit,'cec-bench-concurrent-fresh-benchmark.service')
            for value in ['--property=MemorySwapMax=0','--property=MemoryMax=34359738368',
                          '--property=TasksMax=256','--property=RuntimeMaxSec=1250',
                          '--property=TimeoutStopSec=45','--property=CPUQuota=1200%']:
                self.assertIn(value,argv)
            self.assertEqual([value for value in argv if value.startswith('--setenv=CEC_LAB_REPOSITORY=')],
                             ['--setenv=CEC_LAB_REPOSITORY='+str(P.ROOT)])
            self.assertEqual(argv[argv.index('--input-sha256')+1],P.sha(b'input'))

    def test_full_source_and_profile_join(self):
        p=plan();m={'scripts/ironwood-concurrent-namespace.py':p['controller_sha256'],
                   'scripts/cec-namespace-benchmark-prepare.py':p['self_sha256']}
        profile={k:'f'*64 for k in ['Cargo.lock','artifacts/crypto-lock.json','artifacts/crypto-profile.json','artifacts/verification-key.bin']}
        m.update(profile)
        b={'source_commit':p['source_commit'],'source_files':m};d={'git_head':p['source_commit'],'source_sha256':dict(m),'profile':dict(profile)}
        n={'source_sha256':dict(m),'profile':dict(profile)};seen=[]
        reads=types.SimpleNamespace(read=lambda *args:seen.append(args))
        P.source_join(p,b,d,n,reads);self.assertEqual(len(seen),len(m))
        for target,key,value in [(b,'source_commit','1'*40),(n,'source_sha256',{}),(d,'profile',{}),
                                 (n,'profile',{**profile,'extra':'f'*64})]:
            old=target[key];target[key]=value
            with self.assertRaises(P.Refused):P.source_join(p,b,d,n,reads)
            target[key]=old
        for name in ['../outside','.local/private','/absolute','a//b']:
            for mapping in [b['source_files'],d['source_sha256'],n['source_sha256']]:mapping[name]='f'*64
            with self.assertRaises(P.Refused):P.source_join(p,b,d,n,reads)
            for mapping in [b['source_files'],d['source_sha256'],n['source_sha256']]:mapping.pop(name)

    def test_public_files_changed_hardlink_symlink_and_bounds(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-preparation-') as tmp:
            root=Path(tmp);p=root/'public';P.create(p,b'public')
            r=P.Reads()
            try:
                self.assertEqual(r.read(p,6,P.sha(b'public'),True),b'public');r.recheck()
                with self.assertRaises(P.Refused):r.read(p,5)
                with self.assertRaises(P.Refused):r.read(p,6,'0'*64)
                (root/'link').symlink_to(p)
                with self.assertRaises(OSError):r.read(root/'link')
                os.link(p,root/'hard')
                with self.assertRaises(P.Refused):r.read(p)
                (root/'hard').unlink();p.write_bytes(b'change')
                with self.assertRaises(P.Refused):r.recheck()
            finally:r.close()

    def test_actual_pinned_system_tools_copy_to_single_link_private_images(self):
        # This is real read-only workstation-tool integration, not a fake
        # runtime validator. No native network or system tool is executed.
        with tempfile.TemporaryDirectory(prefix='cec-public-tool-copy-') as tmp:
            reads=P.Reads()
            try:
                for name,(origin,pin) in P.TOOLS.items():
                    raw=reads.read(Path(origin),16*1024**2,pin,system_tool=True)
                    self.assertTrue(raw.startswith(b'\x7fELF'))
                    target=Path(tmp)/name;P.create(target,raw,0o500)
                    self.assertEqual(target.stat().st_nlink,1)
                    self.assertEqual(reads.read(target,16*1024**2,pin,True),raw)
                reads.recheck()
            finally:reads.close()

    def test_root_tool_alias_policy_does_not_relax_other_file_reads(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-tool-alias-') as tmp:
            p=Path(tmp)/'tool';p.write_bytes(b'\x7fELFPUBLIC');os.link(p,p.with_name('alias'))
            reads=P.Reads()
            try:
                with patch.object(P,'TOOLS',{'public':(str(p),P.sha(p.read_bytes()))}):
                    for private in (False,True):
                        with self.subTest(private=private),self.assertRaises(P.Refused):
                            reads.read(p,100,P.sha(p.read_bytes()),private,system_tool=True)
                # The known real alias is permitted only through the explicit
                # root-tool read and correct source pin, never ordinary reads.
                origin,pin=P.TOOLS['time'];info=Path(origin).stat()
                self.assertEqual(info.st_uid,0)
                if info.st_nlink==2:
                    with self.assertRaises(P.Refused):reads.read(Path(origin),16*1024**2,pin)
                    with self.assertRaises(P.Refused):reads.read(Path(origin),16*1024**2,'0'*64,system_tool=True)
                    with self.assertRaises(P.Refused):reads.read(Path(origin),16*1024**2,pin,True,system_tool=True)
            finally:reads.close()

    def test_lease_and_pristine_state(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-preparation-') as tmp:
            run=Path(tmp);(run/'operation.lock').touch(mode=0o600)
            contract=types.SimpleNamespace(directory_name='runtime')
            P.pristine(run,contract)
            with self.assertRaisesRegex(P.Refused, 'LEASE_CHANGED'), P.lease(run) as check:
                check()
                with self.assertRaises(BlockingIOError):
                    with P.lease(run):pass
                (run/'last-start.json').write_text('{}')
                with self.assertRaises(P.Refused):P.pristine(run,contract)
                (run/'operation.lock').unlink();(run/'operation.lock').touch(mode=0o600)
                with self.assertRaises(P.Refused):check()
            # The outer context must also detect the swapped lock.

    def test_create_only_and_parent_symlink(self):
        with tempfile.TemporaryDirectory(prefix='cec-public-preparation-') as tmp:
            p=Path(tmp);P.mkdir(p/'new');P.create(p/'new/out',b'public')
            with self.assertRaises(FileExistsError):P.mkdir(p/'new')
            with self.assertRaises(FileExistsError):P.create(p/'new/out',b'overwrite')
            self.assertEqual((p/'new/out').read_bytes(),b'public')
            (p/'link').symlink_to(p/'new')
            with self.assertRaises(OSError):P.create(p/'link/escape',b'x')


class StructuralComposition(unittest.TestCase):
    """Full placement composition with explicitly fake public runtime validators.

    This proves glue/file/argv contracts only, never native binary qualification.
    """
    def fixture(self, root, execution, kind):
        support=root.parent/'public-support'
        (support/'evidence').mkdir(parents=True, mode=0o700)
        (root/'scripts').mkdir(parents=True, mode=0o700)
        (root/'.local').mkdir(mode=0o700)
        run=root/'.local/runs/fresh-run';run.mkdir(parents=True,mode=0o700)
        (run/'operation.lock').touch(mode=0o600)
        def write(p,raw):
            p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            p.write_bytes(raw);p.chmod(0o600);return P.sha(raw)
        p=plan();p.update(execution=execution,kind=kind)
        code=(ROOT/'scripts/cec-namespace-benchmark-prepare.py').read_bytes()
        p['self_sha256']=write(root/'scripts/cec-namespace-benchmark-prepare.py',code)
        p['controller_sha256']=write(root/'scripts/ironwood-concurrent-namespace.py',b'# public structural controller\n')
        source={'scripts/cec-namespace-benchmark-prepare.py':p['self_sha256'],
                'scripts/ironwood-concurrent-namespace.py':p['controller_sha256']}
        helper_raw=(ROOT/'scripts/cec_artifacts.py').read_bytes()
        source['scripts/cec_artifacts.py']=write(root/'scripts/cec_artifacts.py',helper_raw)
        self.assertEqual(source['scripts/cec_artifacts.py'],P.ARTIFACT_HELPER_SHA256)
        store=A.Store(root=root/'.local/artifact-store',free_margin=0)
        scenario_raw=b'# public fixed scenario tool\n'
        source['scripts/cec-scenarios.py']=write(root/'scripts/cec-scenarios.py',scenario_raw)
        profiles={k:write(root/k,('public '+k).encode()) for k in
                  ['Cargo.lock','artifacts/crypto-lock.json','artifacts/crypto-profile.json','artifacts/verification-key.bin']}
        source.update(profiles)
        names={'node':'cec-node','wallet':'cec-wallet','generator':'cec-lab','engine':'cometbft',
               'helper':'cec-engine-observer','engine_guard':'cec-engine-guard','driver':'cec-lab-driver.py'}
        network={'source_sha256':source,'profile':profiles,'binaries':{k:{'path':str(root/'.local/build/bin'/({'engine':'engine','helper':'helper','engine_guard':'engine_guard'}.get(k,v))),'sha256':'1'*64} for k,v in names.items()}}
        driver={'source_sha256':source,'profile':profiles,'git_head':p['source_commit'],
                'binaries':{k:{'path':str(root/'.local/build/bin'/((('end_to_end' if execution=='sequential' else 'concurrent_load'))+suffix)),'sha256':'2'*64,'bytes':10} for k,suffix in [('driver',''),('test_harness','_tests')]}}
        build={'source_files':source,'source_commit':p['source_commit'],'source_archive':str(root/'.local/build/source.tar'),'source_archive_sha256':write(root/'.local/build/source.tar',b'PUBLIC ARCHIVE FIXTURE')}
        init_plan={'mode':'cec','validator_count':4,'local':P.LOCAL}
        files={'generated-public.json':{},'generation-request.json':{'plan':init_plan},'network-descriptor.json':{}}
        rows=[]
        for role in ['v000','v001','v002','v003']:
            name=f'validators/{role}/node.json';files[name]={'collector_workers': 1};rows.append({'operator_id':role,'node_config':name})
        immutable={k:write(run/k,P.encoded(v)) for k,v in files.items()}
        for role in ['v000','v001','v002','v003']:
            name=f'validators/{role}/comet-home/config/config.toml';immutable[name]=write(run/name,b'x = 1\n')
        sentinel={'schema':'cec-lab-run-v0','run_id':p['run_id'],'canonical_path':str(run),'created_utc':'PUBLIC'}
        sentinel_sha=write(run/'RUN-SENTINEL.json',P.encoded(sentinel))
        profile_raw=P.encoded({'profile_name':'CEC-IRONWOOD-V3'})
        write(run/'logs/profile-identity.log',profile_raw)
        manifest={'run_id':p['run_id'],'mode':'cec','canonical_path':str(run),'sentinel_sha256':sentinel_sha,
                  'config_hash_hex':'5'*64,'engine_genesis_sha256':'6'*64,'immutable_files_sha256':immutable,
                  'validators':rows,'resources':dict(P.LOCAL),'commands':[{'log_sha256':P.sha(profile_raw),'exit_code':0}],
                  'binaries':{k:{'file':'bin/'+v,'sha256':'1'*64} for k,v in names.items()}}
        # The initializer carries nine real store-backed run images; the seven
        # measured network roles stay in the existing fake runtime qualification.
        names.update(scenario='cec-scenarios.py',artifact_helper='cec_artifacts.py')
        sources={}
        for role,name in names.items():
            raw=(scenario_raw if role=='scenario' else helper_raw if role=='artifact_helper'
                 else b'\x7fELFpublic synthetic role:'+role.encode())
            image=root/'.local/public-compiler'/name;write(image,raw);image.chmod(0o700);sources[role]=image
        build_id=store.publish_build(sources,{'scope':'public synthetic structural fixture; native NOT_RUN'})
        _,selected=store.select(build_id)
        (run/'bin').mkdir(mode=0o700)
        for role,name in names.items():store.materialize(selected['roles'][role]['sha256'],run/'bin'/name)
        manifest['binaries']={role:{'file':'bin/'+name,'sha256':selected['roles'][role]['sha256']}for role,name in names.items()}
        binding={'schema':'cec-run-artifact-build-v1','store':str(store.root),'build_id':build_id,'roles':selected['roles']}
        manifest['immutable_files_sha256']['artifact-build.json']=write(run/'artifact-build.json',P.encoded(binding))
        p['manifest_sha256']=write(run/'manifest.json',P.encoded(manifest))
        write(run/'processes.json',P.encoded({'run_id':p['run_id'],'manifest_sha256':p['manifest_sha256'],'processes':[]}))
        for k in profiles:write(run/'profile'/Path(k).name, (root/k).read_bytes())
        for key,val in [('build_freeze',build),('driver_freeze',driver),('network_freeze',network),('workload',{}),('initializer_plan',init_plan)]:
            p['references'][key]['sha256']=write(Path(p['references'][key]['path']),P.encoded(val))
        p['references']['freeze_producer']['sha256']=write(Path(p['references']['freeze_producer']['path']),b'# public reviewed fixture only\n')
        for key,cpus,mem in [('initializer','0-3',32),('freeze_command','20-23',4)]:
            v,log=command_evidence();before=P.parsed(log.splitlines()[0]);before.update(cpus=[0,1,2,3] if cpus=='0-3' else [20,21,22,23],memory_max_bytes=mem*1024**3)
            log=P.encoded(before)+log.splitlines(keepends=True)[1];v['log_sha256']=P.sha(log)
            v['command']=P.initializer_argv(p,network) if key=='initializer' else P.wrapper('fresh-freeze',165,4,'20-23')+['python3','-I','-B',p['references']['freeze_producer']['path']]
            ref=Path(p['references'][key]['path']);p['references'][key]['sha256']=write(ref,P.encoded(v));write(ref.with_suffix('.log'),log)
        calls=[]
        def record(name):
            def method(*args):calls.append(name)
            return method
        B=types.SimpleNamespace(validate_driver_build=record('concurrent-build'),validate_workload=lambda _: {'schema':'cec-concurrent-load-plan-v2'},load_freezes=record('concurrent-freezes'))
        V=types.SimpleNamespace(validate_driver_build=record('sequential-build'),validate_workload=lambda _: {'schema':'cec-wallet-end-to-end-plan-v1'},load_freezes=record('sequential-freezes'))
        public_profile={Path(k).name:v for k,v in profiles.items()}
        modules={'routing':types.SimpleNamespace(build_route_plan=lambda *args:{'public_routes':True}),
                 'lab':types.SimpleNamespace(profile_artifact_hashes=lambda *args:public_profile)}
        S=types.SimpleNamespace(private_dir=record('private-dir'),derive_roster=lambda *args:[],encoded=P.encoded,
            PINS={'cec-lab':'7'*64},SELF=Path('ironwood-native-namespace-smoke.py'),PROFILE_FILES=set(public_profile),
            mod=lambda name:modules[name],input_shape=record('input-shape'),qualified_build=record('qualified-build'),
            route_join=record('route-join'),joined_public_run=record('joined-run'),profile_shape=record('profile-shape'))
        K=types.SimpleNamespace(S=S,B=B,V=V,BASE_SHA='8'*64,benchmark=record('benchmark'))
        # Exercise the actual fixed-profile selector while the placement
        # fixture keeps its explicit fake image/runtime validation scope.
        runtime_spec=importlib.util.spec_from_file_location(
            'structural_deadline_coordinator', ROOT/'scripts/ironwood-concurrent-namespace.py')
        actual_runtime=importlib.util.module_from_spec(runtime_spec)
        runtime_spec.loader.exec_module(actual_runtime)
        actual_contract=actual_runtime.bootstrap()
        K.deadline_contract=lambda _contract, value, pin, *, positive=False: actual_runtime.deadline_contract(
            actual_contract,value,pin,positive=positive)
        contract=types.SimpleNamespace(input_schema='public-structural-input',directory_name='runtime',extra_sources={})
        tools={}
        for name in P.TOOLS:
            tool=root/'public-tools'/name;pin=write(tool,b'\x7fELFPUBLIC');tools[name]=(str(tool),pin)
        job=support/'evidence/public-plan.json';write(job,P.encoded(p))
        return p,job,K,contract,tools,calls

    def test_three_structural_compositions_and_repeat_refusal(self):
        for execution,kind in [('concurrent','real_wallet'),('concurrent','consensus_only'),('sequential','real_wallet')]:
            with self.subTest(execution=execution,kind=kind),tempfile.TemporaryDirectory(prefix='cec-public-prepare-compose-') as tmp:
                root=Path(tmp)/'repo';support=Path(tmp)/'public-support'
                with patch.object(P,'ROOT',root),patch.object(P,'SUPPORT',support),patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                    p,job,k,c,tools,calls=self.fixture(root,execution,kind)
                    with patch.object(P,'zero_swap'),patch.object(P,'load_runtime',return_value=(k,c)),patch.object(P,'TOOLS',tools):
                        result=P.execute(job,P.sha(job.read_bytes()))
                        self.assertEqual(result['status'],'PREPARED_NATIVE_NOT_RUN')
                        prepared=P.parsed(Path(p['prepared_output']).read_bytes())
                        self.assertEqual(prepared['execution'],execution);self.assertEqual(prepared['kind'],kind)
                        self.assertIn(execution+'-freezes',calls)
                        self.assertIn('joined-run',calls)
                        self.assertEqual(prepared['stop_argv'],['systemctl','--user','stop',prepared['unit']])
                        with self.assertRaisesRegex(P.Refused,'FRESH_OUTPUT_REQUIRED'):P.execute(job,P.sha(job.read_bytes()))

    def test_structural_refusals_never_publish(self):
        for defect in ['initializer-command','initializer-swap','profile','execution-image','pristine','source-drift','mixed-freeze']:
            with self.subTest(defect=defect),tempfile.TemporaryDirectory(prefix='cec-public-prepare-negative-') as tmp:
                root=Path(tmp)/'repo';support=Path(tmp)/'public-support'
                with patch.object(P,'ROOT',root),patch.object(P,'SUPPORT',support),patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                    p,job,k,c,tools,calls=self.fixture(root,'concurrent','real_wallet')
                    def change_ref(key,mutate):
                        file=Path(p['references'][key]['path']);value=P.parsed(file.read_bytes());mutate(value)
                        file.write_bytes(P.encoded(value));p['references'][key]['sha256']=P.sha(file.read_bytes())
                    if defect=='initializer-command':
                        change_ref('initializer',lambda v:v['command'].append('--unexpected'))
                    elif defect=='initializer-swap':
                        log=Path(p['references']['initializer']['path']).with_suffix('.log')
                        rows=[P.parsed(x) for x in log.read_bytes().splitlines()];rows[0]['swap']['peak_bytes']=1
                        log.write_bytes(b''.join(P.encoded(v) for v in rows))
                        change_ref('initializer',lambda v:v.update(log_sha256=P.sha(log.read_bytes())))
                    elif defect=='profile':
                        change_ref('network_freeze',lambda v:v['profile'].update({'Cargo.lock':'0'*64}))
                    elif defect=='execution-image':
                        p['execution']='sequential'
                    elif defect=='pristine':
                        (Path(p['run'])/'last-stop.json').write_text('{}')
                    elif defect=='source-drift':
                        (root/'scripts/ironwood-concurrent-namespace.py').write_text('# altered')
                    else:
                        change_ref('driver_freeze',lambda v:v.update(git_head='0'*40))
                    job.write_bytes(P.encoded(p))
                    with patch.object(P,'zero_swap'),patch.object(P,'load_runtime',return_value=(k,c)),patch.object(P,'TOOLS',tools):
                        with self.assertRaises(P.Refused):P.execute(job,P.sha(job.read_bytes()))
                    self.assertFalse(Path(p['prepared_output']).exists())
                    self.assertFalse(Path(p['destination']).exists())

    def test_nine_image_manifest_rejects_unbound_scenario_before_placement(self):
        for defect in ['missing', 'extra', 'path', 'digest', 'bytes', 'symlink', 'hardlink']:
            with self.subTest(defect=defect),tempfile.TemporaryDirectory(prefix='cec-public-scenario-') as tmp:
                root=Path(tmp)/'repo';support=Path(tmp)/'public-support'
                with patch.object(P,'ROOT',root),patch.object(P,'SUPPORT',support),patch.object(P,'CANONICAL_ARTIFACT_STORE',root/'.local/artifact-store'):
                    p,job,k,c,tools,calls=self.fixture(root,'concurrent','real_wallet')
                    run=Path(p['run']);mp=run/'manifest.json';manifest=P.parsed(mp.read_bytes())
                    image=run/'bin/cec-scenarios.py'
                    if defect=='missing':manifest['binaries'].pop('scenario')
                    elif defect=='extra':manifest['binaries']['unknown']=dict(manifest['binaries']['scenario'])
                    elif defect=='path':manifest['binaries']['scenario']['file']='bin/../cec-scenarios.py'
                    elif defect=='digest':manifest['binaries']['scenario']['sha256']='0'*64
                    elif defect=='bytes':
                        image.chmod(0o700);image.write_bytes(b'# changed scenario\n');image.chmod(0o500)
                    elif defect=='symlink':
                        target=image.with_name('scenario-target');image.rename(target);image.symlink_to(target)
                    else:
                        # Same bytes on a foreign multi-link inode never gain canonical authority.
                        raw=image.read_bytes();image.unlink();image.write_bytes(raw);image.chmod(0o500)
                        os.link(image,image.with_name('scenario-hardlink'))
                    mp.write_bytes(P.encoded(manifest));p['manifest_sha256']=P.sha(mp.read_bytes())
                    (run/'processes.json').write_bytes(P.encoded({'run_id':p['run_id'],
                        'manifest_sha256':p['manifest_sha256'],'processes':[]}))
                    job.write_bytes(P.encoded(p))
                    with patch.object(P,'zero_swap'),patch.object(P,'load_runtime',return_value=(k,c)),patch.object(P,'TOOLS',tools):
                        with self.assertRaises((P.Refused,OSError,ValueError))as refused:P.execute(job,P.sha(job.read_bytes()))
                        if isinstance(refused.exception,ValueError):
                            self.assertEqual(type(refused.exception).__name__,'Refused')
                            self.assertEqual(str(refused.exception),'EXECUTABLE_HASH_MISMATCH')
                    self.assertFalse(Path(p['prepared_output']).exists())
                    self.assertFalse(Path(p['destination']).exists())
                    self.assertFalse((run/'namespace-routes.json').exists())

    def test_real_workload_validators_preserve_w01_six_and_kind_limits(self):
        def load(name):
            spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/name)
            mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
        b=load('cec-bench-concurrent.py');v=load('cec-bench-sequential.py')
        w={'schema':'cec-concurrent-workload-v1','schedule':{'arrival_interval_ms':5000,'drain_seconds':120},
           'actions':[{'sample':'warmup' if i==0 else 'measured','sender':f's{i}','recipient':f'r{i}',
                       'amount':40,'depends_on':None} for i in range(7)]}
        self.assertEqual(b.validate_workload(w)['measured_actions'],6)
        bad=copy.deepcopy(w);bad['actions'][2]['sender']='s1'
        with self.assertRaises(b.Failure):b.validate_workload(bad)
        bad=copy.deepcopy(w);bad['actions'][2]['depends_on']=1
        with self.assertRaises(b.Failure):b.validate_workload(bad)
        chain={'schema':'cec-closed-loop-workload-v0','actions':[
            {'sample':'warmup','sender':'warm','recipient':'wr','amount':2,'depends_on':None},
            {'sample':'measured','sender':'a','recipient':'b','amount':40,'depends_on':None},
            {'sample':'measured','sender':'b','recipient':'c','amount':20,'depends_on':1}]}
        self.assertEqual(v.validate_workload(chain)['measured_actions'],2)
        chain['actions'][2]['sender']='different'
        with self.assertRaises(v.Failure):v.validate_workload(chain)



class RecoverySourceDelivery(unittest.TestCase):
    """Public synthetic joins only; no namespaces, native images or signing."""
    def setUp(self):
        import copy
        from unittest.mock import patch
        self.copy = copy.deepcopy
        spec = importlib.util.spec_from_file_location('recovery_view_wrapper', ROOT/'scripts/cec-ram-only.py')
        self.W = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.W)
        self.documents = {}
        dependency_root = Path(os.environ.get('CEC_RECOVERY_PUBLIC_DEPENDENCY_CHECKOUT', str(ROOT)))
        self.checkout = P.ROOT/'.local/a4-a5-successor-20260930/public-recovery-checkout'
        sources = {'public/%03d' % n:'a'*64 for n in range(618)}
        for name in ('scripts/cec-namespace-benchmark-prepare.py', 'scripts/ironwood-concurrent-namespace.py',
                     'scripts/qualification/native-validation/build.py', 'scripts/qualification/native-validation/publish.py'):
            raw = ((ROOT/name) if (ROOT/name).exists() else (dependency_root/name)).read_bytes(); sources[name] = P.sha(raw)
            self.documents[str(self.checkout/name)] = raw
        self.binding = {'schema':self.W.RECOVERY_VIEW_SCHEMA,
            'state':'REVIEWED_A4_SUCCESSOR_RECOVERY_SOURCE_DELIVERY','purpose':'NET_TESTS_RECOVERY',
            'source_commit':'c'*40,'source_tree':'d'*40,'source_count':622,'source_sha256':sources,
            'source_map_sha256':P.sha((json.dumps(sources,sort_keys=True,indent=2)+'\n').encode()),
            'operational_source_archive':{'path':str(P.ROOT/'.local/public-source.tar'),'sha256':'e'*64},
            'operational_source_view':{'canonical_repo':str(P.ROOT),'state_directory':str(P.ROOT/'.local'),
                'source_checkout':str(self.checkout),'source_checkout_identity':{'device':1,'inode':2},
                'state_directory_identity':{'device':1,'inode':3},'system_tool_origins':{'public':'proof'}}}
        self.route = {'source_commit':'c'*40,'source_tree':'d'*40,'operational_source_sha256':sources}
        self.route_ref = self.put('route',self.route)
        build_spec = importlib.util.spec_from_file_location('recovery_delivery_test_build',dependency_root/'scripts/qualification/native-validation/build.py')
        build = importlib.util.module_from_spec(build_spec);build_spec.loader.exec_module(build)
        producer = {'path':str(self.W.CANONICAL_REPO/'scripts/qualification/native-validation/build.py'),
                    'sha256':sources['scripts/qualification/native-validation/build.py'],
                    'bytes':len(self.documents[str(self.checkout/'scripts/qualification/native-validation/build.py')])}
        bundles = {name:{'candidate':{},'retained_images':{}} for name in ('w07','w08')}
        delivery = {key:self.binding[key] for key in ('source_map_sha256','operational_source_archive','operational_source_view')}
        self.adoption = {'schema':'cec-current-source-artifact-adoption-v1','state':P.RECOVERY_STATE,
            'native':'NOT_RUN','requirements_promoted':[],'recovery_scope':self.copy(P.RECOVERY_SCOPE),
            'source_commit':'c'*40,'source_tree':'d'*40,'route':self.route_ref,'producer':producer,
            'qualification':{'path':str(P.SUPPORT/'evidence/public-qualification.json'),'sha256':'f'*64},
            'actual_freeze':{},'bundles':bundles,'source_delivery':delivery}
        self.review = {'schema':'cec-current-source-artifact-review-v1','state':'ACCEPT','review_result':'PASS: public',
            'source_commit':'c'*40,'source_tree':'d'*40,'route':self.route_ref,'producer':producer,
            'qualification':self.adoption['qualification'],'actual_freeze':{},'bundles':bundles,
            'qualification_stage_count':19,'qualification_stages':list(build.STAGES),
            'recovery_scope':self.copy(P.RECOVERY_SCOPE),'source_delivery':delivery}
        self.refresh()
        def read(path, maximum, expected=None):
            raw=self.documents[str(path)]
            self.W.require(len(raw)<=maximum and (expected is None or P.sha(raw)==expected),'PUBLIC_INPUT_PIN')
            return raw
        self.patch = patch.object(self.W,'source_view_file',side_effect=read);self.patch.start();self.addCleanup(self.patch.stop)

    def put(self,name,value):
        target=str(P.SUPPORT/'evidence'/('public-recovery-'+name+'.json'));raw=P.encoded(value)
        self.documents[target]=raw
        return {'path':target,'sha256':P.sha(raw)}

    def refresh(self):
        self.adoption['independent_artifact_review']=self.put('review',self.review)
        self.binding['issuer']=self.put('adoption',self.adoption)
        self.reference=self.put('delivery',self.binding)

    def validate(self):
        self.W.validate_recovery_source_view_authority(self.binding,P.SUPPORT/'evidence')

    def test_approved_recovery_reaches_actual_child_and_outer_wrappers(self):
        from unittest.mock import patch
        self.validate()
        p=plan();p.update(schema=P.RECOVERY_PLAN_SCHEMA,source_commit=self.binding['source_commit'],
            self_sha256=self.binding['source_sha256']['scripts/cec-namespace-benchmark-prepare.py'],
            controller_sha256=self.binding['source_sha256']['scripts/ironwood-concurrent-namespace.py'])
        p['references'].update(recovery_source_delivery=self.reference,freeze_adoption=self.binding['issuer'],freeze_route=self.route_ref,guard_candidate={'path':str(P.SUPPORT/'evidence/public-guard.json'),'sha256':'a'*64})
        with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]), \
             patch.object(P,'source_view_wrapper',return_value=self.W):
            _,argv=P.command(p,Path(p['destination']),b'input',b'benchmark')
            properties=self.W.source_view_properties(self.binding)
            self.assertEqual(len(properties),4)
            self.assertTrue(all(argv.count(prop)==1 for prop in properties))
            self.assertIn('--property=RuntimeMaxSec=600',argv)
            prep=P.preparation_argv(p,'public-plan.json','a'*64,label='public-prep')
            init=P.initializer_argv(p,{'binaries':{role:{'path':'public/'+role} for role in ('generator','node','wallet','engine','helper')}})
            self.assertIn(self.reference['path'],prep);self.assertIn(self.reference['path'],init)

    def test_source_only_wrong_purpose_scope_budget_source_and_review_refused(self):
        for mutate in (
            lambda b,a,r:a.update(state='SOURCE_QUALIFICATION_ONLY'),
            lambda b,a,r:b.update(purpose='fixed-nineteen-stage-public-qualification'),
            lambda b,a,r:a['recovery_scope'].update(workload_id='W06'),
            lambda b,a,r:a['recovery_scope'].update(maximum_initializations=56),
            lambda b,a,r:a.update(source_commit='b'*40),
            lambda b,a,r:r.update(qualification_stage_count=18),
            lambda b,a,r:r.update(source_delivery={}),
            lambda b,a,r:a.update(producer={'path':'/tmp/build.py','sha256':'a'*64,'bytes':1}),
            lambda b,a,r:a['producer'].pop('bytes'),
            lambda b,a,r:a['producer'].update(bytes=a['producer']['bytes']+1),
            lambda b,a,r:a['producer'].update(bytes=True),
        ):
            old=self.copy((self.binding,self.adoption,self.review))
            mutate(self.binding,self.adoption,self.review);self.refresh()
            with self.assertRaises(ValueError):self.validate()
            self.binding,self.adoption,self.review=old;self.refresh()

    def test_cross_parent_independent_review_refused(self):
        reference=self.adoption['independent_artifact_review']
        raw=self.documents[reference['path']]
        reference={'path':str(P.SUPPORT/'evidence/public-other-parent/review.json'),'sha256':P.sha(raw)}
        self.documents[reference['path']]=raw
        self.adoption['independent_artifact_review']=reference
        self.binding['issuer']=self.put('adoption',self.adoption)
        with self.assertRaisesRegex(ValueError,'RECOVERY_SOURCE_VIEW_REVIEW_PATH'):self.validate()

    def test_wrong_source_map_and_pinned_code_refused(self):
        self.binding['source_map_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'RECOVERY_SOURCE_VIEW_MAP'):self.validate()
        self.binding['source_map_sha256']=P.sha((json.dumps(self.binding['source_sha256'],sort_keys=True,indent=2)+'\n').encode())
        name='scripts/qualification/native-validation/publish.py'
        self.documents[str(self.checkout/name)]+=b'\n'
        with self.assertRaisesRegex(ValueError,'PUBLIC_INPUT_PIN'):self.validate()

    def test_wrong_tool_pin_uses_unchanged_origin_validator(self):
        from unittest.mock import patch
        W=self.W;origin,pin=W.SYSTEM_TOOLS['python'];info=Path(origin).stat()
        tools={name:W.system_tool_identity(Path(path),sha,Path(path).stat()) for name,(path,sha) in W.SYSTEM_TOOLS.items()}
        proof={'schema':W.SYSTEM_TOOL_ORIGINS_SCHEMA,'host_uid_map':W.HOST_UID_MAP,'host_owner_uid':1000,'tools':tools}
        proof['tools']['python']['sha256']='0'*64
        with patch.object(W,'system_tool_mapping',return_value=0):
            with self.assertRaisesRegex(ValueError,'SOURCE_VIEW_TOOL_ORIGIN'):
                W.validate_system_tool_identity(Path(origin),pin,info,proof,inside=False)

    def test_legacy_ordinary_and_owner_paths_unchanged(self):
        from unittest.mock import patch
        p=plan();self.assertIsNone(P.preparation_source_view(p))
        with patch.object(P,'owner_source_view',return_value=('owner','binding','reference')):
            self.assertEqual(P.preparation_source_view(p),('owner','binding','reference'))
        p['references']['recovery_source_delivery']=self.reference
        with self.assertRaisesRegex(P.Refused,'RECOVERY_SOURCE_DELIVERY_SCOPE'):P.preparation_source_view(p)
        self.binding['schema']=self.W.FORMAL_VIEW_SCHEMA;self.refresh();p['schema']=P.RECOVERY_PLAN_SCHEMA
        with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]):
            with self.assertRaisesRegex(P.Refused,'RECOVERY_SOURCE_DELIVERY_PURPOSE'):P.preparation_source_view(p)



class ReadinessSourceDelivery(unittest.TestCase):
    """Only the three already typed bounded readiness actions receive a view."""
    setUp = RecoverySourceDelivery.setUp
    put = RecoverySourceDelivery.put
    refresh = RecoverySourceDelivery.refresh

    def readiness(self, purpose):
        scope, state, schema = {
            'W05': (P.READINESS_SCOPE, P.READINESS_STATE, P.READINESS_PLAN_SCHEMA),
            'W06': (P.W06_READINESS_SCOPE, P.W06_READINESS_STATE, P.W06_PLAN_SCHEMA),
            'W09': (P.W09_READINESS_SCOPE, P.W09_READINESS_STATE, P.W09_PLAN_SCHEMA),
        }[purpose]
        self.binding.update(schema=self.W.READINESS_VIEW_SCHEMA,
            state='REVIEWED_W05_W06_W09_READINESS_SOURCE_DELIVERY',purpose=purpose)
        for value in (self.adoption,self.review):
            value.pop('recovery_scope',None);value['readiness_scope']=self.copy(scope)
        self.adoption['state']=state;self.refresh()
        p=plan();p.update(schema=schema,kind=scope['kind'],source_commit=self.binding['source_commit'],
            self_sha256=self.binding['source_sha256']['scripts/cec-namespace-benchmark-prepare.py'],
            controller_sha256=self.binding['source_sha256']['scripts/ironwood-concurrent-namespace.py'],
            freeze_output=str(P.SUPPORT/'evidence/public-readiness-freeze'))
        selected=(P.W06_REFS if purpose=='W06' else P.W09_REFS if purpose=='W09' else P.REFS)|P.VALIDATION_REFS
        p['references']={name:{'path':str(P.SUPPORT/'evidence'/('public-'+name+'.json')),'sha256':'a'*64} for name in selected}
        p['references'].update(readiness_source_delivery=self.reference,
            freeze_adoption=self.binding['issuer'],freeze_route=self.route_ref,
            freeze_producer={'path':str(P.ROOT/P.VALIDATION_PUBLISHER),'sha256':'a'*64})
        return p

    def validate(self):
        self.W.validate_readiness_source_view_authority(self.binding,P.SUPPORT/'evidence')

    def test_three_approved_readiness_actions_reach_actual_child_and_wrappers(self):
        for purpose in ('W05','W06','W09'):
            p=self.readiness(purpose);self.validate();P.plan_shape(p)
            with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]), \
                 patch.object(P,'source_view_wrapper',return_value=self.W):
                for mode in ('cec','bft-control'):
                    p['mode']=mode;P.plan_shape(p)
                    _,argv=P.command(p,Path(p['destination']),b'input',b'benchmark')
                    properties=self.W.source_view_properties(self.binding)
                    self.assertEqual(len(properties),4)
                    self.assertTrue(all(argv.count(prop)==1 for prop in properties))
                prep=P.preparation_argv(p,'public-plan.json','a'*64,label='public-prep')
                init=P.initializer_argv(p,{'binaries':{role:{'path':'public/'+role} for role in ('generator','node','wallet','engine','helper')}})
                self.assertIn(self.reference['path'],prep);self.assertIn(self.reference['path'],init)

    def test_source_only_other_approval_wrong_purpose_scope_and_delivery_refused(self):
        self.readiness('W05')
        for mutate in (
            lambda b,a,r:a.update(state='SOURCE_QUALIFICATION_ONLY'),
            lambda b,a,r:a.update(state=P.RECOVERY_STATE),
            lambda b,a,r:a.update(state=P.A5_MEASURED_STATE),
            lambda b,a,r:b.update(purpose='W07'),
            lambda b,a,r:b.update(purpose='W06'),
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations=56),
            lambda b,a,r:a['readiness_scope'].update(performance_population=True),
            lambda b,a,r:r.update(source_delivery={}),
            lambda b,a,r:a['producer'].update(bytes=a['producer']['bytes']+1),
        ):
            old=self.copy((self.binding,self.adoption,self.review))
            mutate(self.binding,self.adoption,self.review);self.refresh()
            with self.assertRaises(ValueError):self.validate()
            self.binding,self.adoption,self.review=old;self.refresh()

    def test_readiness_reference_plan_and_source_joins_fail_closed(self):
        p=self.readiness('W05')
        with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]), \
             patch.object(P,'source_view_wrapper',return_value=self.W):
            for mutation in (
                {'schema':P.RECOVERY_PLAN_SCHEMA},
                {'schema':P.W06_PLAN_SCHEMA},
                {'schema':P.OWNER_MEASURED_PLAN_SCHEMA},
                {'self_sha256':'0'*64},
                {'controller_sha256':'0'*64},
                {'source_commit':'0'*40},
            ):
                with self.assertRaises(P.Refused):P.preparation_source_view({**p,**mutation})
            mixed=self.copy(p);mixed['references']['recovery_source_delivery']=self.reference
            with self.assertRaises(P.Refused):P.preparation_source_view(mixed)
            with self.assertRaises(P.Refused):P.plan_shape(mixed)
        p['schema']='cec-namespace-benchmark-preparation-plan-v1'
        with self.assertRaises(P.Refused):P.plan_shape(p)



class N02SourceDelivery(unittest.TestCase):
    """Distinct typed N02 delivery, cumulative cap metadata, no attempt authority."""
    setUp = RecoverySourceDelivery.setUp
    put = RecoverySourceDelivery.put
    refresh = RecoverySourceDelivery.refresh

    def n02(self):
        self.binding.update(schema=self.W.N02_VIEW_SCHEMA,
            state='REVIEWED_N02_READINESS_SOURCE_DELIVERY',purpose='N02')
        for value in (self.adoption,self.review):
            value.pop('recovery_scope',None);value['readiness_scope']=self.copy(P.N02_READINESS_SCOPE)
        self.adoption['state']=P.N02_READINESS_STATE;self.refresh()
        p=plan();p.update(schema=P.POSITIVE_PLAN_SCHEMA,execution=P.POSITIVE_EXECUTION,
            source_commit=self.binding['source_commit'],self_sha256=self.binding['source_sha256']['scripts/cec-namespace-benchmark-prepare.py'],
            controller_sha256=self.binding['source_sha256']['scripts/ironwood-concurrent-namespace.py'],
            freeze_output=str(P.SUPPORT/'evidence/public-n02-freeze'),n02={
                'schema':P.POSITIVE_CONFIG_SCHEMA,'output_name':'native-n02-positive-public',
                'limits':{'max_frame':1024,'max_inflight':4,'max_per_peer':2,'request_timeout_ms':100,
                    'overall_deadline_ms':10000,'drain_timeout_ms':100,'hold_ms':100},
                'resources':{'cpus':list(range(12)),'memory_max_bytes':32*1024**3,'memory_swap_max_bytes':0}})
        selected=P.POSITIVE_REFS|P.VALIDATION_REFS
        p['references']={name:{'path':str(P.SUPPORT/'evidence'/('public-'+name+'.json')),'sha256':'a'*64} for name in selected}
        p['references'].update(readiness_source_delivery=self.reference,
            freeze_adoption=self.binding['issuer'],freeze_route=self.route_ref,
            freeze_producer={'path':str(P.ROOT/P.VALIDATION_PUBLISHER),'sha256':'a'*64})
        return p

    def validate(self):
        self.W.validate_n02_source_view_authority(self.binding,P.SUPPORT/'evidence')

    def test_distinct_n02_delivery_reaches_child_and_both_wrappers(self):
        p=self.n02();self.validate();P.plan_shape(p)
        self.assertEqual(P.N02_READINESS_SCOPE['maximum_initializations'],6)
        with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]), \
             patch.object(P,'source_view_wrapper',return_value=self.W):
            _,argv=P.command(p,Path(p['destination']),b'input',b'benchmark')
            props=self.W.source_view_properties(self.binding)
            self.assertEqual(len(props),4);self.assertTrue(all(argv.count(prop)==1 for prop in props))
            self.assertIn('--n02-positive',argv)
            self.assertIn(self.reference['path'],P.preparation_argv(p,'public-plan.json','a'*64,label='public-prep'))
            self.assertIn(self.reference['path'],P.initializer_argv(p,{'binaries':{role:{'path':'public/'+role} for role in ('generator','node','wallet','engine','helper')}}))
            wrong=self.copy(p);wrong['mode']='bft-control'
            with self.assertRaises(P.Refused):P.plan_shape(wrong)

    def test_n02_cap_native_source_only_schema_and_plan_mismatches_refused(self):
        p=self.n02()
        for mutate in (
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations=3),
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations=7),
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations=6.0),
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations='6'),
            lambda b,a,r:a['readiness_scope'].update(maximum_initializations=True),
            lambda b,a,r:a.update(native='PASS'),
            lambda b,a,r:a.update(state='SOURCE_QUALIFICATION_ONLY'),
            lambda b,a,r:b.update(schema=self.W.READINESS_VIEW_SCHEMA),
            lambda b,a,r:b.update(purpose='W05'),
        ):
            old=self.copy((self.binding,self.adoption,self.review))
            mutate(self.binding,self.adoption,self.review);self.refresh()
            with self.assertRaises(ValueError):self.validate()
            self.binding,self.adoption,self.review=old;self.refresh()
        self.n02()
        with patch.object(P,'ReadsBound',side_effect=lambda ref:self.documents[ref['path']]):
            with self.assertRaises(P.Refused):P.preparation_source_view({**p,'schema':P.READINESS_PLAN_SCHEMA})
            mixed=self.copy(p);mixed['references']['recovery_source_delivery']=self.reference
            with self.assertRaises(P.Refused):P.preparation_source_view(mixed)
            with self.assertRaises(P.Refused):P.plan_shape(mixed)

    def test_final_n02_adapter_pins_and_publisher_cumulative_metadata(self):
        import ast
        adapter=ast.parse((ROOT/'crates/cec-lab/tests/ironwood_n02_positive_adapter.py').read_text())
        pins=next(ast.literal_eval(node.value) for node in adapter.body
            if isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id=='PINS' for target in node.targets))
        for name in ('scripts/cec-bench-concurrent.py','scripts/ironwood-concurrent-namespace.py'):
            self.assertEqual(pins[name],P.sha((ROOT/name).read_bytes()))
        dependency_root=Path(os.environ.get('CEC_RECOVERY_PUBLIC_DEPENDENCY_CHECKOUT',str(ROOT)))
        name='crates/cec-lab/tests/ironwood_n02_native.py'
        self.assertEqual(pins[name],P.sha((dependency_root/name).read_bytes()))
        spec=importlib.util.spec_from_file_location('n02_delivery_scope_publisher',ROOT/'scripts/qualification/native-validation/publish.py')
        publisher=importlib.util.module_from_spec(spec);spec.loader.exec_module(publisher)
        self.assertEqual(publisher.N02_READINESS_SCOPE,P.N02_READINESS_SCOPE)
        self.assertEqual(publisher.N02_READINESS_SCOPE['maximum_initializations'],6)
        self.assertFalse(publisher.N02_READINESS_SCOPE['performance_population'])

if __name__=='__main__':unittest.main()
