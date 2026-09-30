#!/usr/bin/env python3
"""Fixed public A5 plan generation and post-init context binding; never executes a campaign.

Immutable qualified references are mandatory. Readiness adoption cannot produce a
measured plan. Initialization, native execution and collection remain separate
commands for an explicitly authorized future measurement goal.
"""
from pathlib import Path
import argparse, fcntl, hashlib, importlib.util, json, math, os, re, stat, subprocess
R=Path(__file__).resolve().parents[1]
S=R.parent/'cec-support'
FUTURE=S/'evidence/a5-measured-successor-plan-20260930'
CANDIDATE=S/'evidence/native-validation-successor-a4-a5-20260930-candidate-01'
IMAGES=R/'.local/a4-a5-successor-20260930/qualified-images-candidate-01'
P=R.parent/'CEC-v0-Specification-Pack'
def module(relative):
    path=R/relative; spec=importlib.util.spec_from_file_location(path.stem,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result
def ref(path):
    path=path.resolve();raw=path.read_bytes()
    return {'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
def put(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)


def definitions():
    I=module('scripts/cec-a5-successor-inputs.py')
    W5=module('scripts/cec-w05-workload-plan.py')
    W6=module('scripts/cec-a5-w06-malformed-inputs.py')
    result={}
    for case,folder,name in (
        ('W01','w01-campaign-plans-01','w01-01-cec-initializer-plan.json'),
        ('W02','w02-campaign-plans-01','iw-w02-01-cec-initializer-plan.json'),
        ('W03-W04','w03-campaign-plans-01','iw-w03-01-cec-initializer-plan.json')):
        base=S/'evidence/ironwood-migration/qualification-01'/folder
        workload=json.loads((base/'workload.json').read_bytes());plan=json.loads((base/name).read_bytes())
        result[case]=(workload,{mode:{**plan,'mode':mode} for mode in ('cec','bft-control')},[base/'workload.json',base/name])
    for case,workload,plans,source in (
        ('W05',W5.workload(),{m:W5.initializer(m) for m in ('cec','bft-control')},'scripts/cec-w05-workload-plan.py'),
        ('W06',W6.workload('measured'),{m:W6.initializer('measured',m) for m in ('cec','bft-control')},'scripts/cec-a5-w06-malformed-inputs.py'),
        ('W09',I.workload('W09',True),{m:I.initializer('W09',m) for m in ('cec','bft-control')},'scripts/cec-a5-successor-inputs.py')):
        result[case]=(workload,plans,[R/source])
    for case,workname,initname in (
        ('W07','w07-slot-41-workload.json','cec-initializer-plan.json'),
        ('W08','w08-delayed-publication-workload.json','w08-initializer-plan.json')):
        base=R/'scripts/qualification/native-validation/inputs'
        workload=json.loads((base/workname).read_bytes());plan=json.loads((base/initname).read_bytes())
        result[case]=(workload,{m:{**plan,'mode':m} for m in ('cec','bft-control')},[base/workname,base/initname])
    return result

def declaration(O):
    public=O/'campaign-public-vectors';public.mkdir(mode=0o700)
    inputs={}
    for case,(workload,initializers,origins) in definitions().items():
        directory=public/case.lower();directory.mkdir(mode=0o700)
        put(directory/'workload.json',workload)
        for mode,value in initializers.items():put(directory/(mode+'-initializer-plan.json'),value)
        inputs[case]={'workload':ref(directory/'workload.json'),
            'initializer':{mode:ref(directory/(mode+'-initializer-plan.json')) for mode in initializers},
            'definition_sources':[ref(path) for path in origins],'historical_result_reuse':False}
    order=[('real_wallet','cec',1),('real_wallet','bft-control',1),('real_wallet','bft-control',2),('real_wallet','cec',2),
        ('consensus_only','bft-control',1),('consensus_only','cec',1),('consensus_only','cec',2),('consensus_only','bft-control',2)]
    settings={'W01':(6,30,120,4,1250),'W02':(4,None,30,1,1250),'W03-W04':(6,None,30,1,1250),
        'W05':(60,30,120,4,1250),'W06':(60,120,120,2,1250),'W07':(6,30,120,4,1250),'W08':(6,60,120,3,1250),'W09':(4,60,120,4,900)}
    clauses={'W01':'Independent distinct funded notes; one real input plus native dummy action.',
        'W02':'Two dependent chains A->B->C and D->E->F; actual signed inclusion, owned output value and witness eligibility gate dependency.',
        'W03-W04':'Consolidation and splitting: genesis alice5,6,7; alice->bob10 then6; bob->carol15; carol->dana4,erin4,frank4. Native two-action padding throughout.',
        'W05':'Open-loop saturation: sixty independent100-note senders, shared measured recipient,500ms cadence, fixed queuegrowth/drain observation.',
        'W06':'Mixed malformed and honest load: sixty honest2s arrivals through118s;640malformed100s at6.4/s,160each envelope/overbound/truncated/nativeInvalidProof; malformed/honest populations separate.',
        'W07':'Allowed v003 owned node+engine outage at verified barrier; retained state, no replacement validator.',
        'W08':'Delayed publication:30s hold,10s arrivals,3collectors. CEC after strictRC; BFT after proof/auth before actual engine submission.',
        'W09':'Adversarial conflicting spends: two disjoint funded100-note groups, branches40/50,fee1. CEC split2/2 cannot reachq3; control direct ordered signed winner pergroup, conflicted loser retained.'}
    slots=[]
    for case,(count,offer,drain,pending,deadline) in settings.items():
        for kind,mode,repetition in order:
            if case in ('W02','W03-W04') and kind!='real_wallet':continue
            ordinal=len(slots)+1;name=f'a5m-{case.lower().replace("-","")}-{ordinal:02}-{mode}-{kind.replace("_","")}'
            run=R/'.local/runs'/name;destination=R/'.local'/('prepared-'+name)
            execution='sequential' if case in ('W02','W03-W04') else 'w09' if case=='W09' else 'w06' if case=='W06' else 'concurrent'
            slots.append({'ordinal':ordinal,'case':case,'name':name,'kind':kind,'mode':mode,'repetition':repetition,
                'run_directory':str(run),'prepared_directory':str(destination),'run_context_source':str(run/'manifest.json'),
                'workload':inputs[case]['workload'],'initializer_plan':inputs[case]['initializer'][mode],
                'warmup_actions':1,'measured_actions':count,'offered_interval_seconds':offer,'drain_seconds':drain,
                'max_outstanding':pending,'whole_timeout_seconds':deadline,'native_status':'NOT_RUN',
                'execution':execution,'performance_replacement_retries':0,'source_clause':clauses[case]})
    micro=[]
    for name,crate,warmup,count,deadline,scope in (
        ('native_microbench','cec-wallet',1,5,900,'Genuine proof generation/verification, strict q3 Ed25519 certificate decode/verify, native append/root/depth32witness, full production receipt and owned recipient encrypted sync. Isolated primitive durations, no network/finality timing.'),
        ('durable_microbench','cec-store',10,100,180,'WAL+sync production Store writes,5records/4columnfamilies/9216value+112keybytes, close/reopen exactreadback; retained disk/compaction observations. Non-RAM filesystem required.')):
        micro.append({'name':name,'warmup_samples':warmup,'measured_samples':count,'repetitions':2,'outer_seconds':deadline,
            'build_argv':['cargo','+1.98.1','build','--release','--locked','-p',crate,'--example',name,'-j2'],
            'execute_argv':['env','RAYON_NUM_THREADS=2',str(R/'.local/combined-w07-w08-canonical-build-01/target/release/examples'/name),'--run'],
            'source':ref(R/f'crates/{crate}/examples/{name}.rs'),'scope':scope,'status':'NOT_RUN'})
    manifest={'schema':'cec-a5-full-document12-campaign-plan-v1','state':'DECLARED_MEASUREMENT_NOT_RUN',
        'original_plan':ref(P/'docs/12_BENCHMARK_PLAN.md'),'original_result_schema':ref(P/'schemas/benchmark-result.schema.json'),
        'original_report_template':ref(P/'templates/experiment-report.md'),
        'source_start_commit':'b715108b65a1909694a64a4134e7528b4b9fd3c5',
        'planning_current_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip(),
        'new_measurement_goal_authorization_required':True,'readiness_population_excluded':True,
        'definition_inputs':inputs,'repetitions_per_mode_kind_case':2,'network_slot_cap':len(slots),'slots':slots,
        'source_clauses_to_cases':clauses,'microbenchmarks':micro,'microbench_slot_cap':4,
        'real_wallet_only_cases':{'W02':'Dependent committed outputs change witnesses; no genuine future-proof pregen.',
            'W03-W04':'Samewallet consolidation/splitting consumes changing committed outputs.',
        },
        'final_bindings_owner':'Primary final one-source build/adoption; full immutable source map, build/driver/network/toolchain/profile/engine/helperroles are mandatory. Planning hashes never substitute final binary bindings.',
        'separate_future_authority':'Explicit measured build/adoption and typed measured W06/W09 authority, fullsource/fourW09rolehashes/qualifiedgenerator+malformedsender bindings, independentreview and futuregoal reference; readiness authority cannot launch measured rows.',
        'clocks':'Instrumented driver monotonic origin; W09 actual submission/live signed/native validation uses hostCLOCK_MONOTONIC joined by actual time-namespace inode and parent brackets. Proof helper offsets are durations only.',
        'counts':'offered/prepared/submitted/locallyrejected/reserved/final/checkpointed/spendable/invalid/stalled/timedout/pending/conflicted/unknown are orthogonal finite populations. Missing is null; partial reserve votes are not a quorum RC.',
        'summaries':'Nearest-rank median/p95/p99 separately percase/mode/kind/independentrepetition; alloffered denominator and censored unfinished retained. No readiness/history pooling or failed-slot replacement; small-sample p95/p99 are observed maxima, not reliabletail estimates.',
        'telemetry':['pernode/whole ownedvethTXRX','actualpayment/proof/RC/PC artifactbytes','CPU withintervalscope andcompletewait4 census','true dedicatedcgroup memory.peak separately fromsampledRSS lowerbound','exactwait4 task blockwriteunits pluscgroupio ifavailable; processioPermissionDenied=nullcensored','fixedround retainedCECandnative DB/WAL logical+allocatedsizes','CEC/native compactionactivity withscope andcensoring','walletbuild/proof/authorization cost'],
        'optional_unknown':['physicalWAN','SSDdevice attribution','exactsimultaneousRSS','unconditionalnativecompactionbytetotal'],
        'retention':'Keep fresh publicnetworkgenesis identities and private seeds/journals/signinghistory, rawfailed/timeout/partial evidence. Never reset history, retry spent slot without hypothesis, or archive/delete activeowned state.',
        'result_path':'Original benchmark-result.schema.json plus typed companion/resources/identity/report, stopped signed core replay, realwallet canary patterns and exactcandidate secret scan; actualpilot outputs must validate end-to-end.'}
    return manifest


SCOPE={'workloads':['W01','W02','W03-W04','W05','W06','W07','W08','W09'],
    'modes':['bft-control','cec'],'kinds':['real_wallet','consensus_only'],
    'real_wallet_only':['W02','W03-W04'],'maximum_initializations':56,
    'microbench_runs':4,'performance_population':True,'execution_requires_new_goal':True}

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def pinned(reference,roots,maximum=16*1024**2,*,source_snapshot=False,schema_metadata=False):
    need(type(reference)is dict and set(reference) in ({'path','sha256'},{'path','sha256','bytes'}),'REFERENCE')
    path=Path(reference['path']);need(path.is_absolute() and path.resolve(strict=True)==path
        and any(path.is_relative_to(root) for root in roots),'REFERENCE_SCOPE')
    if source_snapshot:need(roots==[R] and not path.is_relative_to(R/'.local'),'SOURCE_SNAPSHOT_SCOPE')
    if schema_metadata:need(not source_snapshot and roots==[R/'.local/schema-venv']
        and path==R/'.local/schema-venv/pyvenv.cfg','SCHEMA_METADATA_IDENTITY_SCOPE')
    need(type(reference['sha256'])is str and re.fullmatch('[0-9a-f]{64}',reference['sha256']),'REFERENCE_DIGEST')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        original=os.fstat(fd)
        need(stat.S_ISREG(original.st_mode) and original.st_uid in (0,os.getuid())
            and original.st_nlink==1 and original.st_mode&(0o002 if source_snapshot or schema_metadata else 0o022)==0
            and 0<original.st_size<=maximum,'REFERENCE_IDENTITY')
        chunks=[];size=0
        while size<=maximum:
            chunk=os.read(fd,min(65536,maximum+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
        raw=b''.join(chunks)
        after=os.fstat(fd);named=os.stat(path,follow_symlinks=False)
        identity=lambda m:(m.st_dev,m.st_ino,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
        need(identity(original)==identity(after)==identity(named) and len(raw)==original.st_size
            and hashlib.sha256(raw).hexdigest()==reference['sha256'],'REFERENCE_CHANGED')
        if 'bytes'in reference:need(type(reference['bytes'])is int and reference['bytes']==len(raw),'REFERENCE_SIZE')
        return raw
    finally:os.close(fd)

def parsed(raw):
    def pairs(rows):
        value={}
        for key,item in rows:need(key not in value,'DUPLICATE_JSON');value[key]=item
        return value
    def floating(text):
        number=float(text);need(math.isfinite(number),'JSON_NUMBER');return number
    return json.loads(raw,object_pairs_hook=pairs,parse_float=floating,
        parse_constant=lambda _:(_ for _ in ()).throw(Refused('JSON_NUMBER')))

SCHEMA_DISTRIBUTIONS={'attrs','jsonschema','jsonschema-specifications','referencing','rpds-py','typing_extensions'}

def schema_python_observation(image,record):
    """Join a regular venv-aware image to the qualified lock and actual isolated imports."""
    prefix=R/'.local/schema-venv'
    need(type(image)is dict and set(image)=={'path','sha256','bytes'}
        and image['path']==str(prefix/'bin/cec-schema-python'),'SCHEMA_INTERPRETER_INVOCATION')
    raw=pinned(image,[prefix],32*1024**2)
    need(raw.startswith(b'\x7fELF') and type(record)is dict
        and image['sha256']==record.get('sha256') and image['bytes']==record.get('bytes'),
        'SCHEMA_INTERPRETER_IMAGE_JOIN')
    requirements=record.get('requirements');configuration=record.get('venv_config')
    need(type(requirements)is dict and requirements.get('path')==str(R/'artifacts/crypto-tooling-locks/schema-requirements.txt')
        and type(configuration)is dict and configuration.get('path')==str(prefix/'pyvenv.cfg'),
        'SCHEMA_METADATA_SCOPE')
    lock=pinned(requirements,[R],source_snapshot=True).decode('ascii')
    lines=[line for line in lock.splitlines()if line]
    need(all(re.fullmatch(r'[A-Za-z0-9_-]+==[0-9][A-Za-z0-9_.-]*',line)for line in lines),'SCHEMA_REQUIREMENTS_SHAPE')
    expected=dict(line.split('==',1)for line in lines)
    need(len(lines)==len(expected)==6 and set(expected)==SCHEMA_DISTRIBUTIONS
        and record.get('installed_versions')==expected,'SCHEMA_DEPENDENCY_QUALIFICATION')
    pinned(configuration,[prefix],schema_metadata=True)
    probe='import importlib.metadata as m,json,sys; from jsonschema import Draft202012Validator; Draft202012Validator({"type":"object"}).validate({}); print(json.dumps({"prefix":sys.prefix,"base_prefix":sys.base_prefix,"isolated":sys.flags.isolated,"validator":"Draft202012Validator","versions":{n:m.version(n)for n in sys.argv[1:]}}))'
    process=subprocess.run([image['path'],'-I','-B','-c',probe,*sorted(expected)],cwd=R,
        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
    need(process.returncode==0 and len(process.stdout)<=16384 and len(process.stderr)<=16384,'SCHEMA_ISOLATED_IMPORT')
    observed=parsed(process.stdout)
    need(type(observed)is dict and set(observed)=={'prefix','base_prefix','isolated','validator','versions'}
        and observed['prefix']==str(prefix) and Path(observed['prefix']).resolve(strict=True)==prefix
        and observed['base_prefix']!=observed['prefix'] and observed['isolated']==1
        and observed['validator']=='Draft202012Validator' and observed['versions']==expected,
        'SCHEMA_ISOLATED_ENVIRONMENT_JOIN')
    # The original image, lock and configuration must survive the invocation.
    pinned(image,[prefix],32*1024**2)
    pinned(requirements,[R],source_snapshot=True);pinned(configuration,[prefix],schema_metadata=True)
    return observed

def validate_schema_environment(value,route,adoption):
    reference=value['schema_environment']
    stage_root=Path(route['stage_evidence_root'])
    need(stage_root.resolve(strict=True)==stage_root and stage_root.is_relative_to(CANDIDATE),
        'SCHEMA_QUALIFICATION_STAGE_SCOPE')
    qualification=parsed(pinned(adoption['qualification'],[CANDIDATE]))
    need(qualification.get('schema')=='cec-w07-w08-direct-qualification-v1'
        and qualification.get('source_commit')==value['source_commit']
        and qualification.get('route_sha256')==value['route']['sha256']
        and type(qualification.get('stage_records'))is dict
        and reference==qualification['stage_records'].get('format')
        and reference.get('path')==str(stage_root/'format.json'),'SCHEMA_ACTUAL_STAGE_BINDING')
    pinned(reference,[CANDIDATE])
    build=module('scripts/qualification/native-validation/build.py')
    build.configure(R,S,CANDIDATE,Path(route['target']),Path(route['artifact_root_w07']),Path(route['artifact_root']),
        Path(route['candidate_root_w07']),Path(route['candidate_root']),
        route_path=Path(value['route']['path']),route_sha256=value['route']['sha256'],
        cargo=Path(value['toolchain']['cargo']['path']))
    build.route_shape(route)
    source=build.source_check(route)
    stage=build.validate_stage_receipt(route,'format',reference,source,build.ref(R/'scripts/qualification/native-validation/build.py'))
    tools=stage['tools']
    need(tools==build.tool_snapshot(route),'SCHEMA_CURRENT_QUALIFIED_TOOLS')
    for name in ('w07','w08'):
        driver=parsed(pinned(value['base'][name]['driver_freeze'],[CANDIDATE]))
        need(driver.get('compiler',{}).get('tools')==tools,'SCHEMA_QUALIFIED_BUILD_JOIN')
    return schema_python_observation(value['toolchain']['python'],tools['schema_python'])

def validate_bindings(reference):
    value=parsed(pinned(reference,[CANDIDATE]))
    keys={'schema','state','source_commit','source_sha256','route','adoption','freeze_command',
          'freeze_operation','guard_candidate','base','toolchain','schema_environment','supplemental'}
    need(type(value)is dict and set(value)==keys and value['schema']=='cec-a5-measured-campaign-bindings-v1'
        and value['state']=='REVIEWED_FOR_FUTURE_MEASUREMENT_NATIVE_NOT_RUN','CAMPAIGN_BINDINGS_SCHEMA')
    need(type(value['source_commit'])is str and re.fullmatch('[0-9a-f]{40}',value['source_commit']),'SOURCE_COMMIT')
    sources=value['source_sha256'];need(type(sources)is dict and 1<=len(sources)<=1024,'FULL_SOURCE_MAP')
    required={'scripts/cec-a5-campaign-plan.py','scripts/cec-a5-successor-inputs.py',
        'scripts/cec-a5-w06-malformed-inputs.py','scripts/cec-w05-workload-plan.py',
        'scripts/cec-namespace-benchmark-prepare.py','scripts/qualification/native-validation/publish.py',
        'scripts/qualification/native-validation/build.py','artifacts/crypto-tooling-locks/schema-requirements.txt',
        'scripts/cec-ram-only.py','scripts/ironwood-concurrent-namespace.py','scripts/cec-concurrent-export.py',
        'crates/cec-lab/tests/a5_conflict_native.py','crates/cec-lab/examples/a5_conflict_fixture.rs',
        'crates/cec-network/examples/a5_conflict_delivery.rs','crates/cec-wallet/examples/native_microbench.rs',
        'crates/cec-store/examples/durable_microbench.rs'}
    need(required<=sources.keys(),'CAMPAIGN_REQUIRED_SOURCE')
    for name,digest in sources.items():
        need(type(name)is str and not name.startswith('/') and all(part not in ('','.','..','.local','.git') for part in name.split('/')),'SOURCE_NAME')
        pinned({'path':str(R/name),'sha256':digest},[R],16*1024**2,source_snapshot=True)
    need(subprocess.check_output(['git','rev-parse','HEAD'],cwd=R,text=True).strip()==value['source_commit'],'CURRENT_SOURCE_HEAD')
    route=parsed(pinned(value['route'],[CANDIDATE]));adoption=parsed(pinned(value['adoption'],[CANDIDATE]))
    need(route['source_commit']==adoption['source_commit']==value['source_commit']
        and route['source_sha256']==sources and adoption['route']==value['route']
        and adoption.get('state')=='APPROVED_BUILD_FOR_A5_MEASURED_SUCCESSOR'
        and json.dumps(adoption.get('campaign_scope'),sort_keys=True)==json.dumps(SCOPE,sort_keys=True) and adoption.get('native')=='NOT_RUN'
        and adoption.get('requirements_promoted')==[],'MEASURED_ADOPTION_REQUIRED')
    publisher=module('scripts/qualification/native-validation/publish.py')
    publisher.B=module('scripts/qualification/native-validation/build.py')
    publisher.validate_adoption_scope(adoption,route,value['route'],adoption['producer'])
    review=parsed(pinned(adoption['independent_artifact_review'],[CANDIDATE]))
    publisher.validate_independent_review(review,adoption,route,value['route'],adoption['producer'])
    pinned(adoption['qualification'],[CANDIDATE]);pinned(adoption['actual_freeze'],[CANDIDATE])
    pinned(value['freeze_command'],[CANDIDATE])
    need(value['guard_candidate']==route['guard_candidate'],'CAMPAIGN_QUALIFIED_GUARD_JOIN')
    pinned(value['guard_candidate'],[S/'evidence'])
    publication_root=Path(value['adoption']['path']).parent/'published'
    operation=value['freeze_operation'];need(type(operation)is dict and set(operation)=={'label','cpus','timeout','output'}
        and type(operation['label'])is str and re.fullmatch('[a-z0-9][a-z0-9-]{0,38}',operation['label'])
        and operation['cpus']in ('0-3','20-23') and type(operation['timeout'])is int and 1<=operation['timeout']<=600
        and publication_root.is_relative_to(CANDIDATE)
        and operation['output']==str(publication_root),'FIXED_FREEZE_OPERATION')
    need(type(value['base'])is dict and set(value['base'])=={'w07','w08'},'BASE_CASES')
    for rows in value['base'].values():
        need(type(rows)is dict and set(rows) in ({'build_freeze','driver_freeze','network_freeze'},
            {'build_freeze','driver_freeze','network_freeze','w08_node_build'}),'BASE_REFERENCE_FIELDS')
        docs={name:parsed(pinned(row,[CANDIDATE])) for name,row in rows.items()}
        need(docs['build_freeze']['source_files']==docs['driver_freeze']['source_sha256']
            ==docs['network_freeze']['source_sha256']==sources
            and docs['build_freeze']['source_commit']==docs['driver_freeze']['git_head']==value['source_commit'],'BASE_SOURCE_BINDINGS')
    need(type(value['toolchain'])is dict and set(value['toolchain'])=={'cargo','rustc','clang','python','env','timeout'},'TOOLCHAIN_ROLES')
    for row in value['toolchain'].values():pinned(row,[Path('/usr'),Path('/home/echo/.rustup'),R/'.local'],256*1024**2)
    validate_schema_environment(value,route,adoption)
    supplemental=value['supplemental'];need(type(supplemental)is dict and set(supplemental)=={
        'w09_authority','w06_authority','wallet_scanner','native_microbench','durable_microbench'},'SUPPLEMENTAL_ROLES')
    scanner=parsed(pinned(supplemental['wallet_scanner'],[CANDIDATE]))
    need(scanner.get('schema')=='cec-native-validation-wallet-scanner-freeze-v1'
        and scanner.get('status')=='QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN'
        and scanner.get('source_commit')==value['source_commit']
        and scanner.get('source_map_sha256')==route['source_map_sha256'],'WALLET_SCANNER_BINDING')
    pinned(scanner['image'],[R/'.local/native-validation-wallet-scanners'],1024**3)
    for name in ('w09_authority','w06_authority'):
        doc=parsed(pinned(supplemental[name],[CANDIDATE]))
        need(doc.get('source_commit')==value['source_commit'] and doc.get('source_sha256')==sources
            and doc.get('schema')=={'w09_authority':'cec-a5-w09-measured-authority-v1',
                'w06_authority':'cec-a5-w06-measured-authority-v1'}[name],
            'MEASURED_TEST_ROLE_AUTHORITY')
    for name,crate in (('native_microbench','cec-wallet'),('durable_microbench','cec-store')):
        image=supplemental[name];need(type(image)is dict and set(image)=={'binary','sidecar'},'MICROBENCH_IMAGE_FIELDS')
        doc=parsed(pinned(image['sidecar'],[CANDIDATE]))
        need(doc.get('schema')=='cec-a5-microbench-runtime-image-v1' and doc.get('state')=='REVIEWED_LOCAL_BUILD'
            and doc.get('source_commit')==value['source_commit'] and doc.get('source_sha256')==sources
            and doc.get('source')==f'crates/{crate}/examples/{name}.rs'
            and doc.get('binary')==image['binary'],'MICROBENCH_IMAGE_BINDING')
        need(pinned(image['binary'],[IMAGES],1024**3).startswith(b'\x7fELF'),'MICROBENCH_ELF')
    return value

def commands(manifest,bindings):
    python=bindings['toolchain']['python']['path'];generator=module('scripts/cec-namespace-benchmark-prepare.py')
    rows=[]
    for slot in manifest['slots']:
        base=bindings['base']['w08'if slot['case']=='W08'else'w07']
        network=parsed(pinned(base['network_freeze'],[CANDIDATE]))
        order=FUTURE/f"order-{slot['ordinal']:02}"
        refs={**base,'initializer_plan':slot['initializer_plan'],'workload':slot['workload'],
            'freeze_command':bindings['freeze_command'],'freeze_route':bindings['route'],'freeze_adoption':bindings['adoption'],
            'freeze_producer':{'path':str(R/'scripts/qualification/native-validation/publish.py'),
                'sha256':bindings['source_sha256']['scripts/qualification/native-validation/publish.py']},
            'guard_candidate':bindings['guard_candidate']}
        if slot['case']=='W09':refs['w09_authority']=bindings['supplemental']['w09_authority']
        if slot['case']=='W06':refs['w06_authority']=bindings['supplemental']['w06_authority']
        p={'schema':'cec-namespace-a5-measured-preparation-plan-v1','case':slot['case'],
            'execution':'concurrent'if slot['execution']in ('w06','w09')else slot['execution'],
            'kind':slot['kind'],'mode':slot['mode'],'run':slot['run_directory'],'source_commit':bindings['source_commit'],
            'controller_sha256':bindings['source_sha256']['scripts/ironwood-concurrent-namespace.py'],
            'self_sha256':bindings['source_sha256']['scripts/cec-namespace-benchmark-prepare.py'],
            'name':slot['name'],'destination':slot['prepared_directory'],
            'prepared_output':str(order/'prepared.json'),'initializer_label':f"a5-measured-init-{slot['ordinal']:02}",
            'initializer_cpus':'0-3','freeze_label':bindings['freeze_operation']['label'],
            'freeze_cpus':bindings['freeze_operation']['cpus'],'freeze_timeout':bindings['freeze_operation']['timeout'],
            'freeze_output':bindings['freeze_operation']['output'],'references':refs}
        p['references']={key:{'path':row['path'],'sha256':row['sha256']} for key,row in p['references'].items()}
        initial=generator.initializer_argv(p,network)
        rows.append({'slot':slot['ordinal'],'name':slot['name'],'initializer_argv':initial,
            'initializer_receipt':str(order/'initializer.json'),
            'bind_context_argv':[python,'-I','-B',str(R/'scripts/cec-a5-campaign-plan.py'),'bind-run',
                '--campaign',str(FUTURE/'FULL-DOC12-CAMPAIGN.json'),'--slot',str(slot['ordinal'])],
            'preparation_recipe':p,'collection_execution':slot['execution'],
            'runtime_binding':{'manifest':str(Path(slot['run_directory'])/'manifest.json'),
                'initializer_receipt':str(order/'initializer.json'),
                'producer':'bind-run validates fresh held run lease and creates preparation-plan.json'},
            'stop_argv':[str(Path(slot['run_directory'])/'bin/cec-lab'),'stop','--run-dir',slot['run_directory']],
            'verify_argv':[str(Path(slot['run_directory'])/'bin/cec-lab'),'verify','--run-dir',slot['run_directory']],
            'cleanup_policy':'common scoped supervisor stops/reaps every owned child and closes namespaces; preserve full mutable original state, no delete/reset'})
    return rows

def generate(reference,output):
    need(output==FUTURE and not output.exists() and output.parent.resolve(strict=True)==output.parent,'CREATE_ONLY_CAMPAIGN_OUTPUT')
    bindings=validate_bindings(reference);output.mkdir(mode=0o700)
    manifest=declaration(output);need(len(manifest['slots'])==56 and len(manifest['microbenchmarks'])==2,'EXACT_CAMPAIGN_POPULATION')
    manifest['bindings']=reference;manifest['source_sha256']=bindings['source_sha256']
    manifest['formal_resource_criterion']='Unchanged formal no-swap criterion: exact scoped cec-ram-only command/zero-swap receipts and existing namespace dedicatedservice accounting. Persistent DB/WAL stays on physical filesystem. This criterion is campaign-local, never routine-development policy; missing zero observations fail.'
    for item in manifest['microbenchmarks']:
        image=bindings['supplemental'][item['name']]['binary'];item['qualified_image']=image
        item['execute_argv']=[bindings['toolchain']['timeout']['path'],'--signal=TERM','--kill-after=5',str(item['outer_seconds']),
            bindings['toolchain']['env']['path'],'RAYON_NUM_THREADS=2',image['path'],'--run']
        item['build_argv'][0]=bindings['toolchain']['cargo']['path'];item['build_argv'].remove('+1.98.1')
    rows=commands(manifest,bindings)
    put(output/'COMMANDS.json',rows)
    producer=module('scripts/cec-namespace-benchmark-prepare.py')
    micro_rows=[]
    for item in manifest['microbenchmarks']:
        for repetition in (1,2):
            ordinal=len(micro_rows)+1
            micro_rows.append({'ordinal':ordinal,'name':item['name'],'repetition':repetition,
                'argv':producer.wrapper(f'a5-measured-micro-{ordinal:02}',item['outer_seconds'],8,'0-3')+
                    [bindings['toolchain']['env']['path'],'RAYON_NUM_THREADS=2',item['qualified_image']['path'],'--run'],
                'cwd':str(R),'capture_stdout':str(output/f'micro-{ordinal:02}-stdout.jsonl'),
                'capture_stderr':str(output/f'micro-{ordinal:02}-stderr.txt'),
                'status':'NOT_RUN','replacement_retries':0,
                'public_result_source':str(S/'evidence'/('p6-microbench' if item['name']=='native_microbench' else 'p6-storage-microbench')/'runs'),
                'collection':'Select only run ID reported by this exact invocation; pin and validate its metrics/result. Preserve wrapper before/after memory.swap.current receipts and command exit, including failures.'})
    put(output/'MICROBENCH-COMMANDS.json',micro_rows)
    for row in rows:(output/f"order-{row['slot']:02}").mkdir(mode=0o700)
    manifest['commands']=ref(output/'COMMANDS.json')
    manifest['microbench_commands']=ref(output/'MICROBENCH-COMMANDS.json')
    put(output/'FULL-DOC12-CAMPAIGN.json',manifest)
    validate_campaign(manifest,bindings)
    return {'state':'FUTURE_MEASUREMENT_PLAN_GENERATED_NATIVE_NOT_RUN','network_slots':56,'microbench_slots':4,
            'campaign':ref(output/'FULL-DOC12-CAMPAIGN.json')}

def validate_campaign(manifest,bindings):
    need(manifest.get('schema')=='cec-a5-full-document12-campaign-plan-v1' and manifest.get('state')=='DECLARED_MEASUREMENT_NOT_RUN'
        and manifest.get('network_slot_cap')==56 and len(manifest.get('slots',[]))==56
        and manifest.get('microbench_slot_cap')==4 and manifest.get('new_measurement_goal_authorization_required')is True,'CAMPAIGN_POPULATION')
    fixed=definitions()
    need(set(manifest['definition_inputs'])==set(fixed),'FIXED_CASE_DEFINITIONS')
    for key,path in (('original_plan',P/'docs/12_BENCHMARK_PLAN.md'),
        ('original_result_schema',P/'schemas/benchmark-result.schema.json'),
        ('original_report_template',P/'templates/experiment-report.md')):
        need(manifest[key]==ref(path),'ORIGINAL_SPEC_BINDING')
    seen=set();expected_order=[('real_wallet','cec',1),('real_wallet','bft-control',1),('real_wallet','bft-control',2),('real_wallet','cec',2),
        ('consensus_only','bft-control',1),('consensus_only','cec',1),('consensus_only','cec',2),('consensus_only','bft-control',2)]
    for case in SCOPE['workloads']:
        slots=[row for row in manifest['slots']if row['case']==case]
        order=expected_order[:4]if case in SCOPE['real_wallet_only']else expected_order
        need([(row['kind'],row['mode'],row['repetition'])for row in slots]==order,'CAMPAIGN_PREDECLARED_ORDER')
        for slot in slots:
            need(slot['ordinal']==len(seen)+1 and slot['run_directory']not in seen
                and slot['performance_replacement_retries']==0 and slot['native_status']=='NOT_RUN','CAMPAIGN_SLOT_IDENTITY')
            seen.add(slot['run_directory'])
            workload=parsed(pinned(slot['workload'],[FUTURE]));initial=parsed(pinned(slot['initializer_plan'],[FUTURE]))
            expected_workload,expected_initializers,origins=fixed[case]
            need(json.dumps(workload,sort_keys=True)==json.dumps(expected_workload,sort_keys=True)
                and json.dumps(initial,sort_keys=True)==json.dumps(expected_initializers[slot['mode']],sort_keys=True),
                'EXACT_ECONOMIC_DEFINITION')
            need(manifest['definition_inputs'][case]['definition_sources']==[ref(path)for path in origins]
                and manifest['definition_inputs'][case]['historical_result_reuse']is False,'FIXED_DEFINITION_SOURCE')
            need(initial['mode']==slot['mode'] and initial['validator_count']==4 and initial['fixed_fee_atomic']=='1'
                and initial['local']['checkpoint_interval_ms']==15000,'CAMPAIGN_FAIR_CONFIG')
            if case=='W09':module('crates/cec-lab/tests/a5_conflict_native.py').validate_workload(workload)
            elif case=='W06':module('scripts/cec-a5-w06-malformed-inputs.py').validate(workload,'measured')
            need(len(workload['actions'])==slot['measured_actions']+1,'CAMPAIGN_FINITE_ACTIONS')
            definition=manifest['definition_inputs'][case]
            need(slot['workload']==definition['workload'] and slot['initializer_plan']==definition['initializer'][slot['mode']],
                'SLOT_INPUT_DEFINITION_JOIN')
    need(manifest['source_sha256']==bindings['source_sha256'],'CAMPAIGN_SOURCE_JOIN')
    rows=parsed(pinned(manifest['commands'],[FUTURE]))
    need(rows==commands(manifest,bindings),'FIXED_NETWORK_COMMANDS')
    micros=parsed(pinned(manifest['microbench_commands'],[FUTURE]))
    need(type(micros)is list and len(micros)==4 and [(x['name'],x['repetition'])for x in micros]==[
        ('native_microbench',1),('native_microbench',2),('durable_microbench',1),('durable_microbench',2)],'FIXED_MICROBENCH_POPULATION')
    producer=module('scripts/cec-namespace-benchmark-prepare.py')
    for index,row in enumerate(micros,1):
        item=next(x for x in manifest['microbenchmarks']if x['name']==row['name'])
        need(item['qualified_image']==bindings['supplemental'][item['name']]['binary']
            and row['ordinal']==index and row['status']=='NOT_RUN' and row['replacement_retries']==0
            and row['cwd']==str(R) and row['argv']==producer.wrapper(f'a5-measured-micro-{index:02}',
                item['outer_seconds'],8,'0-3')+[bindings['toolchain']['env']['path'],'RAYON_NUM_THREADS=2',
                    item['qualified_image']['path'],'--run'],'FIXED_MICROBENCH_COMMAND')
    return True

def bind_run(campaign,ordinal):
    need(campaign.resolve(strict=True)==FUTURE/'FULL-DOC12-CAMPAIGN.json','CAMPAIGN_PATH')
    manifest=parsed(pinned(ref(campaign),[FUTURE]));bindings=validate_bindings(manifest['bindings']);validate_campaign(manifest,bindings)
    need(type(ordinal)is int and 1<=ordinal<=56,'SLOT')
    rows=parsed(pinned(manifest['commands'],[FUTURE]));row=rows[ordinal-1];plan=row['preparation_recipe']
    run=Path(plan['run']);need(run.is_relative_to(R/'.local/runs') and run.resolve(strict=True)==run,'RUN_SCOPE')
    lock=os.open(run/'operation.lock',os.O_RDWR|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        metadata=ref(run/'manifest.json');runtime=parsed(pinned(metadata,[R/'.local/runs']))
        census=parsed(pinned(ref(run/'processes.json'),[R/'.local/runs']))
        need(census['processes']==[] and runtime['mode']==plan['mode'] and runtime['code_commit']==bindings['source_commit']
            and runtime['canonical_path']==str(run) and re.fullmatch('[a-f0-9]{32}',runtime['run_id']),'PRISTINE_FRESH_RUN')
        receipt=ref(Path(row['initializer_receipt']));pinned(receipt,[FUTURE])
        plan['run_id']=runtime['run_id'];plan['manifest_sha256']=metadata['sha256'];plan['references']['initializer']={key:receipt[key]for key in ('path','sha256')}
        target=FUTURE/f'order-{ordinal:02}/preparation-plan.json'
        producer=module('scripts/cec-namespace-benchmark-prepare.py');producer.plan_shape(plan)
        put(target,plan)
        return {'state':'FRESH_CONTEXT_BOUND_NATIVE_NOT_LAUNCHED','preparation_plan':ref(target),
            'prepare_argv':producer.wrapper(f'a5-measured-prepare-{ordinal:02}',600,4,'0-3')+
                [bindings['toolchain']['python']['path'],'-I','-B',str(R/'scripts/cec-namespace-benchmark-prepare.py'),
                '--plan',str(target),'--plan-sha256',ref(target)['sha256']],
            'namespace_command_source':plan['prepared_output']+'#argv; exact create-only reviewed preparer output',
            'core_export_argv':[str(run/'bin/cec-lab'),'report','--run-dir',str(run),
                '--output',str(FUTURE/f'order-{ordinal:02}/core-export')],
            'bind_export_argv':[bindings['toolchain']['python']['path'],'-I','-B',str(R/'scripts/cec-a5-campaign-plan.py'),
                'bind-export','--campaign',str(campaign),'--slot',str(ordinal)],
            'collection_argv':[bindings['toolchain']['python']['path'],'-I','-B',str(R/'scripts/cec-concurrent-export.py'),'prepare',
                '--run-dir',str(run),'--name',plan['name'],'--candidate-name','a5candidate',
                '--driver-freeze',plan['references']['driver_freeze']['path'],
                '--network-freeze',plan['references']['network_freeze']['path'],'--execution',row['collection_execution']]}
    finally:os.close(lock)

def bind_export(campaign,ordinal):
    need(campaign.resolve(strict=True)==FUTURE/'FULL-DOC12-CAMPAIGN.json','CAMPAIGN_PATH')
    manifest=parsed(pinned(ref(campaign),[FUTURE]));bindings=validate_bindings(manifest['bindings']);validate_campaign(manifest,bindings)
    need(type(ordinal)is int and 1<=ordinal<=56,'SLOT')
    slot=manifest['slots'][ordinal-1];order=FUTURE/f'order-{ordinal:02}'
    plan=parsed(pinned(ref(order/'preparation-plan.json'),[FUTURE]))
    runtime=parsed(pinned(ref(Path(slot['run_directory'])/'manifest.json'),[R/'.local/runs']))
    need(plan['run']==slot['run_directory'] and plan['run_id']==runtime['run_id']
        and plan['source_commit']==runtime['code_commit']==bindings['source_commit'],'COLLECTION_RUN_CONTEXT')
    core=ref(order/'core-export/report.json');pinned(core,[FUTURE])
    python=bindings['toolchain']['python']['path']
    candidate=Path(slot['run_directory'])/'evidence'/(
        ('sequential'if slot['execution']=='sequential'else'concurrent')+'-'+slot['name'])/'candidate-summary-a5candidate'
    table=ref(candidate/'files-sha256.json');pinned(table,[R/'.local/runs'])
    argv=[python,'-I','-B',str(R/'scripts/cec-concurrent-export.py'),'combine',
        '--run-dir',slot['run_directory'],'--name',slot['name'],'--candidate-name','a5candidate',
        '--driver-freeze',plan['references']['driver_freeze']['path'],
        '--network-freeze',plan['references']['network_freeze']['path'],
        '--execution',slot['execution'],'--base-report',core['path']]
    result={'schema':'cec-a5-stopped-collection-commands-v1','state':'BOUND_COLLECTION_NOT_RUN',
        'slot':ordinal,'run_id':runtime['run_id'],'core_report':core,'candidate_table':table,
        'combine_argv':argv,'combine_stdout_capture':str(order/'combined-result.json'),
        'privacy_binding_argv':[python,'-I','-B',str(R/'scripts/cec-a5-campaign-plan.py'),
            'bind-privacy','--campaign',str(campaign),'--slot',str(ordinal)]}
    put(order/'COLLECTION-COMMANDS.json',result);return result

def bind_privacy(campaign,ordinal):
    need(campaign.resolve(strict=True)==FUTURE/'FULL-DOC12-CAMPAIGN.json','CAMPAIGN_PATH')
    manifest=parsed(pinned(ref(campaign),[FUTURE]));bindings=validate_bindings(manifest['bindings']);validate_campaign(manifest,bindings)
    need(type(ordinal)is int and 1<=ordinal<=56,'SLOT')
    slot=manifest['slots'][ordinal-1];order=FUTURE/f'order-{ordinal:02}'
    plan=parsed(pinned(ref(order/'preparation-plan.json'),[FUTURE]))
    collection=parsed(pinned(ref(order/'COLLECTION-COMMANDS.json'),[FUTURE]))
    combined=parsed(pinned(ref(order/'combined-result.json'),[FUTURE]))
    need(combined.get('status')=='PASS' and combined.get('run_id')==collection['run_id']
        and combined.get('private_key_scan')=='PASS'
        and combined.get('wallet_derived_scan')=='NOT_RUN_FOR_THIS_EXPORT','ACTUAL_COMBINED_EXPORT_REQUIRED')
    destination=Path(combined['output']);need(destination.is_absolute()
        and destination.resolve(strict=True)==destination and destination.is_relative_to(S/'evidence/lab'/collection['run_id']),
        'ACTUAL_COMBINED_EXPORT_SCOPE')
    report=ref(destination/'report.json');pinned(report,[S/'evidence/lab'])
    scanner=bindings['supplemental']['wallet_scanner'];route=bindings['route']
    python=bindings['toolchain']['python']['path']
    result={'schema':'cec-a5-wallet-privacy-command-v1','state':'BOUND_WALLET_PRIVACY_NOT_RUN',
        'slot':ordinal,'run_id':collection['run_id'],'combined_report':report,
        'argv':[python,'-I','-B',str(R/'scripts/qualification/native-validation/export.py'),'privacy-scan',
            '--support',str(S),'--route',route['path'],'--route-sha256',route['sha256'],
            '--scanner-descriptor',scanner['path'],'--scanner-descriptor-sha256',scanner['sha256'],
            '--run-dir',slot['run_directory'],'--core-report',collection['core_report']['path'],
            '--candidate-dir',collection['candidate_table']['path'].rsplit('/',1)[0],
            '--export-dir',str(destination),'--driver-freeze',plan['references']['driver_freeze']['path'],
            '--driver-freeze-sha256',plan['references']['driver_freeze']['sha256'],
            '--network-freeze',plan['references']['network_freeze']['path'],
            '--network-freeze-sha256',plan['references']['network_freeze']['sha256'],'--attempt',f'a5-measured-{ordinal:02}'],
        'stdout_capture':str(order/'wallet-privacy-result.json'),
        'acceptance':'Actual closeout must verify every declared wallet group and unchanged history; image qualification and combined nonwallet scan do not establish wallet privacy.'}
    put(order/'WALLET-PRIVACY-COMMAND.json',result);return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='action',required=True)
    create=sub.add_parser('generate');create.add_argument('--bindings',type=Path,required=True);create.add_argument('--bindings-sha256',required=True)
    create.add_argument('--output',type=Path,default=FUTURE)
    check=sub.add_parser('validate');check.add_argument('--campaign',type=Path,default=FUTURE/'FULL-DOC12-CAMPAIGN.json')
    bind=sub.add_parser('bind-run');bind.add_argument('--campaign',type=Path,required=True);bind.add_argument('--slot',type=int,required=True)
    for name in ('bind-export','bind-privacy'):
        step=sub.add_parser(name);step.add_argument('--campaign',type=Path,required=True);step.add_argument('--slot',type=int,required=True)
    args=parser.parse_args();os.umask(0o077)
    if args.action=='generate':result=generate({'path':str(args.bindings),'sha256':args.bindings_sha256},args.output)
    elif args.action=='bind-run':result=bind_run(args.campaign,args.slot)
    elif args.action=='bind-export':result=bind_export(args.campaign,args.slot)
    elif args.action=='bind-privacy':result=bind_privacy(args.campaign,args.slot)
    else:
        manifest=parsed(pinned(ref(args.campaign),[FUTURE]));bindings=validate_bindings(manifest['bindings'])
        validate_campaign(manifest,bindings);result={'state':'DECLARED_PLAN_VALID_NATIVE_NOT_RUN','network_slots':56,'microbench_slots':4}
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):raise SystemExit('CEC_A5_CAMPAIGN_PLAN_REFUSED_PRIVATE_DETAILS_SUPPRESSED')
